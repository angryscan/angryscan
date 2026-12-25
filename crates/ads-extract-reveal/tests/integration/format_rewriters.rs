#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;

use ads_extract::{
    AttemptEmitter, CsvExtractor, DocxExtractor, ExtractContext, ExtractError, ExtractEvent,
    ExtractInput, ExtractSink, FormatExtractor, OwnedRecordField, RandomAccessSource,
    XlsxExtractor, ZipArchive, ZipWriter,
};
use ads_extract_reveal::{
    CsvFormatRewriter, DocxFormatRewriter, XlsxFormatRewriter, default_mask_dispatcher,
    default_mask_dispatcher_with_governor, register_format_rewriters,
};
use ads_mask::MaskConfig;
use ads_mem::{
    AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities, PoolKind,
};
use ads_pack::{ADSPACK_MAGIC, Pack, PackLoadLimits, TrustStore, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_reveal::{
    DetectorCatalog, FormatRewriter, KeyLookup, LedgerMasterKey, MaskDispatcher, MaskItem,
    MaskOptions, MaskOutcome, MaskWarning,
};
use ads_types::{Hmac256, Locator, LocatorSegment, Normalizer, ObjectFlags};
use ads_validate::{InMemoryDictionaryProvider, NoopCustomValidator, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use encoding_rs::WINDOWS_1251;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use tempfile::tempdir;

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<(String, Vec<LocatorSegment>)>,
    records: Vec<Vec<OwnedRecordField>>,
}

impl ExtractSink for CapturingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                ..
            } => self.chunks.push((text.into_owned(), locator_segments)),
            ExtractEvent::RecordBatch { fields } => self.records.push(fields),
            ExtractEvent::Progress { .. } | ExtractEvent::ChildStream { .. } => {}
        }
        Ok(())
    }
}

struct SingleKeyStore {
    key_id: [u8; 32],
    key: LedgerMasterKey,
}

impl SingleKeyStore {
    fn new() -> Self {
        let key = LedgerMasterKey::from_bytes([0x5A; 32]);
        let key_id = *key.key_id();
        Self { key_id, key }
    }
}

impl KeyLookup for SingleKeyStore {
    fn lookup_key(&self, key_id: &[u8; 32]) -> Option<LedgerMasterKey> {
        if *key_id == self.key_id {
            Some(self.key.clone())
        } else {
            None
        }
    }
}

fn loc(segments: Vec<LocatorSegment>) -> Locator {
    Locator::new("test://file", segments)
}

#[allow(clippy::too_many_arguments)]
fn cbor_detector(
    key: &str,
    pattern: &str,
    boundary: &BoundaryRule,
    normalizer: Normalizer,
    validators: &[ValidatorSpec],
    mask_default: MaskConfig,
) -> ciborium::Value {
    let validators_val = ciborium::Value::serialized(&validators.to_vec()).unwrap();
    let boundary_val = ciborium::Value::serialized(boundary).unwrap();
    let normalizer_val = ciborium::Value::serialized(&normalizer).unwrap();
    let mask_val = ciborium::Value::serialized(&mask_default).unwrap();

    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => Vec::<String>::new(),
        "max_match_bytes" => ciborium::Value::Null,
        "boundary" => boundary_val,
        "normalizer" => normalizer_val,
        "normalizer_version" => 1u64,
        "validators" => validators_val,
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.5,
            "high_recall_threshold" => ciborium::Value::Null,
            "pattern_llr" => 3.0,
            "field_weights" => BTreeMap::<String, f64>::new(),
            "context_weights" => BTreeMap::<String, f64>::new(),
            "left_ctx" => 32u64,
            "right_ctx" => 32u64
        },
        "mask_default" => mask_val
    })
    .unwrap()
}

fn build_signed_pack(detectors: &[ciborium::Value]) -> Pack {
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let dict_val = ciborium::Value::serialized(&InMemoryDictionaryProvider::new()).unwrap();
    let locales_val = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let payload = cbor!({
        "pack_version" => "1.0.0",
        "detectors" => detectors,
        "dictionaries" => dict_val,
        "locales" => locales_val
    })
    .unwrap();
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let header_len: u32 = 64;
    let uncompressed_len = cbor_bytes.len() as u64;
    let compressed_len = compressed.len() as u64;

    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&header_len.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&uncompressed_len.to_le_bytes());
    header.extend_from_slice(&compressed_len.to_le_bytes());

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
    Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap()
}

fn build_catalog() -> Pack {
    let card_det = cbor_detector(
        "global.payment.card",
        r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        MaskConfig::preserve_format(4, 4, '*'),
    );
    let numeric_card_det = cbor_detector(
        "global.payment.card_digits",
        r"\d{16}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        MaskConfig::preserve_format(4, 4, '*'),
    );
    let email_det = cbor_detector(
        "global.contact.email",
        r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,64}\.[A-Za-z]{2,10}",
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::AsciiLower,
        &[],
        MaskConfig::preserve_format(2, 4, '*'),
    );
    let surname_det = cbor_detector(
        "ru.person.surname",
        r"\p{Cyrillic}{4,16}",
        &BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        Normalizer::Raw,
        &[],
        MaskConfig::keep_first(2, '*'),
    );
    build_signed_pack(&[card_det, numeric_card_det, email_det, surname_det])
}

fn value_hmac(
    key: &LedgerMasterKey,
    catalog: &dyn DetectorCatalog,
    det_key: &str,
    raw: &str,
) -> Hmac256 {
    let (det, _) = catalog.get_detector(det_key).expect("detector in catalog");
    let norm = det.normalizer.normalize(raw);
    key.compute_value_hmac(&det.key, det.normalizer_version, norm.as_bytes())
}

fn default_governor() -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 16 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 2 * 1024 * 1024,
            chunk_slab_arena: 4 * 1024 * 1024,
            container_state: 8 * 1024 * 1024,
            findings_stream: 2 * 1024 * 1024,
        },
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 4,
    };
    Arc::new(MemoryGovernor::from_plan(plan).with_anti_bomb_limits(AntiBombLimits::default()))
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for &(name, data) in entries {
        writer
            .write_deflated_bytes(name, None, data)
            .expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn assert_zero_raw_bytes_in_all_zip_xml_parts(zip_path: &Path, forbidden_needles: &[&[u8]]) {
    let bytes = fs::read(zip_path).expect("read output zip");
    let arc: Arc<dyn RandomAccessSource> = Arc::new(bytes);
    let archive = ZipArchive::open(arc).expect("open output zip");
    for entry in archive.entries() {
        if entry.is_dir {
            continue;
        }
        if Path::new(&entry.name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("xml") || ext.eq_ignore_ascii_case("rels"))
        {
            let mut reader = archive.open_entry_reader(entry).expect("open xml entry");
            let mut content = Vec::new();
            reader.read_to_end(&mut content).expect("read xml entry");
            for needle in forbidden_needles {
                assert!(
                    !content.windows(needle.len()).any(|w| w == *needle),
                    "raw PII {:?} leaked in ZIP entry {}",
                    String::from_utf8_lossy(needle),
                    entry.name
                );
            }
        }
    }
}

fn read_zip_entry_string(zip_path: &Path, entry_name: &str) -> String {
    let bytes = fs::read(zip_path).expect("read zip");
    let arc: Arc<dyn RandomAccessSource> = Arc::new(bytes);
    let archive = ZipArchive::open(arc).expect("open zip");
    let entry = archive
        .find_entry(entry_name)
        .unwrap_or_else(|| panic!("missing ZIP entry {entry_name}"));
    let mut reader = archive.open_entry_reader(entry).expect("open entry");
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).expect("read entry");
    String::from_utf8(buf).expect("valid UTF-8 XML")
}

fn extract_csv_records(path: &Path) -> Vec<Vec<OwnedRecordField>> {
    let bytes = fs::read(path).expect("read csv");
    let gov = default_governor();
    let ctx = ExtractContext::new(gov);
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let mut input = ExtractInput::from_slice(&bytes);
    CsvExtractor::new()
        .extract(&mut input, &ctx, &mut emitter)
        .expect("extract csv");
    sink.records
}

fn extract_docx_chunks(path: &Path) -> Vec<(String, Vec<LocatorSegment>)> {
    let bytes = fs::read(path).expect("read docx");
    let gov = default_governor();
    let ctx = ExtractContext::new(gov);
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let mut input = ExtractInput::from_slice(&bytes);
    DocxExtractor::new()
        .extract(&mut input, &ctx, &mut emitter)
        .expect("extract docx");
    sink.chunks
}

type XlsxExtractTuple = (
    Vec<Vec<OwnedRecordField>>,
    Vec<(String, Vec<LocatorSegment>)>,
);

fn extract_xlsx_records_and_chunks(path: &Path) -> XlsxExtractTuple {
    let bytes = fs::read(path).expect("read xlsx");
    let gov = default_governor();
    let ctx = ExtractContext::new(gov);
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let mut input = ExtractInput::from_slice(&bytes);
    XlsxExtractor::new()
        .extract(&mut input, &ctx, &mut emitter)
        .expect("extract xlsx");
    (sink.records, sink.chunks)
}

fn build_synthetic_ole2_encrypted(entry_names: &[&str]) -> Vec<u8> {
    let sector_size = 512usize;
    let entries_per_dir_sector = sector_size / 128;
    let dir_sectors = entry_names.len().div_ceil(entries_per_dir_sector).max(1);
    let total_sectors = 1 + dir_sectors;
    let mut buf = vec![0u8; (total_sectors + 1) * sector_size];

    buf[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
    buf[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    buf[26..28].copy_from_slice(&0x0003u16.to_le_bytes());
    buf[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    buf[30..32].copy_from_slice(&9u16.to_le_bytes());
    buf[32..34].copy_from_slice(&6u16.to_le_bytes());
    buf[44..48].copy_from_slice(&1u32.to_le_bytes());
    buf[48..52].copy_from_slice(&1u32.to_le_bytes());
    buf[56..60].copy_from_slice(&4096u32.to_le_bytes());
    buf[60..64].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    buf[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    buf[76..80].copy_from_slice(&0u32.to_le_bytes());
    for i in 1..109 {
        let off = 76 + i * 4;
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }

    for i in 0..(sector_size / 4) {
        let off = sector_size + i * 4;
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    buf[sector_size..sector_size + 4].copy_from_slice(&0xFFFF_FFFDu32.to_le_bytes());
    for d in 0..dir_sectors {
        let cur = 1 + d;
        let next = if d + 1 < dir_sectors {
            (cur + 1) as u32
        } else {
            0xFFFF_FFFEu32
        };
        let off = sector_size + cur * 4;
        buf[off..off + 4].copy_from_slice(&next.to_le_bytes());
    }

    for (idx, name) in entry_names.iter().enumerate() {
        let dir_off = 2 * sector_size + idx * 128;
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let copy_units = utf16.len().min(31);
        for (j, ch) in utf16.iter().take(copy_units).enumerate() {
            buf[dir_off + j * 2..dir_off + j * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let byte_len = ((copy_units + 1) * 2) as u16;
        buf[dir_off + 64..dir_off + 66].copy_from_slice(&byte_len.to_le_bytes());
        buf[dir_off + 66] = if idx == 0 { 5 } else { 2 };
    }
    buf
}

#[test]
fn dispatcher_returns_unsupported_locator_for_non_goals_and_routes_csv_xlsx_docx_flat() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher: MaskDispatcher = default_mask_dispatcher();
    assert_eq!(
        dispatcher.rewriter_names(),
        vec![
            "csv-format",
            "xlsx-format",
            "docx-format",
            "non-goal-guard",
            "flat-file"
        ]
    );

    let mut custom = MaskDispatcher::new();
    register_format_rewriters(&mut custom);
    assert_eq!(custom.rewriter_names(), dispatcher.rewriter_names());

    let card = "4276-3800-1234-5679";
    let card_hmac = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // Non-goal 1: generic ZIP with [ArchiveEntry]
    let zip_path = dir.path().join("bundle.zip");
    fs::write(&zip_path, build_zip_bytes(&[("a.txt", card.as_bytes())])).unwrap();
    let zip_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("a.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        card_hmac,
    );
    assert_eq!(
        dispatcher.mask_single(
            &zip_path,
            &zip_item,
            &catalog,
            &keys,
            &MaskOptions::default()
        ),
        MaskOutcome::UnsupportedLocator
    );

    // Non-goal 2: PDF, ODS, JSON, JSONL, YAML, XML, and HTML/HTM/XHTML
    for (fname, item_loc) in [
        (
            "doc.pdf",
            loc(vec![LocatorSegment::DocumentPage { page: 1 }]),
        ),
        (
            "sheet.ods",
            loc(vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("content.xml"),
                },
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Sheet1"),
                    row: 1,
                    col: 1,
                },
            ]),
        ),
        (
            "data.json",
            loc(vec![LocatorSegment::JsonPath {
                path: String::from("$.card"),
            }]),
        ),
        (
            "data.jsonl",
            loc(vec![
                LocatorSegment::FileByteRange { start: 0, end: 30 },
                LocatorSegment::JsonPath {
                    path: String::from("$.card"),
                },
            ]),
        ),
        (
            "data.yaml",
            loc(vec![LocatorSegment::JsonPath {
                path: String::from("$.card"),
            }]),
        ),
        (
            "data.xml",
            loc(vec![
                LocatorSegment::JsonPath {
                    path: String::from("/root/card"),
                },
                LocatorSegment::FileByteRange { start: 6, end: 25 },
            ]),
        ),
        (
            "page.html",
            loc(vec![LocatorSegment::FileByteRange { start: 6, end: 25 }]),
        ),
        (
            "page.htm",
            loc(vec![LocatorSegment::FileByteRange { start: 6, end: 25 }]),
        ),
        (
            "page.xhtml",
            loc(vec![LocatorSegment::FileByteRange { start: 6, end: 25 }]),
        ),
    ] {
        let p = dir.path().join(fname);
        let orig_content = b"<html>4276-3800-1234-5679</html>";
        fs::write(&p, orig_content).unwrap();
        let item = MaskItem::new(item_loc, "global.payment.card", keys.key_id, card_hmac);
        assert_eq!(
            dispatcher.mask_single(&p, &item, &catalog, &keys, &MaskOptions::default()),
            MaskOutcome::UnsupportedLocator,
            "expected UnsupportedLocator for {fname}"
        );
        assert_eq!(fs::read(&p).unwrap(), orig_content);
    }

    // Non-goal 3: embeddings inside XLSX/DOCX must return UnsupportedLocator
    let xlsx_embed = dir.path().join("embed.xlsx");
    fs::write(
        &xlsx_embed,
        build_zip_bytes(&[
            ("xl/workbook.xml", b"<workbook/>"),
            ("xl/embeddings/note.txt", card.as_bytes()),
        ]),
    )
    .unwrap();
    let embed_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/embeddings/note.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        card_hmac,
    );
    assert_eq!(
        dispatcher.mask_single(
            &xlsx_embed,
            &embed_item,
            &catalog,
            &keys,
            &MaskOptions::default()
        ),
        MaskOutcome::UnsupportedLocator
    );

    // Plain text still delegates to FlatFileRewriter
    let txt_path = dir.path().join("plain.txt");
    fs::write(&txt_path, format!("card={card}\n")).unwrap();
    let txt_item = MaskItem::new(
        loc(vec![LocatorSegment::FileByteRange { start: 5, end: 24 }]),
        "global.payment.card",
        keys.key_id,
        card_hmac,
    );
    let txt_out = dispatcher.mask_single(
        &txt_path,
        &txt_item,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        txt_out,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&txt_path).unwrap(),
        "card=4276-****-****-5679\n"
    );
}

#[test]
fn csv_unquoted_delimiter_injection_aborts_without_modifying_source() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let card_hmac = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    for (fname, content, bad_char) in [
        ("a.csv", format!("name,card,note\nalice,{card},ok\n"), ','),
        ("b.csv", format!("name;card;note\nalice;{card};ok\n"), ';'),
        (
            "c.tsv",
            format!("name\tcard\tnote\nalice\t{card}\tok\n"),
            '\t',
        ),
        ("d.csv", format!("name,card,note\nalice,{card},ok\n"), '"'),
        ("e.csv", format!("name,card,note\nalice,{card},ok\n"), '\n'),
        ("f.csv", format!("name,card,note\nalice,{card},ok\n"), '\r'),
    ] {
        let path = dir.path().join(fname);
        fs::write(&path, content.as_bytes()).unwrap();
        let records = extract_csv_records(&path);
        let card_field = &records[0][1];
        let item_loc = loc(card_field.locator_segments.clone());
        let item = MaskItem::new(item_loc, "global.payment.card", keys.key_id, card_hmac)
            .with_mask_config(MaskConfig::preserve_format(4, 4, bad_char));

        let outcome =
            dispatcher.mask_single(&path, &item, &catalog, &keys, &MaskOptions::default());
        assert_eq!(
            outcome,
            MaskOutcome::AbortedCsvDelimiterInjection,
            "failed injection check for {fname} char={bad_char:?}"
        );
        assert_eq!(
            fs::read(&path).unwrap(),
            content.as_bytes(),
            "source must not be modified on AbortedCsvDelimiterInjection"
        );
    }
}

#[test]
fn csv_quoted_without_double_quotes_allows_delimiter_and_escapes_quotes() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let card_hmac = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // Quoted cell without "" -> locator is [FileByteRange] inside quotes
    let csv_path = dir.path().join("quoted.csv");
    let raw = format!("name,card,note\nalice,\"{card}\",ok\n");
    fs::write(&csv_path, raw.as_bytes()).unwrap();
    let records = extract_csv_records(&csv_path);
    assert_eq!(records[0][1].locator_segments.len(), 1);
    let item = MaskItem::new(
        loc(records[0][1].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        card_hmac,
    )
    .with_mask_config(MaskConfig::preserve_format(4, 4, ','));

    let outcome =
        dispatcher.mask_single(&csv_path, &item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            outcome,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "got {outcome:?}"
    );
    let after = fs::read_to_string(&csv_path).unwrap();
    assert_eq!(after, "name,card,note\nalice,\"4276-,,,,-,,,,-5679\",ok\n");

    // Quoted cell without "" with mask_char = '"' escapes to "" inside quotes
    let csv_quote_path = dir.path().join("quoted_q.csv");
    fs::write(&csv_quote_path, raw.as_bytes()).unwrap();
    let item_q = MaskItem::new(
        loc(records[0][1].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        card_hmac,
    )
    .with_mask_config(MaskConfig::preserve_format(4, 4, '"'));
    let out_q = dispatcher.mask_single(
        &csv_quote_path,
        &item_q,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        out_q,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    let reextracted = extract_csv_records(&csv_quote_path);
    assert_eq!(reextracted[0][1].value, "4276-\"\"\"\"-\"\"\"\"-5679");
}

#[test]
fn csv_double_quoted_cell_and_mixed_batch_reextracts_cleanly() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card1 = "4276-3800-1234-5679";
    let card2 = "5469-3800-9876-5430";
    let email = "alice@corp.ru";
    let h1 = value_hmac(&keys.key, &catalog, "global.payment.card", card1);
    let h2 = value_hmac(&keys.key, &catalog, "global.payment.card", card2);
    let he = value_hmac(&keys.key, &catalog, "global.contact.email", email);

    let csv_path = dir.path().join("mixed.csv");
    let raw = format!(
        "id,details,contact\r\n1,\"User \"\"VIP\"\" cards: {card1} & {card2}\",{email}\r\n"
    );
    fs::write(&csv_path, raw.as_bytes()).unwrap();

    let records = extract_csv_records(&csv_path);
    let details_loc = loc(records[0][1].locator_segments.clone());
    assert!(matches!(
        details_loc.segments.as_slice(),
        [
            LocatorSegment::SpreadsheetCell { sheet, .. },
            LocatorSegment::FileByteRange { .. }
        ] if sheet == "csv"
    ));
    let contact_loc = loc(records[0][2].locator_segments.clone());
    assert!(matches!(
        contact_loc.segments.as_slice(),
        [LocatorSegment::FileByteRange { .. }]
    ));

    let items = vec![
        MaskItem::new(details_loc.clone(), "global.payment.card", keys.key_id, h1),
        MaskItem::new(details_loc, "global.payment.card", keys.key_id, h2),
        MaskItem::new(contact_loc, "global.contact.email", keys.key_id, he),
    ];

    let outcome =
        dispatcher.mask_batch(&csv_path, &items, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            outcome,
            MaskOutcome::Masked {
                replaced_count: 3,
                ..
            }
        ),
        "got {outcome:?}"
    );

    let reextracted = extract_csv_records(&csv_path);
    assert_eq!(
        reextracted[0][1].value,
        "User \"VIP\" cards: 4276-****-****-5679 & 5469-****-****-5430"
    );
    assert_eq!(reextracted[0][2].value, "al***@**rp.ru");
}

#[test]
fn csv_cp1251_and_unmappable_mask_char() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let rewriter = CsvFormatRewriter::new();

    let surname = "Иванов";
    let card = "4276-3800-1234-5679";
    let h_surname = value_hmac(&keys.key, &catalog, "ru.person.surname", surname);
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    let utf8_csv = format!("фамилия,заметка,карта\r\n{surname},\"ООО \"\"Тест\"\" {card}\",ok\r\n");
    let (cp1251_bytes, _, had_err) = WINDOWS_1251.encode(&utf8_csv);
    assert!(!had_err);

    let csv_path = dir.path().join("cp1251.csv");
    fs::write(&csv_path, cp1251_bytes.as_ref()).unwrap();

    let records = extract_csv_records(&csv_path);
    let surname_loc = loc(records[0][0].locator_segments.clone());
    let note_loc = loc(records[0][1].locator_segments.clone());

    // Unmappable mask_char '●' -> AbortedEncodingUnmappable without touching file
    let bad_item = MaskItem::new(
        surname_loc.clone(),
        "ru.person.surname",
        keys.key_id,
        h_surname,
    )
    .with_mask_config(MaskConfig::keep_first(2, '●'));
    let opts = MaskOptions {
        encoding: Some(String::from("windows-1251")),
        ..MaskOptions::default()
    };
    let bad_out = rewriter.mask_batch(&csv_path, &[bad_item], &catalog, &keys, &opts);
    assert_eq!(
        bad_out,
        MaskOutcome::AbortedEncodingUnmappable {
            encoding: String::from("windows-1251"),
            mask_char: '●',
        }
    );
    assert_eq!(fs::read(&csv_path).unwrap(), cp1251_bytes.as_ref());

    // Valid mask in CP1251
    let items = vec![
        MaskItem::new(surname_loc, "ru.person.surname", keys.key_id, h_surname),
        MaskItem::new(note_loc, "global.payment.card", keys.key_id, h_card),
    ];
    let ok_out = rewriter.mask_batch(&csv_path, &items, &catalog, &keys, &opts);
    assert!(
        matches!(
            ok_out,
            MaskOutcome::Masked {
                replaced_count: 2,
                ..
            }
        ),
        "got {ok_out:?}"
    );
    let reextracted = extract_csv_records(&csv_path);
    assert_eq!(reextracted[0][0].value, "Ив****");
    assert_eq!(reextracted[0][1].value, "ООО \"Тест\" 4276-****-****-5679");
}

fn build_xlsx_with_shared_strings(extra_entries: &[(&str, &[u8])]) -> Vec<u8> {
    let workbook = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let shared_strings = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="4" uniqueCount="3">
  <si><t>Card</t></si>
  <si><t>4276-3800-1234-5679</t></si>
  <si><t>KeepThisValue</t></si>
</sst>"#;
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" s="1" t="s"><v>0</v></c></row>
    <row r="2"><c r="A2" s="2" t="s"><v>1</v></c></row>
    <row r="3"><c r="A3" s="3" t="s"><v>1</v></c></row>
    <row r="4"><c r="A4" s="4" t="s"><v>2</v></c></row>
  </sheetData>
</worksheet>"#;
    let mut entries: Vec<(&str, &[u8])> = vec![
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/sharedStrings.xml", shared_strings),
        ("xl/worksheets/sheet1.xml", sheet1),
    ];
    entries.extend_from_slice(extra_entries);
    build_zip_bytes(&entries)
}

#[test]
fn xlsx_shared_strings_both_masked_and_partial_mask() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // 1. Mask BOTH references to si[1]
    let path_both = dir.path().join("both.xlsx");
    fs::write(&path_both, build_xlsx_with_shared_strings(&[])).unwrap();
    let (records, _) = extract_xlsx_records_and_chunks(&path_both);
    assert_eq!(records.len(), 3);
    let item1 = MaskItem::new(
        loc(records[0][0].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let item2 = MaskItem::new(
        loc(records[1][0].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        h_card,
    );

    let out_both = dispatcher.mask_batch(
        &path_both,
        &[item1.clone(), item2],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out_both,
            MaskOutcome::Masked {
                replaced_count: 2,
                ref warnings,
                ..
            } if warnings.is_empty()
        ),
        "got {out_both:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&path_both, &[card.as_bytes(), b"4276380012345679"]);
    let sheet_xml = read_zip_entry_string(&path_both, "xl/worksheets/sheet1.xml");
    assert!(sheet_xml.contains(r#"s="2""#));
    assert!(sheet_xml.contains(r#"s="3""#));
    assert!(sheet_xml.contains(r#"t="inlineStr""#));
    let sst_xml = read_zip_entry_string(&path_both, "xl/sharedStrings.xml");
    assert!(sst_xml.contains("<si><t/></si>") || sst_xml.contains("<si><t /></si>"));
    assert!(sst_xml.contains("KeepThisValue"));

    let (re_records, _) = extract_xlsx_records_and_chunks(&path_both);
    assert_eq!(re_records[0][0].value, "4276-****-****-5679");
    assert_eq!(re_records[1][0].value, "4276-****-****-5679");
    assert_eq!(re_records[2][0].value, "KeepThisValue");

    // 2. Mask ONLY 1 of 2 references to si[1]
    let path_one = dir.path().join("one.xlsx");
    fs::write(&path_one, build_xlsx_with_shared_strings(&[])).unwrap();
    let out_one =
        dispatcher.mask_single(&path_one, &item1, &catalog, &keys, &MaskOptions::default());
    match out_one {
        MaskOutcome::Masked {
            replaced_count: 1,
            warnings,
            ..
        } => {
            assert!(
                warnings.contains(&MaskWarning::SharedStringStillReferenced {
                    shared_string_index: 1,
                    remaining_refs: 1,
                })
            );
        }
        other => panic!("expected Masked with SharedStringStillReferenced, got {other:?}"),
    }
    let (re_one, _) = extract_xlsx_records_and_chunks(&path_one);
    assert_eq!(re_one[0][0].value, "4276-****-****-5679");
    assert_eq!(re_one[1][0].value, card);
    assert_eq!(re_one[2][0].value, "KeepThisValue");
}

#[test]
fn xlsx_pivot_cache_three_levels() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card1 = "4276-3800-1234-5679";
    let card_collision = "4276-3701-1234-5679";
    let h1 = value_hmac(&keys.key, &catalog, "global.payment.card", card1);
    let h_coll = value_hmac(&keys.key, &catalog, "global.payment.card", card_collision);

    let cell_loc = loc(vec![
        LocatorSegment::ArchiveEntry {
            path: String::from("xl/worksheets/sheet1.xml"),
        },
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("Data"),
            row: 2,
            col: 1,
        },
    ]);
    let item1 = MaskItem::new(cell_loc.clone(), "global.payment.card", keys.key_id, h1);
    let item2 = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Data"),
                row: 3,
                col: 1,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h1,
    );

    // Level 1: Pivot cache has NO PII -> raw_copy, no PivotCacheModified warning
    let p1 = dir.path().join("pivot_clean.xlsx");
    let pc_def_clean = br#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Cat"><sharedItems><s v="Alpha"/><s v="Beta"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#;
    let pc_rec_clean = br#"<pivotCacheRecords xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><r><x v="0"/></r><r><x v="1"/></r></pivotCacheRecords>"#;
    fs::write(
        &p1,
        build_xlsx_with_shared_strings(&[
            ("xl/pivotCache/pivotCacheDefinition1.xml", pc_def_clean),
            ("xl/pivotCache/pivotCacheRecords1.xml", pc_rec_clean),
        ]),
    )
    .unwrap();
    let out1 = dispatcher.mask_batch(
        &p1,
        &[item1.clone(), item2.clone()],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(out1, MaskOutcome::Masked { replaced_count: 2, ref warnings, .. } if warnings.is_empty()),
        "got {out1:?}"
    );
    assert_eq!(
        read_zip_entry_string(&p1, "xl/pivotCache/pivotCacheDefinition1.xml").as_bytes(),
        pc_def_clean
    );

    // Level 2: Unique card in pivotCacheDefinition1.xml + inline <s v="..."/> in pivotCacheRecords1.xml
    let p2 = dir.path().join("pivot_unique.xlsx");
    let pc_def_pii = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Card"><sharedItems><s v="{card1}"/><s v="Other"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let pc_rec_pii = format!(
        r#"<pivotCacheRecords xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><r><x v="0"/><s v="{card1}"/></r></pivotCacheRecords>"#
    );
    let pivot_table = br#"<pivotTableDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><rowFields count="1"><field x="0"/></rowFields><rowItems count="1"><i><x v="0"/></i></rowItems></pivotTableDefinition>"#;
    fs::write(
        &p2,
        build_xlsx_with_shared_strings(&[
            (
                "xl/pivotCache/pivotCacheDefinition1.xml",
                pc_def_pii.as_bytes(),
            ),
            (
                "xl/pivotCache/pivotCacheRecords1.xml",
                pc_rec_pii.as_bytes(),
            ),
            ("xl/pivotTables/pivotTable1.xml", pivot_table),
        ]),
    )
    .unwrap();
    let out2 = dispatcher.mask_batch(
        &p2,
        &[item1.clone(), item2.clone()],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    match out2 {
        MaskOutcome::Masked { warnings, .. } => {
            assert!(warnings.contains(&MaskWarning::PivotCacheModified {
                part_path: String::from("xl/pivotCache/pivotCacheDefinition1.xml"),
            }));
            assert!(warnings.contains(&MaskWarning::PivotCacheModified {
                part_path: String::from("xl/pivotCache/pivotCacheRecords1.xml"),
            }));
        }
        other => panic!("expected Masked for Level 2 pivotCache, got {other:?}"),
    }
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p2, &[card1.as_bytes()]);
    let def_after = read_zip_entry_string(&p2, "xl/pivotCache/pivotCacheDefinition1.xml");
    assert!(
        def_after.contains(r#"refreshOnLoad="1""#),
        "got {def_after}"
    );
    assert!(def_after.contains(r#"v="4276-****-****-5679""#));
    let pt_after = read_zip_entry_string(&p2, "xl/pivotTables/pivotTable1.xml");
    assert_eq!(pt_after.as_bytes(), pivot_table);

    // Level 3a: Collision of 2 different cards in <sharedItems> -> AbortedUnsupportedCachedData
    let p3a = dir.path().join("pivot_collision.xlsx");
    let pc_def_coll = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Card"><sharedItems><s v="{card1}"/><s v="{card_collision}"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let sheet_coll = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="inlineStr"><is><t>Card</t></is></c></row>
  <row r="2"><c r="A2" t="inlineStr"><is><t>{card1}</t></is></c></row>
  <row r="3"><c r="A3" t="inlineStr"><is><t>{card_collision}</t></is></c></row>
</sheetData></worksheet>"#
    );
    let raw_p3a = build_zip_bytes(&[
        ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>"#),
        ("xl/worksheets/sheet1.xml", sheet_coll.as_bytes()),
        ("xl/pivotCache/pivotCacheDefinition1.xml", pc_def_coll.as_bytes()),
    ]);
    fs::write(&p3a, &raw_p3a).unwrap();
    let item_coll = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Data"),
                row: 3,
                col: 1,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_coll,
    );
    let out3a = dispatcher.mask_batch(
        &p3a,
        &[item1.clone(), item_coll],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    match out3a {
        MaskOutcome::AbortedUnsupportedCachedData(ref msg) => {
            assert!(
                !msg.contains("5679") && !msg.contains("4276"),
                "duplicate collision error leaked masked value: {msg}"
            );
        }
        other => panic!("expected AbortedUnsupportedCachedData on collision, got {other:?}"),
    }
    assert_eq!(fs::read(&p3a).unwrap(), raw_p3a);

    // Level 3b: Numeric <n v="4276380012345679"/> in pivotCache -> AbortedUnsupportedCachedData
    let p3b = dir.path().join("pivot_numeric.xlsx");
    let num_card = "4276380012345679";
    let h_num = value_hmac(&keys.key, &catalog, "global.payment.card_digits", num_card);
    let pc_def_num = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="NumCard"><sharedItems><n v="{num_card}"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let sheet_num = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="inlineStr"><is><t>Num</t></is></c></row>
  <row r="2"><c r="A2"><v>{num_card}</v></c></row>
</sheetData></worksheet>"#
    );
    let raw_p3b = build_zip_bytes(&[
        ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>"#),
        ("xl/worksheets/sheet1.xml", sheet_num.as_bytes()),
        ("xl/pivotCache/pivotCacheDefinition1.xml", pc_def_num.as_bytes()),
    ]);
    fs::write(&p3b, &raw_p3b).unwrap();
    let item_num = MaskItem::new(cell_loc, "global.payment.card_digits", keys.key_id, h_num);
    let out3b = dispatcher.mask_single(&p3b, &item_num, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(out3b, MaskOutcome::AbortedUnsupportedCachedData(_)),
        "expected AbortedUnsupportedCachedData on numeric <n>, got {out3b:?}"
    );
    assert_eq!(fs::read(&p3b).unwrap(), raw_p3b);

    // Level 3c: External OLAP cache -> AbortedUnsupportedCachedData
    let p3c = dir.path().join("pivot_olap.xlsx");
    let pc_def_olap = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" olap="1"><cacheSource type="external" connectionId="1"/><cacheFields count="1"><cacheField name="Card"><sharedItems><s v="{card1}"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let raw_p3c = build_xlsx_with_shared_strings(&[(
        "xl/pivotCache/pivotCacheDefinition1.xml",
        pc_def_olap.as_bytes(),
    )]);
    fs::write(&p3c, &raw_p3c).unwrap();
    let out3c = dispatcher.mask_batch(
        &p3c,
        &[item1.clone(), item2],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(out3c, MaskOutcome::AbortedUnsupportedCachedData(_)),
        "expected AbortedUnsupportedCachedData on OLAP cache, got {out3c:?}"
    );
    assert_eq!(fs::read(&p3c).unwrap(), raw_p3c);

    // Level 3d: OLAP cache where PII is ONLY in pivotCacheRecords1.xml -> AbortedUnsupportedCachedData
    let p3d = dir.path().join("pivot_olap_records_only.xlsx");
    let pc_def_olap_clean = r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" olap="1"><cacheSource type="external" connectionId="1"/><cacheFields count="1"><cacheField name="Card"/></cacheFields></pivotCacheDefinition>"#;
    let pc_rec_olap_pii = format!(
        r#"<pivotCacheRecords xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><r><s v="{card1}"/></r></pivotCacheRecords>"#
    );
    let raw_p3d = build_xlsx_with_shared_strings(&[
        (
            "xl/pivotCache/pivotCacheDefinition1.xml",
            pc_def_olap_clean.as_bytes(),
        ),
        (
            "xl/pivotCache/pivotCacheRecords1.xml",
            pc_rec_olap_pii.as_bytes(),
        ),
    ]);
    fs::write(&p3d, &raw_p3d).unwrap();
    let out3d = dispatcher.mask_single(&p3d, &item1, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(out3d, MaskOutcome::AbortedUnsupportedCachedData(_)),
        "expected AbortedUnsupportedCachedData on OLAP records-only cache, got {out3d:?}"
    );
    assert_eq!(fs::read(&p3d).unwrap(), raw_p3d);
}

#[test]
fn xlsx_comments_threaded_comments_and_revisions_masked() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    let comments = format!(
        r#"<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><commentList><comment ref="A2"><text><r><t>Note {card}</t></r></text></comment></commentList></comments>"#
    );
    let threaded = format!(
        r#"<ThreadedComments xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"><threadedComment id="{{1}}"><text>Thread {card}</text></threadedComment></ThreadedComments>"#
    );
    let revisions = format!(
        r#"<revisions xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><rcc r="A2"><nc r="A2" t="inlineStr"><is><t>Rev {card}</t></is></nc></rcc></revisions>"#
    );
    let xlsx_path = dir.path().join("aux.xlsx");
    fs::write(
        &xlsx_path,
        build_xlsx_with_shared_strings(&[
            ("xl/comments1.xml", comments.as_bytes()),
            (
                "xl/threadedComments/threadedComment1.xml",
                threaded.as_bytes(),
            ),
            ("xl/revisions/revisionLog1.xml", revisions.as_bytes()),
        ]),
    )
    .unwrap();

    let (records, chunks) = extract_xlsx_records_and_chunks(&xlsx_path);
    let mut items = Vec::new();
    for row in &records {
        for f in row {
            if f.value == card {
                items.push(MaskItem::new(
                    loc(f.locator_segments.clone()),
                    "global.payment.card",
                    keys.key_id,
                    h_card,
                ));
            }
        }
    }
    for (text, segs) in &chunks {
        if let Some(pos) = text.find(card) {
            let base = match segs.last() {
                Some(LocatorSegment::FileByteRange { start, .. }) => *start,
                _ => 0,
            };
            let s = base + pos as u64;
            let e = s + card.len() as u64;
            let mut new_segs = segs.clone();
            if let Some(LocatorSegment::FileByteRange { start, end }) = new_segs.last_mut() {
                *start = s;
                *end = e;
            }
            items.push(MaskItem::new(
                loc(new_segs),
                "global.payment.card",
                keys.key_id,
                h_card,
            ));
        }
    }
    assert!(items.len() >= 5);

    let outcome =
        dispatcher.mask_batch(&xlsx_path, &items, &catalog, &keys, &MaskOptions::default());
    match outcome {
        MaskOutcome::Masked { warnings, .. } => {
            assert!(warnings.contains(&MaskWarning::TrackedChangesModified {
                part_path: String::from("xl/revisions/revisionLog1.xml"),
            }));
        }
        other => panic!("expected Masked, got {other:?}"),
    }
    assert_zero_raw_bytes_in_all_zip_xml_parts(&xlsx_path, &[card.as_bytes()]);
}

#[test]
fn xlsx_formula_ole2_and_digital_signatures() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let cell_loc = loc(vec![
        LocatorSegment::ArchiveEntry {
            path: String::from("xl/worksheets/sheet1.xml"),
        },
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("Data"),
            row: 2,
            col: 1,
        },
    ]);
    let item = MaskItem::new(cell_loc, "global.payment.card", keys.key_id, h_card);

    // 1. Formula cell -> UnsupportedFormulaCell
    let formula_sheet = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="inlineStr"><is><t>Card</t></is></c></row>
  <row r="2"><c r="A2" t="str"><f>CONCAT("4276","-3800-1234-5679")</f><v>{card}</v></c></row>
</sheetData></worksheet>"#
    );
    let formula_xlsx = build_zip_bytes(&[
        ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>"#),
        ("xl/worksheets/sheet1.xml", formula_sheet.as_bytes()),
    ]);
    let p_formula = dir.path().join("formula.xlsx");
    fs::write(&p_formula, &formula_xlsx).unwrap();
    assert_eq!(
        dispatcher.mask_single(&p_formula, &item, &catalog, &keys, &MaskOptions::default()),
        MaskOutcome::UnsupportedFormulaCell
    );
    assert_eq!(fs::read(&p_formula).unwrap(), formula_xlsx);

    // 2. OLE2 EncryptedPackage -> UnsupportedEncryptedContainer
    let ole2_bytes =
        build_synthetic_ole2_encrypted(&["Root Entry", "EncryptionInfo", "EncryptedPackage"]);
    let p_ole2 = dir.path().join("encrypted.xlsx");
    fs::write(&p_ole2, &ole2_bytes).unwrap();
    assert_eq!(
        XlsxFormatRewriter::new().mask_batch(
            &p_ole2,
            std::slice::from_ref(&item),
            &catalog,
            &keys,
            &MaskOptions::default(),
        ),
        MaskOutcome::UnsupportedEncryptedContainer
    );
    assert_eq!(fs::read(&p_ole2).unwrap(), ole2_bytes);

    // 2b. Unencrypted legacy OLE2 container (no EncryptedPackage stream) -> UnsupportedLocator
    let plain_ole2 = build_synthetic_ole2_encrypted(&["Root Entry", "Workbook"]);
    let p_plain_ole2 = dir.path().join("legacy_plain.xlsx");
    fs::write(&p_plain_ole2, &plain_ole2).unwrap();
    assert_eq!(
        XlsxFormatRewriter::new().mask_batch(
            &p_plain_ole2,
            std::slice::from_ref(&item),
            &catalog,
            &keys,
            &MaskOptions::default(),
        ),
        MaskOutcome::UnsupportedLocator
    );
    assert_eq!(fs::read(&p_plain_ole2).unwrap(), plain_ole2);

    // 3. Digitally signed .xlsx (_xmlsignatures/)
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/>
</Relationships>"#;
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="sigs" ContentType="application/vnd.openxmlformats-package.digital-signature-origin"/>
  <Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
</Types>"#;
    let signed_xlsx = build_xlsx_with_shared_strings(&[
        ("_rels/.rels", root_rels),
        ("[Content_Types].xml", content_types),
        ("_xmlsignatures/origin.sigs", b""),
        ("_xmlsignatures/sig1.xml", b"<Signature/>"),
    ]);
    let p_signed = dir.path().join("signed.xlsx");
    fs::write(&p_signed, &signed_xlsx).unwrap();

    // Default (strip_digital_signatures = false) -> AbortedDigitallySigned
    assert_eq!(
        dispatcher.mask_single(&p_signed, &item, &catalog, &keys, &MaskOptions::default()),
        MaskOutcome::AbortedDigitallySigned
    );
    assert_eq!(fs::read(&p_signed).unwrap(), signed_xlsx);

    // Explicit opt-in strip_digital_signatures = true -> Masked + DigitalSignatureStripped
    let item2 = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Data"),
                row: 3,
                col: 1,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let opts_strip = MaskOptions {
        strip_digital_signatures: true,
        ..MaskOptions::default()
    };
    let out_strip = dispatcher.mask_batch(&p_signed, &[item, item2], &catalog, &keys, &opts_strip);
    match out_strip {
        MaskOutcome::Masked { warnings, .. } => {
            assert!(warnings.contains(&MaskWarning::DigitalSignatureStripped));
        }
        other => panic!("expected Masked with DigitalSignatureStripped, got {other:?}"),
    }
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_signed, &[card.as_bytes()]);

    let out_bytes = fs::read(&p_signed).unwrap();
    let out_zip = ZipArchive::open(Arc::new(out_bytes)).unwrap();
    assert!(
        !out_zip
            .entries()
            .iter()
            .any(|e| e.name.starts_with("_xmlsignatures/"))
    );
    let rels_after = read_zip_entry_string(&p_signed, "_rels/.rels");
    assert!(!rels_after.contains("digital-signature/origin"));
    assert!(rels_after.contains("officeDocument"));
    let ct_after = read_zip_entry_string(&p_signed, "[Content_Types].xml");
    assert!(!ct_after.contains("_xmlsignatures"));
    assert!(!ct_after.contains("digital-signature"));
    assert!(ct_after.contains("xl/workbook.xml"));
}

#[test]
fn docx_split_runs_deltext_alternate_content_and_hyperlinks() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let email = "secret@corp.ru";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let h_email = value_hmac(&keys.key, &catalog, "global.contact.email", email);

    // 1. Split runs across 3 <w:r><w:t> with different <w:rPr>
    let doc_split = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:v="urn:schemas-microsoft-com:vml">
  <w:body>
    <w:p>
      <w:r><w:t xml:space="preserve">Card: </w:t></w:r>
      <w:r><w:rPr><w:b/></w:rPr><w:t>4276-38</w:t></w:r>
      <w:r><w:rPr><w:i/></w:rPr><w:t>00-12</w:t></w:r>
      <w:r><w:rPr><w:color w:val="FF0000"/></w:rPr><w:t>34-5679</w:t></w:r>
    </w:p>
    <w:p>
      <w:del w:id="1" w:author="Bob"><w:r><w:delText>unrelated deleted note</w:delText></w:r></w:del>
      <w:r><w:t>Keep me</w:t></w:r>
    </w:p>
    <w:p>
      <w:del w:id="2" w:author="Bob"><w:r><w:delText>Old card 4276-3800-1234-5679 removed</w:delText></w:r></w:del>
    </w:p>
    <w:p>
      <mc:AlternateContent>
        <mc:Choice Requires="wps">
          <w:drawing><w:txbxContent><w:p><w:r><w:t>Box 4276-3800-1234-5679</w:t></w:r></w:p></w:txbxContent></w:drawing>
        </mc:Choice>
        <mc:Fallback>
          <w:pict><v:shape><v:textbox><w:txbxContent><w:p><w:r><w:t>Box 4276-3800-1234-5679</w:t></w:r></w:p></w:txbxContent></v:textbox></v:shape></w:pict>
        </mc:Fallback>
      </mc:AlternateContent>
    </w:p>
  </w:body>
</w:document>"#;

    let p_docx = dir.path().join("complex.docx");
    fs::write(
        &p_docx,
        build_zip_bytes(&[("word/document.xml", doc_split.as_bytes())]),
    )
    .unwrap();
    let chunks = extract_docx_chunks(&p_docx);
    let full_text = &chunks[0].0;

    let mut items = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = full_text[search_from..].find(card) {
        let s = (search_from + rel) as u64;
        let e = s + card.len() as u64;
        items.push(MaskItem::new(
            loc(vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("word/document.xml"),
                },
                LocatorSegment::FileByteRange { start: s, end: e },
            ]),
            "global.payment.card",
            keys.key_id,
            h_card,
        ));
        search_from = e as usize;
    }
    assert_eq!(items.len(), 3, "expected split body + delText + Choice");

    let out = dispatcher.mask_batch(&p_docx, &items, &catalog, &keys, &MaskOptions::default());
    match out {
        MaskOutcome::Masked {
            replaced_count: 3,
            warnings,
            ..
        } => {
            assert!(warnings.contains(&MaskWarning::TrackedChangesModified {
                part_path: String::from("word/document.xml"),
            }));
        }
        other => panic!("expected Masked, got {other:?}"),
    }
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_docx, &[card.as_bytes()]);
    let doc_after = read_zip_entry_string(&p_docx, "word/document.xml");
    assert!(doc_after.contains("<w:b/>"));
    assert!(doc_after.contains("<w:i/>"));
    assert!(doc_after.contains(r#"w:val="FF0000""#));
    assert!(doc_after.contains("unrelated deleted note"));
    let re_chunks = extract_docx_chunks(&p_docx);
    assert!(re_chunks[0].0.contains("Card: 4276-****-****-5679"));
    assert!(
        re_chunks[0]
            .0
            .contains("Old card 4276-****-****-5679 removed")
    );
    assert!(re_chunks[0].0.contains("Box 4276-****-****-5679"));

    // 2. <mc:Fallback> with unrewritable VML v:textpath/@string -> AbortedUnsupportedAlternateContent
    let doc_vml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:v="urn:schemas-microsoft-com:vml">
  <w:body>
    <w:p>
      <mc:AlternateContent>
        <mc:Choice Requires="wps"><w:r><w:t>4276-3800-1234-5679</w:t></w:r></mc:Choice>
        <mc:Fallback><v:shape><v:textpath string="4276-3800-1234-5679"/></v:shape></mc:Fallback>
      </mc:AlternateContent>
    </w:p>
  </w:body>
</w:document>"#;
    let p_vml = dir.path().join("vml.docx");
    let raw_vml = build_zip_bytes(&[("word/document.xml", doc_vml.as_bytes())]);
    fs::write(&p_vml, &raw_vml).unwrap();
    let vml_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let vml_out =
        dispatcher.mask_single(&p_vml, &vml_item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(vml_out, MaskOutcome::AbortedUnsupportedAlternateContent(_)),
        "expected AbortedUnsupportedAlternateContent, got {vml_out:?}"
    );
    assert_eq!(fs::read(&p_vml).unwrap(), raw_vml);

    // 3. Hyperlinks: unique rId vs shared rId (mask 1 of 2 -> allocate new rId + warning)
    let doc_link_unique = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body><w:p><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></w:p></w:body>
</w:document>"#
    );
    let rels_unique = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="mailto:{email}" TargetMode="External"/>
</Relationships>"#
    );
    let p_link_u = dir.path().join("link_unique.docx");
    fs::write(
        &p_link_u,
        build_zip_bytes(&[
            ("word/document.xml", doc_link_unique.as_bytes()),
            ("word/_rels/document.xml.rels", rels_unique.as_bytes()),
        ]),
    )
    .unwrap();
    let item_email_1 = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: email.len() as u64,
            },
        ]),
        "global.contact.email",
        keys.key_id,
        h_email,
    );
    let out_lu = dispatcher.mask_single(
        &p_link_u,
        &item_email_1,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(out_lu, MaskOutcome::Masked { replaced_count: 1, ref warnings, .. } if warnings.is_empty()),
        "got {out_lu:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_link_u, &[email.as_bytes()]);
    let rels_u_after = read_zip_entry_string(&p_link_u, "word/_rels/document.xml.rels");
    assert!(rels_u_after.contains(r#"Id="rId5""#));
    assert!(rels_u_after.contains("mailto:se****@**rp.ru"));

    // Shared rId5 on 2 hyperlinks, mask ONLY the first one
    let doc_link_shared = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></w:p>
    <w:p><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></w:p>
  </w:body>
</w:document>"#
    );
    let p_link_s = dir.path().join("link_shared.docx");
    fs::write(
        &p_link_s,
        build_zip_bytes(&[
            ("word/document.xml", doc_link_shared.as_bytes()),
            ("word/_rels/document.xml.rels", rels_unique.as_bytes()),
        ]),
    )
    .unwrap();
    let out_ls = dispatcher.mask_single(
        &p_link_s,
        &item_email_1,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    match out_ls {
        MaskOutcome::Masked {
            replaced_count: 1,
            warnings,
            ..
        } => {
            assert!(warnings.contains(&MaskWarning::SharedHyperlinkRewritten {
                part_path: String::from("word/_rels/document.xml.rels"),
                old_rel_id: String::from("rId5"),
                new_rel_id: String::from("rId6"),
            }));
        }
        other => panic!("expected SharedHyperlinkRewritten, got {other:?}"),
    }
    let doc_s_after = read_zip_entry_string(&p_link_s, "word/document.xml");
    assert!(doc_s_after.contains(r#"r:id="rId6""#));
    assert!(doc_s_after.contains(r#"r:id="rId5""#));
    let rels_s_after = read_zip_entry_string(&p_link_s, "word/_rels/document.xml.rels");
    assert!(
        rels_s_after.contains(r#"Id="rId5""#) && rels_s_after.contains(&format!("mailto:{email}"))
    );
    assert!(
        rels_s_after.contains(r#"Id="rId6""#) && rels_s_after.contains("mailto:se****@**rp.ru")
    );
}

#[test]
fn docx_signatures_ole2_and_out_backup_ext_modes() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );

    // 1. OLE2 EncryptedPackage .docx -> UnsupportedEncryptedContainer
    let ole2_bytes =
        build_synthetic_ole2_encrypted(&["Root Entry", "EncryptionInfo", "EncryptedPackage"]);
    let p_ole2 = dir.path().join("locked.docx");
    fs::write(&p_ole2, &ole2_bytes).unwrap();
    assert_eq!(
        DocxFormatRewriter::new().mask_batch(
            &p_ole2,
            std::slice::from_ref(&item),
            &catalog,
            &keys,
            &MaskOptions::default(),
        ),
        MaskOutcome::UnsupportedEncryptedContainer
    );

    // 2. Signed .docx
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/>
</Relationships>"#;
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let signed_docx = build_zip_bytes(&[
        ("word/document.xml", doc_xml.as_bytes()),
        ("_rels/.rels", root_rels),
        ("[Content_Types].xml", content_types),
        ("_xmlsignatures/sig1.xml", b"<Signature/>"),
    ]);

    let p_signed = dir.path().join("signed.docx");
    fs::write(&p_signed, &signed_docx).unwrap();
    assert_eq!(
        dispatcher.mask_single(&p_signed, &item, &catalog, &keys, &MaskOptions::default()),
        MaskOutcome::AbortedDigitallySigned
    );
    assert_eq!(fs::read(&p_signed).unwrap(), signed_docx);

    // --out mode with strip_digital_signatures = true leaves source untouched
    let p_out = dir.path().join("masked_out.docx");
    let opts_out = MaskOptions {
        output_path: Some(p_out.clone()),
        strip_digital_signatures: true,
        ..MaskOptions::default()
    };
    let out_res = dispatcher.mask_single(&p_signed, &item, &catalog, &keys, &opts_out);
    match out_res {
        MaskOutcome::Masked { warnings, .. } => {
            assert!(warnings.contains(&MaskWarning::DigitalSignatureStripped));
        }
        other => panic!("expected Masked in --out mode, got {other:?}"),
    }
    assert_eq!(
        fs::read(&p_signed).unwrap(),
        signed_docx,
        "source untouched in --out"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_out, &[card.as_bytes()]);
    let out_zip = ZipArchive::open(Arc::new(fs::read(&p_out).unwrap())).unwrap();
    assert!(
        !out_zip
            .entries()
            .iter()
            .any(|e| e.name.starts_with("_xmlsignatures/"))
    );

    // --backup-ext mode on XLSX/DOCX
    let p_bak_src = dir.path().join("bak_test.docx");
    let plain_docx = build_zip_bytes(&[("word/document.xml", doc_xml.as_bytes())]);
    fs::write(&p_bak_src, &plain_docx).unwrap();
    let opts_bak = MaskOptions {
        backup_ext: Some(std::ffi::OsString::from(".bak")),
        ..MaskOptions::default()
    };
    let bak_res = dispatcher.mask_single(&p_bak_src, &item, &catalog, &keys, &opts_bak);
    let expected_bak = dir.path().join("bak_test.docx.bak");
    match bak_res {
        MaskOutcome::Masked { warnings, .. } => {
            assert!(warnings.contains(&MaskWarning::BackupContainsRawPii {
                backup_path: expected_bak.clone(),
            }));
        }
        other => panic!("expected Masked with BackupContainsRawPii, got {other:?}"),
    }
    assert_eq!(fs::read(&expected_bak).unwrap(), plain_docx);
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_bak_src, &[card.as_bytes()]);
}

#[test]
fn csv_utf16le_xlsx_out_backup_toctou_and_docx_header_and_fallback_dup_guard() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // 1. UTF-16LE BOM CSV with unquoted + ""-escaped cell
    let csv_utf8 = format!("id,card,note\r\n1,{card},\"Say \"\"hi\"\" {card}\"\r\n");
    let mut csv_u16 = vec![0xFFu8, 0xFEu8];
    for u in csv_utf8.encode_utf16() {
        csv_u16.extend_from_slice(&u.to_le_bytes());
    }
    let p_u16 = dir.path().join("u16.csv");
    fs::write(&p_u16, &csv_u16).unwrap();
    let card_pos1 = csv_utf8.find(card).unwrap();
    let note_start = csv_utf8.find("\"Say").unwrap();
    let note_end = csv_utf8.rfind('"').unwrap() + 1;
    let to_u16_off = |utf8_off: usize| -> u64 {
        let units = csv_utf8[..utf8_off].encode_utf16().count();
        (2 + units * 2) as u64
    };
    let u16_items = vec![
        MaskItem::new(
            loc(vec![LocatorSegment::FileByteRange {
                start: to_u16_off(card_pos1),
                end: to_u16_off(card_pos1 + card.len()),
            }]),
            "global.payment.card",
            keys.key_id,
            h_card,
        ),
        MaskItem::new(
            loc(vec![
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("csv"),
                    row: 1,
                    col: 2,
                },
                LocatorSegment::FileByteRange {
                    start: to_u16_off(note_start),
                    end: to_u16_off(note_end),
                },
            ]),
            "global.payment.card",
            keys.key_id,
            h_card,
        ),
    ];
    let out_u16 =
        dispatcher.mask_batch(&p_u16, &u16_items, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            out_u16,
            MaskOutcome::Masked {
                replaced_count: 2,
                ..
            }
        ),
        "got {out_u16:?}"
    );
    let after_u16 = fs::read(&p_u16).unwrap();
    assert!(after_u16.starts_with(&[0xFF, 0xFE]));
    let units: Vec<u16> = after_u16[2..]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let decoded_u16 = String::from_utf16(&units).unwrap();
    assert_eq!(
        decoded_u16,
        "id,card,note\r\n1,4276-****-****-5679,\"Say \"\"hi\"\" 4276-****-****-5679\"\r\n"
    );

    // 2. XLSX TOCTOU before_commit + --out + --backup-ext + opportunistic revisionLog mask
    let revisions = format!(
        r#"<revisions xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><rcc r="A2"><nc r="A2" t="inlineStr"><is><t>Old {card}</t></is></nc></rcc></revisions>"#
    );
    let xlsx_bytes =
        build_xlsx_with_shared_strings(&[("xl/revisions/revisionLog1.xml", revisions.as_bytes())]);
    let p_xlsx = dir.path().join("toctou.xlsx");
    fs::write(&p_xlsx, &xlsx_bytes).unwrap();
    let sheet_items = vec![
        MaskItem::new(
            loc(vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("xl/worksheets/sheet1.xml"),
                },
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Data"),
                    row: 2,
                    col: 1,
                },
            ]),
            "global.payment.card",
            keys.key_id,
            h_card,
        ),
        MaskItem::new(
            loc(vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("xl/worksheets/sheet1.xml"),
                },
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Data"),
                    row: 3,
                    col: 1,
                },
            ]),
            "global.payment.card",
            keys.key_id,
            h_card,
        ),
    ];

    // TOCTOU hook modifies file right before commit -> AbortedSourceModified
    let mut mutated = xlsx_bytes.clone();
    mutated.push(0);
    let hook = |path: &Path| {
        fs::write(path, &mutated).unwrap();
    };
    let toctou_opts = MaskOptions {
        before_commit: Some(&hook),
        ..MaskOptions::default()
    };
    assert_eq!(
        dispatcher.mask_batch(&p_xlsx, &sheet_items, &catalog, &keys, &toctou_opts),
        MaskOutcome::AbortedSourceModified
    );
    assert_eq!(fs::read(&p_xlsx).unwrap(), mutated);

    // Restore original and test --out + opportunistic revisionLog masking
    fs::write(&p_xlsx, &xlsx_bytes).unwrap();
    let p_xlsx_out = dir.path().join("out.xlsx");
    let out_opts = MaskOptions {
        output_path: Some(p_xlsx_out.clone()),
        ..MaskOptions::default()
    };
    match dispatcher.mask_batch(&p_xlsx, &sheet_items, &catalog, &keys, &out_opts) {
        MaskOutcome::Masked { warnings, .. } => {
            assert!(warnings.contains(&MaskWarning::TrackedChangesModified {
                part_path: String::from("xl/revisions/revisionLog1.xml"),
            }));
        }
        other => panic!("expected Masked for xlsx --out, got {other:?}"),
    }
    assert_eq!(fs::read(&p_xlsx).unwrap(), xlsx_bytes);
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_xlsx_out, &[card.as_bytes()]);

    // 3. DOCX header1.xml + <mc:Fallback> duplicate partial-mask guard
    let hdr_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:r><w:t>Hdr {card}</w:t></w:r></w:p></w:hdr>"#
    );
    let doc_ok = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Body</w:t></w:r></w:p></w:body></w:document>"#;
    let p_hdr = dir.path().join("header.docx");
    fs::write(
        &p_hdr,
        build_zip_bytes(&[
            ("word/document.xml", doc_ok),
            ("word/header1.xml", hdr_xml.as_bytes()),
        ]),
    )
    .unwrap();
    let hdr_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/header1.xml"),
            },
            LocatorSegment::FileByteRange { start: 4, end: 23 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    assert!(matches!(
        dispatcher.mask_single(&p_hdr, &hdr_item, &catalog, &keys, &MaskOptions::default()),
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_hdr, &[card.as_bytes()]);

    // Ambiguous partial mask in mc:Fallback (Choice masked 1 of 2, Fallback has 2)
    let doc_dup_fb = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:v="urn:schemas-microsoft-com:vml">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wps"><w:r><w:t>{card} and {card}</w:t></w:r></mc:Choice>
      <mc:Fallback><v:shape><v:textbox><w:txbxContent><w:p><w:r><w:t>{card} and {card}</w:t></w:r></w:p></w:txbxContent></v:textbox></v:shape></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_dup = dir.path().join("dup_fb.docx");
    let raw_dup = build_zip_bytes(&[("word/document.xml", doc_dup_fb.as_bytes())]);
    fs::write(&p_dup, &raw_dup).unwrap();
    let dup_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let dup_out =
        dispatcher.mask_single(&p_dup, &dup_item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(dup_out, MaskOutcome::AbortedUnsupportedAlternateContent(_)),
        "expected AbortedUnsupportedAlternateContent on partial dup in Fallback, got {dup_out:?}"
    );
    assert_eq!(fs::read(&p_dup).unwrap(), raw_dup);
}

#[test]
fn review_regressions_docx_inline_fallback_hyperlinks_and_split_alt() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let email = "secret@corp.ru";
    let h_email = value_hmac(&keys.key, &catalog, "global.contact.email", email);

    // 1. Inline <w:p><mc:AlternateContent><mc:Choice><w:r><w:t>...<mc:Fallback><w:r><w:t>...
    let doc_inline = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body><w:p>
    <w:r><w:t>Lead </w:t></w:r>
    <mc:AlternateContent>
      <mc:Choice Requires="wps"><w:r><w:t>{card}</w:t></w:r></mc:Choice>
      <mc:Fallback><w:r><w:t>{card}</w:t></w:r></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_inline = dir.path().join("inline_alt.docx");
    fs::write(
        &p_inline,
        build_zip_bytes(&[("word/document.xml", doc_inline.as_bytes())]),
    )
    .unwrap();
    let chunks_in = extract_docx_chunks(&p_inline);
    let pos_in = chunks_in[0].0.find(card).unwrap() as u64;
    let item_in = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: pos_in,
                end: pos_in + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out_in = dispatcher.mask_single(
        &p_inline,
        &item_in,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        out_in,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_inline, &[card.as_bytes()]);

    // 2a. Unique <w:hyperlink r:id="rId5"> inside <mc:Choice> and <mc:Fallback>: masks rId5 in place
    let doc_alt_link_uniq = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wps"><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Choice>
      <mc:Fallback><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let rels_alt = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="mailto:{email}" TargetMode="External"/>
</Relationships>"#
    );
    let p_alt_uniq = dir.path().join("alt_link_unique.docx");
    fs::write(
        &p_alt_uniq,
        build_zip_bytes(&[
            ("word/document.xml", doc_alt_link_uniq.as_bytes()),
            ("word/_rels/document.xml.rels", rels_alt.as_bytes()),
        ]),
    )
    .unwrap();
    let item_alt_link = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: email.len() as u64,
            },
        ]),
        "global.contact.email",
        keys.key_id,
        h_email,
    );
    let out_alt_uniq = dispatcher.mask_single(
        &p_alt_uniq,
        &item_alt_link,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    match out_alt_uniq {
        MaskOutcome::Masked {
            replaced_count: 1,
            warnings,
            ..
        } => {
            assert!(
                warnings.is_empty(),
                "unique alt hyperlink should mask rId5 in place, got warnings {warnings:?}"
            );
        }
        other => panic!("expected Masked for unique alt hyperlink, got {other:?}"),
    }
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_alt_uniq, &[email.as_bytes()]);
    let rels_after_uniq = read_zip_entry_string(&p_alt_uniq, "word/_rels/document.xml.rels");
    assert!(!rels_after_uniq.contains("rId6"));

    // 2b. Shared rId5 across outer unmasked hyperlink + Choice + Fallback -> clones rId6 for BOTH Choice & Fallback
    let doc_alt_link_shared = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p><w:hyperlink r:id="rId5"><w:r><w:t>other link</w:t></w:r></w:hyperlink></w:p>
    <w:p><mc:AlternateContent>
      <mc:Choice Requires="wps"><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Choice>
      <mc:Fallback><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Fallback>
    </mc:AlternateContent></w:p>
  </w:body>
</w:document>"#
    );
    let p_alt_shared = dir.path().join("alt_link_shared.docx");
    fs::write(
        &p_alt_shared,
        build_zip_bytes(&[
            ("word/document.xml", doc_alt_link_shared.as_bytes()),
            ("word/_rels/document.xml.rels", rels_alt.as_bytes()),
        ]),
    )
    .unwrap();
    let chunks_shared = extract_docx_chunks(&p_alt_shared);
    let email_pos = chunks_shared[0].0.find(email).unwrap() as u64;
    let item_shared = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: email_pos,
                end: email_pos + email.len() as u64,
            },
        ]),
        "global.contact.email",
        keys.key_id,
        h_email,
    );
    let out_alt_shared = dispatcher.mask_single(
        &p_alt_shared,
        &item_shared,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    match out_alt_shared {
        MaskOutcome::Masked {
            replaced_count: 1,
            warnings,
            ..
        } => {
            assert!(warnings.iter().any(|w| matches!(
                w,
                MaskWarning::SharedHyperlinkRewritten { old_rel_id, new_rel_id, .. }
                    if old_rel_id == "rId5" && new_rel_id == "rId6"
            )));
        }
        other => panic!("expected Masked for shared alt hyperlink, got {other:?}"),
    }
    let doc_shared_after = read_zip_entry_string(&p_alt_shared, "word/document.xml");
    assert_eq!(
        doc_shared_after.matches("r:id=\"rId6\"").count(),
        2,
        "expected both Choice and Fallback hyperlinks updated to rId6: {doc_shared_after}"
    );
    assert_eq!(
        doc_shared_after.matches("r:id=\"rId5\"").count(),
        1,
        "expected only outer unmasked hyperlink to keep rId5: {doc_shared_after}"
    );

    // 2c. Shared rId5 after rewritten <w:t> containing XML entity (&amp;) that shifts event count (5 -> 3)
    let doc_alt_entity_link = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p><w:hyperlink r:id="rId5"><w:r><w:t>other link</w:t></w:r></w:hyperlink></w:p>
    <w:p><mc:AlternateContent>
      <mc:Choice Requires="wps"><w:r><w:t>A &amp; {card} </w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Choice>
      <mc:Fallback><w:r><w:t>A &amp; {card} </w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Fallback>
    </mc:AlternateContent></w:p>
  </w:body>
</w:document>"#
    );
    let p_alt_ent = dir.path().join("alt_link_entity_shift.docx");
    fs::write(
        &p_alt_ent,
        build_zip_bytes(&[
            ("word/document.xml", doc_alt_entity_link.as_bytes()),
            ("word/_rels/document.xml.rels", rels_alt.as_bytes()),
        ]),
    )
    .unwrap();
    let chunks_ent = extract_docx_chunks(&p_alt_ent);
    let card_ent_pos = chunks_ent[0].0.find(card).unwrap() as u64;
    let email_ent_pos = chunks_ent[0].0.find(email).unwrap() as u64;
    let item_ent_card = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: card_ent_pos,
                end: card_ent_pos + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let item_ent_email = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: email_ent_pos,
                end: email_ent_pos + email.len() as u64,
            },
        ]),
        "global.contact.email",
        keys.key_id,
        h_email,
    );
    let out_ent = dispatcher.mask_batch(
        &p_alt_ent,
        &[item_ent_card, item_ent_email],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    match out_ent {
        MaskOutcome::Masked {
            replaced_count: 2,
            warnings,
            ..
        } => {
            assert!(warnings.iter().any(|w| matches!(
                w,
                MaskWarning::SharedHyperlinkRewritten { old_rel_id, new_rel_id, .. }
                    if old_rel_id == "rId5" && new_rel_id == "rId6"
            )));
        }
        other => panic!("expected Masked for entity-shifted shared alt hyperlink, got {other:?}"),
    }
    let doc_ent_after = read_zip_entry_string(&p_alt_ent, "word/document.xml");
    assert!(
        !doc_ent_after.contains(card) && !doc_ent_after.contains(email),
        "raw PII remained in word/document.xml: {doc_ent_after}"
    );
    assert!(
        !doc_ent_after.contains("<w:t r:id=")
            && !doc_ent_after.contains("<w:t xml:space=\"preserve\" r:id="),
        "event-index shift corrupted <w:t> with r:id attribute: {doc_ent_after}"
    );
    assert_eq!(
        doc_ent_after.matches("<w:hyperlink r:id=\"rId6\">").count(),
        2,
        "expected both Choice and Fallback <w:hyperlink> updated to rId6 after &amp; rewrite: {doc_ent_after}"
    );
    assert_eq!(
        doc_ent_after.matches("<w:hyperlink r:id=\"rId5\">").count(),
        1,
        "expected only outer unmasked <w:hyperlink> to keep rId5: {doc_ent_after}"
    );
    let rels_ent_after = read_zip_entry_string(&p_alt_ent, "word/_rels/document.xml.rels");
    assert!(rels_ent_after.contains("Id=\"rId6\""));
    assert!(!rels_ent_after.contains(&format!("Id=\"rId6\" Target=\"mailto:{email}\"")));

    // 3. Split-run PII in Choice + duplicate partial mask guard (must not over-count Choice runs)
    let doc_split_dup = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:v="urn:schemas-microsoft-com:vml">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wps"><w:r><w:t>4276-</w:t></w:r><w:r><w:t>3800-1234-</w:t></w:r><w:r><w:t>5679</w:t></w:r><w:r><w:t> and {card}</w:t></w:r></mc:Choice>
      <mc:Fallback><v:shape><v:textbox><w:txbxContent><w:p><w:r><w:t>{card} and {card}</w:t></w:r></w:p></w:txbxContent></v:textbox></v:shape></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_split_dup = dir.path().join("split_dup_fb.docx");
    let raw_split_dup = build_zip_bytes(&[("word/document.xml", doc_split_dup.as_bytes())]);
    fs::write(&p_split_dup, &raw_split_dup).unwrap();
    let item_split_dup = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out_split_dup = dispatcher.mask_single(
        &p_split_dup,
        &item_split_dup,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out_split_dup,
            MaskOutcome::AbortedUnsupportedAlternateContent(_)
        ),
        "expected AbortedUnsupportedAlternateContent when split Choice run masks 1 of 2 cards, got {out_split_dup:?}"
    );
    assert_eq!(fs::read(&p_split_dup).unwrap(), raw_split_dup);
}

#[test]
fn gate7_f1_docx_cyrillic_relationship_target_does_not_panic() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let doc = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body><w:p><w:r><w:t>{card}</w:t></w:r><w:hyperlink r:id="rId10"><w:r><w:t>doc</w:t></w:r></w:hyperlink></w:p></w:body>
</w:document>"#
    );
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId10" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="файл.docx" TargetMode="External"/>
  <Relationship Id="rId11" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="отчёт.xlsx" TargetMode="External"/>
</Relationships>"#;

    let p = dir.path().join("cyrillic_rel.docx");
    fs::write(
        &p,
        build_zip_bytes(&[
            ("word/document.xml", doc.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
        ]),
    )
    .unwrap();

    let item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out = dispatcher.mask_single(&p, &item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            out,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked, got {out:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p, &[card.as_bytes()]);
    let rels_after = read_zip_entry_string(&p, "word/_rels/document.xml.rels");
    assert!(rels_after.contains("Target=\"файл.docx\""));
    assert!(rels_after.contains("Target=\"отчёт.xlsx\""));
}

#[test]
fn gate7_f2_docx_multiple_choices_and_nested_alt_content() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let email = "secret@corp.ru";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let h_email = value_hmac(&keys.key, &catalog, "global.contact.email", email);

    // (a) <mc:AlternateContent> with TWO <mc:Choice> branches and <mc:Fallback>
    let doc_multi_choice = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wpg"><w:r><w:t>{card}</w:t></w:r></mc:Choice>
      <mc:Choice Requires="wps"><w:r><w:t>{card}</w:t></w:r></mc:Choice>
      <mc:Fallback><w:r><w:t>{card}</w:t></w:r></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_multi = dir.path().join("multi_choice.docx");
    fs::write(
        &p_multi,
        build_zip_bytes(&[("word/document.xml", doc_multi_choice.as_bytes())]),
    )
    .unwrap();
    let item_card = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out_multi = dispatcher.mask_single(
        &p_multi,
        &item_card,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out_multi,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked for multi-Choice, got {out_multi:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_multi, &[card.as_bytes()]);

    // (b) Nested <mc:AlternateContent> inside <mc:Choice> -> both inner and outer <mc:Fallback> masked
    let doc_nested = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body>
    <w:p><w:hyperlink r:id="rId5"><w:r><w:t>outer link</w:t></w:r></w:hyperlink></w:p>
    <w:p>
      <mc:AlternateContent>
        <mc:Choice Requires="wpg">
          <mc:AlternateContent>
            <mc:Choice Requires="wps"><w:r><w:t>{card} </w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Choice>
            <mc:Fallback><w:r><w:t>{card} </w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Fallback>
          </mc:AlternateContent>
        </mc:Choice>
        <mc:Fallback><w:r><w:t>{card} </w:t></w:r><w:hyperlink r:id="rId5"><w:r><w:t>{email}</w:t></w:r></w:hyperlink></mc:Fallback>
      </mc:AlternateContent>
    </w:p>
  </w:body>
</w:document>"#
    );
    let rels_nested = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="mailto:{email}" TargetMode="External"/>
</Relationships>"#
    );
    let p_nested = dir.path().join("nested_alt.docx");
    fs::write(
        &p_nested,
        build_zip_bytes(&[
            ("word/document.xml", doc_nested.as_bytes()),
            ("word/_rels/document.xml.rels", rels_nested.as_bytes()),
        ]),
    )
    .unwrap();
    let chunks_nested = extract_docx_chunks(&p_nested);
    let card_pos = chunks_nested[0].0.find(card).unwrap() as u64;
    let email_pos = chunks_nested[0].0.find(email).unwrap() as u64;
    let item_nested_card = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: card_pos,
                end: card_pos + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let item_nested_email = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: email_pos,
                end: email_pos + email.len() as u64,
            },
        ]),
        "global.contact.email",
        keys.key_id,
        h_email,
    );
    let out_nested = dispatcher.mask_batch(
        &p_nested,
        &[item_nested_card, item_nested_email],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out_nested,
            MaskOutcome::Masked {
                replaced_count: 2,
                ..
            }
        ),
        "expected Masked for nested AlternateContent, got {out_nested:?}"
    );
    let doc_nested_after = read_zip_entry_string(&p_nested, "word/document.xml");
    assert!(
        !doc_nested_after.contains(card) && !doc_nested_after.contains(email),
        "raw PII leaked in word/document.xml: {doc_nested_after}"
    );
    assert_eq!(
        doc_nested_after.matches("r:id=\"rId6\"").count(),
        3,
        "expected inner Choice, inner Fallback, and outer Fallback hyperlinks updated to rId6: {doc_nested_after}"
    );
    assert_eq!(
        doc_nested_after.matches("r:id=\"rId5\"").count(),
        1,
        "expected only outer unmasked hyperlink to keep rId5: {doc_nested_after}"
    );
    let rels_nested_after = read_zip_entry_string(&p_nested, "word/_rels/document.xml.rels");
    assert!(rels_nested_after.contains("Id=\"rId6\""));
    assert!(!rels_nested_after.contains(&format!("Id=\"rId6\" Target=\"mailto:{email}\"")));

    // (c) Nested <mc:AlternateContent> inside <mc:Choice> without shared outer hyperlink -> 0 raw bytes in entire ZIP
    let doc_nested_clean = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wpg">
        <mc:AlternateContent>
          <mc:Choice Requires="wps"><w:r><w:t>{card}</w:t></w:r></mc:Choice>
          <mc:Fallback><w:r><w:t>{card}</w:t></w:r></mc:Fallback>
        </mc:AlternateContent>
      </mc:Choice>
      <mc:Fallback><w:r><w:t>{card}</w:t></w:r></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_nested_clean = dir.path().join("nested_alt_clean.docx");
    fs::write(
        &p_nested_clean,
        build_zip_bytes(&[("word/document.xml", doc_nested_clean.as_bytes())]),
    )
    .unwrap();
    let out_nested_clean = dispatcher.mask_single(
        &p_nested_clean,
        &item_card,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out_nested_clean,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked for clean nested AlternateContent, got {out_nested_clean:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_nested_clean, &[card.as_bytes()]);
}

#[test]
fn gate7_f3_csv_truncated_cell_valid_plus_unverified_plugin_aborts() {
    let dir = tempdir().unwrap();
    let card_det = cbor_detector(
        "global.payment.card",
        r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        MaskConfig::preserve_format(4, 4, '*'),
    );
    let custom_det = cbor_detector(
        "custom.emp_id",
        r"EMP-\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::Alnum),
        Normalizer::Raw,
        &[ValidatorSpec::CustomValidator {
            plugin_id: String::from("corp.test"),
        }],
        MaskConfig::keep_first(4, '*'),
    );
    let catalog = build_signed_pack(&[card_det, custom_det]);
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let emp = "EMP-9021";
    let csv_raw = format!("id,note\n1,\"{card} and {emp}\"\n");
    let p_csv = dir.path().join("trunc_unverified.csv");
    fs::write(&p_csv, csv_raw.as_bytes()).unwrap();

    let cell_start = csv_raw.find('"').unwrap() as u64 + 1;
    let cell_end = csv_raw.rfind('"').unwrap() as u64;
    let item_card = MaskItem::new(
        loc(vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 1,
            },
            LocatorSegment::FileByteRange {
                start: cell_start,
                end: cell_end,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        value_hmac(&keys.key, &catalog, "global.payment.card", card),
    );
    let item_emp = MaskItem::new(
        loc(vec![
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 1,
            },
            LocatorSegment::FileByteRange {
                start: cell_start,
                end: cell_end,
            },
        ]),
        "custom.emp_id",
        keys.key_id,
        value_hmac(&keys.key, &catalog, "custom.emp_id", emp),
    );

    let opts = MaskOptions {
        object_flags: ObjectFlags::LOCATORS_TRUNCATED,
        custom_validator: Some(&NoopCustomValidator),
        ..MaskOptions::default()
    };
    let out = dispatcher.mask_batch(&p_csv, &[item_card, item_emp], &catalog, &keys, &opts);
    assert_eq!(
        out,
        MaskOutcome::AbortedUnverifiedPlugin,
        "expected AbortedUnverifiedPlugin when truncated CSV cell contains Unknown custom validator match alongside valid match"
    );
    assert_eq!(fs::read_to_string(&p_csv).unwrap(), csv_raw);
}

#[test]
fn gate7_f4_csv_quoted_single_column_many_rows_masks_cleanly() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let mut csv_buf = String::from("\"note\"\n");
    for idx in 0..10_000 {
        let _ = writeln!(csv_buf, "\"row_{idx}\"");
    }
    let card_offset = csv_buf.len() as u64 + 1;
    let _ = write!(csv_buf, "\"{card}\"\r\n\"tail\"");

    let p_csv = dir.path().join("many_quoted.csv");
    fs::write(&p_csv, csv_buf.as_bytes()).unwrap();
    let item = MaskItem::new(
        loc(vec![LocatorSegment::FileByteRange {
            start: card_offset,
            end: card_offset + card.len() as u64,
        }]),
        "global.payment.card",
        keys.key_id,
        value_hmac(&keys.key, &catalog, "global.payment.card", card),
    );
    let out = dispatcher.mask_single(&p_csv, &item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            out,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked, got {out:?}"
    );
    let after = fs::read_to_string(&p_csv).unwrap();
    assert!(!after.contains(card));
    assert!(after.contains("\"4276-****-****-5679\"\r\n\"tail\""));
}

#[test]
fn gate7_f5_non_goal_guard_rejects_flat_locators_on_office_and_csv() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let flat_item = MaskItem::new(
        loc(vec![LocatorSegment::FileByteRange {
            start: 0,
            end: card.len() as u64,
        }]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );

    for ext in ["xlsx", "xlsm", "docx", "docm", "pptx", "pptm", "potx"] {
        let p = dir.path().join(format!("bad_flat.{ext}"));
        let raw = card.as_bytes();
        fs::write(&p, raw).unwrap();
        let out = dispatcher.mask_single(&p, &flat_item, &catalog, &keys, &MaskOptions::default());
        assert_eq!(
            out,
            MaskOutcome::UnsupportedLocator,
            "expected UnsupportedLocator for .{ext} with flat FileByteRange"
        );
        assert_eq!(fs::read(&p).unwrap(), raw);
    }

    // CSV/TSV with a non-CSV locator (e.g. ArchiveEntry) must also return UnsupportedLocator
    let archive_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("a.txt"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    for ext in ["csv", "tsv"] {
        let p = dir.path().join(format!("bad_loc.{ext}"));
        let raw = card.as_bytes();
        fs::write(&p, raw).unwrap();
        let out =
            dispatcher.mask_single(&p, &archive_item, &catalog, &keys, &MaskOptions::default());
        assert_eq!(
            out,
            MaskOutcome::UnsupportedLocator,
            "expected UnsupportedLocator for .{ext} with ArchiveEntry locator"
        );
        assert_eq!(fs::read(&p).unwrap(), raw);
    }
}

#[test]
fn gate7_f6_xlsx_pivot_cache_case_insensitive_part_name() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let pc_def_pii = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Card"><sharedItems><s v="{card}"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let pc_rec_pii = format!(
        r#"<pivotCacheRecords xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><r><s v="{card}"/></r></pivotCacheRecords>"#
    );
    let p = dir.path().join("pivot_case.xlsx");
    fs::write(
        &p,
        build_zip_bytes(&[
            ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>"#),
            ("xl/worksheets/sheet1.xml", br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>"#),
            ("xl/pivotCache/pivotCacheDefinition1.XML", pc_def_pii.as_bytes()),
            ("xl/pivotCache/pivotCacheRecords1.XML", pc_rec_pii.as_bytes()),
        ]),
    )
    .unwrap();

    // Locators use lowercase ".xml" while ZIP entries use ".XML"
    let (_records, chunks) = extract_xlsx_records_and_chunks(&p);
    let chunk_offset = |target_part: &str| -> u64 {
        let (chunk_text, _) = chunks
            .iter()
            .find(|(_, segs)| {
                segs.iter().any(|s| {
                    matches!(
                        s,
                        LocatorSegment::ArchiveEntry { path }
                            if path.eq_ignore_ascii_case(target_part)
                    )
                })
            })
            .expect("pivotCache chunk");
        chunk_text.find(card).unwrap() as u64
    };
    let pos_def = chunk_offset("xl/pivotCache/pivotCacheDefinition1.xml");
    let pos_rec = chunk_offset("xl/pivotCache/pivotCacheRecords1.xml");
    let item_def = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheDefinition1.xml"),
            },
            LocatorSegment::FileByteRange {
                start: pos_def,
                end: pos_def + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let item_rec = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheRecords1.xml"),
            },
            LocatorSegment::FileByteRange {
                start: pos_rec,
                end: pos_rec + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out = dispatcher.mask_batch(
        &p,
        &[item_def, item_rec],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out,
            MaskOutcome::Masked {
                replaced_count: 2,
                ..
            }
        ),
        "expected Masked with replaced_count=2 for case-differing pivotCache parts, got {out:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p, &[card.as_bytes()]);
}

#[test]
fn gate7_f8_docx_del_wrapping_alternate_content_deltext() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let doc = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body>
    <w:p>
      <w:del w:id="1" w:author="Bob">
        <mc:AlternateContent>
          <mc:Choice Requires="wps"><w:r><w:delText>{card}</w:delText></w:r></mc:Choice>
          <mc:Fallback><w:r><w:delText>{card}</w:delText></w:r></mc:Fallback>
        </mc:AlternateContent>
      </w:del>
    </w:p>
  </w:body>
</w:document>"#
    );
    let p = dir.path().join("del_alt.docx");
    fs::write(
        &p,
        build_zip_bytes(&[("word/document.xml", doc.as_bytes())]),
    )
    .unwrap();

    let chunks = extract_docx_chunks(&p);
    let pos = chunks[0].0.find(card).unwrap() as u64;
    let item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: pos,
                end: pos + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out = dispatcher.mask_single(&p, &item, &catalog, &keys, &MaskOptions::default());
    match out {
        MaskOutcome::Masked {
            replaced_count: 1,
            warnings,
            ..
        } => {
            assert!(warnings.contains(&MaskWarning::TrackedChangesModified {
                part_path: String::from("word/document.xml"),
            }));
        }
        other => panic!("expected Masked for <w:del><mc:AlternateContent>, got {other:?}"),
    }
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p, &[card.as_bytes()]);
}

#[test]
fn gate7_review_f1_nested_same_name_fallback_and_choice_without_intermediate_alt() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange {
                start: 0,
                end: card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );

    // (a) Nested <mc:Fallback> inside <mc:Fallback> without intermediate <mc:AlternateContent>
    let doc_nested_fb = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wps"><w:r><w:t>{card}</w:t></w:r></mc:Choice>
      <mc:Fallback><mc:Fallback><w:r><w:t>ok</w:t></w:r></mc:Fallback><w:r><w:t>{card}</w:t></w:r></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_fb = dir.path().join("nested_same_fb.docx");
    fs::write(
        &p_fb,
        build_zip_bytes(&[("word/document.xml", doc_nested_fb.as_bytes())]),
    )
    .unwrap();
    let out_fb = dispatcher.mask_single(&p_fb, &item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            out_fb,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked for nested <mc:Fallback>, got {out_fb:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_fb, &[card.as_bytes()]);

    // (b) Nested <mc:Choice> inside skipped secondary <mc:Choice> without intermediate <mc:AlternateContent>
    let doc_nested_ch = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">
  <w:body><w:p>
    <mc:AlternateContent>
      <mc:Choice Requires="wpg"><w:r><w:t>{card}</w:t></w:r></mc:Choice>
      <mc:Choice Requires="wps"><mc:Choice Requires="a14"><w:r><w:t>ok</w:t></w:r></mc:Choice><w:r><w:t>{card}</w:t></w:r></mc:Choice>
      <mc:Fallback><w:r><w:t>{card}</w:t></w:r></mc:Fallback>
    </mc:AlternateContent>
  </w:p></w:body>
</w:document>"#
    );
    let p_ch = dir.path().join("nested_same_ch.docx");
    fs::write(
        &p_ch,
        build_zip_bytes(&[("word/document.xml", doc_nested_ch.as_bytes())]),
    )
    .unwrap();
    let out_ch = dispatcher.mask_single(&p_ch, &item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            out_ch,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked for nested <mc:Choice>, got {out_ch:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p_ch, &[card.as_bytes()]);
}

#[test]
fn gate7_review_f2_xlsx_pivot_cache_merges_mixed_case_batch_locators() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card1 = "4276-3800-1234-5679";
    let card2 = "4111-1111-1111-1111";
    let h1 = value_hmac(&keys.key, &catalog, "global.payment.card", card1);
    let h2 = value_hmac(&keys.key, &catalog, "global.payment.card", card2);

    let pc_def = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Card"><sharedItems><s v="{card1}"/><s v="{card2}"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let p = dir.path().join("pivot_mixed_case_batch.xlsx");
    fs::write(
        &p,
        build_zip_bytes(&[
            ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>"#),
            ("xl/worksheets/sheet1.xml", br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>"#),
            ("xl/pivotCache/pivotCacheDefinition1.XML", pc_def.as_bytes()),
        ]),
    )
    .unwrap();

    let (_records, chunks) = extract_xlsx_records_and_chunks(&p);
    let (chunk_text, _) = chunks
        .iter()
        .find(|(_, segs)| {
            segs.iter().any(|s| {
                matches!(
                    s,
                    LocatorSegment::ArchiveEntry { path }
                        if path.eq_ignore_ascii_case("xl/pivotCache/pivotCacheDefinition1.xml")
                )
            })
        })
        .expect("pivotCache chunk");
    let pos1 = chunk_text.find(card1).unwrap() as u64;
    let pos2 = chunk_text.find(card2).unwrap() as u64;

    // Two items in the same batch pointing to the same part with different casing
    let item1 = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheDefinition1.xml"),
            },
            LocatorSegment::FileByteRange {
                start: pos1,
                end: pos1 + card1.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h1,
    );
    let item2 = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheDefinition1.XML"),
            },
            LocatorSegment::FileByteRange {
                start: pos2,
                end: pos2 + card2.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h2,
    );

    let out = dispatcher.mask_batch(
        &p,
        &[item1, item2],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            out,
            MaskOutcome::Masked {
                replaced_count: 2,
                ..
            }
        ),
        "expected Masked with replaced_count=2 when batch mixes casing for same pivotCache part, got {out:?}"
    );
    assert_zero_raw_bytes_in_all_zip_xml_parts(&p, &[card1.as_bytes(), card2.as_bytes()]);
}

#[test]
fn gate7_review_f3_xlsx_overlapping_mixed_case_aux_locators_aborts() {
    let dir = tempdir().unwrap();
    let card_det = cbor_detector(
        "global.payment.card",
        r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::DigitsOnly,
        &[ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        MaskConfig::preserve_format(4, 4, '*'),
    );
    let inner_det = cbor_detector(
        "custom.mid_digits",
        r"3800",
        &BoundaryRule::symmetric(BoundarySpec::Digit),
        Normalizer::Raw,
        &[],
        MaskConfig::keep_first(1, 'X'),
    );
    let catalog = build_signed_pack(&[card_det, inner_det]);
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let h_mid = value_hmac(&keys.key, &catalog, "custom.mid_digits", "3800");

    let pc_def = format!(
        r#"<pivotCacheDefinition xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><cacheFields count="1"><cacheField name="Card"><sharedItems><s v="{card}"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let raw_zip = build_zip_bytes(&[
        ("xl/workbook.xml", br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>"#),
        ("xl/worksheets/sheet1.xml", br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>"#),
        ("xl/pivotCache/pivotCacheDefinition1.XML", pc_def.as_bytes()),
    ]);
    let p = dir.path().join("pivot_overlap_mixed_case.xlsx");
    fs::write(&p, &raw_zip).unwrap();

    let (_records, chunks) = extract_xlsx_records_and_chunks(&p);
    let (chunk_text, _) = chunks
        .iter()
        .find(|(_, segs)| {
            segs.iter().any(|s| {
                matches!(
                    s,
                    LocatorSegment::ArchiveEntry { path }
                        if path.eq_ignore_ascii_case("xl/pivotCache/pivotCacheDefinition1.xml")
                )
            })
        })
        .expect("pivotCache chunk");
    let card_pos = chunk_text.find(card).unwrap() as u64;
    let mid_pos = chunk_text.find("3800").unwrap() as u64;

    // 1. Identical overlapping spans with different path casing -> AbortedOverlappingLocators
    let dup_lower = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheDefinition1.xml"),
            },
            LocatorSegment::FileByteRange {
                start: card_pos,
                end: card_pos + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let dup_upper = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheDefinition1.XML"),
            },
            LocatorSegment::FileByteRange {
                start: card_pos,
                end: card_pos + card.len() as u64,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let out_dup = dispatcher.mask_batch(
        &p,
        &[dup_lower.clone(), dup_upper],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert_eq!(out_dup, MaskOutcome::AbortedOverlappingLocators);
    assert_eq!(fs::read(&p).unwrap(), raw_zip);

    // 2. Nested overlapping spans (card 0..19 on .xml, mid-digits 5..9 on .XML) -> AbortedOverlappingLocators
    let nested_upper = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/pivotCache/pivotCacheDefinition1.XML"),
            },
            LocatorSegment::FileByteRange {
                start: mid_pos,
                end: mid_pos + 4,
            },
        ]),
        "custom.mid_digits",
        keys.key_id,
        h_mid,
    );
    let out_nested = dispatcher.mask_batch(
        &p,
        &[dup_lower, nested_upper],
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert_eq!(out_nested, MaskOutcome::AbortedOverlappingLocators);
    assert_eq!(fs::read(&p).unwrap(), raw_zip);
}

#[test]
fn dry_run_csv_xlsx_docx_verifies_warnings_and_aborts_without_disk_writes() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // 1. CSV valid dry_run + delimiter injection abort
    let csv_path = dir.path().join("dry.csv");
    let csv_bytes = format!("name,card,note\nalice,{card},ok\n").into_bytes();
    fs::write(&csv_path, &csv_bytes).unwrap();
    let csv_records = extract_csv_records(&csv_path);
    let csv_item = MaskItem::new(
        loc(csv_records[0][1].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        h_card,
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    }
    let csv_dry = dispatcher.mask_single(
        &csv_path,
        &csv_item,
        &catalog,
        &keys,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    let csv_inj = dispatcher.mask_single(
        &csv_path,
        &csv_item
            .clone()
            .with_mask_config(MaskConfig::preserve_format(4, 4, ',')),
        &catalog,
        &keys,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    }
    match csv_dry {
        MaskOutcome::Masked {
            resolved_path,
            replaced_count,
            warnings,
            ..
        } => {
            assert_eq!(resolved_path, fs::canonicalize(&csv_path).unwrap());
            assert_eq!(replaced_count, 1);
            assert_eq!(warnings, []);
        }
        other => panic!("expected Masked for CSV dry_run, got {other:?}"),
    }
    assert_eq!(csv_inj, MaskOutcome::AbortedCsvDelimiterInjection);
    assert_eq!(fs::read(&csv_path).unwrap(), csv_bytes);

    // 2. XLSX partial shared-string dry_run preserves warnings & count without writing
    let xlsx_path = dir.path().join("dry.xlsx");
    let xlsx_bytes = build_xlsx_with_shared_strings(&[]);
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();
    let (xlsx_records, _) = extract_xlsx_records_and_chunks(&xlsx_path);
    let xlsx_item1 = MaskItem::new(
        loc(xlsx_records[0][0].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    }
    let xlsx_dry = dispatcher.mask_single(
        &xlsx_path,
        &xlsx_item1,
        &catalog,
        &keys,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    }
    match xlsx_dry {
        MaskOutcome::Masked {
            resolved_path,
            replaced_count,
            warnings,
            ..
        } => {
            assert_eq!(resolved_path, fs::canonicalize(&xlsx_path).unwrap());
            assert_eq!(replaced_count, 1);
            assert!(
                warnings.contains(&MaskWarning::SharedStringStillReferenced {
                    shared_string_index: 1,
                    remaining_refs: 1,
                })
            );
        }
        other => panic!("expected Masked for XLSX dry_run, got {other:?}"),
    }
    assert_eq!(fs::read(&xlsx_path).unwrap(), xlsx_bytes);

    // 3. DOCX signed dry_run aborts when !strip_digital_signatures and succeeds with warning when enabled
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin" Target="_xmlsignatures/origin.sigs"/>
</Relationships>"#;
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/_xmlsignatures/sig1.xml" ContentType="application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let signed_docx = build_zip_bytes(&[
        ("word/document.xml", doc_xml.as_bytes()),
        ("_rels/.rels", root_rels),
        ("[Content_Types].xml", content_types),
        ("_xmlsignatures/sig1.xml", b"<Signature/>"),
    ]);
    let docx_path = dir.path().join("signed_dry.docx");
    fs::write(&docx_path, &signed_docx).unwrap();
    let docx_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    }
    let docx_aborted = dispatcher.mask_single(
        &docx_path,
        &docx_item,
        &catalog,
        &keys,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    let docx_stripped = dispatcher.mask_single(
        &docx_path,
        &docx_item,
        &catalog,
        &keys,
        &MaskOptions {
            dry_run: true,
            strip_digital_signatures: true,
            ..MaskOptions::default()
        },
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(docx_aborted, MaskOutcome::AbortedDigitallySigned);
    match docx_stripped {
        MaskOutcome::Masked {
            resolved_path,
            replaced_count,
            warnings,
            ..
        } => {
            assert_eq!(resolved_path, fs::canonicalize(&docx_path).unwrap());
            assert_eq!(replaced_count, 1);
            assert!(warnings.contains(&MaskWarning::DigitalSignatureStripped));
        }
        other => panic!("expected Masked for signed DOCX dry_run, got {other:?}"),
    }
    assert_eq!(fs::read(&docx_path).unwrap(), signed_docx);
}

fn tight_container_governor(container_state_bytes: u64) -> Arc<MemoryGovernor> {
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
    Arc::new(MemoryGovernor::from_plan(plan).with_anti_bomb_limits(AntiBombLimits::default()))
}

#[test]
fn streaming_csv_over_4mib_and_redact_label_out_and_in_place() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    let mut csv_data = String::from("id,payload,note\n");
    let _ = writeln!(csv_data, "1,\"escaped \"\"{card}\"\" cell\",first");
    let _ = writeln!(csv_data, "2,\"multiline\n{card}\nend\",second");
    // Pad past STREAMING_MASK_THRESHOLD_BYTES (4 MiB)
    let filler_row = "999,ordinary_non_sensitive_payload_value_padding_1234567890abcdef,ok_note\n";
    while csv_data.len() <= (4 * 1024 * 1024) + 65_536 {
        csv_data.push_str(filler_row);
    }
    for i in 0..8 {
        let _ = writeln!(csv_data, "{},\"tail \"\"{card}\"\" row\",tail", 10 + i);
    }
    assert!(csv_data.len() as u64 > ads_reveal::STREAMING_MASK_THRESHOLD_BYTES);

    let src_path = dir.path().join("big.csv");
    fs::write(&src_path, csv_data.as_bytes()).unwrap();

    let records = extract_csv_records(&src_path);
    let mut items = Vec::new();
    for row in &records {
        for field in row {
            if let Some(pos) = field.value.find(card) {
                let mut segs = field.locator_segments.clone();
                if let [LocatorSegment::FileByteRange { start, end }] = segs.as_mut_slice() {
                    let s = *start + pos as u64;
                    *start = s;
                    *end = s + card.len() as u64;
                }
                items.push(
                    MaskItem::new(loc(segs), "global.payment.card", keys.key_id, h_card)
                        .with_mask_config(MaskConfig::redact_label()),
                );
            }
        }
    }
    assert_eq!(items.len(), 10);

    // 1. --out with RedactLabel
    let out_path = dir.path().join("big_out.csv");
    let res_out = dispatcher.mask_batch(
        &src_path,
        &items,
        &catalog,
        &keys,
        &MaskOptions {
            output_path: Some(out_path.clone()),
            ..MaskOptions::default()
        },
    );
    assert!(
        matches!(
            res_out,
            MaskOutcome::Masked {
                replaced_count: 10,
                ..
            }
        ),
        "got {res_out:?}"
    );
    let out_text = fs::read_to_string(&out_path).unwrap();
    assert!(!out_text.contains(card));
    assert!(out_text.contains("\"escaped \"\"[GLOBAL_PAYMENT_CARD]\"\" cell\""));
    assert!(out_text.contains("\"multiline\n[GLOBAL_PAYMENT_CARD]\nend\""));

    // Verify re-extraction parses masked CSV cleanly
    let re_records = extract_csv_records(&out_path);
    assert_eq!(re_records.len(), records.len());
    assert_eq!(
        re_records[0][1].value,
        "escaped \"[GLOBAL_PAYMENT_CARD]\" cell"
    );
    assert_eq!(
        re_records[1][1].value,
        "multiline\n[GLOBAL_PAYMENT_CARD]\nend"
    );

    // 2. Empty items in --out copies verbatim
    let empty_out = dir.path().join("big_empty.csv");
    let res_empty = dispatcher.mask_batch(
        &src_path,
        &[],
        &catalog,
        &keys,
        &MaskOptions {
            output_path: Some(empty_out.clone()),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        res_empty,
        MaskOutcome::Masked {
            replaced_count: 0,
            ..
        }
    ));
    assert_eq!(fs::read(&empty_out).unwrap().len(), csv_data.len());

    // 3. --in-place streaming
    let res_inplace =
        dispatcher.mask_batch(&src_path, &items, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            res_inplace,
            MaskOutcome::Masked {
                replaced_count: 10,
                ..
            }
        ),
        "got {res_inplace:?}"
    );
    let inplace_text = fs::read_to_string(&src_path).unwrap();
    assert!(!inplace_text.contains(card));
    assert!(inplace_text.contains("[GLOBAL_PAYMENT_CARD]"));

    // 4. Streaming LOCATORS_TRUNCATED + dry_run + delimiter injection over custom threshold
    let trunc_path = dir.path().join("big_trunc.csv");
    let trunc_raw = format!("name,card\nalice,{card}\nbob,\"escaped \"\"{card}\"\"\"\n");
    fs::write(&trunc_path, trunc_raw.as_bytes()).unwrap();
    let mut dummy_item = items[0].clone();
    dummy_item.locator = loc(vec![LocatorSegment::FileByteRange { start: 16, end: 35 }]);
    let inj_res = dispatcher.mask_single(
        &trunc_path,
        &dummy_item
            .clone()
            .with_mask_config(MaskConfig::preserve_format(4, 4, ',')),
        &catalog,
        &keys,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            streaming_mask_threshold_bytes: Some(8),
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    assert_eq!(inj_res, MaskOutcome::AbortedCsvDelimiterInjection);
    let trunc_res = dispatcher.mask_single(
        &trunc_path,
        &dummy_item.with_mask_config(MaskConfig::redact_label()),
        &catalog,
        &keys,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            streaming_mask_threshold_bytes: Some(8),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        trunc_res,
        MaskOutcome::Masked {
            replaced_count: 2,
            ..
        }
    ));
    let trunc_after = fs::read_to_string(&trunc_path).unwrap();
    assert_eq!(
        trunc_after,
        "name,card\nalice,[GLOBAL_PAYMENT_CARD]\nbob,\"escaped \"\"[GLOBAL_PAYMENT_CARD]\"\"\"\n"
    );
}

#[test]
fn xlsx_multisheet_streaming_under_tight_governor_and_redact_label() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let gov = tight_container_governor(256 * 1024);
    let dispatcher = default_mask_dispatcher_with_governor(Arc::clone(&gov));

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // Build 8 worksheets (~48 KiB each = ~384 KiB total > 256 KiB ContainerState pool),
    // with xl/sharedStrings.xml placed BEFORE worksheets in ZIP entry order.
    let sst_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>Header</t></si>
  <si><t>{card}</t></si>
</sst>"#
    );
    let mut wb_sheets = String::new();
    let mut wb_rels = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    let mut padding = String::new();
    for r in 3..=320 {
        let _ = writeln!(
            padding,
            r#"  <row r="{r}"><c r="A{r}" t="inlineStr"><is><t>padding_row_value_0123456789abcdefghijklmnopqrstuvwxyz_{r}</t></is></c></row>"#
        );
    }

    let mut sheet_xmls: Vec<(String, String)> = Vec::new();
    for s_idx in 1..=8 {
        let _ = write!(
            wb_sheets,
            r#"<sheet name="S{s_idx}" sheetId="{s_idx}" r:id="rId{s_idx}"/>"#
        );
        let _ = write!(
            wb_rels,
            r#"<Relationship Id="rId{s_idx}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{s_idx}.xml"/>"#
        );
        let sheet_xml = if s_idx == 1 {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="s"><v>0</v></c></row>
  <row r="2"><c r="A2" t="s"><v>1</v></c></row>
{padding}</sheetData></worksheet>"#
            )
        } else {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>
  <row r="1"><c r="A1" t="inlineStr"><is><t>Header</t></is></c></row>
  <row r="2"><c r="A2" t="inlineStr"><is><t>{card}</t></is></c></row>
{padding}</sheetData></worksheet>"#
            )
        };
        sheet_xmls.push((format!("xl/worksheets/sheet{s_idx}.xml"), sheet_xml));
    }
    wb_rels.push_str("</Relationships>");
    let workbook_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{wb_sheets}</sheets></workbook>"#
    );

    let mut entries: Vec<(&str, &[u8])> = vec![
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
        ("xl/sharedStrings.xml", sst_xml.as_bytes()),
    ];
    for (name, xml) in &sheet_xmls {
        entries.push((name.as_str(), xml.as_bytes()));
    }
    let xlsx_bytes = build_zip_bytes(&entries);
    let xlsx_path = dir.path().join("multi8.xlsx");
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();

    let (records, _) = extract_xlsx_records_and_chunks(&xlsx_path);
    let mut items = Vec::new();
    for row in &records {
        for field in row {
            if field.value == card {
                items.push(
                    MaskItem::new(
                        loc(field.locator_segments.clone()),
                        "global.payment.card",
                        keys.key_id,
                        h_card,
                    )
                    .with_mask_config(MaskConfig::redact_label()),
                );
            }
        }
    }
    assert_eq!(items.len(), 8);

    // 1. Empty items with --out uses io::copy cleanly
    let empty_out = dir.path().join("multi8_empty.xlsx");
    let empty_res = dispatcher.mask_batch(
        &xlsx_path,
        &[],
        &catalog,
        &keys,
        &MaskOptions {
            output_path: Some(empty_out.clone()),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        empty_res,
        MaskOutcome::Masked {
            replaced_count: 0,
            ..
        }
    ));
    assert_eq!(fs::read(&empty_out).unwrap(), xlsx_bytes);
    assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 0);

    // 2. Mask all 8 sheets + zero sharedStrings slot under 256 KiB ContainerState quota
    let masked_res =
        dispatcher.mask_batch(&xlsx_path, &items, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            masked_res,
            MaskOutcome::Masked {
                replaced_count: 8,
                ..
            }
        ),
        "got {masked_res:?}"
    );
    assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 0);
    assert_zero_raw_bytes_in_all_zip_xml_parts(&xlsx_path, &[card.as_bytes()]);
    let sheet1 = read_zip_entry_string(&xlsx_path, "xl/worksheets/sheet1.xml");
    assert!(sheet1.contains("[GLOBAL_PAYMENT_CARD]"));
    let sst_after = read_zip_entry_string(&xlsx_path, "xl/sharedStrings.xml");
    assert!(!sst_after.contains(card));
}

#[test]
fn docx_multipart_streaming_under_tight_governor_and_redact_label() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let gov = tight_container_governor(256 * 1024);
    let dispatcher = default_mask_dispatcher_with_governor(Arc::clone(&gov));

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    let mut pad_paras = String::new();
    for i in 0..1200 {
        let _ = write!(
            pad_paras,
            "<w:p><w:r><w:t>filler_paragraph_content_0123456789_abcdef_{i}</w:t></w:r></w:p>"
        );
    }

    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p>{pad_paras}</w:body></w:document>"#
    );
    let hdr_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:r><w:t>{card}</w:t></w:r></w:p>{pad_paras}</w:hdr>"#
    );
    let ftr_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:p><w:r><w:t>{card}</w:t></w:r></w:p>{pad_paras}</w:ftr>"#
    );
    let comments_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:id="1"><w:p><w:r><w:t>{card}</w:t></w:r></w:p></w:comment>{pad_paras}</w:comments>"#
    );

    let docx_bytes = build_zip_bytes(&[
        ("word/document.xml", doc_xml.as_bytes()),
        ("word/header1.xml", hdr_xml.as_bytes()),
        ("word/footer1.xml", ftr_xml.as_bytes()),
        ("word/comments.xml", comments_xml.as_bytes()),
    ]);
    let docx_path = dir.path().join("multipart.docx");
    fs::write(&docx_path, &docx_bytes).unwrap();

    let chunks = extract_docx_chunks(&docx_path);
    let mut items = Vec::new();
    for (text, segs) in &chunks {
        if let Some(pos) = text.find(card) {
            let base = match segs.last() {
                Some(LocatorSegment::FileByteRange { start, .. }) => *start,
                _ => 0,
            };
            let s = base + pos as u64;
            let e = s + card.len() as u64;
            let mut new_segs = segs.clone();
            if let Some(LocatorSegment::FileByteRange { start, end }) = new_segs.last_mut() {
                *start = s;
                *end = e;
            }
            items.push(
                MaskItem::new(loc(new_segs), "global.payment.card", keys.key_id, h_card)
                    .with_mask_config(MaskConfig::redact_label()),
            );
        }
    }
    assert_eq!(items.len(), 4);

    // Empty items with --out uses io::copy cleanly
    let empty_out = dir.path().join("multipart_empty.docx");
    let empty_res = dispatcher.mask_batch(
        &docx_path,
        &[],
        &catalog,
        &keys,
        &MaskOptions {
            output_path: Some(empty_out.clone()),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        empty_res,
        MaskOutcome::Masked {
            replaced_count: 0,
            ..
        }
    ));
    assert_eq!(fs::read(&empty_out).unwrap(), docx_bytes);
    assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 0);

    let res = dispatcher.mask_batch(&docx_path, &items, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            res,
            MaskOutcome::Masked {
                replaced_count: 4,
                ..
            }
        ),
        "got {res:?}"
    );
    assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 0);
    assert_zero_raw_bytes_in_all_zip_xml_parts(&docx_path, &[card.as_bytes()]);
    for part in [
        "word/document.xml",
        "word/header1.xml",
        "word/footer1.xml",
        "word/comments.xml",
    ] {
        assert!(read_zip_entry_string(&docx_path, part).contains("[GLOBAL_PAYMENT_CARD]"));
    }
}

#[test]
fn ooxml_nested_container_leases_do_not_deadlock_on_exhaustion() {
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // 1. XLSX: SST ~80 KiB + sheet streaming lease 64 KiB > 96 KiB capacity (each <= 96 KiB).
    let mut sst = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
    );
    let pad_chunk = "x".repeat(400);
    for i in 0..200 {
        let _ = write!(sst, "<si><t>{pad_chunk}_{i}</t></si>");
    }
    let _ = write!(sst, "<si><t>{card}</t></si></sst>");

    let mut sheet_pad = String::new();
    for r in 3..=600 {
        let _ = writeln!(
            sheet_pad,
            r#"<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>pad_row_{r}_{}</t></is></c></row>"#,
            "y".repeat(60)
        );
    }
    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>H</t></is></c></row><row r="2"><c r="A2" t="s"><v>200</v></c></row>{sheet_pad}</sheetData></worksheet>"#
    );
    let wb = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let xlsx_path = dir.path().join("nested_deadlock.xlsx");
    fs::write(
        &xlsx_path,
        build_zip_bytes(&[
            ("xl/workbook.xml", wb),
            ("xl/_rels/workbook.xml.rels", wb_rels),
            ("xl/sharedStrings.xml", sst.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ]),
    )
    .unwrap();

    let gov_xlsx = tight_container_governor(96 * 1024);
    let (tx, rx) = mpsc::channel();
    let xlsx_path_t = xlsx_path.clone();
    let gov_xlsx_t = Arc::clone(&gov_xlsx);
    let key_id = keys.key_id;
    std::thread::spawn(move || {
        let catalog = build_catalog();
        let keys = SingleKeyStore::new();
        let dispatcher = default_mask_dispatcher_with_governor(gov_xlsx_t);
        let item = MaskItem::new(
            loc(vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("xl/worksheets/sheet1.xml"),
                },
                LocatorSegment::SpreadsheetCell {
                    sheet: String::from("Data"),
                    row: 2,
                    col: 1,
                },
            ]),
            "global.payment.card",
            key_id,
            h_card,
        );
        let outcome = dispatcher.mask_single(
            &xlsx_path_t,
            &item,
            &catalog,
            &keys,
            &MaskOptions::default(),
        );
        let _ = tx.send(outcome);
    });
    let xlsx_outcome = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("XLSX nested lease must not self-deadlock");
    assert!(
        matches!(xlsx_outcome, MaskOutcome::IoError(_)),
        "expected quota IoError, got {xlsx_outcome:?}"
    );
    assert_eq!(gov_xlsx.pool_stats(PoolKind::ContainerState).used_bytes, 0);

    // 2. DOCX: document.xml ~62.5 KiB + paired .rels min 4 KiB > 64 KiB capacity (each <= 64 KiB).
    let mut doc_pad = String::new();
    for i in 0..830 {
        let _ = write!(
            doc_pad,
            "<w:p><w:r><w:t>padding_doc_paragraph_0123456789_abcdef_{i}</w:t></w:r></w:p>"
        );
    }
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p>{doc_pad}</w:body></w:document>"#
    );
    assert!(doc_xml.len() > 60 * 1024 && doc_xml.len() < 64 * 1024);
    let doc_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"></Relationships>"#;
    let docx_path = dir.path().join("nested_deadlock.docx");
    fs::write(
        &docx_path,
        build_zip_bytes(&[
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/_rels/document.xml.rels", doc_rels),
        ]),
    )
    .unwrap();

    let gov_docx = tight_container_governor(64 * 1024);
    let (tx2, rx2) = mpsc::channel();
    let docx_path_t = docx_path.clone();
    let gov_docx_t = Arc::clone(&gov_docx);
    std::thread::spawn(move || {
        let catalog = build_catalog();
        let keys = SingleKeyStore::new();
        let dispatcher = default_mask_dispatcher_with_governor(gov_docx_t);
        let item = MaskItem::new(
            loc(vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("word/document.xml"),
                },
                LocatorSegment::FileByteRange { start: 0, end: 19 },
            ]),
            "global.payment.card",
            key_id,
            h_card,
        );
        let outcome = dispatcher.mask_single(
            &docx_path_t,
            &item,
            &catalog,
            &keys,
            &MaskOptions::default(),
        );
        let _ = tx2.send(outcome);
    });
    let docx_outcome = rx2
        .recv_timeout(Duration::from_secs(2))
        .expect("DOCX nested lease must not self-deadlock");
    assert!(
        matches!(docx_outcome, MaskOutcome::IoError(_)),
        "expected quota IoError, got {docx_outcome:?}"
    );
    assert_eq!(gov_docx.pool_stats(PoolKind::ContainerState).used_bytes, 0);
}

fn patch_zip_entry_declared_uncompressed_size(
    zip_bytes: &mut [u8],
    target_name: &str,
    fake_uncomp_size: u32,
) {
    // Patch LFH uncompressed size (offset +22 from PK\x03\x04) and CD uncompressed size (offset +24 from PK\x01\x02).
    let name_bytes = target_name.as_bytes();
    let mut i = 0;
    while i + 30 <= zip_bytes.len() {
        if &zip_bytes[i..i + 4] == b"PK\x03\x04" {
            let nlen = u16::from_le_bytes([zip_bytes[i + 26], zip_bytes[i + 27]]) as usize;
            if i + 30 + nlen <= zip_bytes.len() && &zip_bytes[i + 30..i + 30 + nlen] == name_bytes {
                zip_bytes[i + 22..i + 26].copy_from_slice(&fake_uncomp_size.to_le_bytes());
            }
        } else if i + 46 <= zip_bytes.len() && &zip_bytes[i..i + 4] == b"PK\x01\x02" {
            let nlen = u16::from_le_bytes([zip_bytes[i + 28], zip_bytes[i + 29]]) as usize;
            if i + 46 + nlen <= zip_bytes.len() && &zip_bytes[i + 46..i + 46 + nlen] == name_bytes {
                zip_bytes[i + 24..i + 28].copy_from_slice(&fake_uncomp_size.to_le_bytes());
            }
        }
        i += 1;
    }
}

#[test]
fn ooxml_governor_rejects_empty_sst_vec_overhead_and_underdeclared_zip_size() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // 1. Empty <si/> slots in sharedStrings.xml: 20_000 slots * size_of::<String>() (~480 KiB) > 256 KiB.
    let mut sst = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">"#,
    );
    for _ in 0..20_000 {
        sst.push_str("<si/>");
    }
    let _ = write!(sst, "<si><t>{card}</t></si></sst>");
    let wb = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>H</t></is></c></row><row r="2"><c r="A2" t="s"><v>20000</v></c></row></sheetData></worksheet>"#;
    let xlsx_path = dir.path().join("sst_overhead.xlsx");
    fs::write(
        &xlsx_path,
        build_zip_bytes(&[
            ("xl/workbook.xml", wb),
            ("xl/_rels/workbook.xml.rels", wb_rels),
            ("xl/sharedStrings.xml", sst.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1),
        ]),
    )
    .unwrap();

    let gov_sst = tight_container_governor(256 * 1024);
    let dispatcher_sst = default_mask_dispatcher_with_governor(Arc::clone(&gov_sst));
    let item_sst = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Data"),
                row: 2,
                col: 1,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let res_sst = dispatcher_sst.mask_single(
        &xlsx_path,
        &item_sst,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(res_sst, MaskOutcome::IoError(_)),
        "expected SST quota IoError, got {res_sst:?}"
    );
    assert_eq!(gov_sst.pool_stats(PoolKind::ContainerState).used_bytes, 0);

    // 2. Under-declared uncompressed_size = 10 bytes for a ~120 KiB DOCX part under 64 KiB quota.
    let mut big_pad = String::new();
    for i in 0..1600 {
        let _ = write!(
            big_pad,
            "<w:p><w:r><w:t>padding_doc_paragraph_0123456789_abcdef_{i}</w:t></w:r></w:p>"
        );
    }
    let big_doc = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p>{big_pad}</w:body></w:document>"#
    );
    let mut docx_zip = build_zip_bytes(&[("word/document.xml", big_doc.as_bytes())]);
    patch_zip_entry_declared_uncompressed_size(&mut docx_zip, "word/document.xml", 10);
    let docx_path = dir.path().join("fake_size.docx");
    fs::write(&docx_path, &docx_zip).unwrap();

    let gov_fake = tight_container_governor(64 * 1024);
    let dispatcher_fake = default_mask_dispatcher_with_governor(Arc::clone(&gov_fake));
    let item_doc = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let res_fake = dispatcher_fake.mask_single(
        &docx_path,
        &item_doc,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(res_fake, MaskOutcome::IoError(_)),
        "expected under-declared size quota IoError, got {res_fake:?}"
    );
    assert_eq!(gov_fake.pool_stats(PoolKind::ContainerState).used_bytes, 0);
}

#[test]
fn ooxml_rewriters_preserve_non_signature_directory_entries() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();
    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    // DOCX with non-signature dir entries and signature dir entry
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{card}</w:t></w:r></w:p></w:body></w:document>"#
    );
    let docx_bytes = build_zip_bytes(&[
        ("word/", b""),
        ("word/document.xml", doc_xml.as_bytes()),
        ("_xmlsignatures/", b""),
        ("_xmlsignatures/sig1.xml", b"<Signature/>"),
    ]);
    let docx_path = dir.path().join("dirs.docx");
    fs::write(&docx_path, &docx_bytes).unwrap();
    let docx_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("word/document.xml"),
            },
            LocatorSegment::FileByteRange { start: 0, end: 19 },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let docx_res = dispatcher.mask_single(
        &docx_path,
        &docx_item,
        &catalog,
        &keys,
        &MaskOptions {
            strip_digital_signatures: true,
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        docx_res,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    let out_docx_arc: Arc<dyn RandomAccessSource> = Arc::new(fs::read(&docx_path).unwrap());
    let out_docx_zip = ZipArchive::open(out_docx_arc).unwrap();
    assert!(out_docx_zip.find_entry("word/").is_some_and(|e| e.is_dir));
    assert!(out_docx_zip.find_entry("_xmlsignatures/").is_none());

    // XLSX with non-signature dir entries
    let wb = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>H</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>{card}</t></is></c></row></sheetData></worksheet>"#
    );
    let xlsx_bytes = build_zip_bytes(&[
        ("xl/", b""),
        ("xl/worksheets/", b""),
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ]);
    let xlsx_path = dir.path().join("dirs.xlsx");
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();
    let xlsx_item = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Data"),
                row: 2,
                col: 1,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let xlsx_res = dispatcher.mask_single(
        &xlsx_path,
        &xlsx_item,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        xlsx_res,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    let out_xlsx_arc: Arc<dyn RandomAccessSource> = Arc::new(fs::read(&xlsx_path).unwrap());
    let out_xlsx_zip = ZipArchive::open(out_xlsx_arc).unwrap();
    assert!(out_xlsx_zip.find_entry("xl/").is_some_and(|e| e.is_dir));
    assert!(
        out_xlsx_zip
            .find_entry("xl/worksheets/")
            .is_some_and(|e| e.is_dir)
    );
}

fn patch_zip_entry_encrypted_and_size(
    zip_bytes: &mut [u8],
    target_name: &str,
    fake_uncomp_size: u32,
) {
    let name_bytes = target_name.as_bytes();
    let mut i = 0;
    while i + 30 <= zip_bytes.len() {
        if &zip_bytes[i..i + 4] == b"PK\x03\x04" {
            let nlen = u16::from_le_bytes([zip_bytes[i + 26], zip_bytes[i + 27]]) as usize;
            if i + 30 + nlen <= zip_bytes.len() && &zip_bytes[i + 30..i + 30 + nlen] == name_bytes {
                let flags = u16::from_le_bytes([zip_bytes[i + 6], zip_bytes[i + 7]]) | 0x0001;
                zip_bytes[i + 6..i + 8].copy_from_slice(&flags.to_le_bytes());
                zip_bytes[i + 22..i + 26].copy_from_slice(&fake_uncomp_size.to_le_bytes());
            }
        } else if i + 46 <= zip_bytes.len() && &zip_bytes[i..i + 4] == b"PK\x01\x02" {
            let nlen = u16::from_le_bytes([zip_bytes[i + 28], zip_bytes[i + 29]]) as usize;
            if i + 46 + nlen <= zip_bytes.len() && &zip_bytes[i + 46..i + 46 + nlen] == name_bytes {
                let flags = u16::from_le_bytes([zip_bytes[i + 8], zip_bytes[i + 9]]) | 0x0001;
                zip_bytes[i + 8..i + 10].copy_from_slice(&flags.to_le_bytes());
                zip_bytes[i + 24..i + 28].copy_from_slice(&fake_uncomp_size.to_le_bytes());
            }
        }
        i += 1;
    }
}

#[test]
fn encrypted_aux_zip_entry_with_large_declared_size_returns_encrypted_before_quota() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);

    let wb = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{card}</t></is></c></row></sheetData></worksheet>"#
    );

    let item_xlsx = MaskItem::new(
        loc(vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("xl/worksheets/sheet1.xml"),
            },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Data"),
                row: 1,
                col: 1,
            },
        ]),
        "global.payment.card",
        keys.key_id,
        h_card,
    );

    // 1. Streaming-lease path: encrypted xl/sharedStrings.xml with huge uncompressed_size under 16 KiB ContainerState.
    let mut xlsx_sst = build_zip_bytes(&[
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/sharedStrings.xml", b"<sst/>"),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ]);
    patch_zip_entry_encrypted_and_size(&mut xlsx_sst, "xl/sharedStrings.xml", 1024 * 1024);
    let sst_path = dir.path().join("enc_sst.xlsx");
    fs::write(&sst_path, &xlsx_sst).unwrap();

    let gov_sst = tight_container_governor(16 * 1024);
    let dispatcher_sst = default_mask_dispatcher_with_governor(Arc::clone(&gov_sst));
    let outcome_sst = dispatcher_sst.mask_single(
        &sst_path,
        &item_xlsx,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert_eq!(outcome_sst, MaskOutcome::UnsupportedEncryptedContainer);
    assert_eq!(gov_sst.pool_stats(PoolKind::ContainerState).used_bytes, 0);

    // 2. Governed-bytes path: encrypted xl/comments1.xml with huge uncompressed_size under 16 KiB ContainerState.
    let mut xlsx_comments = build_zip_bytes(&[
        ("xl/workbook.xml", wb),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ("xl/comments1.xml", b"<comments/>"),
    ]);
    patch_zip_entry_encrypted_and_size(&mut xlsx_comments, "xl/comments1.xml", 1024 * 1024);
    let comments_path = dir.path().join("enc_comments.xlsx");
    fs::write(&comments_path, &xlsx_comments).unwrap();

    let gov_comments = tight_container_governor(16 * 1024);
    let dispatcher_comments = default_mask_dispatcher_with_governor(Arc::clone(&gov_comments));
    let outcome_comments = dispatcher_comments.mask_single(
        &comments_path,
        &item_xlsx,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert_eq!(outcome_comments, MaskOutcome::UnsupportedEncryptedContainer);
    assert_eq!(
        gov_comments.pool_stats(PoolKind::ContainerState).used_bytes,
        0
    );
}

#[test]
fn csv_format_rewriter_masks_user_regex_without_pack() {
    use ads_pattern::LinearPattern;
    use ads_reveal::{InMemoryDetectorCatalog, UserRegexSpec, UserSigBoundary};
    use ads_types::NORMALIZER_VERSION_V1;

    let dir = tempdir().unwrap();
    let csv_path = dir.path().join("emp.csv");
    fs::write(&csv_path, b"name,emp_code\nAlice,emp-123456\n").unwrap();

    let spec = UserRegexSpec {
        key: String::from("user.emp_id"),
        pattern: LinearPattern::parse(r"(?i:EMP-\d{6})").unwrap(),
        boundary_mode: UserSigBoundary::WholeWord,
        normalizer: Normalizer::AsciiLower,
        mask_default: MaskConfig::keep_first(4, '#'),
    };
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_regex(spec.clone());

    let keys = SingleKeyStore::new();
    let hmac = keys
        .key
        .compute_value_hmac(&spec.key, NORMALIZER_VERSION_V1, b"emp-123456");

    let records = extract_csv_records(&csv_path);
    let item = MaskItem::new(
        loc(records[0][1].locator_segments.clone()),
        spec.key.clone(),
        keys.key_id,
        hmac,
    );

    let dispatcher = default_mask_dispatcher();
    let outcome =
        dispatcher.mask_single(&csv_path, &item, &catalog, &keys, &MaskOptions::default());
    assert!(
        matches!(
            outcome,
            MaskOutcome::Masked {
                replaced_count: 1,
                ..
            }
        ),
        "expected Masked(1), got {outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(&csv_path).unwrap(),
        "name,emp_code\nAlice,emp-######\n"
    );
}

#[test]
fn headerless_csv_row0_xlsx_row1_and_tab_mask_cleanly() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();

    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let email = "alice@example.com";
    let h_email = value_hmac(&keys.key, &catalog, "global.contact.email", email);

    // 1. Headerless CSV: mask row 0 (flat and ""-escaped)
    let csv_path = dir.path().join("headerless.csv");
    let csv_body = format!("{email},\"\"\"VIP\"\" {card}\"\nbob@example.org,clean\n");
    fs::write(&csv_path, csv_body.as_bytes()).unwrap();
    let records = extract_csv_records(&csv_path);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0][0].name, "");
    assert_eq!(records[0][1].name, "");
    let csv_items = vec![
        MaskItem::new(
            loc(vec![LocatorSegment::FileByteRange {
                start: 0,
                end: email.len() as u64,
            }]),
            "global.contact.email",
            keys.key_id,
            h_email,
        ),
        MaskItem::new(
            loc(records[0][1].locator_segments.clone()),
            "global.payment.card",
            keys.key_id,
            h_card,
        ),
    ];
    let csv_out = dispatcher.mask_batch(
        &csv_path,
        &csv_items,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(
        matches!(
            csv_out,
            MaskOutcome::Masked {
                replaced_count: 2,
                ..
            }
        ),
        "headerless CSV row 0 mask failed: {csv_out:?}"
    );
    let masked_csv = fs::read_to_string(&csv_path).unwrap();
    assert!(
        !masked_csv.contains(email),
        "row 0 email still unmasked: {masked_csv}"
    );
    assert!(
        !masked_csv.contains(card),
        "row 0 card still unmasked: {masked_csv}"
    );

    // 2. `.tab` with commas inside cells
    let tab_path = dir.path().join("data.tab");
    let tab_body = format!("a, b\tcard, col\n\"x, y\"\t{card}\n");
    fs::write(&tab_path, tab_body.as_bytes()).unwrap();
    let tab_records = extract_csv_records(&tab_path);
    assert_eq!(tab_records.len(), 1);
    assert_eq!(tab_records[0][1].name, "card, col");
    let tab_item = MaskItem::new(
        loc(tab_records[0][1].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let tab_out = dispatcher.mask_single(
        &tab_path,
        &tab_item,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        tab_out,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    let masked_tab = fs::read_to_string(&tab_path).unwrap();
    assert!(!masked_tab.contains(card));

    // 3. Headerless XLSX: mask row 1 SharedString cell
    let hl_workbook = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let hl_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let hl_sst = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{card}</t></si><si><t>{email}</t></si></sst>"#
    );
    let hl_sheet = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row></sheetData></worksheet>"#;
    let xlsx_bytes = build_zip_bytes(&[
        ("xl/workbook.xml", hl_workbook),
        ("xl/_rels/workbook.xml.rels", hl_rels),
        ("xl/sharedStrings.xml", hl_sst.as_bytes()),
        ("xl/worksheets/sheet1.xml", hl_sheet.as_bytes()),
    ]);
    let xlsx_path = dir.path().join("hl.xlsx");
    fs::write(&xlsx_path, &xlsx_bytes).unwrap();
    let (xlsx_records, _) = extract_xlsx_records_and_chunks(&xlsx_path);
    assert_eq!(xlsx_records.len(), 1);
    assert_eq!(xlsx_records[0][0].name, "");
    let xlsx_item = MaskItem::new(
        loc(xlsx_records[0][0].locator_segments.clone()),
        "global.payment.card",
        keys.key_id,
        h_card,
    );
    let xlsx_out = dispatcher.mask_single(
        &xlsx_path,
        &xlsx_item,
        &catalog,
        &keys,
        &MaskOptions::default(),
    );
    assert!(matches!(
        xlsx_out,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    let (after_records, _) = extract_xlsx_records_and_chunks(&xlsx_path);
    assert!(!after_records[0][0].value.contains(card));
}

#[test]
fn non_goal_extensions_m3a_rejected_without_modification() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();
    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let content = format!("prefix {card} suffix\n");
    let start = 7u64;
    let end = start + card.len() as u64;

    let non_goal_exts = [
        "eml", "mbox", "rtf", "7z", "rar", "cab", "iso", "cpio", "epub", "sqlite", "sqlite3", "db",
        "parquet", "doc", "xls", "ppt", "msg", "ole2",
    ];
    for ext in non_goal_exts {
        let path = dir.path().join(format!("sample.{ext}"));
        fs::write(&path, content.as_bytes()).unwrap();
        let item = MaskItem::new(
            loc(vec![LocatorSegment::FileByteRange { start, end }]),
            "global.payment.card",
            keys.key_id,
            h_card,
        );
        let outcome =
            dispatcher.mask_single(&path, &item, &catalog, &keys, &MaskOptions::default());
        assert!(
            matches!(outcome, MaskOutcome::UnsupportedLocator),
            "expected UnsupportedLocator for .{ext}, got {outcome:?}"
        );
        let after = fs::read_to_string(&path).unwrap();
        assert_eq!(after, content, "file .{ext} must not be modified");
    }
}

#[test]
fn non_goal_extensions_raster_m3d_rejected_without_modification() {
    let dir = tempdir().unwrap();
    let catalog = build_catalog();
    let keys = SingleKeyStore::new();
    let dispatcher = default_mask_dispatcher();
    let card = "4276-3800-1234-5679";
    let h_card = value_hmac(&keys.key, &catalog, "global.payment.card", card);
    let content = format!("prefix {card} suffix\n");
    let start = 7u64;
    let end = start + card.len() as u64;

    let raster_exts = ["png", "PNG", "tif", "tiff", "jpg", "jpeg", "bmp", "webp"];
    for ext in raster_exts {
        let path = dir.path().join(format!("scan.{ext}"));
        fs::write(&path, content.as_bytes()).unwrap();
        let item = MaskItem::new(
            loc(vec![LocatorSegment::FileByteRange { start, end }]),
            "global.payment.card",
            keys.key_id,
            h_card,
        );
        let outcome =
            dispatcher.mask_single(&path, &item, &catalog, &keys, &MaskOptions::default());
        assert!(
            matches!(outcome, MaskOutcome::UnsupportedLocator),
            "expected UnsupportedLocator for raster .{ext}, got {outcome:?}"
        );
        let after = fs::read_to_string(&path).unwrap();
        assert_eq!(after, content, "raster file .{ext} must not be modified");
    }
}

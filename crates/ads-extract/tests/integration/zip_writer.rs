#![allow(clippy::cast_possible_truncation)]

use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use ads_extract::{
    RandomAccessSource, ZIP_METHOD_DEFLATE, ZIP_METHOD_STORE, ZipArchive, ZipWriter,
};
use flate2::Compression;
use flate2::write::DeflateEncoder;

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

fn read_all_entry(archive: &ZipArchive, name: &str) -> Vec<u8> {
    let entry = archive
        .find_entry(name)
        .unwrap_or_else(|| panic!("missing entry {name}"));
    let mut reader = archive.open_entry_reader(entry).unwrap();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    out
}

/// Builds a synthetic ZIP archive where entries use Data Descriptor (`flags |= 0x0008`)
/// and custom CD metadata (`version_made_by`, `last_mod_time`, `last_mod_date`, `external_attr`).
fn build_zip_with_data_descriptor(entries: &[(&str, &[u8], u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for (idx, &(name, data, method)) in entries.iter().enumerate() {
        let compressed = if method == ZIP_METHOD_DEFLATE {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        } else {
            data.to_vec()
        };
        let crc = crc32_ieee(data);
        let lfh_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len() as u16;
        let comp_len = compressed.len() as u32;
        let uncomp_len = data.len() as u32;
        let flags: u16 = 0x0800 | 0x0008; // UTF-8 + Data Descriptor
        let version_made_by: u16 = 0x031E;
        let mod_time: u16 = 0x5210 + (idx as u16);
        let mod_date: u16 = 0x5821 + (idx as u16);
        let external_attr: u32 = 0x81A4_0000 + (idx as u32);

        // LFH with zeroed CRC/sizes because Data Descriptor bit 0x0008 is set
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&mod_time.to_le_bytes());
        out.extend_from_slice(&mod_date.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        // Data Descriptor (PK\x07\x08)
        out.extend_from_slice(&0x0807_4B50u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());

        // CD entry
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&version_made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&mod_time.to_le_bytes());
        cd.extend_from_slice(&mod_date.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&external_attr.to_le_bytes());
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

#[test]
fn zip_writer_deflated_stored_and_raw_copy_roundtrip_clears_data_descriptor() {
    let raw_stored_payload = b"application/vnd.oasis.opendocument.spreadsheet";
    let raw_deflated_payload = b"unchanged-part-data-repeated-0123456789-0123456789";
    let src_bytes = build_zip_with_data_descriptor(&[
        ("mimetype", raw_stored_payload, ZIP_METHOD_STORE),
        ("word/styles.xml", raw_deflated_payload, ZIP_METHOD_DEFLATE),
    ]);
    let src_arc: Arc<dyn RandomAccessSource> = Arc::new(src_bytes);
    let src_zip = ZipArchive::open(Arc::clone(&src_arc)).expect("open source zip");

    let mime_meta = src_zip.find_entry("mimetype").unwrap().clone();
    assert_eq!(mime_meta.version_made_by, 0x031E);
    assert_eq!(mime_meta.last_mod_time, 0x5210);
    assert_eq!(mime_meta.last_mod_date, 0x5821);
    assert_eq!(mime_meta.external_attr, 0x81A4_0000);
    assert_ne!(mime_meta.flags & 0x0008, 0);

    let styles_meta = src_zip.find_entry("word/styles.xml").unwrap().clone();
    let new_doc_bytes = b"<w:document>Masked 4276-****-****-5679</w:document>";
    let streaming_bytes = vec![b'X'; 150_000];

    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);
    writer.raw_copy_entry(src_arc.as_ref(), &mime_meta).unwrap();
    writer
        .raw_copy_entry(src_arc.as_ref(), &styles_meta)
        .unwrap();
    writer
        .write_deflated_bytes("word/document.xml", Some(&styles_meta), new_doc_bytes)
        .unwrap();
    let mut reader = Cursor::new(streaming_bytes.as_slice());
    writer
        .write_deflated_entry("word/large.bin", None, &mut reader)
        .unwrap();
    writer
        .write_stored_bytes("extra/stored.txt", None, b"stored-text")
        .unwrap();
    let out_bytes = writer.finish().unwrap().into_inner();

    let out_arc: Arc<dyn RandomAccessSource> = Arc::new(out_bytes.clone());
    let out_zip = ZipArchive::open(out_arc).expect("ZipWriter archive opens cleanly");

    let out_mime = out_zip.find_entry("mimetype").unwrap();
    assert_eq!(out_mime.compression_method, ZIP_METHOD_STORE);
    assert_eq!(
        out_mime.flags & 0x0008,
        0,
        "Data Descriptor flag must be cleared"
    );
    assert_eq!(out_mime.crc32, mime_meta.crc32);
    assert_eq!(out_mime.version_made_by, mime_meta.version_made_by);
    assert_eq!(out_mime.last_mod_time, mime_meta.last_mod_time);
    assert_eq!(out_mime.last_mod_date, mime_meta.last_mod_date);
    assert_eq!(out_mime.external_attr, mime_meta.external_attr);
    // Verify LFH itself also has cleared bit 0x0008 and exact CRC-32 written inline
    let lfh_off = out_mime.local_header_offset as usize;
    let lfh_flags = u16::from_le_bytes([out_bytes[lfh_off + 6], out_bytes[lfh_off + 7]]);
    let lfh_crc = u32::from_le_bytes([
        out_bytes[lfh_off + 14],
        out_bytes[lfh_off + 15],
        out_bytes[lfh_off + 16],
        out_bytes[lfh_off + 17],
    ]);
    assert_eq!(lfh_flags & 0x0008, 0);
    assert_eq!(lfh_crc, mime_meta.crc32);

    let out_styles = out_zip.find_entry("word/styles.xml").unwrap();
    assert_eq!(out_styles.compression_method, ZIP_METHOD_DEFLATE);
    assert_eq!(out_styles.flags & 0x0008, 0);
    assert_eq!(out_styles.crc32, styles_meta.crc32);
    assert_eq!(out_styles.last_mod_time, styles_meta.last_mod_time);
    assert_eq!(out_styles.last_mod_date, styles_meta.last_mod_date);
    assert_eq!(out_styles.external_attr, styles_meta.external_attr);

    let out_doc = out_zip.find_entry("word/document.xml").unwrap();
    assert_eq!(out_doc.crc32, crc32_ieee(new_doc_bytes));
    assert_eq!(out_doc.uncompressed_size, new_doc_bytes.len() as u64);
    assert_eq!(out_doc.last_mod_time, styles_meta.last_mod_time);

    // Rewritten Deflate/Store entries must NOT inherit extraneous source flags (only 0x0800 UTF-8)
    let mut dirty_meta = styles_meta.clone();
    dirty_meta.flags = 0x2046 | 0x0800 | 0x0008;
    let mut dirty_writer = ZipWriter::new(Cursor::new(Vec::new()));
    dirty_writer
        .write_deflated_bytes("recompressed.xml", Some(&dirty_meta), b"hello")
        .unwrap();
    dirty_writer
        .write_stored_bytes("stored.xml", Some(&dirty_meta), b"world")
        .unwrap();
    let dirty_bytes = dirty_writer.finish().unwrap().into_inner();
    let dirty_zip = ZipArchive::open(Arc::new(dirty_bytes)).unwrap();
    assert_eq!(
        dirty_zip.find_entry("recompressed.xml").unwrap().flags,
        0x0800
    );
    assert_eq!(dirty_zip.find_entry("stored.xml").unwrap().flags, 0x0800);

    assert_eq!(read_all_entry(&out_zip, "mimetype"), raw_stored_payload);
    assert_eq!(
        read_all_entry(&out_zip, "word/styles.xml"),
        raw_deflated_payload
    );
    assert_eq!(read_all_entry(&out_zip, "word/document.xml"), new_doc_bytes);
    assert_eq!(read_all_entry(&out_zip, "word/large.bin"), streaming_bytes);
    assert_eq!(read_all_entry(&out_zip, "extra/stored.txt"), b"stored-text");
}

#[test]
fn zip_writer_force_zip64_and_over_65535_entries_roundtrip() {
    // 1. force_zip64 on a small archive exercises ZIP64 EOCD + Locator + CD extra fields
    let mut writer = ZipWriter::new(Cursor::new(Vec::new())).with_force_zip64(true);
    writer
        .write_deflated_bytes("a.txt", None, b"hello zip64")
        .unwrap();
    let mut stream = Cursor::new(b"stream zip64".as_slice());
    writer
        .write_deflated_entry("b.txt", None, &mut stream)
        .unwrap();
    let z64_bytes = writer.finish().unwrap().into_inner();
    assert!(
        z64_bytes
            .windows(4)
            .any(|w| w == 0x0606_4B50u32.to_le_bytes()),
        "ZIP64 EOCD signature must be present"
    );
    assert!(
        z64_bytes
            .windows(4)
            .any(|w| w == 0x0706_4B50u32.to_le_bytes()),
        "ZIP64 EOCD Locator signature must be present"
    );
    let z64_zip = ZipArchive::open(Arc::new(z64_bytes)).expect("open force_zip64 archive");
    assert_eq!(read_all_entry(&z64_zip, "a.txt"), b"hello zip64");
    assert_eq!(read_all_entry(&z64_zip, "b.txt"), b"stream zip64");

    // 2. > 65_535 entries triggers real ZIP64 entry-count threshold automatically
    let count = 65_540usize;
    let mut many_writer = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..count {
        let name = format!("f{i:05}");
        many_writer.write_stored_bytes(&name, None, b"").unwrap();
    }
    let many_bytes = many_writer.finish().unwrap().into_inner();
    let many_zip = ZipArchive::open(Arc::new(many_bytes)).expect("open >65535 entry ZIP64 archive");
    assert_eq!(many_zip.entries().len(), count);
    assert_eq!(many_zip.entries()[0].name, "f00000");
    assert_eq!(many_zip.entries()[count - 1].name, "f65539");
}

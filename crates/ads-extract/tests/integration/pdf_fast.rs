#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{Cursor, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ads_extract::{
    AttemptEmitter, EscalateReason, ExtractContext, ExtractError, ExtractEvent, ExtractInput,
    ExtractOutcome, ExtractRouteOutcome, ExtractSink, ExtractorCapabilities, ExtractorRegistry,
    ExtractorTier, FormatExtractor, PdfFastExtractor, ProbeInfo, ProbeMatch, RandomAccessSource,
};
use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
use ads_sink::{SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, ReadPlan};
use flate2::Compression;
use flate2::write::ZlibEncoder;

type StructuralSnapshot = (StructuralUnit, u64, Option<u64>);
type CapturedChunk = (String, Vec<LocatorSegment>, Option<u64>, Option<String>);

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<CapturedChunk>,
    progress: Vec<(u64, Option<StructuralSnapshot>)>,
    child_streams: Vec<(String, Option<u64>, LocatorSegment)>,
    discard_committed_calls: usize,
    total_events: usize,
}

impl ExtractSink for CapturingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        self.total_events += 1;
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
            ExtractEvent::RecordBatch { .. } => {}
        }
        Ok(())
    }

    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.discard_committed_calls += 1;
        self.chunks.clear();
        self.progress.clear();
        self.child_streams.clear();
        self.total_events = 0;
        Ok(())
    }
}

fn test_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::Balanced,
        64 * 1024 * 1024,
        None,
        2,
    ))
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn encode_png_predictor_rows(data: &[u8], columns: usize, bpp: usize) -> Vec<u8> {
    assert_eq!(data.len() % columns, 0);
    let rows = data.len() / columns;
    let mut out = Vec::with_capacity(rows * (columns + 1));
    let mut prev = vec![0u8; columns];
    for (r, row) in data.chunks_exact(columns).enumerate() {
        let filter = (r % 5) as u8;
        out.push(filter);
        for i in 0..columns {
            let left = if i >= bpp { row[i - bpp] } else { 0 };
            let up = prev[i];
            let upper_left = if i >= bpp { prev[i - bpp] } else { 0 };
            let encoded = match filter {
                0 => row[i],
                1 => row[i].wrapping_sub(left),
                2 => row[i].wrapping_sub(up),
                3 => row[i].wrapping_sub(u8::midpoint(left, up)),
                4 => {
                    let p = i32::from(left) + i32::from(up) - i32::from(upper_left);
                    let pa = (p - i32::from(left)).abs();
                    let pb = (p - i32::from(up)).abs();
                    let pc = (p - i32::from(upper_left)).abs();
                    let paeth = if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        upper_left
                    };
                    row[i].wrapping_sub(paeth)
                }
                _ => unreachable!(),
            };
            out.push(encoded);
        }
        prev.copy_from_slice(row);
    }
    out
}

fn encode_utf16be_hex(s: &str) -> String {
    let mut out = String::new();
    for unit in s.encode_utf16() {
        use std::fmt::Write as _;
        let _ = write!(out, "{unit:04X}");
    }
    out
}

struct PdfBuilder {
    objects: BTreeMap<u32, Vec<u8>>,
    next_id: u32,
}

impl PdfBuilder {
    fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            next_id: 1,
        }
    }

    fn alloc(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn set(&mut self, id: u32, body: impl Into<Vec<u8>>) {
        self.objects.insert(id, body.into());
    }

    fn add(&mut self, body: impl Into<Vec<u8>>) -> u32 {
        let id = self.alloc();
        self.set(id, body);
        id
    }

    fn build_classic(&self, root_id: u32, encrypt_id: Option<u32>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
        let max_id = self.objects.keys().copied().max().unwrap_or(0);
        let mut offsets = BTreeMap::new();
        for (&id, body) in &self.objects {
            offsets.insert(id, out.len());
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_offset = out.len();
        let size = max_id + 1;
        out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for id in 1..=max_id {
            if let Some(&off) = offsets.get(&id) {
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            } else {
                out.extend_from_slice(b"0000000000 65535 f \n");
            }
        }
        out.extend_from_slice(b"trailer\n<< /Size ");
        out.extend_from_slice(size.to_string().as_bytes());
        out.extend_from_slice(format!(" /Root {root_id} 0 R").as_bytes());
        if let Some(enc) = encrypt_id {
            out.extend_from_slice(format!(" /Encrypt {enc} 0 R").as_bytes());
        }
        out.extend_from_slice(b" >>\nstartxref\n");
        out.extend_from_slice(xref_offset.to_string().as_bytes());
        out.extend_from_slice(b"\n%%EOF\n");
        out
    }

    /// Builds a PDF 1.5+ file packing selected objects into an `/ObjStm` and using an `/XRef`
    /// stream compressed with `FlateDecode` + PNG predictor 15 (`Columns 7`).
    fn build_xref_and_objstm(&self, root_id: u32, compressed_ids: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");

        let objstm_id = self.objects.keys().copied().max().unwrap_or(0) + 1;
        let xref_stm_id = objstm_id + 1;
        let size = xref_stm_id + 1;

        let mut offsets: BTreeMap<u32, (u8, u64, u16)> = BTreeMap::new();

        for (&id, body) in &self.objects {
            if compressed_ids.contains(&id) {
                continue;
            }
            offsets.insert(id, (1, out.len() as u64, 0));
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        // Build /ObjStm
        if !compressed_ids.is_empty() {
            let mut header = Vec::new();
            let mut body_stream = Vec::new();
            for (idx, &cid) in compressed_ids.iter().enumerate() {
                let obj_bytes = self.objects.get(&cid).expect("compressed obj exists");
                let rel_off = body_stream.len();
                header.extend_from_slice(format!("{cid} {rel_off} ").as_bytes());
                body_stream.extend_from_slice(obj_bytes);
                body_stream.push(b'\n');
                offsets.insert(cid, (2, u64::from(objstm_id), idx as u16));
            }
            let first = header.len();
            let mut full_objstm = header;
            full_objstm.extend_from_slice(&body_stream);
            let compressed_objstm = zlib_compress(&full_objstm);

            offsets.insert(objstm_id, (1, out.len() as u64, 0));
            out.extend_from_slice(
                format!(
                    "{objstm_id} 0 obj\n<< /Type /ObjStm /N {} /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                    compressed_ids.len(),
                    compressed_objstm.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(&compressed_objstm);
            out.extend_from_slice(b"\nendstream\nendobj\n");
        }

        // Build /XRef stream with W [1 4 2] (7 bytes per row) + PNG predictor 15.
        let xref_offset = out.len();
        offsets.insert(xref_stm_id, (1, xref_offset as u64, 0));

        let mut raw_rows = Vec::with_capacity((size as usize) * 7);
        for id in 0..size {
            if id == 0 {
                raw_rows.push(0);
                raw_rows.extend_from_slice(&0u32.to_be_bytes());
                raw_rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
            } else if let Some(&(kind, f1, f2)) = offsets.get(&id) {
                raw_rows.push(kind);
                raw_rows.extend_from_slice(&(f1 as u32).to_be_bytes());
                raw_rows.extend_from_slice(&f2.to_be_bytes());
            } else {
                raw_rows.push(0);
                raw_rows.extend_from_slice(&0u32.to_be_bytes());
                raw_rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
            }
        }
        let predicted = encode_png_predictor_rows(&raw_rows, 7, 1);
        let compressed_xref = zlib_compress(&predicted);

        out.extend_from_slice(
            format!(
                "{xref_stm_id} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root {root_id} 0 R /Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns 7 /Colors 1 /BitsPerComponent 8 >> /Length {} >>\nstream\n",
                compressed_xref.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&compressed_xref);
        out.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
        out.extend_from_slice(xref_offset.to_string().as_bytes());
        out.extend_from_slice(b"\n%%EOF\n");
        out
    }
}

fn make_stream_obj(raw: &[u8], compress: bool) -> Vec<u8> {
    if compress {
        let z = zlib_compress(raw);
        let mut v =
            format!("<< /Filter /FlateDecode /Length {} >>\nstream\n", z.len()).into_bytes();
        v.extend_from_slice(&z);
        v.extend_from_slice(b"\nendstream");
        v
    } else {
        let mut v = format!("<< /Length {} >>\nstream\n", raw.len()).into_bytes();
        v.extend_from_slice(raw);
        v.extend_from_slice(b"\nendstream");
        v
    }
}

fn build_digital_ru_en_pdf() -> Vec<u8> {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();

    // Font 1: Type0 Identity-H + /ToUnicode CMap with Cyrillic (bfchar + bfrange + surrogate pair)
    let mut glyph_map: Vec<(u16, String)> = Vec::new();
    let text_cyr = "Иванов Иван СНИЛС 123-456-789 00 🚀";
    let mut code_seq = Vec::new();
    let mut next_code = 0x0001u16;
    let mut char_to_code = BTreeMap::new();
    for ch in text_cyr.chars() {
        let code = *char_to_code.entry(ch).or_insert_with(|| {
            let c = next_code;
            next_code += 1;
            let mut s = String::new();
            s.push(ch);
            glyph_map.push((c, s));
            c
        });
        code_seq.extend_from_slice(&code.to_be_bytes());
    }
    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    // Split into bfchar and bfrange to exercise both!
    let (first, rest) = glyph_map.split_at(glyph_map.len().min(3));
    if !first.is_empty() {
        use std::fmt::Write as _;
        let _ = writeln!(cmap, "{} beginbfchar", first.len());
        for (c, s) in first {
            let _ = writeln!(cmap, "<{c:04X}> <{}>", encode_utf16be_hex(s));
        }
        cmap.push_str("endbfchar\n");
    }
    if !rest.is_empty() {
        use std::fmt::Write as _;
        // Test bfrange with array target
        let lo = rest[0].0;
        let hi = rest.last().expect("non-empty").0;
        cmap.push_str("1 beginbfrange\n");
        let _ = write!(cmap, "<{lo:04X}> <{hi:04X}> [");
        for (_, s) in rest {
            let _ = write!(cmap, "<{}> ", encode_utf16be_hex(s));
        }
        cmap.push_str("]\nendbfrange\n");
    }
    cmap.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");

    let tounicode_id = pdf.add(make_stream_obj(cmap.as_bytes(), true));
    let cid_font_id =
        pdf.add(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DejaVuSans >>".to_vec());
    let f1_id = pdf.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /DejaVuSans /Encoding /Identity-H /DescendantFonts [{cid_font_id} 0 R] /ToUnicode {tounicode_id} 0 R >>"
    ));

    // Font 2: Simple Type1 with WinAnsiEncoding + /Differences (/Euro, /uni20BD, /afii10017)
    let enc_id = pdf.add(
        b"<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [128 /Euro 164 /uni20BD 192 /afii10017] >>"
            .to_vec(),
    );
    let f2_id = pdf.add(format!(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding {enc_id} 0 R >>"
    ));

    // Form XObject with its own font + TJ kerning
    let form_content = b"BT /F2 12 Tf [(Form) -200 (XObj) -180 (4276) -220 (1234)] TJ ET";
    let form_z = zlib_compress(form_content);
    let form_id = pdf.add({
        let mut v = format!(
            "<< /Type /XObject /Subtype /Form /BBox [0 0 200 50] /Resources << /Font << /F2 {f2_id} 0 R >> >> /Filter /FlateDecode /Length {} >>\nstream\n",
            form_z.len()
        )
        .into_bytes();
        v.extend_from_slice(&form_z);
        v.extend_from_slice(b"\nendstream");
        v
    });

    // Page 1 content stream: compressed with FlateDecode + PNG predictor 12 (Up)
    let mut hex_cyr = String::new();
    for b in &code_seq {
        use std::fmt::Write as _;
        let _ = write!(hex_cyr, "{b:02X}");
    }
    let page1_content = format!(
        "BT /F1 12 Tf <{hex_cyr}> Tj 0 -14 Td /F2 12 Tf (\\200 \\244 \\300 Card) Tj T* [(1111) -250 (2222)] TJ ET\n/Fm1 Do\n"
    );
    // Pad to multiple of 8 bytes for PNG predictor Columns 8
    let mut padded_p1 = page1_content.into_bytes();
    while padded_p1.len() % 8 != 0 {
        padded_p1.push(b' ');
    }
    let pred_p1 = encode_png_predictor_rows(&padded_p1, 8, 1);
    let z_p1 = zlib_compress(&pred_p1);
    let contents1_id = pdf.add({
        let mut v = format!(
            "<< /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 8 /Colors 1 /BitsPerComponent 8 >> /Length {} >>\nstream\n",
            z_p1.len()
        )
        .into_bytes();
        v.extend_from_slice(&z_p1);
        v.extend_from_slice(b"\nendstream");
        v
    });

    let page1_id = pdf.add(format!(
        "<< /Type /Page /Parent {pages_id} 0 R /Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >> /XObject << /Fm1 {form_id} 0 R >> >> /Contents {contents1_id} 0 R >>"
    ));

    // Embedded file "secret.txt" inside /Names -> /EmbeddedFiles
    let embedded_bytes = b"Embedded secret Card 4276 1234 5678 9012";
    let ef_stream_id = pdf.add(make_stream_obj(embedded_bytes, true));
    let filespec_id = pdf.add(format!(
        "<< /Type /Filespec /F (secret.txt) /UF (secret.txt) /EF << /F {ef_stream_id} 0 R >> >>"
    ));
    let ef_tree_id = pdf.add(format!("<< /Names [(secret.txt) {filespec_id} 0 R] >>"));
    let names_id = pdf.add(format!("<< /EmbeddedFiles {ef_tree_id} 0 R >>"));

    pdf.set(
        pages_id,
        format!("<< /Type /Pages /Kids [{page1_id} 0 R] /Count 1 >>"),
    );
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R /Names {names_id} 0 R >>"),
    );

    pdf.build_xref_and_objstm(root_id, &[f1_id, f2_id, enc_id, filespec_id, names_id])
}

#[test]
fn probe_matches_magic_within_1024_bytes_and_extension_or_mime() {
    let ext = PdfFastExtractor::new();
    let caps = ext.capabilities();
    assert_eq!(caps.id, "builtin.pdf.fast");
    assert_eq!(caps.format_name, "pdf");
    assert_eq!(caps.tier, ExtractorTier::BuiltinFast);
    assert_eq!(caps.priority, 10);
    assert!(caps.supports_fast_scan);
    assert!(caps.is_container);

    // Leading junk before %PDF- within first 1024 bytes
    let mut head = vec![b' '; 64];
    head.extend_from_slice(b"%PDF-1.7\n");
    assert_eq!(ext.probe(&ProbeInfo::new(&head)), ProbeMatch::Magic);

    // %PDF- beyond 1024 bytes should not match magic
    let mut late = vec![b' '; 1024];
    late.extend_from_slice(b"%PDF-1.7\n");
    assert_eq!(ext.probe(&ProbeInfo::new(&late)), ProbeMatch::None);

    assert_eq!(
        ext.probe(&ProbeInfo::new(b"").with_file_name("report.PDF")),
        ProbeMatch::ExtensionOnly
    );
    assert_eq!(
        ext.probe(&ProbeInfo::new(b"").with_mime_hint("application/pdf")),
        ProbeMatch::ExtensionOnly
    );
}

#[test]
fn digital_ru_en_pdf_extracts_text_cmap_winansi_form_kerning_and_embedded_files() {
    let pdf_bytes = build_digital_ru_en_pdf();
    let probe = ProbeInfo::new(&pdf_bytes[..pdf_bytes.len().min(8192)])
        .with_file_name("document.pdf")
        .with_total_len(pdf_bytes.len() as u64);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&pdf_bytes);

    let outcome = registry
        .extract_recursive(&probe, &mut input, &ctx, &mut sink)
        .expect("digital PDF extraction succeeds");

    assert_eq!(
        outcome,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("builtin.pdf.fast"),
            format: String::from("pdf"),
            tier: ExtractorTier::BuiltinFast,
            estimated: false,
            encoding: Some(String::from("utf-8")),
        }
    );

    let full_text: String = sink
        .chunks
        .iter()
        .map(|(t, _, _, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        full_text.contains("Иванов Иван СНИЛС 123-456-789 00 🚀"),
        "expected Cyrillic + emoji from /ToUnicode, got: {full_text:?}"
    );
    assert!(
        full_text.contains("€ ₽ А Card"),
        "expected WinAnsi + /Differences (€, ₽, А), got: {full_text:?}"
    );
    assert!(
        full_text.contains("1111 2222"),
        "expected TJ kerning space insertion, got: {full_text:?}"
    );
    assert!(
        full_text.contains("Form XObj 4276 1234"),
        "expected Form XObject text with TJ kerning, got: {full_text:?}"
    );
    assert!(
        full_text.contains("Embedded secret Card 4276 1234 5678 9012"),
        "expected /EmbeddedFiles child stream text via extract_recursive, got: {full_text:?}"
    );

    // Check DocumentPage locator on PDF page text chunk
    assert!(sink.chunks.iter().any(|(text, locs, _, _)| {
        text.contains("Иванов") && locs == &[LocatorSegment::DocumentPage { page: 1 }]
    }));

    // Check ArchiveEntry + FileByteRange locator on embedded child stream
    assert!(sink.chunks.iter().any(|(text, locs, _, _)| {
        text.contains("Embedded secret")
            && locs.len() == 2
            && locs[0]
                == LocatorSegment::ArchiveEntry {
                    path: String::from("secret.txt"),
                }
            && matches!(locs[1], LocatorSegment::FileByteRange { .. })
    }));
}

#[test]
fn digital_pdf_supports_sequential_and_random_access_inputs() {
    let pdf_bytes = build_digital_ru_en_pdf();
    let probe = ProbeInfo::new(&pdf_bytes[..pdf_bytes.len().min(8192)])
        .with_file_name("seq.pdf")
        .with_total_len(pdf_bytes.len() as u64);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // 1. Sequential input
    let mut seq_cursor = Cursor::new(pdf_bytes.clone());
    let mut seq_input =
        ExtractInput::from_sequential(&mut seq_cursor, Some(pdf_bytes.len() as u64));
    let mut seq_sink = CapturingSink::default();
    let seq_outcome = registry
        .extract_with_escalation(&probe, &mut seq_input, &ctx, &mut seq_sink)
        .expect("sequential PDF extraction succeeds");
    assert!(seq_outcome.is_completed());
    assert_eq!(seq_sink.child_streams.len(), 1);
    assert_eq!(seq_sink.child_streams[0].0, "secret.txt");

    // 2. RandomAccessSource input (not slice)
    let ra_source: Arc<dyn RandomAccessSource> = Arc::new(pdf_bytes.clone());
    let mut ra_input = ExtractInput::from_random_access(ra_source);
    let mut ra_sink = CapturingSink::default();
    let ra_outcome = registry
        .extract_with_escalation(&probe, &mut ra_input, &ctx, &mut ra_sink)
        .expect("random-access PDF extraction succeeds");
    assert!(ra_outcome.is_completed());
    assert_eq!(ra_sink.chunks, seq_sink.chunks);
}

fn build_multipage_pdf(num_pages: usize) -> Vec<u8> {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();
    let f1_id = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );

    let mut kids = Vec::with_capacity(num_pages);
    for idx in 1..=num_pages {
        let content = format!("BT /F1 12 Tf (PageToken_{idx:02} SNILS 112-233-445 {idx:02}) Tj ET");
        let cid = pdf.add(make_stream_obj(content.as_bytes(), true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages_id} 0 R /Resources << /Font << /F1 {f1_id} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        kids.push(pid);
    }

    let kids_str: Vec<String> = kids.iter().map(|id| format!("{id} 0 R")).collect();
    pdf.set(
        pages_id,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {num_pages} >>",
            kids_str.join(" ")
        ),
    );
    let ef_stream_id = pdf.add(make_stream_obj(
        b"FastScan embedded PII 4276 0000 1111 2222",
        true,
    ));
    let filespec_id = pdf.add(format!(
        "<< /Type /Filespec /F (attach.txt) /UF (attach.txt) /EF << /F {ef_stream_id} 0 R >> >>"
    ));
    let ef_tree_id = pdf.add(format!("<< /Names [(attach.txt) {filespec_id} 0 R] >>"));
    let names_id = pdf.add(format!("<< /EmbeddedFiles {ef_tree_id} 0 R >>"));
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R /Names {names_id} 0 R >>"),
    );
    pdf.build_classic(root_id, None)
}

#[test]
fn fast_scan_deterministically_samples_pages_and_returns_exact_when_pages_le_windows() {
    let pdf_bytes = build_multipage_pdf(20);
    let probe = ProbeInfo::new(&pdf_bytes[..pdf_bytes.len().min(8192)])
        .with_file_name("many.pdf")
        .with_total_len(pdf_bytes.len() as u64);
    let registry = ExtractorRegistry::with_builtin_extractors();

    let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 42,
        num_windows: 4,
        window_size: 4096,
    });

    let mut sink1 = CapturingSink::default();
    let out1 = registry
        .extract_recursive(
            &probe,
            &mut ExtractInput::from_slice(&pdf_bytes),
            &fast_ctx,
            &mut sink1,
        )
        .expect("fast scan 1");

    let mut sink2 = CapturingSink::default();
    let out2 = registry
        .extract_recursive(
            &probe,
            &mut ExtractInput::from_slice(&pdf_bytes),
            &fast_ctx,
            &mut sink2,
        )
        .expect("fast scan 2");

    assert_eq!(
        out1,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("builtin.pdf.fast"),
            format: String::from("pdf"),
            tier: ExtractorTier::BuiltinFast,
            estimated: true,
            encoding: Some(String::from("utf-8")),
        }
    );
    assert_eq!(out1, out2);
    // 4 sampled page chunks + 1 embedded file chunk from attach.txt
    let page_chunks1: Vec<_> = sink1
        .chunks
        .iter()
        .filter(|(_, locs, _, _)| matches!(locs.as_slice(), [LocatorSegment::DocumentPage { .. }]))
        .collect();
    assert_eq!(page_chunks1.len(), 4, "expected exactly 4 sampled pages");
    assert_eq!(
        sink1.chunks, sink2.chunks,
        "FastScan sampling must be deterministic"
    );
    assert!(
        sink1.chunks.iter().any(|(text, locs, _, _)| {
            text.contains("FastScan embedded PII")
                && matches!(locs.first(), Some(LocatorSegment::ArchiveEntry { path }) if path == "attach.txt")
        }),
        "FastScan must still extract /EmbeddedFiles"
    );

    // When total_pages <= num_windows -> processes all pages and returns estimated: false
    let small_pdf = build_multipage_pdf(3);
    let small_probe = ProbeInfo::new(&small_pdf).with_file_name("small.pdf");
    let mut small_sink = CapturingSink::default();
    let small_out = registry
        .extract_with_escalation(
            &small_probe,
            &mut ExtractInput::from_slice(&small_pdf),
            &fast_ctx,
            &mut small_sink,
        )
        .expect("small fast scan");
    assert_eq!(
        small_out,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("builtin.pdf.fast"),
            format: String::from("pdf"),
            tier: ExtractorTier::BuiltinFast,
            estimated: false,
            encoding: Some(String::from("utf-8")),
        }
    );
    assert_eq!(small_sink.chunks.len(), 3);
}

#[test]
fn encrypted_pdf_escalates_before_commit_and_maps_to_escalation_unavailable_in_slim_mode() {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();
    let enc_id = pdf.add(b"<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>".to_vec());
    pdf.set(pages_id, b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec());
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );
    let pdf_bytes = pdf.build_classic(root_id, Some(enc_id));

    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let outcome = ext
        .extract(
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut emitter,
        )
        .expect("encrypted returns Escalate");
    assert_eq!(outcome, ExtractOutcome::Escalate(EscalateReason::Encrypted));
    assert!(!emitter.is_committed());
    assert_eq!(emitter.buffered_event_count(), 0);
    assert_eq!(sink.total_events, 0);

    // Through registry without Tier-2 -> Skipped(EscalationUnavailable)
    let registry = ExtractorRegistry::with_builtin_extractors();
    let probe = ProbeInfo::new(&pdf_bytes).with_file_name("enc.pdf");
    let route = registry
        .extract_with_escalation(
            &probe,
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut sink,
        )
        .expect("slim fallback");
    assert_eq!(
        route,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("encrypted"),
            suggested_plugin: Some(String::from("ads-extractor-pdfium")),
        })
    );
    assert_eq!(sink.total_events, 0);
}

#[test]
fn scanned_image_only_pdf_escalates_before_commit_and_is_never_clean() {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();
    let img_id = pdf.add(
        b"<< /Type /XObject /Subtype /Image /Width 100 /Height 100 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length 4 >>\nstream\n\xFF\xD8\xFF\xD9\nendstream"
            .to_vec(),
    );
    let content_id = pdf.add(make_stream_obj(b"q 100 0 0 100 0 0 cm /Im1 Do Q", false));
    let page_id = pdf.add(format!(
        "<< /Type /Page /Parent {pages_id} 0 R /Resources << /XObject << /Im1 {img_id} 0 R >> >> /Contents {content_id} 0 R >>"
    ));
    pdf.set(
        pages_id,
        format!("<< /Type /Pages /Kids [{page_id} 0 R] /Count 1 >>"),
    );
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );
    let pdf_bytes = pdf.build_classic(root_id, None);

    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let outcome = ext
        .extract(
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut emitter,
        )
        .expect("scan returns Escalate");
    assert_eq!(
        outcome,
        ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly)
    );
    assert!(!emitter.is_committed());
    assert_eq!(sink.total_events, 0);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let probe = ProbeInfo::new(&pdf_bytes).with_file_name("scan.pdf");
    let route = registry
        .extract_with_escalation(
            &probe,
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut sink,
        )
        .expect("scan fallback");
    assert_eq!(
        route,
        ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable {
            format: String::from("pdf"),
            reason: String::from("scanned_image_only"),
            suggested_plugin: Some(String::from("ads-extractor-ocr")),
        })
    );
}

struct MockPdfTier2 {
    calls: AtomicUsize,
}

impl FormatExtractor for MockPdfTier2 {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("ads-extractor-pdfium", "pdf", ExtractorTier::PluginNative)
            .with_priority(10)
            .with_extensions(["pdf"])
            .with_mime_types(["application/pdf"])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") {
            ProbeMatch::Magic
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        emitter.mark_committed()?;
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Borrowed("tier2-full-doc-text"),
            locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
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

#[test]
fn multipage_pdf_with_unmappable_font_on_last_page_escalates_before_commit_with_zero_leaks() {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();
    let valid_font_id = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let bad_cid_id =
        pdf.add(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /BadFont >>".to_vec());
    let bad_font_id = pdf.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /BadFont /Encoding /Identity-H /DescendantFonts [{bad_cid_id} 0 R] >>"
    ));

    let mut kids = Vec::new();
    for p in 1..=4 {
        let content = format!("BT /F1 12 Tf (Valid page {p} card 4276000011112222) Tj ET");
        let cid = pdf.add(make_stream_obj(content.as_bytes(), false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages_id} 0 R /Resources << /Font << /F1 {valid_font_id} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        kids.push(pid);
    }
    // Page 5 (last page) uses Identity-H without /ToUnicode!
    let c5 = pdf.add(make_stream_obj(b"BT /Fbad 12 Tf <00010002> Tj ET", false));
    let p5 = pdf.add(format!(
        "<< /Type /Page /Parent {pages_id} 0 R /Resources << /Font << /Fbad {bad_font_id} 0 R >> >> /Contents {c5} 0 R >>"
    ));
    kids.push(p5);

    let kids_str: Vec<String> = kids.iter().map(|id| format!("{id} 0 R")).collect();
    pdf.set(
        pages_id,
        format!("<< /Type /Pages /Kids [{}] /Count 5 >>", kids_str.join(" ")),
    );
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );
    let pdf_bytes = pdf.build_classic(root_id, None);

    // Direct call: preflight must escalate BEFORE mark_committed() with 0 events leaked.
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let outcome = ext
        .extract(
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut emitter,
        )
        .expect("unmappable font escalates");
    assert!(matches!(
        outcome,
        ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
    ));
    assert!(!emitter.is_committed());
    assert_eq!(emitter.buffered_event_count(), 0);
    assert_eq!(sink.total_events, 0);

    // Registry with mock Tier-2: Tier-2 processes cleanly with zero duplicates from Tier-1.
    let mut registry = ExtractorRegistry::with_builtin_extractors();
    let tier2 = Arc::new(MockPdfTier2 {
        calls: AtomicUsize::new(0),
    });
    registry.register(Arc::clone(&tier2) as Arc<dyn FormatExtractor>);
    let probe = ProbeInfo::new(&pdf_bytes).with_file_name("last_page_bad.pdf");
    let mut sink2 = CapturingSink::default();
    let route = registry
        .extract_with_escalation(
            &probe,
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut sink2,
        )
        .expect("tier2 handles escalated pdf");
    assert_eq!(
        route,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("ads-extractor-pdfium"),
            format: String::from("pdf"),
            tier: ExtractorTier::PluginNative,
            estimated: false,
            encoding: Some(String::from("utf-8")),
        }
    );
    assert_eq!(tier2.calls.load(Ordering::SeqCst), 1);
    assert_eq!(sink2.discard_committed_calls, 0);
    assert_eq!(sink2.chunks.len(), 1);
    assert_eq!(sink2.chunks[0].0, "tier2-full-doc-text");
}

#[test]
fn xfa_and_corrupt_xref_and_unsupported_filter_escalate_before_commit() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. XFA PDF
    let mut xfa_pdf = PdfBuilder::new();
    let root_id = xfa_pdf.alloc();
    let pages_id = xfa_pdf.alloc();
    let acro_id = xfa_pdf.add(b"<< /XFA 99 0 R >>".to_vec());
    xfa_pdf.set(pages_id, b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec());
    xfa_pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R /AcroForm {acro_id} 0 R >>"),
    );
    let xfa_bytes = xfa_pdf.build_classic(root_id, None);
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let xfa_out = ext
        .extract(
            &mut ExtractInput::from_slice(&xfa_bytes),
            &ctx,
            &mut emitter,
        )
        .expect("XFA escalates");
    assert_eq!(xfa_out, ExtractOutcome::Escalate(EscalateReason::XfaForm));
    assert!(!emitter.is_committed());
    assert_eq!(sink.total_events, 0);

    // 2. Corrupt xref
    let corrupt_bytes =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\nstartxref\n9999999\n%%EOF\n";
    let mut sink2 = CapturingSink::default();
    let mut emitter2 = AttemptEmitter::new(&mut sink2, None);
    let corrupt_out = ext
        .extract(
            &mut ExtractInput::from_slice(corrupt_bytes),
            &ctx,
            &mut emitter2,
        )
        .expect("corrupt xref escalates");
    assert!(matches!(
        corrupt_out,
        ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
    ));
    assert!(!emitter2.is_committed());

    // 3. Unsupported filter on content stream (/LZWDecode)
    let mut lzw_pdf = PdfBuilder::new();
    let l_root = lzw_pdf.alloc();
    let l_pages = lzw_pdf.alloc();
    let l_font = lzw_pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let l_content =
        lzw_pdf.add(b"<< /Filter /LZWDecode /Length 4 >>\nstream\nABCD\nendstream".to_vec());
    let l_page = lzw_pdf.add(format!(
        "<< /Type /Page /Parent {l_pages} 0 R /Resources << /Font << /F1 {l_font} 0 R >> >> /Contents {l_content} 0 R >>"
    ));
    lzw_pdf.set(
        l_pages,
        format!("<< /Type /Pages /Kids [{l_page} 0 R] /Count 1 >>"),
    );
    lzw_pdf.set(l_root, format!("<< /Type /Catalog /Pages {l_pages} 0 R >>"));
    let lzw_bytes = lzw_pdf.build_classic(l_root, None);
    let mut sink3 = CapturingSink::default();
    let mut emitter3 = AttemptEmitter::new(&mut sink3, None);
    let lzw_out = ext
        .extract(
            &mut ExtractInput::from_slice(&lzw_bytes),
            &ctx,
            &mut emitter3,
        )
        .expect("unsupported filter escalates");
    assert!(matches!(
        lzw_out,
        ExtractOutcome::Escalate(EscalateReason::UnsupportedFilter(_))
    ));
    assert!(!emitter3.is_committed());
}

#[test]
fn zlib_bomb_in_pdf_stream_triggers_quota_error_and_cancellation_stops_promptly() {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();
    let font_id = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    // 2 MiB of zeros compresses into a few KiB -> exceeds strict 64 KiB max_expanded_bytes
    let payload = vec![b'A'; 2 * 1024 * 1024];
    let raw_stream = format!(
        "BT /F1 12 Tf ({}) Tj ET",
        String::from_utf8(payload).unwrap()
    );
    let cid = pdf.add(make_stream_obj(raw_stream.as_bytes(), true));
    let pid = pdf.add(format!(
        "<< /Type /Page /Parent {pages_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {cid} 0 R >>"
    ));
    pdf.set(
        pages_id,
        format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
    );
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );
    let pdf_bytes = pdf.build_classic(root_id, None);

    let tight_limits = AntiBombLimits {
        max_depth: 4,
        max_expanded_bytes: 64 * 1024,
        min_ratio_check_bytes: 16 * 1024,
        max_expansion_ratio: 20,
    };
    let ctx = ExtractContext::new(test_governor()).with_container_limits(tight_limits);
    let ext = PdfFastExtractor::new();
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let err = ext
        .extract(
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut emitter,
        )
        .expect_err("zlib bomb must trigger Quota error");
    assert!(matches!(err, ExtractError::Quota(_)), "got {err:?}");

    // Cancellation test
    let cancel_flag = AtomicBool::new(true);
    let cancel_ctx = ExtractContext::new(test_governor()).with_cancel_flag(&cancel_flag);
    let mut sink2 = CapturingSink::default();
    let mut emitter2 = AttemptEmitter::new(&mut sink2, None);
    let cancel_err = ext
        .extract(
            &mut ExtractInput::from_slice(&pdf_bytes),
            &cancel_ctx,
            &mut emitter2,
        )
        .expect_err("cancelled must return Cancelled");
    assert_eq!(cancel_err, ExtractError::Cancelled);
}

#[test]
fn bfrange_string_macroman_standard_indirect_length_and_image_with_text_succeed() {
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();

    // 1-byte /ToUnicode with string bfrange: <01> <03> <0410> -> А Б В
    let cmap = b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
        1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
        1 beginbfrange\n<01> <03> <0410>\nendbfrange\n\
        endcmap\n";
    let tounicode_id = pdf.add(make_stream_obj(cmap, false));
    let f_cmap = pdf.add(format!(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Custom /ToUnicode {tounicode_id} 0 R >>"
    ));
    let f_mac = pdf.add(
        b"<< /Type /Font /Subtype /TrueType /BaseFont /Times /Encoding /MacRomanEncoding >>"
            .to_vec(),
    );
    let f_std = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /StandardEncoding >>"
            .to_vec(),
    );
    // Image with /DCTDecode alongside valid text MUST NOT fail with UnsupportedFilter!
    let img_id = pdf.add(
        b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length 4 >>\nstream\n\xFF\xD8\xFF\xD9\nendstream"
            .to_vec(),
    );

    let stream_body = b"BT /Fc 12 Tf <010203> Tj 0 -14 Td /Fm 12 Tf (\\200) Tj 0 -14 Td /Fs 12 Tf (\\320) Tj ET\n/Im1 Do";
    let len_id = pdf.add(stream_body.len().to_string().into_bytes());
    let content_id = pdf.add({
        let mut v = format!("<< /Length {len_id} 0 R >>\nstream\n").into_bytes();
        v.extend_from_slice(stream_body);
        v.extend_from_slice(b"\nendstream");
        v
    });

    // Put /Resources on parent /Pages node to test inheritance!
    pdf.set(
        pages_id,
        format!(
            "<< /Type /Pages /Kids [{page_id} 0 R] /Count 1 /Resources << /Font << /Fc {f_cmap} 0 R /Fm {f_mac} 0 R /Fs {f_std} 0 R >> /XObject << /Im1 {img_id} 0 R >> >> >>",
            page_id = pdf.next_id
        ),
    );
    let page_id = pdf.add(format!(
        "<< /Type /Page /Parent {pages_id} 0 R /Contents {content_id} 0 R >>"
    ));
    let _ = page_id;
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );
    let pdf_bytes = pdf.build_classic(root_id, None);

    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let out = ext
        .extract(
            &mut ExtractInput::from_slice(&pdf_bytes),
            &ctx,
            &mut emitter,
        )
        .expect("extract succeeds");
    assert!(matches!(
        out,
        ExtractOutcome::Completed {
            estimated: false,
            ..
        }
    ));
    let joined: String = sink
        .chunks
        .iter()
        .map(|c| c.0.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("АБВ"),
        "expected bfrange АБВ, got {joined:?}"
    );
    assert!(
        joined.contains('Ä'),
        "expected MacRoman 0x80 -> Ä, got {joined:?}"
    );
    assert!(
        joined.contains('—'),
        "expected StandardEncoding 0xD0 -> —, got {joined:?}"
    );
}

#[test]
fn additional_strict_preflight_edge_cases_escalate_cleanly() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. Unknown glyph in /Differences -> UnmappableFont
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let enc = pdf.add(
            b"<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [128 /TotallyBogusGlyph] >>"
                .to_vec(),
        );
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Bad /Encoding {enc} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf (abc) Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
        ));
        assert!(!emitter.is_committed());
    }

    // 2. /Type3 font without /ToUnicode -> UnmappableFont
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(b"<< /Type /Font /Subtype /Type3 /Name /F3 >>".to_vec());
        let cid = pdf.add(make_stream_obj(b"BT /F3 12 Tf (abc) Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F3 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
        ));
        assert!(!emitter.is_committed());
    }

    // 3. Form XObject with /Filter /LZWDecode -> UnsupportedFilter
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let form = pdf.add(b"<< /Type /XObject /Subtype /Form /BBox [0 0 10 10] /Filter /LZWDecode /Length 2 >>\nstream\n\x80\x80\nendstream".to_vec());
        let cid = pdf.add(make_stream_obj(b"/Fm1 Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Fm1 {form} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(
            matches!(out, ExtractOutcome::Escalate(EscalateReason::UnsupportedFilter(ref f)) if f == "LZWDecode")
        );
        assert!(!emitter.is_committed());
    }

    // 4. Page tree cycle -> CorruptStructure
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages1 = pdf.alloc();
        let pages2 = pdf.alloc();
        pdf.set(
            pages1,
            format!("<< /Type /Pages /Kids [{pages2} 0 R] /Count 1 >>"),
        );
        pdf.set(
            pages2,
            format!("<< /Type /Pages /Kids [{pages1} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages1} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
        assert!(!emitter.is_committed());
    }

    // 5. FastScan on 20-page PDF where page 20 has unmappable font -> preflight STILL catches it!
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let good_font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let bad_font = pdf.add(
            b"<< /Type /Font /Subtype /Type0 /BaseFont /Bad /Encoding /Identity-H >>".to_vec(),
        );
        let mut kids = Vec::new();
        for p in 1..=20 {
            let fid = if p == 20 { bad_font } else { good_font };
            let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf (Hello) Tj ET", false));
            let pid = pdf.add(format!(
                "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {fid} 0 R >> >> /Contents {cid} 0 R >>"
            ));
            kids.push(format!("{pid} 0 R"));
        }
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{}] /Count 20 >>", kids.join(" ")),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
            seed: 7,
            num_windows: 2,
            window_size: 4096,
        });
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &fast_ctx,
                &mut emitter,
            )
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
        ));
        assert!(!emitter.is_committed());
        assert_eq!(sink.total_events, 0);
    }

    // 6. Scanned PDF that DOES have an unused /Font + /Image and 0 text -> escalates ScannedImageOnly
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let img = pdf.add(b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream".to_vec());
        let cid = pdf.add(make_stream_obj(b"/Im1 Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Im1 {img} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let registry = ExtractorRegistry::with_builtin_extractors();
        let probe = ProbeInfo::new(&bytes).with_file_name("unused_font_scan.pdf");
        let mut sink = CapturingSink::default();
        let route = registry
            .extract_with_escalation(
                &probe,
                &mut ExtractInput::from_slice(&bytes),
                &ctx,
                &mut sink,
            )
            .unwrap();
        assert!(matches!(
            route,
            ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable { ref reason, .. }) if reason == "scanned_image_only"
        ));
        assert_eq!(sink.chunks.len(), 0);
    }
}

#[test]
fn sequential_escalation_rewinds_for_tier2_and_nested_pdf_in_zip_respects_single_admission_slot() {
    // 1. Sequential encrypted PDF <= 256 KiB escalates and rewinds cleanly for Tier-2
    let mut enc_pdf = PdfBuilder::new();
    let root = enc_pdf.alloc();
    let pages = enc_pdf.alloc();
    let enc = enc_pdf.add(b"<< /Filter /Standard >>".to_vec());
    enc_pdf.set(pages, b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec());
    enc_pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let enc_bytes = enc_pdf.build_classic(root, Some(enc));

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(MockPdfTier2 {
        calls: AtomicUsize::new(0),
    }));
    let probe = ProbeInfo::new(&enc_bytes).with_file_name("seq_enc.pdf");
    let ctx = ExtractContext::new(test_governor());
    let mut seq_cursor = Cursor::new(enc_bytes.clone());
    let mut seq_input =
        ExtractInput::from_sequential(&mut seq_cursor, Some(enc_bytes.len() as u64));
    let mut sink = CapturingSink::default();
    let out = registry
        .extract_with_escalation(&probe, &mut seq_input, &ctx, &mut sink)
        .expect("sequential escalation succeeds");
    assert_eq!(
        out,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("ads-extractor-pdfium"),
            format: String::from("pdf"),
            tier: ExtractorTier::PluginNative,
            estimated: false,
            encoding: Some(String::from("utf-8")),
        }
    );

    // 2. Nested PDF inside a ZIP with container_admission_slots = 1 (no deadlock at depth == 1)
    let inner_pdf = build_multipage_pdf(1);
    let zip_bytes = build_single_store_zip("nested/doc.pdf", &inner_pdf);
    let plan = MemoryPlan {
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
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: 1,
    };
    let tight_gov = Arc::new(MemoryGovernor::from_plan(plan));
    let tight_ctx = ExtractContext::new(tight_gov);
    let zip_probe = ProbeInfo::new(&zip_bytes[..zip_bytes.len().min(8192)])
        .with_file_name("bundle.zip")
        .with_total_len(zip_bytes.len() as u64);
    let mut zip_sink = CapturingSink::default();
    let zip_out = registry
        .extract_recursive(
            &zip_probe,
            &mut ExtractInput::from_slice(&zip_bytes),
            &tight_ctx,
            &mut zip_sink,
        )
        .expect("nested PDF in ZIP succeeds with 1 admission slot");
    assert!(zip_out.is_completed(), "got {zip_out:?}");
    assert!(zip_sink.chunks.iter().any(|(text, locs, _, _)| {
        text.contains("PageToken_01")
            && locs
                == &[
                    LocatorSegment::ArchiveEntry {
                        path: String::from("nested/doc.pdf"),
                    },
                    LocatorSegment::DocumentPage { page: 1 },
                ]
    }));
}

fn build_single_store_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let name_bytes = name.as_bytes();
    let lfh_offset = out.len() as u32;
    // Local file header
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // STORE
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (ZipArchive doesn't require crc for store or does it? Let's check!)
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);

    let cd_offset = out.len() as u32;
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&lfh_offset.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn review_f1_double_flate_bomb_hits_quota_and_deep_filter_chain_escalates() {
    let ext = PdfFastExtractor::new();
    let tight_limits = AntiBombLimits {
        max_depth: 4,
        max_expanded_bytes: 64 * 1024,
        min_ratio_check_bytes: 8 * 1024,
        max_expansion_ratio: 10,
    };
    let ctx = ExtractContext::new(test_governor()).with_container_limits(tight_limits);

    // Stage 2 expands to 256 KiB of 'A' (exceeds 64 KiB max_expanded_bytes)
    let inner_payload = format!("BT /F1 12 Tf ({}) Tj ET", "A".repeat(256 * 1024));
    let layer1 = zlib_compress(inner_payload.as_bytes());
    let layer2 = zlib_compress(&layer1);
    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let font = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let cid = pdf.add({
        let mut v = format!(
            "<< /Filter [/FlateDecode /FlateDecode] /Length {} >>\nstream\n",
            layer2.len()
        )
        .into_bytes();
        v.extend_from_slice(&layer2);
        v.extend_from_slice(b"\nendstream");
        v
    });
    let pid = pdf.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
    ));
    pdf.set(
        pages,
        format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
    );
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let bytes = pdf.build_classic(root, None);

    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let err = ext
        .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
        .expect_err("two-stage flate bomb must hit Quota");
    assert!(matches!(err, ExtractError::Quota(_)), "got {err:?}");

    // Filter chain > 8 stages must escalate UnsupportedFilter
    let mut chain_pdf = PdfBuilder::new();
    let cr = chain_pdf.alloc();
    let cp = chain_pdf.alloc();
    let cf = chain_pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let cc = chain_pdf.add(
        b"<< /Filter [/FlateDecode /FlateDecode /FlateDecode /FlateDecode /FlateDecode /FlateDecode /FlateDecode /FlateDecode /FlateDecode] /Length 2 >>\nstream\nab\nendstream"
            .to_vec(),
    );
    let cpage = chain_pdf.add(format!(
        "<< /Type /Page /Parent {cp} 0 R /Resources << /Font << /F1 {cf} 0 R >> >> /Contents {cc} 0 R >>"
    ));
    chain_pdf.set(
        cp,
        format!("<< /Type /Pages /Kids [{cpage} 0 R] /Count 1 >>"),
    );
    chain_pdf.set(cr, format!("<< /Type /Catalog /Pages {cp} 0 R >>"));
    let chain_bytes = chain_pdf.build_classic(cr, None);
    let mut sink2 = CapturingSink::default();
    let mut emitter2 = AttemptEmitter::new(&mut sink2, None);
    let out = ext
        .extract(
            &mut ExtractInput::from_slice(&chain_bytes),
            &ExtractContext::new(test_governor()),
            &mut emitter2,
        )
        .expect("deep filter chain escalates");
    assert!(matches!(
        out,
        ExtractOutcome::Escalate(EscalateReason::UnsupportedFilter(_))
    ));
}

#[test]
fn review_f2_f3_unclosed_inline_dict_no_panic_and_deep_array_escalates() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // F2: Unclosed inline dict with trailing whitespace must not panic
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let cid = pdf.add(make_stream_obj(
            b"BT /F1 12 Tf (BeforeInlineDict) Tj ET << /A 1   ",
            false,
        ));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("unclosed inline dict does not panic");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(sink.chunks.iter().any(|c| c.0.contains("BeforeInlineDict")));
    }

    // F3: Deeply nested '[' arrays escalate CorruptStructure instead of stack overflow
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut payload = vec![b'['; 128];
        payload.extend_from_slice(&[b']'; 128]);
        let cid = pdf.add(make_stream_obj(&payload, true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("deep content array escalates");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }
}

#[test]
fn review_f4_f6_f10_cmap_oom_cap_differences_cancel_and_objstm_prealloc() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // F4: Total mappings across multiple bfrange entries exceeding 65_536 escalates UnmappableFont
    {
        use std::fmt::Write as _;
        let mut cmap = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             1 begincodespacerange\n<000000> <FFFFFF>\nendcodespacerange\n8 beginbfrange\n",
        );
        for k in 0..8u32 {
            let lo = k * 10_000;
            let hi = lo + 9_999;
            let _ = writeln!(cmap, "<{lo:06X}> <{hi:06X}> <0041>");
        }
        cmap.push_str("endbfrange\nendcmap\n");

        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap.as_bytes(), true));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /BombFont /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("CMap over cap escalates cleanly");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
        ));
        assert!(!emitter.is_committed());
    }

    // F6: Cancellation inside /Differences indirect resolution propagates Cancelled, not UnmappableFont
    {
        let cancel_flag = AtomicBool::new(false);
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let code_id = pdf.add(b"128".to_vec());
        let enc = pdf.add(format!(
            "<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [{code_id} 0 R /Euro] >>"
        ));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helv /Encoding {enc} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf (abc) Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        // Trigger cancel after ~5 calls (during /Differences resolution of indirect code_id)
        let checks = AtomicUsize::new(0);
        let cb = || {
            if checks.fetch_add(1, Ordering::Relaxed) >= 10 {
                cancel_flag.store(true, Ordering::Relaxed);
            }
            cancel_flag.load(Ordering::Relaxed)
        };
        let cancel_ctx = ExtractContext::new(test_governor()).with_cancel_callback(&cb);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &cancel_ctx,
                &mut emitter,
            )
            .expect_err("cancellation during /Differences must return Cancelled");
        assert_eq!(err, ExtractError::Cancelled);
    }

    // F10: /ObjStm with huge /N and tiny /First must escalate cleanly without huge prealloc
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let objstm = pdf.add(
            b"<< /Type /ObjStm /N 500000 /First 10 /Length 12 >>\nstream\n1 0 12345678\nendstream"
                .to_vec(),
        );
        let page_ref = pdf.alloc();
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{page_ref} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));

        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.5\n");
        let mut offsets = BTreeMap::new();
        for (&id, body) in &pdf.objects {
            offsets.insert(id, (1u8, out.len() as u64, 0u16));
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        offsets.insert(page_ref, (2u8, u64::from(objstm), 0u16));
        let xref_stm_id = pdf.next_id;
        let size = xref_stm_id + 1;
        let xref_off = out.len();
        offsets.insert(xref_stm_id, (1u8, xref_off as u64, 0u16));
        let mut rows = Vec::new();
        for id in 0..size {
            if let Some(&(k, f1, f2)) = offsets.get(&id) {
                rows.push(k);
                rows.extend_from_slice(&(f1 as u32).to_be_bytes());
                rows.extend_from_slice(&f2.to_be_bytes());
            } else {
                rows.push(0);
                rows.extend_from_slice(&0u32.to_be_bytes());
                rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
            }
        }
        out.extend_from_slice(
            format!(
                "{xref_stm_id} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root {root} 0 R /Length {} >>\nstream\n",
                rows.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&rows);
        out.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
        out.extend_from_slice(xref_off.to_string().as_bytes());
        out.extend_from_slice(b"\n%%EOF\n");

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let res = ext
            .extract(&mut ExtractInput::from_slice(&out), &ctx, &mut emitter)
            .expect("bogus /ObjStm /N escalates");
        assert!(matches!(
            res,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }
}

#[test]
fn review_f5_boundary_split_16k_stream_and_xref_succeed_and_f8_hybrid_xrefstm_works() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // F5: Stream dictionary padded to ~16380 bytes so `stream\r\n` straddles the 16 KiB window,
    // plus classic xref > 16 KiB entries.
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let stream_body = b"BT /F1 12 Tf (Boundary16kStreamOK) Tj ET";
        let pad_comment = " ".repeat(16_370);
        let cid = pdf.add({
            let mut v = format!(
                "<< /Dummy ({pad_comment}) /Length {} >>\r\nstream\r\n",
                stream_body.len()
            )
            .into_bytes();
            v.extend_from_slice(stream_body);
            v.extend_from_slice(b"\nendstream");
            v
        });
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        // Add 900 dummy objects so classic xref exceeds 16 KiB (> 820 * 20 bytes)
        for _ in 0..900 {
            let _ = pdf.add(b"null".to_vec());
        }
        let bytes = pdf.build_classic(root, None);
        let ra: Arc<dyn RandomAccessSource> = Arc::new(bytes);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_random_access(ra),
                &ctx,
                &mut emitter,
            )
            .expect("16k boundary stream + large xref succeed");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(
            sink.chunks
                .iter()
                .any(|c| c.0.contains("Boundary16kStreamOK"))
        );
    }

    // F8: Hybrid PDF where classic xref marks compressed object as `f` (free) while /XRefStm
    // maps it to `type=2` inside /ObjStm.
    {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.5\n");

        let obj1_root = b"<< /Type /Catalog /Pages 2 0 R >>";
        let obj2_pages = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
        let obj3_page = b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>";
        let obj4_font =
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
        let obj5_content = make_stream_obj(b"BT /F1 12 Tf (HybridXRefStmOK) Tj ET", false);

        let mut offsets = BTreeMap::new();
        for (id, body) in [
            (1u32, &obj1_root[..]),
            (2, &obj2_pages[..]),
            (4, &obj4_font[..]),
            (5, &obj5_content[..]),
        ] {
            offsets.insert(id, out.len());
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }

        // Put obj 3 (Page) inside ObjStm (id 6)
        let objstm_header = b"3 0 ";
        let mut objstm_data = objstm_header.to_vec();
        objstm_data.extend_from_slice(obj3_page);
        let objstm_obj = format!(
            "<< /Type /ObjStm /N 1 /First {} /Length {} >>\nstream\n",
            objstm_header.len(),
            objstm_data.len()
        );
        offsets.insert(6, out.len());
        out.extend_from_slice(b"6 0 obj\n");
        out.extend_from_slice(objstm_obj.as_bytes());
        out.extend_from_slice(&objstm_data);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        // /XRefStm (id 7) mapping only id 3 -> (2, 6, 0)
        let xref_stm_off = out.len();
        let mut xref_stm_row = vec![2u8];
        xref_stm_row.extend_from_slice(&6u32.to_be_bytes());
        xref_stm_row.extend_from_slice(&0u16.to_be_bytes());
        offsets.insert(7, xref_stm_off);
        out.extend_from_slice(
            format!(
                "7 0 obj\n<< /Type /XRef /Size 8 /Index [3 1] /W [1 4 2] /Length {} >>\nstream\n",
                xref_stm_row.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&xref_stm_row);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        // Classic xref marks id 3 as FREE (`f`) and specifies `/XRefStm xref_stm_off`!
        let classic_xref_off = out.len();
        out.extend_from_slice(b"xref\n0 8\n");
        out.extend_from_slice(b"0000000000 65535 f \n");
        for id in 1..=7u32 {
            if id == 3 {
                out.extend_from_slice(b"0000000000 00000 f \n");
            } else {
                let off = offsets[&id];
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size 8 /Root 1 0 R /XRefStm {xref_stm_off} >>\nstartxref\n{classic_xref_off}\n%%EOF\n"
            )
            .as_bytes(),
        );

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let res = ext
            .extract(&mut ExtractInput::from_slice(&out), &ctx, &mut emitter)
            .expect("hybrid xref + XRefStm resolves compressed object 3");
        assert!(matches!(res, ExtractOutcome::Completed { .. }));
        assert!(sink.chunks.iter().any(|c| c.0.contains("HybridXRefStmOK")));
    }
}

#[test]
fn review_f7_f9_form_cycle_dag_bomb_indirect_parms_and_scan_with_embedded() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // F7a: Form XObject cycle escalates CorruptStructure
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let fm1 = pdf.alloc();
        let fm2 = pdf.alloc();
        pdf.set(
            fm1,
            format!(
                "<< /Type /XObject /Subtype /Form /BBox [0 0 10 10] /Resources << /XObject << /Fm2 {fm2} 0 R >> >> /Length 7 >>\nstream\n/Fm2 Do\nendstream"
            ),
        );
        pdf.set(
            fm2,
            format!(
                "<< /Type /XObject /Subtype /Form /BBox [0 0 10 10] /Resources << /XObject << /Fm1 {fm1} 0 R >> >> /Length 7 >>\nstream\n/Fm1 Do\nendstream"
            ),
        );
        let cid = pdf.add(make_stream_obj(b"/Fm1 Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Fm1 {fm1} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
        assert!(!emitter.is_committed());
    }

    // F7b: Form XObject DAG bomb (10 layers * 4x calls = 4^10 > 4096) escalates cleanly
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut prev_fm = pdf.add(make_form_stream(b"BT /F1 12 Tf (X) Tj ET", None));
        for _ in 0..10 {
            let res_str = format!("<< /XObject << /Sub {prev_fm} 0 R >> >>");
            prev_fm = pdf.add(make_form_stream(
                b"/Sub Do /Sub Do /Sub Do /Sub Do",
                Some(&res_str),
            ));
        }
        let cid = pdf.add(make_stream_obj(b"/Top Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Top {prev_fm} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }

    // F9a & F9b: Indirect /DecodeParms /Predictor ref & indirect /XObject /Subtype ref
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let pred_ref = pdf.add(b"12".to_vec());
        let cols_ref = pdf.add(b"8".to_vec());
        let subtype_ref = pdf.add(b"/Form".to_vec());
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut form_body = b"BT /F1 12 Tf (IndParmsOK) Tj ET".to_vec();
        while form_body.len() % 8 != 0 {
            form_body.push(b' ');
        }
        let pred_rows = encode_png_predictor_rows(&form_body, 8, 1);
        let z = zlib_compress(&pred_rows);
        let form_id = pdf.add({
            let mut v = format!(
                "<< /Type /XObject /Subtype {subtype_ref} 0 R /BBox [0 0 10 10] /Filter /FlateDecode /DecodeParms << /Predictor {pred_ref} 0 R /Columns {cols_ref} 0 R >> /Length {} >>\nstream\n",
                z.len()
            )
            .into_bytes();
            v.extend_from_slice(&z);
            v.extend_from_slice(b"\nendstream");
            v
        });
        let cid = pdf.add(make_stream_obj(b"/Fm1 Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Fm1 {form_id} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(sink.chunks.iter().any(|c| c.0.contains("IndParmsOK")));
    }

    // F9c: Scan PDF with unused /Font + /Image + /EmbeddedFiles must STILL escalate ScannedImageOnly
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let img = pdf.add(
            b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
                .to_vec(),
        );
        let cid = pdf.add(make_stream_obj(b"/Im1 Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Im1 {img} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        let ef_s = pdf.add(make_stream_obj(b"attach", false));
        let fspec = pdf.add(format!(
            "<< /Type /Filespec /F (a.txt) /EF << /F {ef_s} 0 R >> >>"
        ));
        let tree = pdf.add(format!("<< /Names [(a.txt) {fspec} 0 R] >>"));
        let names = pdf.add(format!("<< /EmbeddedFiles {tree} 0 R >>"));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(
            root,
            format!("<< /Type /Catalog /Pages {pages} 0 R /Names {names} 0 R >>"),
        );
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert_eq!(
            out,
            ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly)
        );
    }
}

fn make_form_stream(body: &[u8], resources_dict: Option<&str>) -> Vec<u8> {
    let res_part = resources_dict
        .map(|r| format!(" /Resources {r}"))
        .unwrap_or_default();
    let mut v = format!(
        "<< /Type /XObject /Subtype /Form /BBox [0 0 100 100]{res_part} /Length {} >>\nstream\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v.extend_from_slice(b"\nendstream");
    v
}

#[test]
fn gate7_f1_cyclic_objstm_escalates_without_stack_overflow() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // Self-referential /ObjStm: object 20 (/ObjStm) has /Length 10 0 R,
    // and /XRef marks object 10 as compressed inside object 20!
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.5\n");

    let mut offsets: BTreeMap<u32, (u8, u64, u16)> = BTreeMap::new();
    offsets.insert(1, (1, out.len() as u64, 0));
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    offsets.insert(2, (1, out.len() as u64, 0));
    out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [10 0 R] /Count 1 >>\nendobj\n");

    // /ObjStm 20 references 10 0 R for /Length, while 10 is compressed in 20!
    offsets.insert(10, (2, 20, 0));
    offsets.insert(20, (1, out.len() as u64, 0));
    out.extend_from_slice(
        b"20 0 obj\n<< /Type /ObjStm /N 1 /First 5 /Length 10 0 R >>\nstream\n10 0 null\nendstream\nendobj\n",
    );

    let xref_stm_id = 21u32;
    let size = 22u32;
    let xref_off = out.len();
    offsets.insert(xref_stm_id, (1, xref_off as u64, 0));
    let mut rows = Vec::new();
    for id in 0..size {
        if let Some(&(k, f1, f2)) = offsets.get(&id) {
            rows.push(k);
            rows.extend_from_slice(&(f1 as u32).to_be_bytes());
            rows.extend_from_slice(&f2.to_be_bytes());
        } else {
            rows.push(0);
            rows.extend_from_slice(&0u32.to_be_bytes());
            rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
        }
    }
    out.extend_from_slice(
        format!(
            "{xref_stm_id} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root 1 0 R /Length {} >>\nstream\n",
            rows.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&rows);
    out.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
    out.extend_from_slice(xref_off.to_string().as_bytes());
    out.extend_from_slice(b"\n%%EOF\n");

    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let outcome = ext
        .extract(&mut ExtractInput::from_slice(&out), &ctx, &mut emitter)
        .expect("cyclic /ObjStm escalates cleanly");
    assert!(matches!(
        outcome,
        ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
    ));
    assert!(!emitter.is_committed());
}

#[test]
fn gate7_f2_non_pdf_files_with_pdf_substring_route_to_native_extractors() {
    use flate2::GzBuilder;

    let ext = PdfFastExtractor::new();
    // Container magics must not match PDF
    assert_eq!(
        ext.probe(&ProbeInfo::new(b"\x1F\x8B\x08\x00%PDF-1.7\n")),
        ProbeMatch::None
    );
    assert_eq!(
        ext.probe(&ProbeInfo::new(b"\x28\xB5\x2F\xFD%PDF-1.7\n")),
        ProbeMatch::None
    );
    assert_eq!(
        ext.probe(&ProbeInfo::new(b"BZh9%PDF-1.7\n")),
        ProbeMatch::None
    );
    // Invalid version headers must not match
    assert_eq!(ext.probe(&ProbeInfo::new(b"%PDF-foo\n")), ProbeMatch::None);
    assert_eq!(ext.probe(&ProbeInfo::new(b"%PDF-1.7x\n")), ProbeMatch::None);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // 1. .txt
    let txt_bytes = b"Notes about %PDF-1.7 specification\nSNILS 123-456-789 00\n";
    let mut txt_sink = CapturingSink::default();
    let txt_out = registry
        .extract_recursive(
            &ProbeInfo::new(txt_bytes).with_file_name("notes.txt"),
            &mut ExtractInput::from_slice(txt_bytes),
            &ctx,
            &mut txt_sink,
        )
        .expect("txt routes cleanly");
    assert!(
        matches!(&txt_out, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == "builtin.text"),
        "got {txt_out:?}"
    );
    assert!(
        txt_sink
            .chunks
            .iter()
            .any(|c| c.0.contains("123-456-789 00"))
    );

    // 2. .json
    let json_bytes = br#"{"header":"%PDF-1.7","card":"4276123456789012"}"#;
    let mut json_sink = CapturingSink::default();
    let json_out = registry
        .extract_recursive(
            &ProbeInfo::new(json_bytes).with_file_name("data.json"),
            &mut ExtractInput::from_slice(json_bytes),
            &ctx,
            &mut json_sink,
        )
        .expect("json routes cleanly");
    assert!(
        matches!(&json_out, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == "builtin.json"),
        "got {json_out:?}"
    );

    // 3. .html
    let html_bytes = b"<html><body><p>Ref: %PDF-1.7</p><p>SNILS 123-456-789 00</p></body></html>";
    let mut html_sink = CapturingSink::default();
    let html_out = registry
        .extract_recursive(
            &ProbeInfo::new(html_bytes).with_file_name("page.html"),
            &mut ExtractInput::from_slice(html_bytes),
            &ctx,
            &mut html_sink,
        )
        .expect("html routes cleanly");
    assert!(
        matches!(&html_out, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == "builtin.html"),
        "got {html_out:?}"
    );
    assert!(
        html_sink
            .chunks
            .iter()
            .any(|c| c.0.contains("123-456-789 00"))
    );

    // 4. .xml
    let xml_bytes =
        b"<?xml version=\"1.0\"?><doc><ref>%PDF-1.7</ref><pii>4276123456789012</pii></doc>";
    let mut xml_sink = CapturingSink::default();
    let xml_out = registry
        .extract_recursive(
            &ProbeInfo::new(xml_bytes).with_file_name("doc.xml"),
            &mut ExtractInput::from_slice(xml_bytes),
            &ctx,
            &mut xml_sink,
        )
        .expect("xml routes cleanly");
    assert!(
        matches!(&xml_out, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == "builtin.xml"),
        "got {xml_out:?}"
    );

    // 5. .gz with "%PDF-1.7" inside gzip FNAME header in first 1024 bytes
    let mut gz_enc = GzBuilder::new()
        .filename("%PDF-1.7.txt")
        .write(Vec::new(), Compression::default());
    gz_enc
        .write_all(b"Gzipped SNILS 123-456-789 00")
        .expect("gz write");
    let gz_bytes = gz_enc.finish().expect("gz finish");
    let mut gz_sink = CapturingSink::default();
    let gz_out = registry
        .extract_recursive(
            &ProbeInfo::new(&gz_bytes).with_file_name("payload.gz"),
            &mut ExtractInput::from_slice(&gz_bytes),
            &ctx,
            &mut gz_sink,
        )
        .expect("gz routes cleanly");
    assert!(
        matches!(&gz_out, ExtractRouteOutcome::Completed { extractor_id, .. } if extractor_id == "builtin.gzip"),
        "got {gz_out:?}"
    );
    assert!(
        gz_sink
            .chunks
            .iter()
            .any(|c| c.0.contains("123-456-789 00"))
    );
}

#[test]
fn gate7_f3_contents_array_preserves_font_state_and_does_not_split_tokens_with_newline() {
    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let font = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let s1 = pdf.add(make_stream_obj(b"BT /F1 12 Tf (4276) Tj", false));
    let s2 = pdf.add(make_stream_obj(b"(1234) Tj ( secret) Tj ET", false));
    let page = pdf.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents [{s1} 0 R {s2} 0 R] >>"
    ));
    pdf.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let bytes = pdf.build_classic(root, None);

    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let out = ext
        .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
        .expect("contents array extracts");
    assert!(matches!(out, ExtractOutcome::Completed { .. }));
    let full: String = sink.chunks.iter().map(|c| c.0.as_str()).collect();
    assert!(
        full.contains("42761234 secret"),
        "expected preserved font and no newline split between s1 and s2, got {full:?}"
    );
}

#[test]
fn gate7_f4_sequential_pdf_over_256k_promotes_and_rewinds_for_tier2() {
    struct CapturingTier2 {
        expected: Vec<u8>,
        matched: AtomicBool,
    }
    impl FormatExtractor for CapturingTier2 {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("ads-extractor-pdfium", "pdf", ExtractorTier::PluginNative)
                .with_priority(10)
                .with_extensions(["pdf"])
                .with_mime_types(["application/pdf"])
        }
        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info.head.starts_with(b"%PDF-") {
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
            self.matched.store(got == self.expected, Ordering::SeqCst);
            emitter.mark_committed()?;
            emitter.emit(ExtractEvent::TextChunk {
                text: Cow::Borrowed("tier2-over-256k"),
                locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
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

    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let enc = pdf.add(b"<< /Filter /Standard >>".to_vec());
    // Add > 300 KiB uncompressed padding stream so PDF exceeds 256 KiB replay cap
    let pad = vec![b'P'; 320 * 1024];
    let _pad_id = pdf.add(make_stream_obj(&pad, false));
    pdf.set(pages, b"<< /Type /Pages /Kids [] /Count 0 >>".to_vec());
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let pdf_bytes = pdf.build_classic(root, Some(enc));
    assert!(pdf_bytes.len() > 256 * 1024);

    let tier2 = Arc::new(CapturingTier2 {
        expected: pdf_bytes.clone(),
        matched: AtomicBool::new(false),
    });
    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::clone(&tier2) as Arc<dyn FormatExtractor>);

    let probe = ProbeInfo::new(&pdf_bytes[..pdf_bytes.len().min(8192)]).with_file_name("big.pdf");
    let ctx = ExtractContext::new(test_governor());
    let mut cursor = Cursor::new(pdf_bytes.as_slice());
    let mut seq_input = ExtractInput::from_sequential(&mut cursor, None);
    let mut sink = CapturingSink::default();

    let outcome = registry
        .extract_with_escalation(&probe, &mut seq_input, &ctx, &mut sink)
        .expect("sequential > 256 KiB escalation succeeds");
    assert_eq!(
        outcome,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("ads-extractor-pdfium"),
            format: String::from("pdf"),
            tier: ExtractorTier::PluginNative,
            estimated: false,
            encoding: Some(String::from("utf-8")),
        }
    );
    assert!(
        tier2.matched.load(Ordering::SeqCst),
        "Tier-2 must receive full uncorrupted >256KiB PDF"
    );
}

#[test]
fn gate7_f5_streaming_content_limits_and_cmap_cancel_token_limits() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. Excessive operands (> 4096) in content stream escalates CorruptStructure
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let payload = "1 ".repeat(5000);
        let cid = pdf.add(make_stream_obj(payload.as_bytes(), true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("excess operands escalate");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }

    // 2. Excessive `q` depth (> 64) escalates CorruptStructure
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let payload = "q ".repeat(80);
        let cid = pdf.add(make_stream_obj(payload.as_bytes(), false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("excess q depth escalates");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }

    // 3. Cancellation inside CMap parsing propagates Cancelled (not UnmappableFont)
    {
        let mut cmap = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
        );
        for _ in 0..4000 {
            cmap.push_str("noop ");
        }
        cmap.push_str("1 beginbfchar\n<0001> <0041>\nendbfchar\nendcmap\n");

        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap.as_bytes(), true));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /TestFont /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let cancel_flag = AtomicBool::new(false);
        let checks = AtomicUsize::new(0);
        let cb = || {
            // Trigger after preflight starts tokenizing CMap
            if checks.fetch_add(1, Ordering::Relaxed) >= 18 {
                cancel_flag.store(true, Ordering::Relaxed);
            }
            cancel_flag.load(Ordering::Relaxed)
        };
        let cancel_ctx = ExtractContext::new(test_governor()).with_cancel_callback(&cb);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &cancel_ctx,
                &mut emitter,
            )
            .expect_err("cancellation inside CMap must return Cancelled");
        assert_eq!(err, ExtractError::Cancelled);
    }
}

#[test]
fn gate7_f6_preflight_stream_bounds_and_deferred_commit_for_scan_pdf() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. Truncated stream (/Length exceeds file length) on page 2 escalates BEFORE commit
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let c1 = pdf.add(make_stream_obj(b"BT /F1 12 Tf (Page1) Tj ET", false));
        let c2 = pdf.add(b"<< /Length 9999999 >>\nstream\nabcd\nendstream".to_vec());
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("truncated page 2 stream escalates in preflight");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
        assert!(!emitter.is_committed());
        assert_eq!(sink.total_events, 0);
    }

    // 2. Scan PDF with unused /Font + /Image must NOT call mark_committed()
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let img = pdf.add(
            b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
                .to_vec(),
        );
        let cid = pdf.add(make_stream_obj(b"/Im1 Do", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Im1 {img} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("scan escalates");
        assert_eq!(
            out,
            ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly)
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.total_events, 0);
        assert_eq!(sink.discard_committed_calls, 0);
    }
}

#[test]
fn gate7_f7_hybrid_xrefstm_without_index_does_not_clobber_classic_entries() {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.5\n");

    let obj1_root = b"<< /Type /Catalog /Pages 2 0 R >>";
    let obj2_pages = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
    let obj3_page =
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>";
    let obj4_font =
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";
    let obj5_content = make_stream_obj(b"BT /F1 12 Tf (HybridNoIndexOK) Tj ET", false);

    let mut offsets = BTreeMap::new();
    for (id, body) in [
        (1u32, &obj1_root[..]),
        (2, &obj2_pages[..]),
        (4, &obj4_font[..]),
        (5, &obj5_content[..]),
    ] {
        offsets.insert(id, out.len());
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }

    // Obj 3 (Page) inside ObjStm (id 6)
    let objstm_header = b"3 0 ";
    let mut objstm_data = objstm_header.to_vec();
    objstm_data.extend_from_slice(obj3_page);
    offsets.insert(6, out.len());
    out.extend_from_slice(
        format!(
            "6 0 obj\n<< /Type /ObjStm /N 1 /First {} /Length {} >>\nstream\n",
            objstm_header.len(),
            objstm_data.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&objstm_data);
    out.extend_from_slice(b"\nendstream\nendobj\n");

    // /XRefStm (id 7) WITHOUT /Index (defaults to [0 8]):
    // marks uncompressed 1,2,4,5,6,7 as type=0 (free!) and only id 3 as type=2!
    let xref_stm_off = out.len();
    offsets.insert(7, xref_stm_off);
    let mut rows = Vec::new();
    for id in 0..8u32 {
        if id == 3 {
            rows.push(2);
            rows.extend_from_slice(&6u32.to_be_bytes());
            rows.extend_from_slice(&0u16.to_be_bytes());
        } else {
            rows.push(0);
            rows.extend_from_slice(&0u32.to_be_bytes());
            rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
        }
    }
    out.extend_from_slice(
        format!(
            "7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Length {} >>\nstream\n",
            rows.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&rows);
    out.extend_from_slice(b"\nendstream\nendobj\n");

    let classic_xref_off = out.len();
    out.extend_from_slice(b"xref\n0 8\n");
    out.extend_from_slice(b"0000000000 65535 f \n");
    for id in 1..=7u32 {
        if id == 3 {
            out.extend_from_slice(b"0000000000 00000 f \n");
        } else {
            let off = offsets[&id];
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size 8 /Root 1 0 R /XRefStm {xref_stm_off} >>\nstartxref\n{classic_xref_off}\n%%EOF\n"
        )
        .as_bytes(),
    );

    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let res = ext
        .extract(&mut ExtractInput::from_slice(&out), &ctx, &mut emitter)
        .expect("hybrid xref + XRefStm without /Index succeeds");
    assert!(matches!(res, ExtractOutcome::Completed { .. }));
    assert!(sink.chunks.iter().any(|c| c.0.contains("HybridNoIndexOK")));
}

#[test]
fn gate7_f8_cmap_bytewise_codespace_and_strict_uppercase_glyph_hex() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. Per-byte codespace range <8140> <9FFC>: [0x82, 0x20] must NOT match <8140> <9FFC>;
    //    instead it falls through to 1-byte range <20> <20> (mapped to ' '), and [0x82, 0x50] maps to 'A'.
    {
        let cmap = b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
            2 begincodespacerange\n<8140> <9FFC>\n<20> <20>\nendcodespacerange\n\
            2 beginbfchar\n<8250> <0041>\n<20> <0020>\nendbfchar\nendcmap\n";
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap, false));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /Mixed /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        // Input: <82208250> -> 0x82 does not match 2-byte (since 0x20 < 0x40), steps 1 byte,
        // then 0x20 matches <20>, then <8250> matches <8140> <9FFC> -> " A"
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <82208250> Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("bytewise codespace succeeds");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(
            sink.chunks.iter().any(|c| c.0 == " A"),
            "expected ' A', got {:?}",
            sink.chunks
        );
    }

    // 2. Lowercase hex glyph names `uniface` / `uadded` must escalate UnmappableFont
    for glyph_name in ["uniface", "uadded"] {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let enc = pdf.add(format!(
            "<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [128 /{glyph_name}] >>"
        ));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helv /Encoding {enc} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf (abc) Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("lowercase uni/u glyph escalates");
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
            ),
            "expected UnmappableFont for {glyph_name}, got {out:?}"
        );
    }
}

#[test]
fn gate7_review_f1_nested_and_chained_arrays_respect_element_limit() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. `[` + 70_000 `[]` + `]` must not bypass MAX_ARRAY_ELEMENTS
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut payload = String::from("[");
        for _ in 0..70_000 {
            payload.push_str("[]");
        }
        payload.push(']');
        let cid = pdf.add(make_stream_obj(payload.as_bytes(), true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("nested empty arrays over limit escalate");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }

    // 2. Chained top-level arrays without an operator (`[0 ...]` x 70 = 70_000 elems) must hit limit
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let one_arr = format!("[{}]", "0 ".repeat(1000));
        let payload = one_arr.repeat(70);
        let cid = pdf.add(make_stream_obj(payload.as_bytes(), true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("chained arrays without operator escalate");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
        ));
    }
}

#[test]
fn gate7_review_f2_skipped_delims_check_cancellation_and_cmap_step_limit() {
    let ext = PdfFastExtractor::new();

    // 1. Cancellation during skipped `>` tokens in CMap (after 1 emitted token so tokens_emitted % 1024 != 0)
    {
        let mut cmap = String::from("/CIDInit ");
        cmap.push_str(&">".repeat(100_000));
        cmap.push_str(
            "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n1 beginbfchar\n<0001> <0041>\nendbfchar\nendcmap\n",
        );
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap.as_bytes(), true));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /SkipCancel /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        // Compare against baseline WITHOUT the 100k `>` run: only the skipped-delimiter loop
        // adds enough check_cancelled() calls to cross baseline + 10.
        let small_cmap = b"/CIDInit 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n1 beginbfchar\n<0001> <0041>\nendbfchar\nendcmap\n";
        let mut base_pdf = PdfBuilder::new();
        let b_root = base_pdf.alloc();
        let b_pages = base_pdf.alloc();
        let b_tu = base_pdf.add(make_stream_obj(small_cmap, true));
        let b_font = base_pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /SkipCancel /Encoding /Identity-H /ToUnicode {b_tu} 0 R >>"
        ));
        let b_cid = base_pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
        let b_pid = base_pdf.add(format!(
            "<< /Type /Page /Parent {b_pages} 0 R /Resources << /Font << /F1 {b_font} 0 R >> >> /Contents {b_cid} 0 R >>"
        ));
        base_pdf.set(
            b_pages,
            format!("<< /Type /Pages /Kids [{b_pid} 0 R] /Count 1 >>"),
        );
        base_pdf.set(b_root, format!("<< /Type /Catalog /Pages {b_pages} 0 R >>"));
        let base_bytes = base_pdf.build_classic(b_root, None);

        let base_checks = AtomicUsize::new(0);
        let base_cb = || {
            base_checks.fetch_add(1, Ordering::Relaxed);
            false
        };
        let base_ctx = ExtractContext::new(test_governor()).with_cancel_callback(&base_cb);
        let mut base_sink = CapturingSink::default();
        let mut base_emitter = AttemptEmitter::new(&mut base_sink, None);
        let _ = ext
            .extract(
                &mut ExtractInput::from_slice(&base_bytes),
                &base_ctx,
                &mut base_emitter,
            )
            .expect("baseline succeeds");
        let baseline = base_checks.load(Ordering::Relaxed);

        let cancel_flag = AtomicBool::new(false);
        let checks = AtomicUsize::new(0);
        let threshold = baseline + 10;
        let cb = || {
            if checks.fetch_add(1, Ordering::Relaxed) >= threshold {
                cancel_flag.store(true, Ordering::Relaxed);
            }
            cancel_flag.load(Ordering::Relaxed)
        };
        let cancel_ctx = ExtractContext::new(test_governor()).with_cancel_callback(&cb);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &cancel_ctx,
                &mut emitter,
            )
            .expect_err("cancellation during CMap skipped delimiters must return Cancelled");
        assert_eq!(err, ExtractError::Cancelled);
    }

    // 2. Cancellation during skipped `>` tokens in content stream
    {
        let payload = format!("BT {}", ">".repeat(100_000));
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let cid = pdf.add(make_stream_obj(payload.as_bytes(), true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut base_pdf = PdfBuilder::new();
        let b_root = base_pdf.alloc();
        let b_pages = base_pdf.alloc();
        let b_font = base_pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let b_cid = base_pdf.add(make_stream_obj(b"BT ", true));
        let b_pid = base_pdf.add(format!(
            "<< /Type /Page /Parent {b_pages} 0 R /Resources << /Font << /F1 {b_font} 0 R >> >> /Contents {b_cid} 0 R >>"
        ));
        base_pdf.set(
            b_pages,
            format!("<< /Type /Pages /Kids [{b_pid} 0 R] /Count 1 >>"),
        );
        base_pdf.set(b_root, format!("<< /Type /Catalog /Pages {b_pages} 0 R >>"));
        let base_bytes = base_pdf.build_classic(b_root, None);

        let base_checks = AtomicUsize::new(0);
        let base_cb = || {
            base_checks.fetch_add(1, Ordering::Relaxed);
            false
        };
        let base_ctx = ExtractContext::new(test_governor()).with_cancel_callback(&base_cb);
        let mut base_sink = CapturingSink::default();
        let mut base_emitter = AttemptEmitter::new(&mut base_sink, None);
        let _ = ext
            .extract(
                &mut ExtractInput::from_slice(&base_bytes),
                &base_ctx,
                &mut base_emitter,
            )
            .expect("baseline succeeds");
        let baseline = base_checks.load(Ordering::Relaxed);

        let cancel_flag = AtomicBool::new(false);
        let checks = AtomicUsize::new(0);
        let threshold = baseline + 10;
        let cb = || {
            if checks.fetch_add(1, Ordering::Relaxed) >= threshold {
                cancel_flag.store(true, Ordering::Relaxed);
            }
            cancel_flag.load(Ordering::Relaxed)
        };
        let cancel_ctx = ExtractContext::new(test_governor()).with_cancel_callback(&cb);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &cancel_ctx,
                &mut emitter,
            )
            .expect_err("cancellation during content skipped delimiters must return Cancelled");
        assert_eq!(err, ExtractError::Cancelled);
    }

    // 3. Excessive skipped `>` tokens in CMap must hit step cap and escalate UnmappableFont
    {
        let mut cmap = String::from("/CIDInit ");
        cmap.push_str(&"> ".repeat(1_100_000));
        cmap.push_str(
            "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n1 beginbfchar\n<0001> <0041>\nendbfchar\nendcmap\n",
        );
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap.as_bytes(), false));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /SkipCap /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);
        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("excess skipped tokens escalate");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
        ));
    }
}

#[test]
fn gate7_review_f3_cmap_oversized_bfrange_dst_escalates_without_oom() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1024-byte UTF-16BE dst_bytes in a 55_001-span bfrange (<0000>..<D6D8> avoids surrogates)
    let big_dst = "0041".repeat(512);
    let cmap = format!(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
         1 beginbfrange\n<0000> <D6D8> <{big_dst}>\nendbfrange\nendcmap\n"
    );
    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let tu = pdf.add(make_stream_obj(cmap.as_bytes(), true));
    let font = pdf.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /HugeDst /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
    ));
    let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
    let pid = pdf.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
    ));
    pdf.set(
        pages,
        format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
    );
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let bytes = pdf.build_classic(root, None);

    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let out = ext
        .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
        .expect("oversized bfrange dst escalates");
    assert!(matches!(
        out,
        ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
    ));
}

#[test]
fn gate7b_f1_cmap_excess_codespace_ranges_escalate_and_duplicates_dedup() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    let build_pdf_with_codespace = |ranges: &str| -> Vec<u8> {
        let cmap = format!(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             begincodespacerange\n{ranges}endcodespacerange\n\
             1 beginbfchar\n<0001> <0041>\nendbfchar\nendcmap\n"
        );
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap.as_bytes(), false));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /CodespaceTest /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        pdf.build_classic(root, None)
    };

    // 1. > 256 codespace ranges (300 entries + valid bfchar) must escalate UnmappableFont before commit
    {
        let ranges = "<FFFF> <FFFF>\n".repeat(300);
        let bytes = build_pdf_with_codespace(&ranges);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("excess codespace ranges escalate");
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::UnmappableFont(_))
            ),
            "expected Escalate(UnmappableFont), got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.total_events, 0);
    }

    // 2. <= 256 duplicate codespace ranges deduplicate and decode text cleanly
    {
        let mut ranges = "<FFFF> <FFFF>\n".repeat(200);
        ranges.push_str(&"<0000> <FFFF>\n".repeat(56));
        let bytes = build_pdf_with_codespace(&ranges);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("<= 256 duplicate codespace ranges succeed");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(
            sink.chunks.iter().any(|c| c.0 == "A"),
            "expected decoded 'A', got {:?}",
            sink.chunks
        );
    }
}

#[test]
fn word_chrome_per_glyph_td_tm_and_tj_preserve_pan_and_separate_words_using_widths() {
    use std::fmt::Write as _;

    // 1. Simple TrueType font with /FirstChar 32 /LastChar 90, explicit /Widths, /MissingWidth,
    //    and /Tz horizontal scaling.
    //    Space (32) = 280, Digits '0'..'9' (48..57) = 556, 'A'..'Z' (65..90) = 650, others = 500.
    let mut widths_arr = String::from("[");
    for code in 32..=90u32 {
        let w = match code {
            32 => 280,
            48..=57 => 556,
            65..=90 => 650,
            _ => 500,
        };
        if code > 32 {
            widths_arr.push(' ');
        }
        widths_arr.push_str(&w.to_string());
    }
    widths_arr.push(']');

    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let fd_id = pdf.add(b"<< /Type /FontDescriptor /MissingWidth 500 >>".to_vec());
    let simple_font_id = pdf.add(format!(
        "<< /Type /Font /Subtype /TrueType /BaseFont /ArialMT /Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 90 /Widths {widths_arr} /FontDescriptor {fd_id} 0 R >>"
    ));

    // Type0 Identity-H font with /DescendantFonts[0]/W and /DW 1000
    // Codes: 0x0001='4', 0x0002='2', 0x0003='7', 0x0004='6', 0x0005='C', 0x0006=' ', 0x0007='X'
    let cmap = b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
        1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
        7 beginbfchar\n\
        <0001> <0034>\n<0002> <0032>\n<0003> <0037>\n<0004> <0036>\n\
        <0005> <0043>\n<0006> <0020>\n<0007> <0058>\n\
        endbfchar\nendcmap\n";
    let tu_id = pdf.add(make_stream_obj(cmap, false));
    let cid_id = pdf.add(
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /NotoSans /DW 1000 /W [1 [556 556 556 556 700 280 700]] >>"
            .to_vec(),
    );
    let type0_font_id = pdf.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /NotoSans /Encoding /Identity-H /DescendantFonts [{cid_id} 0 R] /ToUnicode {tu_id} 0 R >>"
    ));

    // Build Word/Chrome-like content stream:
    // Line 1 (Simple font, 12 Tf):
    //   "CARD" at x=72 (width: 4*650/1000*12 = 31.2, ends at 103.2)
    //   real space gap of 3.6pt -> PAN starts at x=106.8
    //   16 digits "4276380012345679" emitted char-by-char via Tm with advance 556/1000*12 = 6.672pt
    //   (+0.1pt micro-tracking), then real gap of 4.0pt -> "END" via Td.
    let mut stream = String::from("BT /F1 12 Tf 1 0 0 1 72 700 Tm (CARD) Tj ");
    let pan = "4276380012345679";
    let mut x = 106.8_f64;
    for ch in pan.chars() {
        let _ = write!(stream, "1 0 0 1 {x:.3} 700 Tm ({ch}) Tj ");
        x += 556.0 / 1000.0 * 12.0 + 0.1;
    }
    // Real column/word gap (+4.0pt after last glyph end)
    let end_x = x + 4.0;
    let _ = write!(stream, "1 0 0 1 {end_x:.3} 700 Tm (END) Tj ");

    // Line 2 (Simple font with 50 Tz horizontal scaling, 12 Tf):
    //   Effective digit width = 556/1000 * 12 * 0.5 = 3.336pt; space = 280/1000 * 12 * 0.5 = 1.68pt
    //   Emit "9988" char-by-char with 3.336pt Td, then real gap of 2.0pt -> "OK".
    stream.push_str(
        "1 0 0 1 72 680 Tm 50 Tz (9) Tj 3.336 0 Td (9) Tj 3.336 0 Td (8) Tj 3.336 0 Td (8) Tj 5.336 0 Td (OK) Tj 100 Tz ",
    );

    // Line 3 (Type0 Identity-H with /W, 10 Tf):
    //   <0005> ('C', w=700 -> 7.0pt), gap 3.5pt (> 0.45 * 2.8 = 1.26pt) -> <0001><0002><0003><0004> via TJ with -40 kerning (no space) and -350 (space) -> <0007> ('X')
    stream.push_str(
        "1 0 0 1 72 660 Tm /F2 10 Tf <0005> Tj 10.5 0 Td [<0001> -40 <0002> -30 <0003> -40 <0004> -350 <0007>] TJ ET",
    );

    let cid = pdf.add(make_stream_obj(stream.as_bytes(), false));
    let pid = pdf.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {simple_font_id} 0 R /F2 {type0_font_id} 0 R >> >> /Contents {cid} 0 R >>"
    ));
    pdf.set(
        pages,
        format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
    );
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let bytes = pdf.build_classic(root, None);

    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());
    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let out = ext
        .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
        .expect("extract succeeds");
    assert!(matches!(out, ExtractOutcome::Completed { .. }));
    let text = &sink.chunks[0].0;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "expected 3 lines, got {text:?}");
    assert_eq!(lines[0], "CARD 4276380012345679 END");
    assert_eq!(lines[1], "9988 OK");
    assert_eq!(lines[2], "C 4276 X");
}

#[test]
fn rotated_tm_on_page_2_or_form_xobject_escalates_complex_layout_before_commit() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. Page 1 normal, Page 2 rotated Tm (|b| > 1e-3) -> Escalate(ComplexLayout) with 0 chunks and !committed
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let c1 = pdf.add(make_stream_obj(
            b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Normal Page 1 Card 4276380012345679) Tj ET",
            false,
        ));
        let c2 = pdf.add(make_stream_obj(
            b"BT /F1 12 Tf 0 1 -1 0 72 500 Tm (Rotated Page 2) Tj ET",
            false,
        ));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("rotated Tm escalates");
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
            ),
            "expected ComplexLayout, got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(emitter.buffered_event_count(), 0);
        assert_eq!(sink.total_events, 0);
        assert_eq!(sink.chunks.len(), 0);
        assert_eq!(sink.discard_committed_calls, 0);

        // Also check zero-double-count routing to Tier-2
        let mut registry = ExtractorRegistry::with_builtin_extractors();
        let tier2 = Arc::new(MockPdfTier2 {
            calls: AtomicUsize::new(0),
        });
        registry.register(Arc::clone(&tier2) as Arc<dyn FormatExtractor>);
        let probe = ProbeInfo::new(&bytes).with_file_name("rotated.pdf");
        let mut sink2 = CapturingSink::default();
        let route = registry
            .extract_with_escalation(
                &probe,
                &mut ExtractInput::from_slice(&bytes),
                &ctx,
                &mut sink2,
            )
            .expect("tier2 handles rotated pdf");
        assert!(route.is_completed());
        assert_eq!(tier2.calls.load(Ordering::SeqCst), 1);
        assert_eq!(sink2.discard_committed_calls, 0);
        assert_eq!(sink2.chunks.len(), 1);
        assert_eq!(sink2.chunks[0].0, "tier2-full-doc-text");
    }

    // 2. Skewed Tm (|c| > 1e-3) inside Form XObject /Do on Page 2 -> Escalate(ComplexLayout) before commit
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let form = pdf.add(make_form_stream(
            b"BT /F1 12 Tf 1 0 0.25 1 10 10 Tm (SkewedForm) Tj ET",
            None,
        ));
        let c1 = pdf.add(make_stream_obj(b"BT /F1 12 Tf (Page1OK) Tj ET", false));
        let c2 = pdf.add(make_stream_obj(b"/Fm1 Do", false));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> /XObject << /Fm1 {form} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("skewed Tm in Form XObject escalates");
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
            ),
            "expected ComplexLayout, got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(emitter.buffered_event_count(), 0);
        assert_eq!(sink.total_events, 0);
    }

    assert_eq!(
        EscalateReason::ComplexLayout(String::new()).reason_label(),
        "complex_layout"
    );
    assert_eq!(
        EscalateReason::ComplexLayout(String::from("skew")).reason_label(),
        "complex_layout:skew"
    );

    // 3. FastScan mode: rotated Tm on a selected page escalates ComplexLayout before commit
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut kids = Vec::new();
        for p in 1..=3 {
            let content = if p == 3 {
                b"BT /F1 12 Tf 0.866 0.5 -0.5 0.866 72 500 Tm (Rotated3) Tj ET".as_slice()
            } else {
                b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Normal) Tj ET".as_slice()
            };
            let cid = pdf.add(make_stream_obj(content, false));
            let pid = pdf.add(format!(
                "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
            ));
            kids.push(format!("{pid} 0 R"));
        }
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{}] /Count 3 >>", kids.join(" ")),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
            seed: 1,
            num_windows: 4,
            window_size: 4096,
        });
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &fast_ctx,
                &mut emitter,
            )
            .expect("FastScan rotated Tm escalates");
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
            ),
            "expected ComplexLayout in FastScan, got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(emitter.buffered_event_count(), 0);
        assert_eq!(sink.total_events, 0);
    }
}

#[test]
fn many_objstm_under_tight_container_state_evicts_lru_and_fails_cleanly_when_insufficient() {
    use ads_mem::PoolKind;

    // Build PDF 1.5 with 24 separate /ObjStm streams, each holding one /Page dictionary
    // padded with a comment/key so each parsed /ObjStm occupies ~1.5 KiB (> 36 KiB total).
    let num_pages = 24usize;
    let mut pdf = PdfBuilder::new();
    let root_id = pdf.alloc();
    let pages_id = pdf.alloc();
    let font_id = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );

    let mut page_ids = Vec::with_capacity(num_pages);
    let mut compressed_groups: Vec<(u32, Vec<u32>)> = Vec::with_capacity(num_pages);
    let pad = "P".repeat(900);
    for i in 1..=num_pages {
        let content = format!("BT /F1 12 Tf (ObjStmPage_{i:02}) Tj ET");
        let cid = pdf.add(make_stream_obj(content.as_bytes(), true));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages_id} 0 R /Pad ({pad}) /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        page_ids.push(pid);
        compressed_groups.push((i as u32, vec![pid]));
    }
    let kids_str: Vec<String> = page_ids.iter().map(|id| format!("{id} 0 R")).collect();
    pdf.set(
        pages_id,
        format!(
            "<< /Type /Pages /Kids [{}] /Count {num_pages} >>",
            kids_str.join(" ")
        ),
    );
    pdf.set(
        root_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );

    // Manually serialize PDF 1.5 with 24 distinct /ObjStm objects
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.5\n");
    let mut offsets: BTreeMap<u32, (u8, u64, u16)> = BTreeMap::new();
    for (&id, body) in &pdf.objects {
        if page_ids.contains(&id) {
            continue;
        }
        offsets.insert(id, (1, out.len() as u64, 0));
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let mut next_obj_id = pdf.next_id;
    for (_, group_ids) in &compressed_groups {
        let objstm_id = next_obj_id;
        next_obj_id += 1;
        let mut header = Vec::new();
        let mut body_stream = Vec::new();
        for (idx, &cid) in group_ids.iter().enumerate() {
            let obj_bytes = pdf.objects.get(&cid).expect("page obj");
            let rel_off = body_stream.len();
            header.extend_from_slice(format!("{cid} {rel_off} ").as_bytes());
            body_stream.extend_from_slice(obj_bytes);
            body_stream.push(b'\n');
            offsets.insert(cid, (2, u64::from(objstm_id), idx as u16));
        }
        let first = header.len();
        let mut full = header;
        full.extend_from_slice(&body_stream);
        let z = zlib_compress(&full);
        offsets.insert(objstm_id, (1, out.len() as u64, 0));
        out.extend_from_slice(
            format!(
                "{objstm_id} 0 obj\n<< /Type /ObjStm /N {} /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
                group_ids.len(),
                z.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&z);
        out.extend_from_slice(b"\nendstream\nendobj\n");
    }

    let xref_stm_id = next_obj_id;
    let size = xref_stm_id + 1;
    let xref_off = out.len();
    offsets.insert(xref_stm_id, (1, xref_off as u64, 0));
    let mut raw_rows = Vec::with_capacity((size as usize) * 7);
    for id in 0..size {
        if let Some(&(kind, f1, f2)) = offsets.get(&id) {
            raw_rows.push(kind);
            raw_rows.extend_from_slice(&(f1 as u32).to_be_bytes());
            raw_rows.extend_from_slice(&f2.to_be_bytes());
        } else {
            raw_rows.push(0);
            raw_rows.extend_from_slice(&0u32.to_be_bytes());
            raw_rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
        }
    }
    let z_xref = zlib_compress(&raw_rows);
    out.extend_from_slice(
        format!(
            "{xref_stm_id} 0 obj\n<< /Type /XRef /Size {size} /W [1 4 2] /Root {root_id} 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            z_xref.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&z_xref);
    out.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
    out.extend_from_slice(xref_off.to_string().as_bytes());
    out.extend_from_slice(b"\n%%EOF\n");

    let make_gov = |container_state_bytes: u64| -> Arc<MemoryGovernor> {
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
            container_admission_slots: 2,
        };
        Arc::new(MemoryGovernor::from_plan(plan))
    };

    let ext = PdfFastExtractor::new();

    // 1. Tight ContainerState (8 KiB — smaller than total 24 * ~1.5 KiB, large enough for a few
    //    /ObjStm + stream buffers at once) must succeed via LRU eviction and leak 0 leased bytes.
    let tight_ok_gov = make_gov(8 * 1024);
    let tight_ok_ctx = ExtractContext::new(Arc::clone(&tight_ok_gov));
    let mut sink1 = CapturingSink::default();
    let mut emitter1 = AttemptEmitter::new(&mut sink1, None);
    let out1 = ext
        .extract(
            &mut ExtractInput::from_slice(&out),
            &tight_ok_ctx,
            &mut emitter1,
        )
        .expect("24 ObjStms succeed under 8 KiB ContainerState via LRU eviction");
    assert!(matches!(out1, ExtractOutcome::Completed { .. }));
    assert_eq!(sink1.chunks.len(), num_pages);
    assert_eq!(
        tight_ok_gov.pool_stats(PoolKind::ContainerState).used_bytes,
        0,
        "all ContainerState leases must be released after extraction"
    );

    // 2. Insufficient ContainerState (256 bytes < single /ObjStm) must fail cleanly with ExtractError::Pool
    let too_small_gov = make_gov(256);
    let too_small_ctx = ExtractContext::new(Arc::clone(&too_small_gov));
    let mut sink2 = CapturingSink::default();
    let mut emitter2 = AttemptEmitter::new(&mut sink2, None);
    let err = ext
        .extract(
            &mut ExtractInput::from_slice(&out),
            &too_small_ctx,
            &mut emitter2,
        )
        .expect_err("insufficient ContainerState must return ExtractError::Pool");
    assert!(
        matches!(err, ExtractError::Pool(_)),
        "expected ExtractError::Pool, got {err:?}"
    );
    assert_eq!(
        too_small_gov
            .pool_stats(PoolKind::ContainerState)
            .used_bytes,
        0
    );
}

#[test]
fn subset_fonts_without_explicit_space_width_and_lastchar_clamp_separate_words_properly() {
    let ext = PdfFastExtractor::new();
    let ctx = ExtractContext::new(test_governor());

    // 1. Simple font with /FirstChar 48 /LastChar 49 ('0' and '1'), /MissingWidth 700,
    //    and extra trailing widths in /Widths beyond /LastChar (must be clamped at /LastChar!).
    //    Space (0x20 = 32) is < FirstChar 48, so explicit_width_of(0x20) is None -> falls back
    //    to avg*0.5 = 278 instead of MissingWidth 700.
    //    At 12 Tf, space_threshold = 0.45 * 278/1000 * 12 = 1.5012pt, so a 3.0pt gap MUST separate
    //    "01" and "22", whereas '2' (code 50 > LastChar 49) MUST advance by MissingWidth 700 (8.4pt).
    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let fd = pdf.add(b"<< /Type /FontDescriptor /MissingWidth 700 >>".to_vec());
    let f_simple = pdf.add(format!(
        "<< /Type /Font /Subtype /TrueType /BaseFont /SubsetDigits /Encoding /WinAnsiEncoding /FirstChar 48 /LastChar 49 /Widths [556 556 950 950] /FontDescriptor {fd} 0 R >>"
    ));

    // 2. Type0 font where <0020> maps to " " in /ToUnicode, /DW 1000, and /W omits CID 0x0020
    //    (defines only CIDs 1..=4 with width 556). space_width must fall back to 278 (not 1000!),
    //    so a -350 TJ adjustment (3.5pt at 10 Tf) inserts a space between "42" and "76".
    let cmap = b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
        1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
        5 beginbfchar\n\
        <0001> <0034>\n<0002> <0032>\n<0003> <0037>\n<0004> <0036>\n<0020> <0020>\n\
        endbfchar\nendcmap\n";
    let tu = pdf.add(make_stream_obj(cmap, false));
    let cid = pdf.add(
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /SubsetType0 /DW 1000 /W [1 4 556] >>"
            .to_vec(),
    );
    let f_type0 = pdf.add(format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /SubsetType0 /Encoding /Identity-H /DescendantFonts [{cid} 0 R] /ToUnicode {tu} 0 R >>"
    ));

    // Line 1: "01" (2 * 556/1000*12 = 13.344pt) + 3.0pt gap -> starts at 16.344 -> "22"
    //         where first '2' uses MissingWidth 700 (8.4pt), so 2nd '2' at +8.4pt stays "22".
    // Line 2: Type0 at 10 Tf: <00010002> -350 <00030004> -> "42 76".
    let content = b"BT /Fs 12 Tf 1 0 0 1 0 700 Tm (01) Tj 16.344 0 Td (2) Tj 8.4 0 Td (2) Tj \
        1 0 0 1 0 680 Tm /Ft 10 Tf [<00010002> -350 <00030004>] TJ ET";
    let cid_stream = pdf.add(make_stream_obj(content, false));
    let pid = pdf.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /Fs {f_simple} 0 R /Ft {f_type0} 0 R >> >> /Contents {cid_stream} 0 R >>"
    ));
    pdf.set(
        pages,
        format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
    );
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    let bytes = pdf.build_classic(root, None);

    let mut sink = CapturingSink::default();
    let mut emitter = AttemptEmitter::new(&mut sink, None);
    let out = ext
        .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
        .expect("subset fonts extract cleanly");
    assert!(matches!(out, ExtractOutcome::Completed { .. }));
    let lines: Vec<&str> = sink.chunks[0].0.lines().collect();
    assert_eq!(lines, vec!["01 22", "42 76"]);
}

#[test]
fn review_f2_f3_duplicate_objstm_offsets_escalate_and_preflight_snapshot_avoids_quota_pollution() {
    use ads_mem::ContainerQuotaGuard;
    use std::sync::Mutex;

    let ext = PdfFastExtractor::new();

    // 1. F2: Duplicate / overlapping rel_off in /ObjStm header must escalate CorruptStructure.
    {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.5\n");
        let mut offsets: BTreeMap<u32, (u8, u64, u16)> = BTreeMap::new();
        offsets.insert(1, (1, out.len() as u64, 0));
        out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        offsets.insert(2, (1, out.len() as u64, 0));
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

        // /ObjStm 5 has /N 2 with duplicate offset 0: `3 0 4 0 `
        let header = b"3 0 4 0 ";
        let body = b"<< /Type /Page /Parent 2 0 R >>\n";
        let mut stm = header.to_vec();
        stm.extend_from_slice(body);
        offsets.insert(3, (2, 5, 0));
        offsets.insert(4, (2, 5, 1));
        offsets.insert(5, (1, out.len() as u64, 0));
        out.extend_from_slice(
            format!(
                "5 0 obj\n<< /Type /ObjStm /N 2 /First {} /Length {} >>\nstream\n",
                header.len(),
                stm.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&stm);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let xref_off = out.len();
        offsets.insert(6, (1, xref_off as u64, 0));
        let mut rows = Vec::new();
        for id in 0..7u32 {
            if let Some(&(k, f1, f2)) = offsets.get(&id) {
                rows.push(k);
                rows.extend_from_slice(&(f1 as u32).to_be_bytes());
                rows.extend_from_slice(&f2.to_be_bytes());
            } else {
                rows.push(0);
                rows.extend_from_slice(&0u32.to_be_bytes());
                rows.extend_from_slice(&0xFFFFu16.to_be_bytes());
            }
        }
        out.extend_from_slice(
            format!(
                "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length {} >>\nstream\n",
                rows.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&rows);
        out.extend_from_slice(b"\nendstream\nendobj\nstartxref\n");
        out.extend_from_slice(xref_off.to_string().as_bytes());
        out.extend_from_slice(b"\n%%EOF\n");

        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let res = ext
            .extract(&mut ExtractInput::from_slice(&out), &ctx, &mut emitter)
            .expect("duplicate ObjStm rel_off escalates");
        assert!(
            matches!(
                res,
                ExtractOutcome::Escalate(EscalateReason::CorruptStructure(_))
            ),
            "expected CorruptStructure, got {res:?}"
        );
        assert!(!emitter.is_committed());
    }

    // 2. F3a: Escalating ComplexLayout during preflight_selected_pages_tm must NOT pollute
    //    parent container's shared quota_session.
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let c1 = pdf.add(make_stream_obj(
            b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (NormalPage1) Tj ET",
            true,
        ));
        let c2 = pdf.add(make_stream_obj(
            b"BT /F1 12 Tf 0 1 -1 0 72 500 Tm (RotatedPage2) Tj ET",
            true,
        ));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let limits = AntiBombLimits::default();
        let shared_session = Arc::new(Mutex::new(ContainerQuotaGuard::new(limits).session()));
        let ctx = ExtractContext::new(test_governor())
            .with_depth(1)
            .with_container_limits(limits)
            .with_quota_session(Arc::clone(&shared_session));
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("rotated Tm escalates");
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
        ));
        let guard = shared_session.lock().expect("session lock");
        assert_eq!(guard.total_expanded_bytes(), 0);
        assert_eq!(guard.total_compressed_bytes(), 0);
    }

    // 3. F3b: Earlier /ToUnicode compressed bytes + page streams must NOT cause false
    //    ArchiveBombSuspected after mark_committed() on page 2.
    {
        // Build a large uncompressed-looking /ToUnicode (or low-ratio compressed stream) whose
        // compressed bytes keep total ratio <= 20x, plus a highly-compressible page 2 stream.
        let mut cmap = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n1 beginbfchar\n<0001> <0041>\nendbfchar\n",
        );
        // Add pseudorandom comment bytes so /ToUnicode compressed size is ~1.5 KiB while expanded is ~2 KiB.
        cmap.push_str("% ");
        let mut seed = 0x1234_5678u32;
        for _ in 0..1600 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let ch = char::from(b'a' + ((seed >> 24) as u8 % 26));
            cmap.push(ch);
        }
        cmap.push_str("\nendcmap\n");

        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let tu = pdf.add(make_stream_obj(cmap.as_bytes(), true));
        let font = pdf.add(format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /RatioFont /Encoding /Identity-H /ToUnicode {tu} 0 R >>"
        ));
        let p1_content = pdf.add(make_stream_obj(b"BT /F1 12 Tf <0001> Tj ET", true));
        // Page 2 has 16 KiB of spaces/zeros inside a comment (~500x self-ratio, but total with
        // /ToUnicode compressed ~1.6 KiB is < 13x!).
        let p2_raw = format!("BT /F1 12 Tf <0001> Tj ET\n% {}", "A".repeat(16 * 1024));
        let p2_content = pdf.add(make_stream_obj(p2_raw.as_bytes(), true));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {p1_content} 0 R >>"
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {p2_content} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let limits = AntiBombLimits {
            max_depth: 4,
            max_expanded_bytes: 512 * 1024,
            min_ratio_check_bytes: 8 * 1024,
            max_expansion_ratio: 20,
        };
        let ctx = ExtractContext::new(test_governor()).with_container_limits(limits);
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .expect("must not falsely trigger ArchiveBombSuspected on pass 2");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.chunks.len(), 2);
    }
}

fn ascii85_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 5 / 4 + 8);
    let mut col = 0usize;
    let mut push_byte = |out: &mut Vec<u8>, b: u8| {
        out.push(b);
        col += 1;
        if col >= 75 {
            out.push(b'\n');
            col = 0;
        }
    };

    for chunk in data.chunks(4) {
        if chunk.len() == 4 && chunk == [0, 0, 0, 0] {
            push_byte(&mut out, b'z');
            continue;
        }
        let mut padded = [0u8; 4];
        padded[..chunk.len()].copy_from_slice(chunk);
        let mut val = u32::from_be_bytes(padded);
        let mut digits = [0u8; 5];
        for i in (0..5).rev() {
            digits[i] = b'!' + (val % 85) as u8;
            val /= 85;
        }
        for &d in &digits[..=chunk.len()] {
            push_byte(&mut out, d);
        }
    }
    out.extend_from_slice(b"~>");
    out
}

#[test]
fn reportlab_ascii85_flate_and_embedded_files_decode_without_double_buffer() {
    use ads_extract::ChildStreamData;

    #[derive(Default)]
    struct ChildCaptureSink {
        chunks: Vec<(String, Vec<LocatorSegment>)>,
        children: Vec<(String, Option<u64>, Vec<u8>)>,
    }

    impl ExtractSink for ChildCaptureSink {
        fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
            match event {
                ExtractEvent::TextChunk {
                    text,
                    locator_segments,
                    ..
                } => {
                    self.chunks.push((text.into_owned(), locator_segments));
                }
                ExtractEvent::ChildStream {
                    entry_path,
                    data,
                    known_len,
                    ..
                } => {
                    let bytes = match data {
                        ChildStreamData::Bytes(b) => b,
                        ChildStreamData::RandomAccess(ra) => {
                            let mut buf = vec![0u8; ra.len() as usize];
                            ra.read_exact_at(0, &mut buf).unwrap();
                            buf
                        }
                        ChildStreamData::Reader(_) => panic!("unexpected reader"),
                    };
                    self.children.push((entry_path, known_len, bytes));
                }
                _ => {}
            }
            Ok(())
        }
    }

    let ext = PdfFastExtractor::new();

    // 1. ReportLab-style [/ASCII85Decode /FlateDecode] under tight PoolKind::ContainerState:
    //    decoded content is ~12 KiB and compressed zlib payload is ~10 KiB (pseudorandom comment).
    //    With ContainerState = 16 KiB: single LeasedBytes (12 KiB) succeeds, whereas any
    //    intermediate double buffering (10 KiB + 12 KiB = 22 KiB) would fail with PoolExhausted!
    {
        let mut stream_plain =
            String::from("BT /F1 12 Tf 72 700 Td (ReportLabCard 4276-3800-1234-5679) Tj ET\n% ");
        let mut seed = 0x9E37_79B9u32;
        for _ in 0..12 * 1024 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let ch = char::from(b'!' + ((seed >> 24) as u8 % 94));
            stream_plain.push(ch);
        }
        let zlib = zlib_compress(stream_plain.as_bytes());
        assert!(
            zlib.len() > 8 * 1024,
            "expected incompressible comment so zlib > 8 KiB, got {}",
            zlib.len()
        );
        let a85 = ascii85_encode(&zlib);

        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut content_obj = format!(
            "<< /Filter [/ASCII85Decode /FlateDecode] /Length {} >>\nstream\n",
            a85.len()
        )
        .into_bytes();
        content_obj.extend_from_slice(&a85);
        content_obj.extend_from_slice(b"\nendstream");
        let cid = pdf.add(content_obj);
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let tight_plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 64 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 64 * 1024 * 1024,
            total_budget_bytes: 16 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 1024 * 1024,
                chunk_slab_arena: 1024 * 1024,
                container_state: 16 * 1024,
                findings_stream: 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 1,
        };
        let tight_gov = Arc::new(MemoryGovernor::from_plan(tight_plan));
        let tight_ctx = ExtractContext::new(tight_gov);
        let mut sink = ChildCaptureSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &tight_ctx,
                &mut emitter,
            )
            .expect("streaming Ascii85Decoder -> ZlibDecoder must fit without double buffer");
        assert!(matches!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ));
        assert_eq!(sink.chunks.len(), 1);
        assert!(
            sink.chunks[0]
                .0
                .contains("ReportLabCard 4276-3800-1234-5679")
        );
    }

    // 2. Single /Filter /ASCII85Decode, /Filter [/ASCII85Decode], and /EmbeddedFiles with ASCII85Decode + FlateDecode
    {
        let page1_raw = b"BT /F1 12 Tf (PageOneSingleFilter) Tj ET";
        let page2_raw = b"BT /F1 12 Tf (PageTwoArrayFilter) Tj ET";
        let p1_a85 = ascii85_encode(page1_raw);
        let p2_a85 = ascii85_encode(page2_raw);

        let ef1_plain = b"Attachment 1: 4276-3800-1234-5679\0\0\0\0tail";
        let ef1_a85 = ascii85_encode(ef1_plain);
        let ef2_plain = b"Attachment 2: alice@example.com";
        let ef2_a85_flate = ascii85_encode(&zlib_compress(ef2_plain));

        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );

        let mut c1_bytes = format!(
            "<< /Filter /ASCII85Decode /Length {} >>\nstream\n",
            p1_a85.len()
        )
        .into_bytes();
        c1_bytes.extend_from_slice(&p1_a85);
        c1_bytes.extend_from_slice(b"\nendstream");
        let c1 = pdf.add(c1_bytes);

        let mut c2_bytes = format!(
            "<< /Filter [/ASCII85Decode] /Length {} >>\nstream\n",
            p2_a85.len()
        )
        .into_bytes();
        c2_bytes.extend_from_slice(&p2_a85);
        c2_bytes.extend_from_slice(b"\nendstream");
        let c2 = pdf.add(c2_bytes);

        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );

        let mut ef1_stream = format!(
            "<< /Type /EmbeddedFile /Filter /ASCII85Decode /Length {} >>\nstream\n",
            ef1_a85.len()
        )
        .into_bytes();
        ef1_stream.extend_from_slice(&ef1_a85);
        ef1_stream.extend_from_slice(b"\nendstream");
        let ef1_id = pdf.add(ef1_stream);
        let fs1_id = pdf.add(format!(
            "<< /Type /Filespec /F (ef1.txt) /EF << /F {ef1_id} 0 R >> >>"
        ));

        let mut ef2_stream = format!(
            "<< /Type /EmbeddedFile /Filter [/ASCII85Decode /FlateDecode] /Length {} >>\nstream\n",
            ef2_a85_flate.len()
        )
        .into_bytes();
        ef2_stream.extend_from_slice(&ef2_a85_flate);
        ef2_stream.extend_from_slice(b"\nendstream");
        let ef2_id = pdf.add(ef2_stream);
        let fs2_id = pdf.add(format!(
            "<< /Type /Filespec /F (ef2.txt) /EF << /F {ef2_id} 0 R >> >>"
        ));

        let names_id = pdf.add(format!(
            "<< /EmbeddedFiles << /Names [(ef1.txt) {fs1_id} 0 R (ef2.txt) {fs2_id} 0 R] >> >>"
        ));
        pdf.set(
            root,
            format!("<< /Type /Catalog /Pages {pages} 0 R /Names {names_id} 0 R >>"),
        );
        let bytes = pdf.build_classic(root, None);

        let ctx = ExtractContext::new(test_governor());
        let mut sink = ChildCaptureSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ));
        assert_eq!(sink.chunks.len(), 2);
        assert!(sink.chunks[0].0.contains("PageOneSingleFilter"));
        assert!(sink.chunks[1].0.contains("PageTwoArrayFilter"));
        assert_eq!(sink.children.len(), 2);
        assert_eq!(sink.children[0].0, "ef1.txt");
        assert_eq!(sink.children[0].1, None);
        assert_eq!(sink.children[0].2, ef1_plain);
        assert_eq!(sink.children[1].0, "ef2.txt");
        assert_eq!(sink.children[1].1, None);
        assert_eq!(sink.children[1].2, ef2_plain);
    }

    // 3. Negative: ASCII85Decode + rotated Tm -> preflight Escalate(ComplexLayout) strictly before mark_committed()
    {
        let rotated = ascii85_encode(b"BT /F1 12 Tf 0 1 -1 0 72 500 Tm (RotatedA85) Tj ET");
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let mut c_bytes = format!(
            "<< /Filter /ASCII85Decode /Length {} >>\nstream\n",
            rotated.len()
        )
        .into_bytes();
        c_bytes.extend_from_slice(&rotated);
        c_bytes.extend_from_slice(b"\nendstream");
        let cid = pdf.add(c_bytes);
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
        ));
        assert!(!emitter.is_committed());
        assert_eq!(sink.chunks.len(), 0);
    }

    // 4. Negative: /EmbeddedFiles with /LZWDecode -> preflight Escalate(UnsupportedFilter("LZWDecode")) before mark_committed()
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let cid = pdf.add(make_stream_obj(b"BT /F1 12 Tf (Hello) Tj ET", false));
        let pid = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
        );
        let ef_id = pdf.add(
            b"<< /Type /EmbeddedFile /Filter /LZWDecode /Length 2 >>\nstream\n\x80\x80\nendstream"
                .to_vec(),
        );
        let fs_id = pdf.add(format!(
            "<< /Type /Filespec /F (bad.txt) /EF << /F {ef_id} 0 R >> >>"
        ));
        let names_id = pdf.add(format!(
            "<< /EmbeddedFiles << /Names [(bad.txt) {fs_id} 0 R] >> >>"
        ));
        pdf.set(
            root,
            format!("<< /Type /Catalog /Pages {pages} 0 R /Names {names_id} 0 R >>"),
        );
        let bytes = pdf.build_classic(root, None);

        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(matches!(
            out,
            ExtractOutcome::Escalate(EscalateReason::UnsupportedFilter(ref f)) if f == "LZWDecode"
        ));
        assert!(!emitter.is_committed());
        assert_eq!(sink.chunks.len(), 0);
    }
}

fn build_single_page_pdf_with_content(
    content_stream: &[u8],
    extra_xobject_stream: Option<(&str, Option<&str>, &[u8])>,
) -> Vec<u8> {
    let mut pdf = PdfBuilder::new();
    let root = pdf.alloc();
    let pages = pdf.alloc();
    let font = pdf.add(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    let cid = pdf.add(make_stream_obj(content_stream, false));
    let xobj_res = if let Some((xobj_name, matrix_opt, form_stream)) = extra_xobject_stream {
        let matrix_entry = matrix_opt
            .map(|m| format!(" /Matrix {m}"))
            .unwrap_or_default();
        let mut form_obj = format!(
            "<< /Type /XObject /Subtype /Form /BBox [0 0 100 100]{matrix_entry} /Resources << /Font << /F1 {font} 0 R >> >> /Length {} >>\nstream\n",
            form_stream.len()
        )
        .into_bytes();
        form_obj.extend_from_slice(form_stream);
        form_obj.extend_from_slice(b"\nendstream");
        let fid = pdf.add(form_obj);
        format!(" /XObject << /{xobj_name} {fid} 0 R >>")
    } else {
        String::new()
    };
    let pid = pdf.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >>{xobj_res} >> /Contents {cid} 0 R >>"
    ));
    pdf.set(
        pages,
        format!("<< /Type /Pages /Kids [{pid} 0 R] /Count 1 >>"),
    );
    pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    pdf.build_classic(root, None)
}

#[test]
fn cm_ctm_rotation_small_scale_form_xobject_and_q_restore() {
    let ext = PdfFastExtractor::new();

    // 1. Small-scale rotated cm -> Escalate(ComplexLayout) strictly before mark_committed()
    {
        let bytes = build_single_page_pdf_with_content(
            b"q 0 0.0005 -0.0005 0 72 500 cm BT /F1 12 Tf (SmallScaleRot) Tj ET Q",
            None,
        );
        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
            ),
            "expected ComplexLayout for small-scale rotated cm, got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.chunks.len(), 0);
    }

    // 2. External rotated cm propagated into /Form1 Do -> Escalate(ComplexLayout) before commit
    {
        let bytes = build_single_page_pdf_with_content(
            b"q 0 1 -1 0 100 100 cm /Form1 Do Q",
            Some(("Form1", None, b"BT /F1 12 Tf (InsideForm) Tj ET")),
        );
        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
            ),
            "expected ComplexLayout for rotated cm into Do, got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.chunks.len(), 0);
    }

    // 3. Form XObject with rotated /Matrix -> Escalate(ComplexLayout) before commit
    {
        let bytes = build_single_page_pdf_with_content(
            b"/Form1 Do",
            Some((
                "Form1",
                Some("[0 1 -1 0 0 0]"),
                b"BT /F1 12 Tf (MatrixForm) Tj ET",
            )),
        );
        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(
            matches!(
                out,
                ExtractOutcome::Escalate(EscalateReason::ComplexLayout(_))
            ),
            "expected ComplexLayout for Form XObject /Matrix rotation, got {out:?}"
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.chunks.len(), 0);
    }

    // 4. Closed q <rotated cm> Q before normal text -> Completed without escalation
    {
        let bytes = build_single_page_pdf_with_content(
            b"q 0 1 -1 0 72 500 cm Q BT /F1 12 Tf (UprightAfterQ) Tj ET",
            None,
        );
        let ctx = ExtractContext::new(test_governor());
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(&mut ExtractInput::from_slice(&bytes), &ctx, &mut emitter)
            .unwrap();
        assert!(
            matches!(out, ExtractOutcome::Completed { .. }),
            "expected Completed after restored q/Q, got {out:?}"
        );
        assert!(emitter.is_committed());
        let joined: String = sink.chunks.iter().map(|c| c.0.as_str()).collect();
        assert!(joined.contains("UprightAfterQ"), "got: {joined:?}");
    }
}

#[test]
fn has_safe_pdf_header_filters_containers_rasters_text_and_conflicting_hints() {
    use ads_extract::{has_safe_pdf_header, has_safe_pdf_header_with_hints};

    // Valid PDF headers
    assert!(has_safe_pdf_header(b"%PDF-1.4\n"));
    assert!(has_safe_pdf_header(b"   \t\r\n%PDF-1.7\n"));
    assert!(has_safe_pdf_header(b"\x00\x01\x02\x03%PDF-2.0\n"));

    // Textual / markup prefixes containing %PDF-1.4 must return false
    assert!(!has_safe_pdf_header(b"hello %PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"<html>%PDF-1.4</html>"));
    assert!(!has_safe_pdf_header(b"{\"ref\": \"%PDF-1.4\"}"));
    assert!(!has_safe_pdf_header(b"[\"%PDF-1.4\"]"));
    assert!(!has_safe_pdf_header(b"%PDF-foo\n"));
    assert!(!has_safe_pdf_header(b"%PDF-1.7x\n"));

    // Container magics at offset 0 must return false
    assert!(!has_safe_pdf_header(b"PK\x03\x04%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1%PDF-1.4\n"
    ));
    assert!(!has_safe_pdf_header(b"\x1F\x8B\x08\x00%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"\x28\xB5\x2F\xFD%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"BZh9%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"\x37\x7A\xBC\xAF\x27\x1C%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"Rar!\x1A\x07\x00%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"Rar!\x1A\x07\x01\x00%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"070701%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"070702%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"070707%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"\x71\xC7%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"\xC7\x71%PDF-1.4\n"));

    let mut tar_with_pdf = vec![0u8; 300];
    tar_with_pdf[10..19].copy_from_slice(b"%PDF-1.4\n");
    tar_with_pdf[257..262].copy_from_slice(b"ustar");
    assert!(!has_safe_pdf_header(&tar_with_pdf));

    // Raster magics at offset 0 must return false
    assert!(!has_safe_pdf_header(b"\x89PNG\r\n\x1a\n%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"II*\0%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"MM\0*%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"II+\0%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"MM\0+%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"\xFF\xD8\xFF\xE0%PDF-1.4\n"));
    assert!(!has_safe_pdf_header(b"RIFF\x00\x00\x00\x00WEBP%PDF-1.4\n"));
    let mut bmp_with_pdf = vec![0u8; 40];
    bmp_with_pdf[0..2].copy_from_slice(b"BM");
    bmp_with_pdf[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp_with_pdf[18..27].copy_from_slice(b"%PDF-1.4\n");
    assert!(!has_safe_pdf_header(&bmp_with_pdf));

    // Conflicting hints at offset > 0 (non-whitespace prefix)
    let bin_prefixed_pdf = b"\x00\x01\x02\x03%PDF-1.4\n";
    assert!(has_safe_pdf_header_with_hints(bin_prefixed_pdf, None, None));
    assert!(has_safe_pdf_header_with_hints(
        bin_prefixed_pdf,
        Some("pdf"),
        None
    ));
    assert!(has_safe_pdf_header_with_hints(
        bin_prefixed_pdf,
        None,
        Some("application/pdf")
    ));
    assert!(has_safe_pdf_header_with_hints(
        bin_prefixed_pdf,
        None,
        Some("application/octet-stream")
    ));
    assert!(!has_safe_pdf_header_with_hints(
        bin_prefixed_pdf,
        Some("bin"),
        None
    ));
    assert!(!has_safe_pdf_header_with_hints(
        bin_prefixed_pdf,
        None,
        Some("text/plain")
    ));
    // Whitespace-only prefix ignores conflicting ext/mime
    assert!(has_safe_pdf_header_with_hints(
        b"  %PDF-1.4\n",
        Some("bin"),
        Some("text/plain")
    ));
}

#[test]
fn hybrid_pdf_preflight_do_form_xobject_inline_image_and_inherited_logo() {
    use ads_extract::{AttemptObserver, ExtractorCapabilities};

    let ext = PdfFastExtractor::new();
    let gov = test_governor();
    let ctx_ocr = ExtractContext::new(Arc::clone(&gov)).with_ocr_available(true);
    let ctx_no_ocr = ExtractContext::new(Arc::clone(&gov)).with_ocr_available(false);

    // Helper: build hybrid PDF with page 1 digital text ("HelloPage1"),
    // optional /EmbeddedFiles ("note.txt" -> "attach-ok"), and custom page 2.
    let build_hybrid_direct_do = || -> Vec<u8> {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let img = pdf.add(
            b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
                .to_vec(),
        );
        let c1 = pdf.add(make_stream_obj(b"BT /F1 12 Tf (HelloPage1) Tj ET", false));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let c2 = pdf.add(make_stream_obj(b"q 100 0 0 100 0 0 cm /Im1 Do Q", false));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /XObject << /Im1 {img} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        let ef_s = pdf.add(make_stream_obj(b"attach-ok", false));
        let fspec = pdf.add(format!(
            "<< /Type /Filespec /F (note.txt) /EF << /F {ef_s} 0 R >> >>"
        ));
        let tree = pdf.add(format!("<< /Names [(note.txt) {fspec} 0 R] >>"));
        let names = pdf.add(format!("<< /EmbeddedFiles {tree} 0 R >>"));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(
            root,
            format!("<< /Type /Catalog /Pages {pages} 0 R /Names {names} 0 R >>"),
        );
        pdf.build_classic(root, None)
    };

    // 1. Direct `/Im1 Do` on page 2:
    //    - ocr_available = true -> Escalate(ScannedImageOnly) strictly before mark_committed() (0 events)
    //    - ocr_available = false -> extracts page 1 text + /EmbeddedFiles cleanly
    let hybrid_do_bytes = build_hybrid_direct_do();
    {
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&hybrid_do_bytes),
                &ctx_ocr,
                &mut emitter,
            )
            .expect("hybrid Do with ocr_available escalates");
        assert_eq!(
            out,
            ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly)
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.total_events, 0);
    }
    {
        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&hybrid_do_bytes),
                &ctx_no_ocr,
                &mut emitter,
            )
            .expect("hybrid Do without ocr_available completes");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(sink.chunks.iter().any(|c| c.0.contains("HelloPage1")));
        assert!(sink.child_streams.iter().any(|c| c.0 == "note.txt"));
    }

    // 1b. Through ExtractorRegistry when OCR plugin transitions to DisabledFaulted mid-scan:
    //     next hybrid PDF immediately gets ocr_available = false and preserves digital text + EmbeddedFiles!
    {
        struct MockOcrExtractor;
        impl FormatExtractor for MockOcrExtractor {
            fn capabilities(&self) -> ExtractorCapabilities {
                ExtractorCapabilities::new("ads-extractor-ocr", "pdf", ExtractorTier::PluginNative)
                    .with_supports_ocr(true)
                    .with_extensions(["pdf"])
            }
            fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
                if info.head.starts_with(b"%PDF-") {
                    ProbeMatch::Magic
                } else {
                    ProbeMatch::None
                }
            }
            fn extract(
                &self,
                _input: &mut ExtractInput<'_>,
                _ctx: &ExtractContext<'_>,
                emitter: &mut AttemptEmitter<'_>,
            ) -> Result<ExtractOutcome, ExtractError> {
                emitter.mark_committed()?;
                emitter.emit(ExtractEvent::TextChunk {
                    text: Cow::Borrowed("ocr-page1-and-page2"),
                    locator_segments: vec![LocatorSegment::DocumentPage { page: 1 }],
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

        struct ToggleOcrObserver(AtomicBool);
        impl AttemptObserver for ToggleOcrObserver {
            fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
                caps.id != "ads-extractor-ocr" || self.0.load(Ordering::SeqCst)
            }
            fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
                self.is_candidate_enabled(caps)
            }
        }

        let mut registry = ExtractorRegistry::with_builtin_extractors();
        registry.register(Arc::new(MockOcrExtractor));
        let obs = ToggleOcrObserver(AtomicBool::new(true));
        let probe = ProbeInfo::new(&hybrid_do_bytes).with_file_name("hybrid.pdf");

        // Active OCR -> escalates from builtin.pdf.fast to ads-extractor-ocr
        let mut sink_active = CapturingSink::default();
        let route_active = registry
            .extract_with_escalation_observed(
                &probe,
                &mut ExtractInput::from_slice(&hybrid_do_bytes),
                &ctx_no_ocr,
                &mut sink_active,
                &obs,
            )
            .expect("active OCR succeeds");
        assert!(matches!(
            route_active,
            ExtractRouteOutcome::Completed { ref extractor_id, .. } if extractor_id == "ads-extractor-ocr"
        ));

        // Fault OCR -> builtin.pdf.fast gets ocr_available = false and preserves digital text + EmbeddedFiles
        obs.0.store(false, Ordering::SeqCst);
        let mut sink_faulted = CapturingSink::default();
        let route_faulted = registry
            .extract_with_escalation_observed(
                &probe,
                &mut ExtractInput::from_slice(&hybrid_do_bytes),
                &ctx_ocr,
                &mut sink_faulted,
                &obs,
            )
            .expect("faulted OCR falls back to builtin.pdf.fast digital text");
        assert!(matches!(
            route_faulted,
            ExtractRouteOutcome::Completed { ref extractor_id, .. } if extractor_id == "builtin.pdf.fast"
        ));
        assert!(
            sink_faulted
                .chunks
                .iter()
                .any(|c| c.0.contains("HelloPage1"))
        );
        assert!(sink_faulted.child_streams.iter().any(|c| c.0 == "note.txt"));
    }

    // 2. `/Im1 Do` inside a Form XObject on page 2 -> Escalate(ScannedImageOnly) when ocr_available = true
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let img = pdf.add(
            b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
                .to_vec(),
        );
        let form = pdf.add(make_form_stream(
            b"q /Im1 Do Q",
            Some(&format!("<< /XObject << /Im1 {img} 0 R >> >>")),
        ));
        let c1 = pdf.add(make_stream_obj(b"BT /F1 12 Tf (FormPage1) Tj ET", false));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let c2 = pdf.add(make_stream_obj(b"/Fm1 Do", false));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /XObject << /Fm1 {form} 0 R >> >> /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &ctx_ocr,
                &mut emitter,
            )
            .expect("form-nested Do escalates");
        assert_eq!(
            out,
            ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly)
        );
        assert!(!emitter.is_committed());
        assert_eq!(sink.total_events, 0);
    }

    // 3. Inline image `BI ... ID ... EI` on page 2 with 0 text:
    //    - ocr_available = true -> Escalate(ScannedImageOnly) before commit
    //    - ocr_available = false -> extracts page 1 text
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let c1 = pdf.add(make_stream_obj(
            b"BT /F1 12 Tf (InlineImgPage1) Tj ET",
            false,
        ));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Resources << /Font << /F1 {font} 0 R >> >> /Contents {c1} 0 R >>"
        ));
        let c2 = pdf.add(make_stream_obj(
            b"q BI /W 1 /H 1 /CS /G /BPC 8 ID \x00 EI Q",
            false,
        ));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!("<< /Type /Pages /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink_ocr = CapturingSink::default();
        let mut emitter_ocr = AttemptEmitter::new(&mut sink_ocr, None);
        let out_ocr = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &ctx_ocr,
                &mut emitter_ocr,
            )
            .expect("inline image escalates when ocr_available");
        assert_eq!(
            out_ocr,
            ExtractOutcome::Escalate(EscalateReason::ScannedImageOnly)
        );
        assert!(!emitter_ocr.is_committed());
        assert_eq!(sink_ocr.total_events, 0);

        let mut sink_no = CapturingSink::default();
        let mut emitter_no = AttemptEmitter::new(&mut sink_no, None);
        let out_no = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &ctx_no_ocr,
                &mut emitter_no,
            )
            .expect("inline image completes when !ocr_available");
        assert!(matches!(out_no, ExtractOutcome::Completed { .. }));
        assert!(
            sink_no
                .chunks
                .iter()
                .any(|c| c.0.contains("InlineImgPage1"))
        );
    }

    // 4. Shared inherited logo `/Image` in parent `/Pages /Resources` + empty page 2 WITHOUT Do/BI:
    //    must complete in builtin.pdf.fast WITHOUT false escalation even when ocr_available = true!
    {
        let mut pdf = PdfBuilder::new();
        let root = pdf.alloc();
        let pages = pdf.alloc();
        let font = pdf.add(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_vec(),
        );
        let logo = pdf.add(
            b"<< /Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\x00\nendstream"
                .to_vec(),
        );
        let c1 = pdf.add(make_stream_obj(
            b"q /Logo Do Q BT /F1 12 Tf (LogoDocPage1) Tj ET",
            false,
        ));
        let p1 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Contents {c1} 0 R >>"
        ));
        let c2 = pdf.add(make_stream_obj(b"q Q", false));
        let p2 = pdf.add(format!(
            "<< /Type /Page /Parent {pages} 0 R /Contents {c2} 0 R >>"
        ));
        pdf.set(
            pages,
            format!(
                "<< /Type /Pages /Resources << /Font << /F1 {font} 0 R >> /XObject << /Logo {logo} 0 R >> >> /Kids [{p1} 0 R {p2} 0 R] /Count 2 >>"
            ),
        );
        pdf.set(root, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
        let bytes = pdf.build_classic(root, None);

        let mut sink = CapturingSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let out = ext
            .extract(
                &mut ExtractInput::from_slice(&bytes),
                &ctx_ocr,
                &mut emitter,
            )
            .expect("inherited logo on empty page must not false-escalate");
        assert!(matches!(out, ExtractOutcome::Completed { .. }));
        assert!(sink.chunks.iter().any(|c| c.0.contains("LogoDocPage1")));
    }
}

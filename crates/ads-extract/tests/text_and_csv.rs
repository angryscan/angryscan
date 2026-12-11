use std::io::Cursor;
use std::sync::Arc;

use ads_extract::csv::{detect_delimiter, scan_stripe_speculative};
use ads_extract::{
    AttemptEmitter, CsvExtractor, DetectedSample, ExtractContext, ExtractError, ExtractEvent,
    ExtractInput, ExtractOutcome, ExtractRouteOutcome, ExtractSink, ExtractorCapabilities,
    ExtractorRegistry, ExtractorTier, FormatExtractor, MAX_QUOTED_FIELD_BYTES, OwnedRecordField,
    ProbeInfo, ProbeMatch, RandomAccessSource, TextEncoding, TextExtractor, UTF8_BAD_BYTE_MARKER,
    decode_chunk_with_map, decode_slice_with_map, detect_text_encoding, sanitize_utf8_with_sub,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_sink::{SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, ReadPlan};
use encoding_rs::{KOI8_R, SHIFT_JIS, WINDOWS_1251, WINDOWS_1252};

type CapturedTextChunk = (String, Vec<LocatorSegment>, Option<u64>, Option<String>);
type StructuralSnapshot = (StructuralUnit, u64, Option<u64>);

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<CapturedTextChunk>,
    records: Vec<Vec<OwnedRecordField>>,
    progress: Vec<(u64, Option<StructuralSnapshot>)>,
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
            ExtractEvent::ChildStream { .. } => {}
        }
        Ok(())
    }
}

struct SharedBytesSource(Vec<u8>);

impl RandomAccessSource for SharedBytesSource {
    fn len(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.0.len() || buf.is_empty() {
            return Ok(0);
        }
        let avail = &self.0[start..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        Ok(n)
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

fn encode_utf16(text: &str, big_endian: bool, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(if big_endian { &[0xFE, 0xFF] } else { &[0xFF, 0xFE] });
    }
    for unit in text.encode_utf16() {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

#[test]
fn dirty_utf8_replaces_bad_byte_with_1_byte_0x1a_preserving_1_to_1_file_byte_range() {
    let mut raw = Vec::new();
    raw.extend_from_slice("Карта клиента: ".as_bytes());
    let bad_pos = raw.len();
    raw.push(0xFF);
    let card_pos = raw.len();
    let card = b"4111222233334444";
    raw.extend_from_slice(card);

    let sanitized = sanitize_utf8_with_sub(&raw);
    assert_eq!(sanitized.len(), raw.len());
    assert_eq!(sanitized.as_bytes()[bad_pos], UTF8_BAD_BYTE_MARKER);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());
    let head = &raw[..raw.len().min(8192)];
    let info = ProbeInfo::new(head)
        .with_file_name("cards.txt")
        .with_total_len(raw.len() as u64);

    // Verify Slice, RandomAccessSource, and Sequential streams all produce identical 1:1 offsets.
    for mode in 0..3 {
        let mut sink = CapturingSink::default();
        let mut cursor_data;
        let mut input = match mode {
            0 => ExtractInput::from_slice(&raw),
            1 => ExtractInput::from_random_access(Arc::new(SharedBytesSource(raw.clone()))),
            _ => {
                cursor_data = Cursor::new(raw.clone());
                ExtractInput::from_sequential(&mut cursor_data, Some(raw.len() as u64))
            }
        };

        let outcome = registry
            .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
            .expect("dirty UTF-8 extraction must succeed");
        assert!(matches!(
            outcome,
            ExtractRouteOutcome::Completed {
                ref extractor_id,
                estimated: false,
                ..
            } if extractor_id == "builtin.text"
        ));

        let combined_text: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
        assert_eq!(combined_text.len(), raw.len());
        assert_eq!(combined_text.as_bytes()[bad_pos], 0x1A);

        let found_card = combined_text
            .find("4111222233334444")
            .expect("card number must appear in decoded text");
        assert_eq!(found_card, card_pos);
        assert_eq!(&raw[found_card..found_card + card.len()], card);

        assert_eq!(
            sink.chunks[0].1,
            vec![LocatorSegment::FileByteRange {
                start: 0,
                end: raw.len() as u64,
            }]
        );
    }

    // Also verify pure ASCII with isolated `0xFF` before a card number stays 1:1 UTF-8.
    let ascii_dirty = b"client=Ivanov, card=\xFF4111222233334444";
    let mut sink = CapturingSink::default();
    let info_ascii = ProbeInfo::new(ascii_dirty).with_extension("log");
    let mut input = ExtractInput::from_slice(ascii_dirty);
    let outcome = registry
        .extract_with_escalation(&info_ascii, &mut input, &ctx, &mut sink)
        .expect("ascii dirty utf8 extraction must succeed");
    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            encoding: Some(ref enc),
            ..
        } if enc == "UTF-8"
    ));
    assert_eq!(sink.chunks[0].0.len(), ascii_dirty.len());
    let off = sink.chunks[0].0.find("4111222233334444").unwrap();
    assert_eq!(&ascii_dirty[off..off + 16], b"4111222233334444");
}

struct EncodingCase<'a> {
    raw: &'a [u8],
    expected_enc_name: &'a str,
    expected_enc: TextEncoding,
    needle_name: &'a str,
    needle_card: &'a str,
    bom_len: usize,
}

fn verify_encoding_case(
    registry: &ExtractorRegistry,
    ctx: &ExtractContext<'_>,
    case: &EncodingCase<'_>,
) {
    let raw = case.raw;
    let mut sink = CapturingSink::default();
    let info = ProbeInfo::new(&raw[..raw.len().min(8192)])
        .with_file_name("report.txt")
        .with_total_len(raw.len() as u64);
    let mut input = ExtractInput::from_random_access(Arc::new(SharedBytesSource(raw.to_vec())));
    let outcome = registry
        .extract_with_escalation(&info, &mut input, ctx, &mut sink)
        .expect("transcoded extraction must succeed");

    assert_eq!(
        outcome,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("builtin.text"),
            format: String::from("text"),
            tier: ads_extract::ExtractorTier::BuiltinStandard,
            estimated: false,
            encoding: Some(case.expected_enc_name.to_string()),
        }
    );

    let full_text: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(
        full_text.contains(case.needle_name),
        "missing {} in {}",
        case.needle_name,
        case.expected_enc_name
    );
    assert!(
        full_text.contains(case.needle_card),
        "missing {} in {}",
        case.needle_card,
        case.expected_enc_name
    );

    let decoded = decode_slice_with_map(&raw[case.bom_len..], case.bom_len as u64, case.expected_enc);
    assert_eq!(decoded.text, full_text);

    for needle in [case.needle_name, case.needle_card] {
        let u_start = decoded.text.find(needle).unwrap();
        let u_end = u_start + needle.len();
        let (raw_s, raw_e) = decoded.map_utf8_span_to_raw(u_start, u_end);
        let raw_slice =
            &raw[usize::try_from(raw_s).unwrap()..usize::try_from(raw_e).unwrap()];

        let redecoded = decode_slice_with_map(raw_slice, raw_s, case.expected_enc);
        assert_eq!(
            redecoded.text, needle,
            "reverse map mismatch for {needle} in {}",
            case.expected_enc_name
        );
        assert_eq!(
            decoded.file_byte_range(u_start, u_end),
            LocatorSegment::FileByteRange {
                start: raw_s,
                end: raw_e,
            }
        );
    }

    if full_text.contains('😀') {
        let u_start = decoded.text.find('😀').unwrap();
        let u_end = u_start + '😀'.len_utf8();
        let (raw_s, raw_e) = decoded.map_utf8_span_to_raw(u_start, u_end);
        assert_eq!(raw_e - raw_s, 4);
        let redecoded = decode_slice_with_map(
            &raw[usize::try_from(raw_s).unwrap()..usize::try_from(raw_e).unwrap()],
            raw_s,
            case.expected_enc,
        );
        assert_eq!(redecoded.text, "😀");
    }
}

#[test]
fn decodes_cp1251_koi8r_windows1252_utf16le_utf16be_with_exact_reverse_offset_map() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    let ru_sample = "Клиент: Иванов Иван Иванович, телефон +79991234567, карта 4111222233334444, паспорт 4501 123456";
    let (cp1251_bytes, _, had_err1) = WINDOWS_1251.encode(ru_sample);
    assert!(!had_err1);
    let (koi8r_bytes, _, had_err2) = KOI8_R.encode(ru_sample);
    assert!(!had_err2);

    let win1252_sample = "Customer: José Müller, café résumé €100, Straße 12, card 5500112233445566";
    let (win1252_bytes, _, had_err3) = WINDOWS_1252.encode(win1252_sample);
    assert!(!had_err3);

    let utf16_sample = "Клиент: Петров Пётр, карта 4276123456789012 😀";
    let utf16_little_bom = encode_utf16(utf16_sample, false, true);
    let utf16_big_bom = encode_utf16(utf16_sample, true, true);
    let utf16_little_plain = encode_utf16("Client: Ivanov, card 4111222233334444", false, false);
    let utf16_big_plain = encode_utf16("Client: Ivanov, card 4111222233334444", true, false);

    let cases = [
        EncodingCase {
            raw: cp1251_bytes.as_ref(),
            expected_enc_name: "windows-1251",
            expected_enc: TextEncoding::Windows1251,
            needle_name: "Иванов",
            needle_card: "4111222233334444",
            bom_len: 0,
        },
        EncodingCase {
            raw: koi8r_bytes.as_ref(),
            expected_enc_name: "KOI8-R",
            expected_enc: TextEncoding::Koi8R,
            needle_name: "Иванов",
            needle_card: "4111222233334444",
            bom_len: 0,
        },
        EncodingCase {
            raw: win1252_bytes.as_ref(),
            expected_enc_name: "windows-1252",
            expected_enc: TextEncoding::Windows1252,
            needle_name: "Müller",
            needle_card: "5500112233445566",
            bom_len: 0,
        },
        EncodingCase {
            raw: &utf16_little_bom,
            expected_enc_name: "UTF-16LE",
            expected_enc: TextEncoding::Utf16Le,
            needle_name: "Петров",
            needle_card: "4276123456789012",
            bom_len: 2,
        },
        EncodingCase {
            raw: &utf16_big_bom,
            expected_enc_name: "UTF-16BE",
            expected_enc: TextEncoding::Utf16Be,
            needle_name: "Петров",
            needle_card: "4276123456789012",
            bom_len: 2,
        },
        EncodingCase {
            raw: &utf16_little_plain,
            expected_enc_name: "UTF-16LE",
            expected_enc: TextEncoding::Utf16Le,
            needle_name: "Ivanov",
            needle_card: "4111222233334444",
            bom_len: 0,
        },
        EncodingCase {
            raw: &utf16_big_plain,
            expected_enc_name: "UTF-16BE",
            expected_enc: TextEncoding::Utf16Be,
            needle_name: "Ivanov",
            needle_card: "4111222233334444",
            bom_len: 0,
        },
    ];

    for case in &cases {
        verify_encoding_case(&registry, &ctx, case);
    }
}

#[test]
fn binary_detection_and_fast_scan_work_for_text() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // NUL bytes in non-UTF-16 file -> BinaryUnsupported
    let binary = b"ELF\x00\x01\x02\x03\x00\x00\xff\xfe\x00\x00\x01\x02\x03";
    let mut sink = CapturingSink::default();
    let info = ProbeInfo::new(binary).with_extension("txt");
    let mut input = ExtractInput::from_slice(binary);
    let outcome = registry
        .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
        .unwrap();
    assert_eq!(
        outcome,
        ExtractRouteOutcome::Skipped(SkipReason::BinaryUnsupported)
    );
    assert_eq!(sink.chunks.len(), 0);

    // Direct call on TextExtractor also returns Skipped(BinaryUnsupported).
    let ext = TextExtractor::new();
    assert_eq!(ext.probe(&info), ProbeMatch::None);

    // FastScan on RandomAccess
    let mut large_text = Vec::new();
    for i in 0..2000 {
        large_text.extend_from_slice(format!("line {i:04}: 4111222233334444\n").as_bytes());
    }
    let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 42,
        num_windows: 2,
        window_size: 256,
    });
    let mut fast_sink = CapturingSink::default();
    let fast_info = ProbeInfo::new(&large_text[..8192])
        .with_extension("txt")
        .with_total_len(large_text.len() as u64);
    let mut fast_input =
        ExtractInput::from_random_access(Arc::new(SharedBytesSource(large_text.clone())));
    let fast_outcome = registry
        .extract_with_escalation(&fast_info, &mut fast_input, &fast_ctx, &mut fast_sink)
        .unwrap();
    assert!(matches!(
        fast_outcome,
        ExtractRouteOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    let total_emitted: usize = fast_sink.chunks.iter().map(|(t, ..)| t.len()).sum();
    assert!(total_emitted <= 2 * 256);
    assert!(total_emitted >= 2 * 240);

    // FastScan on Sequential reads `num_windows * window_size` prefix with `estimated = true`.
    let mut seq_sink = CapturingSink::default();
    let mut cursor = Cursor::new(large_text.clone());
    let mut seq_input = ExtractInput::from_sequential(&mut cursor, None);
    let seq_outcome = registry
        .extract_with_escalation(&fast_info, &mut seq_input, &fast_ctx, &mut seq_sink)
        .unwrap();
    assert!(matches!(
        seq_outcome,
        ExtractRouteOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    let seq_emitted: usize = seq_sink.chunks.iter().map(|(t, ..)| t.len()).sum();
    assert!(seq_emitted <= 2 * 256);
    assert!(seq_emitted >= 2 * 250);
}

#[test]
fn csv_and_tsv_autodetect_delimiters_bom_headers_and_exact_locators() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // 1. Comma-separated with UTF-8 BOM, plain, quoted without `""`, and quoted WITH `""`
    let mut csv_bytes = vec![0xEF, 0xBB, 0xBF];
    let body = "name,card,note\r\nIvan,\"4111222233334444\",\"note \"\"VIP\"\" 5555\"\r\nAnna,4276000011112222,clean\r\n";
    csv_bytes.extend_from_slice(body.as_bytes());

    let mut sink = CapturingSink::default();
    let info = ProbeInfo::new(&csv_bytes)
        .with_file_name("clients.csv")
        .with_total_len(csv_bytes.len() as u64);
    let mut input = ExtractInput::from_slice(&csv_bytes);
    let outcome = registry
        .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
        .unwrap();

    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ref format,
            estimated: false,
            ..
        } if extractor_id == "builtin.csv" && format == "csv"
    ));

    assert_eq!(sink.records.len(), 2);

    // Row 1 (index 1): Ivan, "4111222233334444", "note ""VIP"" 5555"
    let r1 = &sink.records[0];
    assert_eq!(r1[0].name, "name");
    assert_eq!(r1[0].value, "Ivan");
    assert_eq!(r1[0].locator_segments.len(), 1);
    if let LocatorSegment::FileByteRange { start, end } = r1[0].locator_segments[0] {
        let s = usize::try_from(start).unwrap();
        let e = usize::try_from(end).unwrap();
        assert_eq!(&csv_bytes[s..e], b"Ivan");
    } else {
        panic!("expected FileByteRange for unquoted cell");
    }

    // Quoted cell WITHOUT `""`: flat `[FileByteRange]` pointing to content inside quotes
    assert_eq!(r1[1].name, "card");
    assert_eq!(r1[1].value, "4111222233334444");
    assert_eq!(r1[1].locator_segments.len(), 1);
    if let LocatorSegment::FileByteRange { start, end } = r1[1].locator_segments[0] {
        let s = usize::try_from(start).unwrap();
        let e = usize::try_from(end).unwrap();
        assert_eq!(&csv_bytes[s..e], b"4111222233334444");
    } else {
        panic!("expected flat FileByteRange for quoted cell without escaped quotes");
    }

    // Quoted cell WITH `""`: `[SpreadsheetCell { sheet: "csv", row: 1, col: 2 }, FileByteRange]`
    assert_eq!(r1[2].name, "note");
    assert_eq!(r1[2].value, "note \"VIP\" 5555");
    assert_eq!(r1[2].locator_segments.len(), 2);
    assert_eq!(
        r1[2].locator_segments[0],
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("csv"),
            row: 1,
            col: 2,
        }
    );
    if let LocatorSegment::FileByteRange { start, end } = r1[2].locator_segments[1] {
        let s = usize::try_from(start).unwrap();
        let e = usize::try_from(end).unwrap();
        assert_eq!(&csv_bytes[s..e], b"\"note \"\"VIP\"\" 5555\"");
    } else {
        panic!("expected raw FileByteRange as second segment");
    }

    // Progress must include StructuralUnit::Rows = 2
    assert!(sink.progress.iter().any(|(_, st)| {
        matches!(st, Some((StructuralUnit::Rows, 2, None)))
    }));

    // 2. Semicolon `;`, Tab `\t`, Pipe `|` auto-detection (even without extension!)
    for (delim, sample, ext) in [
        (';', b"id;email;snils\n1;a@b.ru;112-233-445 95\n2;c@d.ru;123-456-789 00\n".as_slice(), "csv"),
        ('\t', b"id\temail\tsnils\n1\ta@b.ru\t112-233-445 95\n2\tc@d.ru\t123-456-789 00\n".as_slice(), "tsv"),
        ('|', b"id|email|snils\n1|a@b.ru|112-233-445 95\n2|c@d.ru|123-456-789 00\n".as_slice(), "csv"),
    ] {
        let mut d_sink = CapturingSink::default();
        let d_info = ProbeInfo::new(sample).with_extension(ext);
        let mut d_input = ExtractInput::from_slice(sample);
        let d_out = registry
            .extract_with_escalation(&d_info, &mut d_input, &ctx, &mut d_sink)
            .unwrap();
        assert!(d_out.is_completed(), "failed for delimiter {delim:?}");
        assert_eq!(d_sink.records.len(), 2);
        assert_eq!(d_sink.records[0][1].name, "email");
        assert_eq!(d_sink.records[0][1].value, "a@b.ru");
        assert_eq!(d_sink.records[1][2].name, "snils");
        assert_eq!(d_sink.records[1][2].value, "123-456-789 00");
    }
}

#[test]
fn speculative_csv_striping_matches_sequential_100_percent_with_boundary_multiline_quotes() {
    // Construct a CSV (~96 KiB) with stripe size = 4096 bytes so dozens of boundaries occur,
    // deliberately placing multiline quoted cells, `""` escapes, and `\r\n` right across 4096-byte seams!
    let mut csv = Vec::from(&b"\xEF\xBB\xBFuser,card,comment\r\n"[..]);
    let mut row_num = 1usize;
    while csv.len() < 96 * 1024 {
        if row_num % 7 == 0 {
            // Pad so the next multiline quoted cell likely straddles a 4096-byte stripe boundary.
            let target_boundary = ((csv.len() / 4096) + 1) * 4096;
            if target_boundary > csv.len() && target_boundary - csv.len() < 120 {
                let pad_len = target_boundary - csv.len() - 10;
                let pad = "x".repeat(pad_len);
                csv.extend_from_slice(format!("u{row_num},4111000011112222,\"{pad}\nline2\n\"\"quoted\"\" end\"\r\n").as_bytes());
                row_num += 1;
                continue;
            }
        }
        if row_num % 11 == 0 {
            csv.extend_from_slice(
                format!("u{row_num},\"5500112233445566\",\"multi\nline\r\nwith \"\"esc\"\"\"\r\n")
                    .as_bytes(),
            );
        } else {
            csv.extend_from_slice(
                format!("u{row_num},4111222233334444,plain_row_{row_num}\n").as_bytes(),
            );
        }
        row_num += 1;
    }

    // Also test a dedicated `""` split right on a stripe boundary (4096 bytes after BOM=3 -> offset 4099).
    let mut split_escape_csv = Vec::from(&b"id,note\n"[..]);
    let prefix_pad_len = 4096 - split_escape_csv.len() - 5; // `"id,"` + `"abc` -> first `"` of `""` lands at index 4095!
    split_escape_csv.extend_from_slice(b"1,\"");
    split_escape_csv.extend(std::iter::repeat_n(b'a', prefix_pad_len));
    split_escape_csv.extend_from_slice(b"\"\"after\nnewline\"\n2,tail_row\n");
    // Pad past 8 KiB so striping triggers on multiple stripes.
    for k in 3..500 {
        split_escape_csv.extend_from_slice(format!("{k},row_{k}\n").as_bytes());
    }

    for (ds_idx, dataset) in [csv, split_escape_csv].into_iter().enumerate() {
        let ctx = ExtractContext::new(test_governor());
        let seq_extractor = CsvExtractor::new(); // threshold = 32 MiB -> runs sequential
        let striped_extractor = CsvExtractor::with_striping_config(1024, 4096); // threshold = 1 KiB, stripe = 4 KiB

        let mut seq_sink = CapturingSink::default();
        let mut seq_input = ExtractInput::from_slice(&dataset);
        let mut seq_emitter = ads_extract::AttemptEmitter::new(&mut seq_sink, None);
        let seq_out = seq_extractor
            .extract(&mut seq_input, &ctx, &mut seq_emitter)
            .unwrap();
        assert!(matches!(
            seq_out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ));

        let mut striped_sink = CapturingSink::default();
        let mut striped_input =
            ExtractInput::from_random_access(Arc::new(SharedBytesSource(dataset.clone())));
        let mut striped_emitter = ads_extract::AttemptEmitter::new(&mut striped_sink, None);
        let striped_out = striped_extractor
            .extract(&mut striped_input, &ctx, &mut striped_emitter)
            .unwrap();
        assert!(matches!(
            striped_out,
            ExtractOutcome::Completed {
                estimated: false,
                ..
            }
        ));

        if striped_sink.records != seq_sink.records {
            for (i, (s, q)) in striped_sink
                .records
                .iter()
                .zip(seq_sink.records.iter())
                .enumerate()
            {
                assert_eq!(
                    s,
                    q,
                    "ds={ds_idx} first diff at row {i} (striped_len={}, seq_len={})",
                    striped_sink.records.len(),
                    seq_sink.records.len()
                );
            }
        }
        assert_eq!(
            striped_sink.records.len(),
            seq_sink.records.len(),
            "ds={ds_idx} row count mismatch between striped and sequential CSV"
        );
        assert_eq!(
            striped_sink.records, seq_sink.records,
            "striped CSV records/locators must match sequential 100%"
        );
    }

    // Verify dual-hypothesis `scan_stripe_speculative` API directly for `false` and `true`.
    let stripe_sample = b"still in quote\"\nnext_a,next_b\n";
    let headers = vec![String::from("col1"), String::from("col2")];
    let spec_false = scan_stripe_speculative(stripe_sample, 4096, b',', &headers, false, true);
    let spec_true = scan_stripe_speculative(stripe_sample, 4096, b',', &headers, true, true);
    assert!(!spec_false.assumed_in_quotes);
    assert!(spec_true.assumed_in_quotes);
    assert_eq!(spec_true.complete_rows.len(), 1);
    assert_eq!(spec_true.complete_rows[0].fields[0].value, "next_a");
    assert_eq!(spec_true.complete_rows[0].fields[1].value, "next_b");
}

#[test]
fn broken_csv_with_unclosed_quote_exceeding_1mib_recovers_without_oom() {
    assert_eq!(MAX_QUOTED_FIELD_BYTES, 1024 * 1024);

    // Case 1: Single-line > 1.2 MiB unclosed quoted blob with no `\n`, followed by `\n` and valid PII rows.
    let mut single_line_broken = Vec::from(&b"name,card\n\"broken_blob_"[..]);
    single_line_broken.extend(std::iter::repeat_n(b'A', MAX_QUOTED_FIELD_BYTES + 200_000));
    single_line_broken.extend_from_slice(b"\nIvanov,4111222233334444\nPetrov,5500112233445566\n");

    // Case 2: Unclosed quote followed by > 1.2 MiB of normal CSV lines containing `\n`, then PII rows.
    let mut multiline_broken = Vec::from(&b"name,card\n\"unclosed_start,4000111122223333\n"[..]);
    let mut filler_idx = 0usize;
    while multiline_broken.len() < MAX_QUOTED_FIELD_BYTES + 200_000 {
        multiline_broken.extend_from_slice(format!("filler_{filler_idx},val_{filler_idx}\n").as_bytes());
        filler_idx += 1;
    }
    multiline_broken.extend_from_slice(b"Sidorov,4276123456789012\n");

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    for (case_idx, data) in [&single_line_broken, &multiline_broken].into_iter().enumerate() {
        let expected_name = if case_idx == 0 { "Ivanov" } else { "Sidorov" };
        let expected_card = if case_idx == 0 {
            "4111222233334444"
        } else {
            "4276123456789012"
        };

        // Test Slice, RandomAccessSource, and Sequential streams.
        for mode in 0..3 {
            let mut sink = CapturingSink::default();
            let info = ProbeInfo::new(&data[..data.len().min(8192)])
                .with_file_name("broken.csv")
                .with_total_len(data.len() as u64);
            let mut seq_cursor;
            let mut input = match mode {
                0 => ExtractInput::from_slice(data),
                1 => ExtractInput::from_random_access(Arc::new(SharedBytesSource(data.clone()))),
                _ => {
                    seq_cursor = Cursor::new(data.clone());
                    ExtractInput::from_sequential(&mut seq_cursor, Some(data.len() as u64))
                }
            };

            let outcome = registry
                .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
                .expect("broken CSV must recover cleanly without OOM");
            assert!(outcome.is_completed());

            let found = sink.records.iter().any(|row| {
                row.len() >= 2 && row[0].value == expected_name && row[1].value == expected_card
            });
            assert!(
                found,
                "failed to recover PII row ({expected_name}, {expected_card}) in case {case_idx} mode {mode}"
            );
        }
    }

    // Also test speculative striping across a > 1 MiB unclosed quote!
    let striped_csv = CsvExtractor::with_striping_config(64 * 1024, 512 * 1024);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_random_access(Arc::new(SharedBytesSource(single_line_broken)));
    let mut emitter = ads_extract::AttemptEmitter::new(&mut sink, None);
    let outcome = striped_csv.extract(&mut input, &ctx, &mut emitter).unwrap();
    assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
    assert!(sink
        .records
        .iter()
        .any(|row| row.len() >= 2 && row[0].value == "Ivanov" && row[1].value == "4111222233334444"));
}

#[test]
fn csv_fast_scan_preserves_headers_and_marks_estimated() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut csv = Vec::from(&b"user,card\n"[..]);
    for i in 0..5000 {
        csv.extend_from_slice(format!("user_{i:04},4111222233334444\n").as_bytes());
    }

    let ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 7,
        num_windows: 2,
        window_size: 512,
    });
    let head = csv[..8192].to_vec();
    let info = ProbeInfo::new(&head)
        .with_extension("csv")
        .with_total_len(csv.len() as u64);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_random_access(Arc::new(SharedBytesSource(csv)));
    let outcome = registry
        .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
        .unwrap();

    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            estimated: true,
            ..
        }
    ));
    assert_ne!(sink.records.len(), 0);
    assert!(sink.records.len() < 5000);
    assert_eq!(sink.records[0][0].name, "user");
    assert_eq!(sink.records[0][1].name, "card");
}

#[test]
fn utf8_multibyte_and_dirty_byte_across_256kib_chunk_boundary_stay_exact() {
    let mut raw = vec![b'a'; ads_extract::TEXT_CHUNK_BYTES - 1];
    // Split 2-byte UTF-8 Cyrillic `'Я'` across the 256 KiB chunk boundary, followed by `0xFF` + card.
    raw.extend_from_slice("Я".as_bytes());
    raw.push(0xFF);
    let card_offset = raw.len();
    raw.extend_from_slice(b"4111222233334444");

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());
    let info = ProbeInfo::new(&raw[..8192])
        .with_extension("txt")
        .with_total_len(raw.len() as u64);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_random_access(Arc::new(SharedBytesSource(raw.clone())));
    let outcome = registry
        .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(outcome.is_completed());
    assert!(sink.chunks.len() >= 2);

    let full_text: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert_eq!(full_text.len(), raw.len());
    assert!(full_text.contains('Я'));
    assert_eq!(full_text.find("4111222233334444"), Some(card_offset));
    assert_eq!(
        &raw[card_offset..card_offset + 16],
        b"4111222233334444"
    );
}

#[test]
fn speculative_csv_handles_literal_quote_in_unquoted_seam_and_blank_leading_stripe() {
    // 1. Literal quote inside an unquoted field before a multiline quoted row on stripe 1,
    //    and an unquoted field split right before `"` across the 64-byte stripe boundary.
    let mut ds1 = Vec::from(&b"id,val\n"[..]);
    ds1.extend_from_slice(b"1,foo\"bar\n2,\"a\nb\"\n3,ok_row_after\n");
    while ds1.len() < 128 {
        ds1.extend_from_slice(b"9,tail\n");
    }

    // Place `1,foo` at end of 64-byte stripe 0 and `"bar\n2,"a\nb"\n3,ok\n` at start of stripe 1.
    let mut ds2 = Vec::from(&b"id,val\n"[..]);
    let pad = 64 - ds2.len() - b"1,foo".len();
    ds2.extend_from_slice(&vec![b'\n'; pad]);
    ds2.extend_from_slice(b"1,foo\"bar\n2,\"a\nb\"\n3,ok_mid_seam\n");

    // 2. Stripe 0 contains ONLY blank lines; headers live in stripe 1.
    let mut ds3 = vec![b'\n'; 80];
    ds3.extend_from_slice(b"user,card\nIvan,4111222233334444\nAnna,5500112233445566\n");

    let ctx = ExtractContext::new(test_governor());
    let seq_extractor = CsvExtractor::new();
    let striped_extractor = CsvExtractor::with_striping_config(32, 64);

    for dataset in [ds1, ds2, ds3] {
        let mut seq_sink = CapturingSink::default();
        let mut seq_input = ExtractInput::from_slice(&dataset);
        let mut seq_emitter = AttemptEmitter::new(&mut seq_sink, None);
        seq_extractor
            .extract(&mut seq_input, &ctx, &mut seq_emitter)
            .unwrap();

        let mut striped_sink = CapturingSink::default();
        let mut striped_input =
            ExtractInput::from_random_access(Arc::new(SharedBytesSource(dataset)));
        let mut striped_emitter = AttemptEmitter::new(&mut striped_sink, None);
        striped_extractor
            .extract(&mut striped_input, &ctx, &mut striped_emitter)
            .unwrap();

        assert_eq!(striped_sink.records, seq_sink.records);
    }
}

#[test]
fn multi_stripe_and_streaming_csv_recover_from_over_2mib_single_line_unclosed_quote() {
    // > 2.2 MiB single-line unclosed quote (exceeds MAX_QUOTED_FIELD_BYTES + SEQUENTIAL_CHUNK_BYTES = 1.5 MiB)
    // followed by a valid PII row in the very last chunk reaching EOF.
    let mut data = Vec::from(&b"name,card\n\"huge_unclosed_"[..]);
    data.extend(std::iter::repeat_n(b'X', 2 * 1024 * 1024 + 256 * 1024));
    data.extend_from_slice(b"\nFinalPii,4111222233334444\n");

    let ctx = ExtractContext::new(test_governor());

    // 1. RandomAccess streaming path (`extract_random_access_streaming` via default 32 MiB threshold)
    let streaming_csv = CsvExtractor::new();
    let mut stream_sink = CapturingSink::default();
    let mut stream_input =
        ExtractInput::from_random_access(Arc::new(SharedBytesSource(data.clone())));
    let mut stream_emitter = AttemptEmitter::new(&mut stream_sink, None);
    streaming_csv
        .extract(&mut stream_input, &ctx, &mut stream_emitter)
        .unwrap();
    assert!(stream_sink
        .records
        .iter()
        .any(|r| r.len() >= 2 && r[0].value == "FinalPii" && r[1].value == "4111222233334444"));

    // 2. Speculative striped path across many 256 KiB stripes (`> 2 MiB` without `\n`)
    let striped_csv = CsvExtractor::with_striping_config(64 * 1024, 256 * 1024);
    let mut striped_sink = CapturingSink::default();
    let mut striped_input =
        ExtractInput::from_random_access(Arc::new(SharedBytesSource(data.clone())));
    let mut striped_emitter = AttemptEmitter::new(&mut striped_sink, None);
    striped_csv
        .extract(&mut striped_input, &ctx, &mut striped_emitter)
        .unwrap();
    assert!(striped_sink
        .records
        .iter()
        .any(|r| r.len() >= 2 && r[0].value == "FinalPii" && r[1].value == "4111222233334444"));

    // 3. Sequential stream path
    let mut seq_sink = CapturingSink::default();
    let mut cursor = Cursor::new(data);
    let mut seq_input = ExtractInput::from_sequential(&mut cursor, None);
    let mut seq_emitter = AttemptEmitter::new(&mut seq_sink, None);
    streaming_csv
        .extract(&mut seq_input, &ctx, &mut seq_emitter)
        .unwrap();
    assert!(seq_sink
        .records
        .iter()
        .any(|r| r.len() >= 2 && r[0].value == "FinalPii" && r[1].value == "4111222233334444"));
}

#[test]
fn probe_tiers_allow_extension_only_formats_and_detect_quoted_csv_delimiters() {
    struct MockYamlExtensionOnly;
    impl FormatExtractor for MockYamlExtensionOnly {
        fn capabilities(&self) -> ExtractorCapabilities {
            ExtractorCapabilities::new("builtin.yaml", "yaml", ExtractorTier::BuiltinStandard)
                .with_priority(60)
                .with_extensions(["yaml", "yml"])
        }

        fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
            if info
                .effective_extension()
                .is_some_and(|e| e == "yaml" || e == "yml")
            {
                ProbeMatch::ExtensionOnly
            } else {
                ProbeMatch::None
            }
        }

        fn extract(
            &self,
            _input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            _emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            Ok(ExtractOutcome::Completed {
                estimated: false,
                encoding: Some(String::from("UTF-8")),
            })
        }
    }

    let mut registry = ExtractorRegistry::with_builtin_extractors();
    registry.register(Arc::new(MockYamlExtensionOnly));

    let yaml_sample = b"user: Ivanov\ncard: 4111222233334444\n";
    let yaml_info = ProbeInfo::new(yaml_sample).with_file_name("config.yaml");
    let chain = registry.escalation_chain(&yaml_info);
    assert_eq!(chain[0].capabilities.id, "builtin.yaml");

    // Single-column `.csv` has no Magic structure -> ExtensionOnly, yet still beats TextExtractor (50 < 200).
    let single_col_csv = b"card\n4111222233334444\n";
    let csv_info = ProbeInfo::new(single_col_csv).with_extension("csv");
    assert_eq!(CsvExtractor::new().probe(&csv_info), ProbeMatch::ExtensionOnly);
    assert_eq!(TextExtractor::new().probe(&csv_info), ProbeMatch::ExtensionOnly);
    assert_eq!(registry.escalation_chain(&csv_info)[0].capabilities.id, "builtin.csv");

    // Quoted comma inside column 2 of a semicolon CSV must not break delimiter auto-detection.
    let semi_quoted = b"id;address;card\n1;\"Moscow, Russia\";4111222233334444\n2;\"SPb, Nevsky\";5500112233445566\n";
    assert_eq!(detect_delimiter(semi_quoted, false), b';');
    let semi_info = ProbeInfo::new(semi_quoted);
    assert_eq!(CsvExtractor::new().probe(&semi_info), ProbeMatch::Magic);
}

#[test]
fn utf16_without_bom_rejects_binary_control_units_and_generic_decode_carries_incomplete_lead() {
    // F6: alternating NULs with control bytes [0x01, 0x00, 0x02, 0x00, ...] is binary, not UTF-16.
    let bin_u16 = [0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00];
    assert_eq!(detect_text_encoding(&bin_u16, false), DetectedSample::Binary);

    // F7: Shift_JIS mixed ASCII + multi-byte + trailing incomplete lead byte `0x82`.
    let sjis_chunk = b"a\x82\xA0\x82";
    let (decoded, consumed) =
        decode_chunk_with_map(sjis_chunk, 10, TextEncoding::Other(SHIFT_JIS), false);
    assert_eq!(decoded.text, "aあ");
    assert_eq!(consumed, 3);
    assert_eq!(decoded.map_utf8_span_to_raw(0, 1), (10, 11));
    assert_eq!(decoded.map_utf8_span_to_raw(1, 1 + "あ".len()), (11, 13));

    // F8: FastScan window ending mid-UTF-8 char does not emit an extra trailing `0x1A` chunk.
    let mut utf8_data = vec![b'a'; 199];
    utf8_data.extend_from_slice("Я".as_bytes()); // bytes 199..201
    utf8_data.extend_from_slice(&vec![b'b'; 800]);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 2,
        window_size: 200,
    });
    let info = ProbeInfo::new(&utf8_data)
        .with_extension("txt")
        .with_total_len(utf8_data.len() as u64);
    for mode in 0..2 {
        let mut sink = CapturingSink::default();
        let mut input = if mode == 0 {
            ExtractInput::from_slice(&utf8_data)
        } else {
            ExtractInput::from_random_access(Arc::new(SharedBytesSource(utf8_data.clone())))
        };
        let out = registry
            .extract_with_escalation(&info, &mut input, &fast_ctx, &mut sink)
            .unwrap();
        assert!(out.is_completed());
        for (chunk, ..) in &sink.chunks {
            assert!(
                !chunk.contains(char::from(UTF8_BAD_BYTE_MARKER)),
                "unexpected 0x1A replacement in FastScan window: {chunk:?}"
            );
        }
    }

    // F9: BOM-only file emits Progress for BOM bytes on RandomAccess.
    let bom_only = [0xEF, 0xBB, 0xBF];
    let mut bom_sink = CapturingSink::default();
    let bom_info = ProbeInfo::new(&bom_only)
        .with_extension("txt")
        .with_total_len(bom_only.len() as u64);
    let mut bom_input = ExtractInput::from_slice(&bom_only);
    registry
        .extract_with_escalation(&bom_info, &mut bom_input, &ExtractContext::new(test_governor()), &mut bom_sink)
        .unwrap();
    let scanned_total: u64 = bom_sink.progress.iter().map(|(d, _)| *d).sum();
    assert_eq!(scanned_total, 3);
}

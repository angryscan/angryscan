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
use encoding_rs::{EUC_JP, GB18030, ISO_2022_JP, KOI8_R, SHIFT_JIS, WINDOWS_1251, WINDOWS_1252};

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
        out.extend_from_slice(if big_endian {
            &[0xFE, 0xFF]
        } else {
            &[0xFF, 0xFE]
        });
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

    let decoded =
        decode_slice_with_map(&raw[case.bom_len..], case.bom_len as u64, case.expected_enc);
    assert_eq!(decoded.text, full_text);

    for needle in [case.needle_name, case.needle_card] {
        let u_start = decoded.text.find(needle).unwrap();
        let u_end = u_start + needle.len();
        let (raw_s, raw_e) = decoded.map_utf8_span_to_raw(u_start, u_end);
        let raw_slice = &raw[usize::try_from(raw_s).unwrap()..usize::try_from(raw_e).unwrap()];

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

    let win1252_sample =
        "Customer: José Müller, café résumé €100, Straße 12, card 5500112233445566";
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
    assert!(
        sink.progress
            .iter()
            .any(|(_, st)| { matches!(st, Some((StructuralUnit::Rows, 2, None))) })
    );

    // 2. Semicolon `;`, Tab `\t`, Pipe `|` auto-detection (even without extension!)
    for (delim, sample, ext) in [
        (
            ';',
            b"id;email;snils\n1;a@b.ru;112-233-445 95\n2;c@d.ru;123-456-789 00\n".as_slice(),
            "csv",
        ),
        (
            '\t',
            b"id\temail\tsnils\n1\ta@b.ru\t112-233-445 95\n2\tc@d.ru\t123-456-789 00\n".as_slice(),
            "tsv",
        ),
        (
            '|',
            b"id|email|snils\n1|a@b.ru|112-233-445 95\n2|c@d.ru|123-456-789 00\n".as_slice(),
            "csv",
        ),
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
#[allow(clippy::too_many_lines)]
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
                csv.extend_from_slice(
                    format!("u{row_num},4111000011112222,\"{pad}\nline2\n\"\"quoted\"\" end\"\r\n")
                        .as_bytes(),
                );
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
        multiline_broken
            .extend_from_slice(format!("filler_{filler_idx},val_{filler_idx}\n").as_bytes());
        filler_idx += 1;
    }
    multiline_broken.extend_from_slice(b"Sidorov,4276123456789012\n");

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    for (case_idx, data) in [&single_line_broken, &multiline_broken]
        .into_iter()
        .enumerate()
    {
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
    let mut input =
        ExtractInput::from_random_access(Arc::new(SharedBytesSource(single_line_broken)));
    let mut emitter = ads_extract::AttemptEmitter::new(&mut sink, None);
    let outcome = striped_csv.extract(&mut input, &ctx, &mut emitter).unwrap();
    assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
    assert!(sink.records.iter().any(|row| row.len() >= 2
        && row[0].value == "Ivanov"
        && row[1].value == "4111222233334444"));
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
    assert_eq!(&raw[card_offset..card_offset + 16], b"4111222233334444");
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
    assert!(
        stream_sink
            .records
            .iter()
            .any(|r| r.len() >= 2 && r[0].value == "FinalPii" && r[1].value == "4111222233334444")
    );

    // 2. Speculative striped path across many 256 KiB stripes (`> 2 MiB` without `\n`)
    let striped_csv = CsvExtractor::with_striping_config(64 * 1024, 256 * 1024);
    let mut striped_sink = CapturingSink::default();
    let mut striped_input =
        ExtractInput::from_random_access(Arc::new(SharedBytesSource(data.clone())));
    let mut striped_emitter = AttemptEmitter::new(&mut striped_sink, None);
    striped_csv
        .extract(&mut striped_input, &ctx, &mut striped_emitter)
        .unwrap();
    assert!(
        striped_sink
            .records
            .iter()
            .any(|r| r.len() >= 2 && r[0].value == "FinalPii" && r[1].value == "4111222233334444")
    );

    // 3. Sequential stream path
    let mut seq_sink = CapturingSink::default();
    let mut cursor = Cursor::new(data);
    let mut seq_input = ExtractInput::from_sequential(&mut cursor, None);
    let mut seq_emitter = AttemptEmitter::new(&mut seq_sink, None);
    streaming_csv
        .extract(&mut seq_input, &ctx, &mut seq_emitter)
        .unwrap();
    assert!(
        seq_sink
            .records
            .iter()
            .any(|r| r.len() >= 2 && r[0].value == "FinalPii" && r[1].value == "4111222233334444")
    );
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
                detected_format: None,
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
    assert_eq!(
        CsvExtractor::new().probe(&csv_info),
        ProbeMatch::ExtensionOnly
    );
    assert_eq!(
        TextExtractor::new().probe(&csv_info),
        ProbeMatch::ExtensionOnly
    );
    assert_eq!(
        registry.escalation_chain(&csv_info)[0].capabilities.id,
        "builtin.csv"
    );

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
    assert_eq!(
        detect_text_encoding(&bin_u16, false),
        DetectedSample::Binary
    );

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
        .extract_with_escalation(
            &bom_info,
            &mut bom_input,
            &ExtractContext::new(test_governor()),
            &mut bom_sink,
        )
        .unwrap();
    let scanned_total: u64 = bom_sink.progress.iter().map(|(d, _)| *d).sum();
    assert_eq!(scanned_total, 3);
}

#[test]
fn csv_probe_does_not_hijack_rust_source_or_plain_text_with_occasional_commas() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // 1. Rust source code ending lines with `;` (empty trailing column if split by `;`)
    let rust_code = b"use std::io;\nuse std::fs;\nfn main() {}\n";
    let rust_info_no_ext = ProbeInfo::new(rust_code);
    assert_eq!(
        CsvExtractor::new().probe(&rust_info_no_ext),
        ProbeMatch::None
    );
    let rust_info_rs_ext = ProbeInfo::new(rust_code).with_file_name("main.rs");
    assert_eq!(
        CsvExtractor::new().probe(&rust_info_rs_ext),
        ProbeMatch::None
    );

    let mut rust_sink = CapturingSink::default();
    let mut rust_input = ExtractInput::from_slice(rust_code);
    let rust_out = registry
        .extract_with_escalation(&rust_info_no_ext, &mut rust_input, &ctx, &mut rust_sink)
        .unwrap();
    assert!(matches!(
        rust_out,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.text"
    ));

    // Also Rust code where all lines end with `;`
    let rust_all_semi = b"use std::io;\nuse std::fs;\nuse std::path::Path;\n";
    assert_eq!(
        CsvExtractor::new().probe(&ProbeInfo::new(rust_all_semi)),
        ProbeMatch::None
    );

    // 2. Plain text without extension with commas on lines 1 and 3, with PII on line 1.
    let plain_text = "Иванов И.И., карта 4111222233334444\nОбычная строка без запятых\nПетров П.П., телефон +79991234567\n".as_bytes();
    let plain_info = ProbeInfo::new(plain_text);
    assert_eq!(CsvExtractor::new().probe(&plain_info), ProbeMatch::None);

    let mut plain_sink = CapturingSink::default();
    let mut plain_input = ExtractInput::from_slice(plain_text);
    let plain_out = registry
        .extract_with_escalation(&plain_info, &mut plain_input, &ctx, &mut plain_sink)
        .unwrap();
    assert!(matches!(
        plain_out,
        ExtractRouteOutcome::Completed {
            ref extractor_id,
            ..
        } if extractor_id == "builtin.text"
    ));
    let combined: String = plain_sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(
        combined.contains("4111222233334444"),
        "PII on line 1 must not be lost: {combined:?}"
    );
    assert!(combined.contains("Иванов"));
}

#[test]
fn cp1251_csv_decodes_cyrillic_headers_and_values_without_0x1a_and_skips_utf16_in_csv_probe() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    let csv_text = "ФИО;Карта\r\nИванов;4111222233334444\r\n";
    let (cp1251_bytes, _, had_err) = WINDOWS_1251.encode(csv_text);
    assert!(!had_err);

    for mode in 0..3 {
        let mut sink = CapturingSink::default();
        let info = ProbeInfo::new(cp1251_bytes.as_ref())
            .with_file_name("clients.csv")
            .with_total_len(cp1251_bytes.len() as u64);
        let mut cursor_data;
        let mut input = match mode {
            0 => ExtractInput::from_slice(cp1251_bytes.as_ref()),
            1 => {
                ExtractInput::from_random_access(Arc::new(SharedBytesSource(cp1251_bytes.to_vec())))
            }
            _ => {
                cursor_data = Cursor::new(cp1251_bytes.to_vec());
                ExtractInput::from_sequential(&mut cursor_data, Some(cp1251_bytes.len() as u64))
            }
        };

        let outcome = registry
            .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
            .unwrap();
        assert_eq!(
            outcome,
            ExtractRouteOutcome::Completed {
                extractor_id: String::from("builtin.csv"),
                format: String::from("csv"),
                tier: ExtractorTier::BuiltinStandard,
                estimated: false,
                encoding: Some(String::from("windows-1251")),
            }
        );
        assert_eq!(sink.records.len(), 1);
        assert_eq!(sink.records[0][0].name, "ФИО");
        assert_eq!(sink.records[0][0].value, "Иванов");
        assert_eq!(sink.records[0][1].name, "Карта");
        assert_eq!(sink.records[0][1].value, "4111222233334444");
        for field in &sink.records[0] {
            assert!(
                !field.name.contains('\u{001A}') && !field.value.contains('\u{001A}'),
                "unexpected 0x1A in CP1251 CSV field: {field:?}"
            );
        }
    }

    // UTF-16LE `.csv` must route through CsvExtractor with exact OffsetMap and record fields.
    let utf16_csv = encode_utf16("ФИО;Карта\r\nИванов;4111222233334444\r\n", false, true);
    let utf16_info = ProbeInfo::new(&utf16_csv).with_extension("csv");
    assert_eq!(CsvExtractor::new().probe(&utf16_info), ProbeMatch::Magic);
    let mut utf16_sink = CapturingSink::default();
    let mut utf16_input = ExtractInput::from_slice(&utf16_csv);
    let utf16_out = registry
        .extract_with_escalation(&utf16_info, &mut utf16_input, &ctx, &mut utf16_sink)
        .unwrap();
    assert_eq!(
        utf16_out,
        ExtractRouteOutcome::Completed {
            extractor_id: String::from("builtin.csv"),
            format: String::from("csv"),
            tier: ExtractorTier::BuiltinStandard,
            estimated: false,
            encoding: Some(String::from("UTF-16LE")),
        }
    );
    assert_eq!(utf16_sink.records.len(), 1);
    assert_eq!(utf16_sink.records[0][0].name, "ФИО");
    assert_eq!(utf16_sink.records[0][0].value, "Иванов");
    assert_eq!(utf16_sink.records[0][1].name, "Карта");
    assert_eq!(utf16_sink.records[0][1].value, "4111222233334444");
}

#[test]
fn shift_jis_slice_crossing_256kib_chunk_boundary_has_no_replacement_char() {
    let mut raw = Vec::new();
    // Make `chardetng` detect Shift_JIS unambiguously right in the 8 KiB head,
    // then pad to place a 2-byte Shift_JIS char across `TEXT_CHUNK_BYTES`.
    let sjis_prefix = "日本語テストデータ ";
    let (encoded_prefix, _, err1) = SHIFT_JIS.encode(sjis_prefix);
    assert!(!err1);
    while raw.len() < 4096 {
        raw.extend_from_slice(encoded_prefix.as_ref());
    }
    raw.resize(ads_extract::TEXT_CHUNK_BYTES - 1, b'a');
    let (boundary_char, _, err2) = SHIFT_JIS.encode("あ");
    assert!(!err2);
    assert_eq!(boundary_char.len(), 2);
    raw.extend_from_slice(boundary_char.as_ref());
    raw.extend_from_slice(b" 4111222233334444\n");

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());
    let info = ProbeInfo::new(&raw[..8192])
        .with_extension("txt")
        .with_total_len(raw.len() as u64);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&raw);
    let outcome = registry
        .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
        .unwrap();

    assert!(matches!(
        outcome,
        ExtractRouteOutcome::Completed {
            ref encoding,
            ..
        } if encoding.as_deref() == Some("Shift_JIS")
    ));
    assert!(sink.chunks.len() >= 2);
    let full_text: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
    assert!(
        !full_text.contains('\u{FFFD}'),
        "unexpected U+FFFD replacement at Shift_JIS chunk boundary"
    );
    assert!(full_text.contains("あ 4111222233334444"));
}

#[test]
fn euc_jp_gb18030_broken_sequences_preserve_tail_and_iso2022jp_sequential_makes_progress() {
    // 1. EUC-JP broken sequence `0x8F 0xA1 0xFF` followed by card number
    let euc_raw = b"a\x8F\xA1\xFF4111222233334444";
    let euc_decoded = decode_slice_with_map(euc_raw, 0, TextEncoding::Other(EUC_JP));
    assert!(
        euc_decoded.text.contains("4111222233334444"),
        "EUC-JP tail lost: {:?}",
        euc_decoded.text
    );
    let card_u_start = euc_decoded.text.find("4111222233334444").unwrap();
    let card_u_end = card_u_start + 16;
    assert_eq!(
        euc_decoded.map_utf8_span_to_raw(card_u_start, card_u_end),
        (4, 20)
    );

    // 2. GB18030 broken sequence `0x81 0x30 0x81 0xFF` followed by card number
    let gb_raw = b"a\x81\x30\x81\xFF4111222233334444";
    let gb_decoded = decode_slice_with_map(gb_raw, 0, TextEncoding::Other(GB18030));
    assert!(
        gb_decoded.text.contains("4111222233334444"),
        "GB18030 tail lost: {:?}",
        gb_decoded.text
    );
    let gb_start = gb_decoded.text.find("4111222233334444").unwrap();
    assert_eq!(
        gb_decoded.map_utf8_span_to_raw(gb_start, gb_start + 16),
        (5, 21)
    );

    // 3. ISO-2022-JP sequential, random-access, and slice extraction (> 2 * TEXT_CHUNK_BYTES)
    //    detects ISO-2022-JP across all modes and preserves a unique tail after > 512 KiB.
    let mut iso_raw = Vec::new();
    let (iso_head, _, err) = ISO_2022_JP.encode("日本語テスト 4111222233334444\n");
    assert!(!err);
    while iso_raw.len() < 8192 {
        iso_raw.extend_from_slice(iso_head.as_ref());
    }
    let body_start = iso_raw.len();
    let (iso_mid, _, mid_err) = ISO_2022_JP.encode("中間行 0000111122223333\n");
    assert!(!mid_err);
    while iso_raw.len() < body_start + 2 * ads_extract::TEXT_CHUNK_BYTES + 4096 {
        iso_raw.extend_from_slice(iso_mid.as_ref());
    }
    let (iso_tail, _, tail_err) = ISO_2022_JP.encode("末尾テスト 5555666677778888\n");
    assert!(!tail_err);
    iso_raw.extend_from_slice(iso_tail.as_ref());

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());
    let iso_head_slice = iso_raw[..8192].to_vec();
    let expected_total = iso_raw.len() as u64;

    for mode in 0..3 {
        let info = if mode == 0 {
            ProbeInfo::new(&iso_head_slice).with_extension("txt")
        } else {
            ProbeInfo::new(&iso_head_slice)
                .with_extension("txt")
                .with_total_len(expected_total)
        };
        let mut cursor_data;
        let mut input = match mode {
            0 => {
                cursor_data = Cursor::new(iso_raw.clone());
                ExtractInput::from_sequential(&mut cursor_data, None)
            }
            1 => ExtractInput::from_random_access(Arc::new(SharedBytesSource(iso_raw.clone()))),
            _ => ExtractInput::from_slice(&iso_raw),
        };
        let mut sink = CapturingSink::default();
        let outcome = registry
            .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
            .unwrap();
        assert!(matches!(
            outcome,
            ExtractRouteOutcome::Completed {
                ref encoding,
                ..
            } if encoding.as_deref() == Some("ISO-2022-JP")
        ));
        assert!(
            sink.chunks.len() >= 3,
            "mode {mode}: expected >= 3 chunks across > 2 * TEXT_CHUNK_BYTES, got {}",
            sink.chunks.len()
        );
        let scanned_bytes: u64 = sink.progress.iter().map(|(d, _)| *d).sum();
        assert_eq!(scanned_bytes, expected_total);

        let combined: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
        assert!(combined.contains("日本語テスト"));
        assert!(combined.contains("4111222233334444"));
        assert!(
            combined.contains("末尾テスト"),
            "mode {mode}: missing unique ISO-2022-JP tail"
        );
        assert!(
            combined.contains("5555666677778888"),
            "mode {mode}: missing unique tail card"
        );
    }
}

#[test]
fn csv_probe_ignores_truncated_last_line_when_head_has_more_bytes() {
    let mut wide_csv = Vec::from(&b"id,payload,card\n"[..]);
    let pad = "x".repeat(2800);
    for i in 1..=5 {
        wide_csv.extend_from_slice(format!("{i},{pad},4111222233334444\n").as_bytes());
    }
    assert!(wide_csv.len() > 8192);
    // 8 KiB head contains header + 2 full rows + truncated 3rd data row (only 2 cols before 8192 cut).
    let head = &wide_csv[..8192];
    let info = ProbeInfo::new(head).with_total_len(wide_csv.len() as u64);
    assert_eq!(CsvExtractor::new().probe(&info), ProbeMatch::Magic);
}

#[test]
fn csv_fast_scan_skips_leading_blank_lines_for_headers() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut csv = Vec::from(&b"\n\r\nuser,card\n"[..]);
    for i in 0..5000 {
        csv.extend_from_slice(format!("user_{i:04},4111222233334444\n").as_bytes());
    }
    let ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 7,
        num_windows: 2,
        window_size: 512,
    });
    let csv_head = csv[..8192].to_vec();
    let info = ProbeInfo::new(&csv_head)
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
    assert_eq!(sink.records[0][0].name, "user");
    assert_eq!(sink.records[0][1].name, "card");

    // F8: Invalid ReadPlan fails before emitter.mark_committed() on CsvExtractor::extract_random_access
    let invalid_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        seed: 1,
        num_windows: 0,
        window_size: 512,
    });
    let mut err_sink = CapturingSink::default();
    let mut err_input = ExtractInput::from_slice(b"a,b\n1,2\n");
    let mut err_emitter = AttemptEmitter::new(&mut err_sink, None);
    let err = CsvExtractor::new()
        .extract(&mut err_input, &invalid_ctx, &mut err_emitter)
        .unwrap_err();
    assert!(matches!(err, ExtractError::Corrupt(_)));
    assert!(!err_emitter.is_committed());
}

fn verify_iso2022jp_continuous_variant(
    registry: &ExtractorRegistry,
    ctx: &ExtractContext<'_>,
    variant_idx: usize,
    raw: &[u8],
    ends_on_escape: bool,
) {
    let (expected_cow, had_decode_err) = ISO_2022_JP.decode_without_bom_handling(raw);
    assert!(!had_decode_err);
    let expected_text = expected_cow.into_owned();
    let expected_total = u64::try_from(raw.len()).unwrap();
    let head = &raw[..raw.len().min(8192)];

    for mode in 0..3 {
        let info = if mode == 0 {
            ProbeInfo::new(head).with_extension("txt")
        } else {
            ProbeInfo::new(head)
                .with_extension("txt")
                .with_total_len(expected_total)
        };
        let mut cursor_data;
        let mut input = match mode {
            0 => {
                cursor_data = Cursor::new(raw.to_vec());
                ExtractInput::from_sequential(&mut cursor_data, None)
            }
            1 => ExtractInput::from_random_access(Arc::new(SharedBytesSource(raw.to_vec()))),
            _ => ExtractInput::from_slice(raw),
        };
        let mut sink = CapturingSink::default();
        let outcome = registry
            .extract_with_escalation(&info, &mut input, ctx, &mut sink)
            .unwrap();
        assert!(
            matches!(
                outcome,
                ExtractRouteOutcome::Completed {
                    ref encoding,
                    ..
                } if encoding.as_deref() == Some("ISO-2022-JP")
            ),
            "variant {variant_idx} mode {mode}: unexpected outcome {outcome:?}"
        );
        assert!(
            sink.chunks.len() >= 3,
            "variant {variant_idx} mode {mode}: expected >= 3 chunks, got {}",
            sink.chunks.len()
        );

        let scanned_bytes: u64 = sink.progress.iter().map(|(d, _)| *d).sum();
        assert_eq!(
            scanned_bytes, expected_total,
            "variant {variant_idx} mode {mode}: scanned_bytes mismatch"
        );

        let mut expected_next_start = 0u64;
        for (chunk_idx, (_text, locators, ..)) in sink.chunks.iter().enumerate() {
            assert_eq!(
                locators.len(),
                1,
                "variant {variant_idx} mode {mode} chunk {chunk_idx}: expected single FileByteRange"
            );
            let LocatorSegment::FileByteRange { start, end } = locators[0] else {
                panic!("expected FileByteRange");
            };
            assert_eq!(
                start, expected_next_start,
                "variant {variant_idx} mode {mode} chunk {chunk_idx}: non-contiguous FileByteRange"
            );
            assert!(end > start);
            expected_next_start = end;
        }
        let expected_chunk_end = if mode == 0 && ends_on_escape {
            expected_total - 3
        } else {
            expected_total
        };
        assert_eq!(
            expected_next_start, expected_chunk_end,
            "variant {variant_idx} mode {mode}: FileByteRange must cover up to expected_chunk_end"
        );

        let combined: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
        assert_eq!(
            combined, expected_text,
            "variant {variant_idx} mode {mode}: decoded text diverged from ISO_2022_JP full decode"
        );
    }
}

#[test]
fn iso2022jp_continuous_block_across_multiple_256kib_chunks_matches_full_decode() {
    // Build a continuous JIS X 0208 block `ESC $ B ... ESC ( B` > 2 * TEXT_CHUNK_BYTES (~540 KiB)
    // with no intermediate ASCII shifts.
    let (encoded_unit, _, err) = ISO_2022_JP.encode("日本語テスト");
    assert!(!err);
    assert!(encoded_unit.starts_with(b"\x1B$B"));
    assert!(encoded_unit.ends_with(b"\x1B(B"));
    let jis_unit = &encoded_unit[3..encoded_unit.len() - 3];
    assert_eq!(jis_unit.len() % 2, 0);

    let target_body_bytes = 2 * ads_extract::TEXT_CHUNK_BYTES + 16_384;
    let mut continuous_jis = Vec::with_capacity(target_body_bytes + 64);
    while continuous_jis.len() < target_body_bytes {
        continuous_jis.extend_from_slice(jis_unit);
    }

    // Variant 0: `ESC $ B` starts at offset 0 -> offset 262144 falls inside a 2-byte JIS char
    //   (`(262144 - 3) % 2 == 1`). Ends directly on `ESC ( B`.
    let mut variant_mid_char = Vec::with_capacity(3 + continuous_jis.len() + 3);
    variant_mid_char.extend_from_slice(b"\x1B$B");
    variant_mid_char.extend_from_slice(&continuous_jis);
    variant_mid_char.extend_from_slice(b"\x1B(B");
    assert_eq!((ads_extract::TEXT_CHUNK_BYTES - 3) % 2, 1);

    // Variant 1: 1-byte ASCII prefix `"A"` before `ESC $ B` -> offset 262144 falls between two
    //   2-byte JIS chars (`(262144 - 4) % 2 == 0`). Ends directly on `ESC ( B`.
    let mut variant_between_chars = Vec::with_capacity(4 + continuous_jis.len() + 3);
    variant_between_chars.extend_from_slice(b"A\x1B$B");
    variant_between_chars.extend_from_slice(&continuous_jis);
    variant_between_chars.extend_from_slice(b"\x1B(B");
    assert_eq!((ads_extract::TEXT_CHUNK_BYTES - 4) % 2, 0);

    // Variant 2: ends with `ESC ( B` followed by ASCII `"END"` so all 3 modes end on text output.
    let mut variant_ascii_tail = variant_mid_char.clone();
    variant_ascii_tail.extend_from_slice(b"END");

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    for (variant_idx, (raw, ends_on_escape)) in [
        (&variant_mid_char, true),
        (&variant_between_chars, true),
        (&variant_ascii_tail, false),
    ]
    .into_iter()
    .enumerate()
    {
        verify_iso2022jp_continuous_variant(&registry, &ctx, variant_idx, raw, ends_on_escape);
    }
}

#[test]
fn csv_probe_skips_source_code_and_config_extensions_preserving_first_line() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    let cases: &[(&str, &[u8], &str)] = &[
        (
            "main.rs",
            b"use std::io; // a\nuse std::fs; // b\nuse std::fmt; // c\n",
            "use std::io; // a",
        ),
        (
            "mod.py",
            b"from pkg import a, b\nfrom mod import c, d\nfrom lib import e, f\n",
            "from pkg import a, b",
        ),
        (
            "app.ts",
            b"import { a, b } from 'x';\nimport { c, d } from 'y';\nimport { e, f } from 'z';\n",
            "import { a, b } from 'x';",
        ),
        ("config.toml", b"a = 1, 2\nb = 3, 4\nc = 5, 6\n", "a = 1, 2"),
        (
            "main.go",
            b"var a, b = 1, 2\nvar c, d = 3, 4\nvar e, f = 5, 6\n",
            "var a, b = 1, 2",
        ),
        ("run.sh", b"echo a, b\necho c, d\necho e, f\n", "echo a, b"),
    ];

    for &(file_name, content, first_line) in cases {
        let info = ProbeInfo::new(content)
            .with_file_name(file_name)
            .with_total_len(content.len() as u64);
        assert_eq!(
            CsvExtractor::new().probe(&info),
            ProbeMatch::None,
            "CsvExtractor must return ProbeMatch::None for {file_name}"
        );

        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(content);
        let outcome = registry
            .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
            .unwrap();
        assert!(
            matches!(
                outcome,
                ExtractRouteOutcome::Completed {
                    ref extractor_id,
                    ..
                } if extractor_id == "builtin.text"
            ),
            "expected builtin.text for {file_name}, got {outcome:?}"
        );
        let combined: String = sink.chunks.iter().map(|(t, ..)| t.as_str()).collect();
        assert!(
            combined.contains(first_line),
            "first line {first_line:?} missing in {file_name}: {combined:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn headerless_csv_emits_row0_without_synthetic_col_names_across_all_paths() {
    let csv = concat!(
        "112-233-445 95,alice@example.com,+7 916 123 45 67\n",
        "\"998-877-665 \"\"44\"\"\",bob@example.org,4111222233334444\n",
        "223-344-556 12,carol@example.net,+7 903 555 11 22\n",
    );
    let bytes = csv.as_bytes();
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // 1. Sequential, RandomAccess slice, FastScan, and Speculative Striped must all emit row 0 with name=""
    for mode in 0..4 {
        let mut sink = CapturingSink::default();
        let info = ProbeInfo::new(bytes)
            .with_file_name("headerless.csv")
            .with_total_len(bytes.len() as u64);

        let outcome = match mode {
            0 => {
                let mut cursor = Cursor::new(bytes);
                let mut input =
                    ExtractInput::from_sequential(&mut cursor, Some(bytes.len() as u64));
                registry
                    .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
                    .unwrap()
            }
            1 => {
                let mut input = ExtractInput::from_slice(bytes);
                registry
                    .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
                    .unwrap()
            }
            2 => {
                let mut fast_reg = ExtractorRegistry::new();
                fast_reg.register(Arc::new(CsvExtractor::with_striping_config(64, 64)));
                let fast_ctx =
                    ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
                        num_windows: 1,
                        window_size: 4096,
                        seed: 0,
                    });
                // Force FastScan path on RandomAccessSource larger than 4096 bytes.
                let mut padded = bytes.to_vec();
                while padded.len() < 8192 {
                    padded.extend_from_slice(b"334-455-667 88,pad@example.org,+7 900 111 22 33\n");
                }
                let padded_info = ProbeInfo::new(&padded)
                    .with_file_name("headerless.csv")
                    .with_total_len(padded.len() as u64);
                let mut input =
                    ExtractInput::from_random_access(Arc::new(SharedBytesSource(padded.clone())));
                fast_reg
                    .extract_with_escalation(&padded_info, &mut input, &fast_ctx, &mut sink)
                    .unwrap()
            }
            _ => {
                let mut stripe_reg = ExtractorRegistry::new();
                stripe_reg.register(Arc::new(CsvExtractor::with_striping_config(32, 32)));
                let mut input =
                    ExtractInput::from_random_access(Arc::new(SharedBytesSource(bytes.to_vec())));
                stripe_reg
                    .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
                    .unwrap()
            }
        };

        assert!(outcome.is_completed(), "mode {mode} failed: {outcome:?}");
        assert!(
            sink.records.len() >= 3,
            "mode {mode}: expected >= 3 rows (row 0 must not be swallowed), got {}",
            sink.records.len()
        );
        // Row 0
        assert_eq!(sink.records[0][0].name, "");
        assert_eq!(sink.records[0][0].value, "112-233-445 95");
        assert_eq!(sink.records[0][1].name, "");
        assert_eq!(sink.records[0][1].value, "alice@example.com");
        assert_eq!(sink.records[0][2].name, "");
        assert_eq!(sink.records[0][2].value, "+7 916 123 45 67");
        if let LocatorSegment::FileByteRange { start, end } = sink.records[0][0].locator_segments[0]
        {
            let s = usize::try_from(start).unwrap();
            let e = usize::try_from(end).unwrap();
            assert_eq!(&bytes[s..e], b"112-233-445 95");
        } else {
            panic!("expected FileByteRange for row 0 cell 0");
        }
        // Row 1 (must also have name = "", and ""-quoted cell must have row = 1)
        assert_eq!(sink.records[1][0].name, "");
        assert_eq!(sink.records[1][0].value, "998-877-665 \"44\"");
        assert_eq!(
            sink.records[1][0].locator_segments[0],
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("csv"),
                row: 1,
                col: 0,
            }
        );
        // Row 2
        assert_eq!(sink.records[2][0].name, "");
        assert_eq!(sink.records[2][0].value, "223-344-556 12");
    }

    // 2. Quoted ""-cell in row 0 must carry row=0 in SpreadsheetCell
    let quoted_row0 = b"\"112-233-445 \"\"95\"\"\",alice@example.com\n";
    let mut q_sink = CapturingSink::default();
    let q_info = ProbeInfo::new(quoted_row0)
        .with_file_name("q0.csv")
        .with_total_len(quoted_row0.len() as u64);
    let mut q_input = ExtractInput::from_slice(quoted_row0);
    registry
        .extract_with_escalation(&q_info, &mut q_input, &ctx, &mut q_sink)
        .unwrap();
    assert_eq!(q_sink.records.len(), 1);
    assert_eq!(q_sink.records[0][0].name, "");
    assert_eq!(
        q_sink.records[0][0].locator_segments[0],
        LocatorSegment::SpreadsheetCell {
            sheet: String::from("csv"),
            row: 0,
            col: 0,
        }
    );
}

#[test]
fn csv_prefer_tsv_handles_tsv_tab_and_mime_with_commas_in_cells() {
    let tsv_content = b"a, b\tc, d\n1, 2\t3, 4\nalice, x@y.ru\tbob, z@w.ru\n";
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    for (label, info) in [
        (
            "ext_tsv",
            ProbeInfo::new(tsv_content)
                .with_file_name("data.TSV")
                .with_total_len(tsv_content.len() as u64),
        ),
        (
            "ext_tab",
            ProbeInfo::new(tsv_content)
                .with_file_name("data.TAB")
                .with_total_len(tsv_content.len() as u64),
        ),
        (
            "mime_tsv",
            ProbeInfo::new(tsv_content)
                .with_mime_hint("Text/Tab-Separated-Values; charset=utf-8")
                .with_total_len(tsv_content.len() as u64),
        ),
    ] {
        assert!(
            CsvExtractor::new().probe(&info).is_match(),
            "probe failed for {label}"
        );
        // Sequential and RandomAccess must both split by tab (2 cols), not comma (3 cols)
        for is_seq in [false, true] {
            let mut sink = CapturingSink::default();
            let mut cursor = Cursor::new(tsv_content);
            let mut input = if is_seq {
                ExtractInput::from_sequential(&mut cursor, Some(tsv_content.len() as u64))
            } else {
                ExtractInput::from_slice(tsv_content)
            };
            let out = registry
                .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
                .unwrap();
            assert!(out.is_completed(), "{label} seq={is_seq}: {out:?}");
            assert_eq!(sink.records.len(), 2, "{label} seq={is_seq}");
            assert_eq!(sink.records[0].len(), 2, "{label} seq={is_seq}");
            assert_eq!(sink.records[0][0].name, "a, b", "{label} seq={is_seq}");
            assert_eq!(sink.records[0][0].value, "1, 2", "{label} seq={is_seq}");
            assert_eq!(sink.records[0][1].name, "c, d", "{label} seq={is_seq}");
            assert_eq!(sink.records[0][1].value, "3, 4", "{label} seq={is_seq}");
        }
    }
}

#[test]
fn utf16le_and_utf16be_csv_with_header_and_headerless_preserve_offset_map_across_modes() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    let headered_text = "Имя,Карта\r\nАлиса,4111222233334444\r\nБоб,4276000011112222\r\n";
    let headerless_text = "112-233-445 95,alice@example.com\r\n223-344-556 12,bob@example.org\r\n";

    for (big_endian, with_bom, enc_name) in [
        (false, true, "UTF-16LE"),
        (true, true, "UTF-16BE"),
        (false, false, "UTF-16LE"),
    ] {
        let raw_hdr = encode_utf16(headered_text, big_endian, with_bom);
        let info_hdr = ProbeInfo::new(&raw_hdr)
            .with_file_name("u16.csv")
            .with_total_len(raw_hdr.len() as u64);
        assert_eq!(CsvExtractor::new().probe(&info_hdr), ProbeMatch::Magic);

        for mode in 0..3 {
            let mut sink = CapturingSink::default();
            let mut cursor = Cursor::new(raw_hdr.as_slice());
            let mut input = match mode {
                0 => ExtractInput::from_slice(&raw_hdr),
                1 => ExtractInput::from_sequential(&mut cursor, Some(raw_hdr.len() as u64)),
                _ => ExtractInput::from_random_access(Arc::new(SharedBytesSource(raw_hdr.clone()))),
            };
            let out = if mode == 2 {
                let mut stripe_reg = ExtractorRegistry::new();
                stripe_reg.register(Arc::new(CsvExtractor::with_striping_config(16, 16)));
                stripe_reg
                    .extract_with_escalation(&info_hdr, &mut input, &ctx, &mut sink)
                    .unwrap()
            } else {
                registry
                    .extract_with_escalation(&info_hdr, &mut input, &ctx, &mut sink)
                    .unwrap()
            };
            assert_eq!(
                out,
                ExtractRouteOutcome::Completed {
                    extractor_id: String::from("builtin.csv"),
                    format: String::from("csv"),
                    tier: ExtractorTier::BuiltinStandard,
                    estimated: false,
                    encoding: Some(enc_name.to_string()),
                }
            );
            assert_eq!(sink.records.len(), 2);
            assert_eq!(sink.records[0][1].name, "Карта");
            assert_eq!(sink.records[0][1].value, "4111222233334444");
            let map = sink.records[0][1]
                .offset_map
                .as_ref()
                .expect("UTF-16 CSV field must carry OffsetMap");
            let (raw_s, raw_e) = map.map_utf8_span_to_raw(0, "4111222233334444".len());
            let rs = usize::try_from(raw_s).unwrap();
            let re = usize::try_from(raw_e).unwrap();
            let decoded_slice = &raw_hdr[rs..re];
            assert_eq!(
                decoded_slice,
                encode_utf16("4111222233334444", big_endian, false).as_slice()
            );
        }

        // Headerless UTF-16 + FastScan
        let mut padded_text = String::from(headerless_text);
        while padded_text.len() < 4096 {
            padded_text.push_str("334-455-667 88,pad@example.org\r\n");
        }
        let raw_hl = encode_utf16(&padded_text, big_endian, with_bom);
        let hl_info = ProbeInfo::new(&raw_hl)
            .with_file_name("hl_u16.csv")
            .with_total_len(raw_hl.len() as u64);
        let mut hl_sink = CapturingSink::default();
        let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
            num_windows: 2,
            window_size: 512,
            seed: 0,
        });
        let mut hl_input =
            ExtractInput::from_random_access(Arc::new(SharedBytesSource(raw_hl.clone())));
        let hl_out = registry
            .extract_with_escalation(&hl_info, &mut hl_input, &fast_ctx, &mut hl_sink)
            .unwrap();
        assert!(hl_out.is_completed());
        assert_ne!(hl_sink.records.len(), 0);
        assert_eq!(hl_sink.records[0][0].name, "");
        assert_eq!(hl_sink.records[0][0].value, "112-233-445 95");
        let map0 = hl_sink.records[0][0]
            .offset_map
            .as_ref()
            .expect("headerless UTF-16 field must carry OffsetMap");
        let (rs, re) = map0.map_utf8_span_to_raw(0, "112-233-445 95".len());
        let hl_start = usize::try_from(rs).unwrap();
        let hl_end = usize::try_from(re).unwrap();
        assert_eq!(
            &raw_hl[hl_start..hl_end],
            encode_utf16("112-233-445 95", big_endian, false).as_slice()
        );
    }
}

#[test]
fn sequential_utf16le_flushes_raw_tail_on_stream_eof_and_fast_scan_cap() {
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(test_governor());

    // Construct an exact 8192-byte (`PROBE_HEAD_MAX_BYTES`) UTF-16LE BOM stream whose final
    // 2 bytes at 8190..8192 are an unpaired high surrogate (0xD83D).
    // With `known_len = None`, `read_up_to(8192)` returns `stream_eof = false`, holding the
    // high surrogate in `raw_tail`, then `read_chunk` returns 0 (`stream_eof = true`).
    let mut raw = vec![0xFFu8, 0xFE];
    let header_and_row = "id,val\n1,";
    for u in header_and_row.encode_utf16() {
        raw.extend_from_slice(&u.to_le_bytes());
    }
    while raw.len() < 8190 {
        raw.extend_from_slice(&u16::from(b'a').to_le_bytes());
    }
    assert_eq!(raw.len(), 8190);
    raw.extend_from_slice(&0xD83Du16.to_le_bytes());
    assert_eq!(raw.len(), 8192);

    let info = ProbeInfo::new(&raw).with_file_name("tail_surrogate.csv");
    let mut cursor = Cursor::new(raw.as_slice());
    let mut input = ExtractInput::from_sequential(&mut cursor, None);
    let mut sink = CapturingSink::default();
    let out = registry
        .extract_with_escalation(&info, &mut input, &ctx, &mut sink)
        .unwrap();
    assert!(out.is_completed());
    assert_eq!(sink.records.len(), 1);
    assert!(
        sink.records[0][1].value.ends_with('\u{FFFD}'),
        "trailing held-back high surrogate must be flushed as U+FFFD at EOF"
    );
    let total_progressed: u64 = sink.progress.iter().map(|(b, _)| *b).sum();
    assert_eq!(
        total_progressed, 8192,
        "all 8192 raw bytes including raw_tail must be accounted in progress"
    );

    // Also verify FastScan byte_cap == 8192 (`allowed == 0` -> `hit_cap = true`) flushes raw_tail.
    let mut extended = raw.clone();
    extended.extend_from_slice(&0xDC00u16.to_le_bytes());
    let fast_ctx = ExtractContext::new(test_governor()).with_read_plan(ReadPlan::FastScan {
        num_windows: 1,
        window_size: 8192,
        seed: 0,
    });
    let mut fast_cursor = Cursor::new(extended.as_slice());
    let mut fast_input =
        ExtractInput::from_sequential(&mut fast_cursor, Some(extended.len() as u64));
    let mut fast_sink = CapturingSink::default();
    let fast_out = registry
        .extract_with_escalation(&info, &mut fast_input, &fast_ctx, &mut fast_sink)
        .unwrap();
    assert!(fast_out.is_completed());
    assert_eq!(fast_sink.records.len(), 1);
    assert!(fast_sink.records[0][1].value.ends_with('\u{FFFD}'));
    let fast_progressed: u64 = fast_sink.progress.iter().map(|(b, _)| *b).sum();
    assert_eq!(fast_progressed, 8192);
}

use core::fmt::Write as _;
use std::borrow::Cow;

use ads_types::{
    ByteWindow, CoreRange, DetectorId, FindingFlags, FindingInput, Hmac256, IncludeRawValues,
    Locator, LocatorSegment, MAX_DETECTORS, MaskedPreview, NORMALIZER_VERSION_V1, Normalizer,
    ObjectFlags, PluginFaultSummary, ReadPlan, ReadPlanError, RecordField, Severity,
    SourceFingerprint, StreamOverlapWindow, ValueAggregator, ValueHmacHasher,
    align_stream_stripe_window, compute_core_overlap_window, compute_key_id, compute_value_hmac,
    split_utf8_core_ranges, split_utf8_overlap_windows,
};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

#[test]
fn domain_types_and_flags_contracts() {
    assert_eq!(MAX_DETECTORS, 65_535);
    assert!(DetectorId::new(0).is_some());
    assert!(DetectorId::new(65_534).is_some());
    assert!(DetectorId::new(65_535).is_none());

    assert_eq!(Severity::Low.as_u16(), 1);
    assert_eq!(Severity::Medium.as_u16(), 2);
    assert_eq!(Severity::High.as_u16(), 3);
    assert_eq!(Severity::Critical.as_u16(), 4);
    assert!(Severity::Low < Severity::Medium);
    assert!(Severity::Medium < Severity::High);
    assert!(Severity::High < Severity::Critical);
    assert_eq!(Severity::from_u16(1), Some(Severity::Low));
    assert_eq!(Severity::from_u16(5), None);

    let f = FindingFlags::EMPTY | FindingFlags::UNVERIFIED_PLUGIN_ERROR;
    assert_eq!(f.bits(), 1 << 0);
    assert!(f.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));

    let o = ObjectFlags::EMPTY | ObjectFlags::LOCATORS_TRUNCATED;
    assert_eq!(o.bits(), 1 << 0);
    assert!(o.contains(ObjectFlags::LOCATORS_TRUNCATED));
    assert!(!o.contains(ObjectFlags::FAST_SCANNED));

    assert_eq!(ObjectFlags::FAST_SCANNED.bits(), 1 << 1);
    assert_eq!(
        ObjectFlags::from_bits(ObjectFlags::FAST_SCANNED.bits()),
        Some(ObjectFlags::FAST_SCANNED)
    );
    assert_eq!(ObjectFlags::HAS_UNVERIFIED_FINDINGS.bits(), 1 << 2);
    assert_eq!(
        ObjectFlags::from_bits(ObjectFlags::HAS_UNVERIFIED_FINDINGS.bits()),
        Some(ObjectFlags::HAS_UNVERIFIED_FINDINGS)
    );
    assert_eq!(ObjectFlags::DIGITALLY_SIGNED.bits(), 1 << 3);
    assert_eq!(
        ObjectFlags::from_bits(ObjectFlags::DIGITALLY_SIGNED.bits()),
        Some(ObjectFlags::DIGITALLY_SIGNED)
    );
    let combined = ObjectFlags::LOCATORS_TRUNCATED
        | ObjectFlags::FAST_SCANNED
        | ObjectFlags::HAS_UNVERIFIED_FINDINGS
        | ObjectFlags::DIGITALLY_SIGNED;
    assert_eq!(ObjectFlags::from_bits(combined.bits()), Some(combined));
    assert!(combined.contains(ObjectFlags::LOCATORS_TRUNCATED));
    assert!(combined.contains(ObjectFlags::FAST_SCANNED));
    assert!(combined.contains(ObjectFlags::HAS_UNVERIFIED_FINDINGS));
    assert!(combined.contains(ObjectFlags::DIGITALLY_SIGNED));
    assert_eq!(ObjectFlags::from_bits(1 << 4), None);

    let h1 = Hmac256([0xAB; 32]);
    let h2 = Hmac256([0xAB; 32]);
    let h3 = Hmac256([0xAC; 32]);
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);
    let dbg = format!("{h1:?}");
    assert!(!dbg.contains("171"));
    assert!(!dbg.contains("ab"));

    let preview = MaskedPreview::new("4276 **** **** 5679");
    assert_eq!(preview.as_str(), "4276 **** **** 5679");

    let fault = PluginFaultSummary {
        plugin_id: String::from("ru.custom.validator"),
        fault_count: 3,
        disabled_faulted: true,
        last_error: Some(String::from("timeout")),
    };
    assert_eq!(fault.fault_count, 3);
    assert!(fault.disabled_faulted);
}

#[test]
fn locator_and_fingerprint_contracts() {
    let loc = Locator {
        source_uri: String::from("file:///tmp/archive.zip"),
        segments: vec![
            LocatorSegment::ArchiveEntry {
                path: String::from("docs/report.pdf"),
            },
            LocatorSegment::DocumentPage { page: 4 },
            LocatorSegment::SpreadsheetCell {
                sheet: String::from("Sheet1"),
                row: 10,
                col: 2,
            },
            LocatorSegment::DbCell {
                table: String::from("users"),
                pk_hash: [7u8; 16],
                column: String::from("card_no"),
            },
            LocatorSegment::JsonPath {
                path: String::from("$.payment.pan"),
            },
            LocatorSegment::FileByteRange { start: 10, end: 29 },
        ],
    };
    assert_eq!(loc.segments.len(), 6);

    let fp = SourceFingerprint {
        size_bytes: 4096,
        mtime_ns: Some(1_700_000_000_000_000_000),
        etag_or_inode: Some(String::from("12345")),
        content_sha256: Some([0x11; 32]),
    };
    assert_eq!(fp.size_bytes, 4096);
    assert!(fp.content_sha256.is_some());
}

#[test]
fn locator_db_cell_and_db_record_serde_json_roundtrip() {
    let db_cell = LocatorSegment::DbCell {
        table: String::from("users"),
        pk_hash: [0xAB; 16],
        column: String::from("email"),
    };
    let db_cell_json = serde_json::to_string(&db_cell).expect("serialize DbCell");
    let db_cell_decoded: LocatorSegment =
        serde_json::from_str(&db_cell_json).expect("deserialize DbCell");
    assert_eq!(db_cell_decoded, db_cell);

    let db_record_full = LocatorSegment::DbRecord {
        schema: Some(String::from("billing")),
        table: String::from("invoices"),
        row_locator: String::from("rowid=42"),
        column: String::from("notes"),
        byte_range: Some((12, 31)),
    };
    let full_json = serde_json::to_string(&db_record_full).expect("serialize full DbRecord");
    let full_decoded: LocatorSegment =
        serde_json::from_str(&full_json).expect("deserialize full DbRecord");
    assert_eq!(full_decoded, db_record_full);

    let db_record_min = LocatorSegment::DbRecord {
        schema: None,
        table: String::from("events"),
        row_locator: String::from("doc_99"),
        column: String::from("payload"),
        byte_range: None,
    };
    let min_json = serde_json::to_string(&db_record_min).expect("serialize minimal DbRecord");
    let min_decoded: LocatorSegment =
        serde_json::from_str(&min_json).expect("deserialize minimal DbRecord");
    assert_eq!(min_decoded, db_record_min);
}

#[test]
fn all_five_normalizer_variants_v1() {
    assert_eq!(NORMALIZER_VERSION_V1, 1);

    assert_eq!(Normalizer::Raw.normalize("  AbC-123  Я "), "  AbC-123  Я ");
    assert_eq!(
        Normalizer::DigitsOnly.normalize("4276-3800 1234/5679 (RU) ٠١"),
        "4276380012345679"
    );
    assert_eq!(
        Normalizer::AsciiLower.normalize("Key_AbC-XYZ_Привет"),
        "key_abc-xyz_Привет"
    );
    assert_eq!(
        Normalizer::TrimWhitespace.normalize("\u{00A0}\t  hello world \n\u{2003}"),
        "hello world"
    );
    assert_eq!(
        Normalizer::StripSeparators.normalize(" 42\t76-38_00.12/34(56)79\n"),
        "4276380012345679\n"
    );
    assert_eq!(
        Normalizer::StripSeparators.normalize("\u{00A0}42\u{202F}76-38\u{00A0}00"),
        "42763800"
    );
}

#[test]
fn new_unicode_normalizer_variants_v1() {
    assert_eq!(NORMALIZER_VERSION_V1, 1);

    // StripSeparatorsLower: Latin, Cyrillic, ASCII separators, preserved non-separator control chars, multi-char lowercase.
    assert_eq!(
        Normalizer::StripSeparatorsLower.normalize("DE89 3704-0044 0532 0130 00"),
        "de89370400440532013000"
    );
    assert_eq!(
        Normalizer::StripSeparatorsLower.normalize("DE89\u{00A0}3704\u{202F}0044 0532 0130 00"),
        "de89370400440532013000"
    );
    assert_eq!(
        Normalizer::StripSeparatorsLower.normalize("А 123 ВС-77"),
        "а123вс77"
    );
    assert_eq!(
        Normalizer::StripSeparatorsLower.normalize(" 42\t76-38_00.12/34(56)79\n"),
        "4276380012345679\n"
    );
    assert_eq!(
        Normalizer::StripSeparatorsLower.normalize("İSTANBUL-01"),
        "i\u{307}stanbul01"
    );
    assert_eq!(Normalizer::StripSeparatorsLower.normalize(""), "");

    // UnicodeLowerCollapseWs: trims outer whitespace, collapses Unicode whitespace runs to ' ', lowercases Unicode.
    assert_eq!(
        Normalizer::UnicodeLowerCollapseWs.normalize("  ИВАНОВ   Иван\tИванович "),
        "иванов иван иванович"
    );
    assert_eq!(
        Normalizer::UnicodeLowerCollapseWs
            .normalize("\u{00A0}\t  ИВАНОВ\u{2003}\n  Иван\u{00A0}\u{2003} "),
        "иванов иван"
    );
    assert_eq!(
        Normalizer::UnicodeLowerCollapseWs.normalize(" İSTANBUL  TEST "),
        "i\u{307}stanbul test"
    );
    assert_eq!(Normalizer::UnicodeLowerCollapseWs.normalize(""), "");
    assert_eq!(
        Normalizer::UnicodeLowerCollapseWs.normalize(" \t\n\u{00A0}\u{2003} "),
        ""
    );
}

#[test]
fn new_normalizers_produce_matching_value_hmac() {
    let master_key = [0x77u8; 32];
    let key_id = compute_key_id(&master_key);

    // StripSeparatorsLower
    let iban_upper = Normalizer::StripSeparatorsLower.normalize("DE89 3704-0044 0532 0130 00");
    let iban_lower = Normalizer::StripSeparatorsLower.normalize("de89370400440532013000");
    assert_eq!(
        compute_value_hmac(
            &master_key,
            &key_id,
            "finance.iban",
            NORMALIZER_VERSION_V1,
            iban_upper.as_bytes()
        ),
        compute_value_hmac(
            &master_key,
            &key_id,
            "finance.iban",
            NORMALIZER_VERSION_V1,
            iban_lower.as_bytes()
        )
    );

    // UnicodeLowerCollapseWs
    let name_padded = Normalizer::UnicodeLowerCollapseWs.normalize("  ИВАНОВ   Иван\tИванович ");
    let name_clean = Normalizer::UnicodeLowerCollapseWs.normalize("иванов иван иванович");
    assert_eq!(
        compute_value_hmac(
            &master_key,
            &key_id,
            "ru.full_name",
            NORMALIZER_VERSION_V1,
            name_padded.as_bytes()
        ),
        compute_value_hmac(
            &master_key,
            &key_id,
            "ru.full_name",
            NORMALIZER_VERSION_V1,
            name_clean.as_bytes()
        )
    );

    // UserSignature canonicalization contract:
    // case_insensitive = true -> UnicodeLowerCollapseWs; case_insensitive = false -> Raw.
    let insensitive_upper = Normalizer::UnicodeLowerCollapseWs.normalize("СЕКРЕТ");
    let insensitive_lower = Normalizer::UnicodeLowerCollapseWs.normalize("секрет");
    assert_eq!(
        compute_value_hmac(
            &master_key,
            &key_id,
            "user.sig.secret",
            NORMALIZER_VERSION_V1,
            insensitive_upper.as_bytes()
        ),
        compute_value_hmac(
            &master_key,
            &key_id,
            "user.sig.secret",
            NORMALIZER_VERSION_V1,
            insensitive_lower.as_bytes()
        )
    );
    let exact_upper = Normalizer::Raw.normalize("СЕКРЕТ");
    let exact_lower = Normalizer::Raw.normalize("секрет");
    assert_ne!(
        compute_value_hmac(
            &master_key,
            &key_id,
            "user.sig.secret",
            NORMALIZER_VERSION_V1,
            exact_upper.as_bytes()
        ),
        compute_value_hmac(
            &master_key,
            &key_id,
            "user.sig.secret",
            NORMALIZER_VERSION_V1,
            exact_lower.as_bytes()
        )
    );
}

#[test]
fn new_normalizers_deduplicate_in_aggregator() {
    let master_key = [0x77u8; 32];
    let key_id = compute_key_id(&master_key);
    let mut agg = ValueAggregator::new(master_key, key_id);

    let record_pair = |agg: &mut ValueAggregator,
                       id: u16,
                       key: &str,
                       norm: Normalizer,
                       first: &str,
                       second: &str| {
        let h1 = agg.record(FindingInput {
            detector_id: DetectorId(id),
            detector_key: key,
            severity: Severity::High,
            normalizer: norm,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: first,
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::file_byte_range("file:///sample.txt", 0, first.len() as u64),
            confidence_bp: 9500,
            flags: FindingFlags::EMPTY,
        });
        let h2 = agg.record(FindingInput {
            detector_id: DetectorId(id),
            detector_key: key,
            severity: Severity::High,
            normalizer: norm,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: second,
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::file_byte_range("file:///sample.txt", 100, 100 + second.len() as u64),
            confidence_bp: 9500,
            flags: FindingFlags::EMPTY,
        });
        assert_eq!(h1, h2);
        h1
    };

    let h_iban = record_pair(
        &mut agg,
        0,
        "finance.iban",
        Normalizer::StripSeparatorsLower,
        "DE89 3704-0044 0532 0130 00",
        "de89370400440532013000",
    );
    let h_ru_reg = record_pair(
        &mut agg,
        1,
        "ru.vehicle_reg",
        Normalizer::StripSeparatorsLower,
        "А 123 ВС-77",
        "а123вс77",
    );
    let h_name = record_pair(
        &mut agg,
        2,
        "ru.full_name",
        Normalizer::UnicodeLowerCollapseWs,
        "  ИВАНОВ   Иван\tИванович ",
        "иванов\u{00A0}иван\u{2003}иванович",
    );

    assert_eq!(agg.distinct_value(&h_iban).unwrap().total_count, 2);
    assert_eq!(agg.distinct_value(&h_ru_reg).unwrap().total_count, 2);
    assert_eq!(agg.distinct_value(&h_name).unwrap().total_count, 2);
}

#[test]
fn value_hmac_injectivity_and_domain_separation() {
    let master_key = [0x42u8; 32];
    let key_id_a = compute_key_id(&master_key);
    let key_id_b = [0x99u8; 32];

    let h_base = compute_value_hmac(&master_key, &key_id_a, "ab", 1, b"cd");
    // Boundary shift between detector_key and normalized_bytes must not collide.
    let h_shift_left = compute_value_hmac(&master_key, &key_id_a, "a", 1, b"bcd");
    let h_shift_right = compute_value_hmac(&master_key, &key_id_a, "abc", 1, b"d");
    assert_ne!(h_base, h_shift_left);
    assert_ne!(h_base, h_shift_right);

    // Different key_id -> different HMAC.
    let h_diff_key_id = compute_value_hmac(&master_key, &key_id_b, "ab", 1, b"cd");
    assert_ne!(h_base, h_diff_key_id);

    // Different normalizer_version -> different HMAC.
    let h_diff_ver = compute_value_hmac(&master_key, &key_id_a, "ab", 2, b"cd");
    assert_ne!(h_base, h_diff_ver);

    // Different master_key -> different HMAC.
    let other_master = [0x43u8; 32];
    let h_diff_master = compute_value_hmac(&other_master, &key_id_a, "ab", 1, b"cd");
    assert_ne!(h_base, h_diff_master);

    // Deterministic.
    assert_eq!(
        h_base,
        compute_value_hmac(&master_key, &key_id_a, "ab", 1, b"cd")
    );
}

#[test]
fn aggregator_deduplicates_card_formats_and_caps_locators() {
    let master_key = [0x10u8; 32];
    let key_id = compute_key_id(&master_key);
    let mut agg = ValueAggregator::new(master_key, key_id).with_max_locators_per_object(2);

    assert_eq!(IncludeRawValues::default(), IncludeRawValues::Disabled);

    let uri = "file:///data/cards.txt";
    let h1 = agg.record(FindingInput {
        detector_id: DetectorId(0),
        detector_key: "ru.card.pan",
        severity: Severity::High,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "4276 3800 1234 5679",
        masked_preview: MaskedPreview::new("4276 **** **** 5679"),
        locator: Locator::file_byte_range(uri, 0, 19),
        confidence_bp: 9500,
        flags: FindingFlags::EMPTY,
    });
    let h2 = agg.record(FindingInput {
        detector_id: DetectorId(0),
        detector_key: "ru.card.pan",
        severity: Severity::High,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "4276-3800-1234-5679",
        masked_preview: MaskedPreview::new("4276-****-****-5679"),
        locator: Locator::file_byte_range(uri, 25, 44),
        confidence_bp: 9500,
        flags: FindingFlags::EMPTY,
    });
    let h3 = agg.record(FindingInput {
        detector_id: DetectorId(0),
        detector_key: "ru.card.pan",
        severity: Severity::High,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "4276 3800 1234 5679",
        masked_preview: MaskedPreview::new("4276 **** **** 5679"),
        locator: Locator::file_byte_range(uri, 50, 69),
        confidence_bp: 9600,
        flags: FindingFlags::EMPTY,
    });

    assert_eq!(h1, h2);
    assert_eq!(h2, h3);

    let distinct: Vec<_> = agg.distinct_values().collect();
    assert_eq!(distinct.len(), 1);
    assert_eq!(distinct[0].total_count, 3);
    assert!(distinct[0].raw_value.is_none());

    let summary = agg
        .object_summary(uri, &h1)
        .expect("object summary must exist");
    assert_eq!(summary.count, 3);
    assert!(summary.flags.contains(ObjectFlags::LOCATORS_TRUNCATED));

    assert_eq!(agg.occurrences().len(), 2);
}

#[test]
fn external_report_omits_value_hmac_and_raw_values_by_default() {
    let master_key = [0x22u8; 32];
    let key_id = compute_key_id(&master_key);
    let mut agg = ValueAggregator::new(master_key, key_id);

    let h = agg.record(FindingInput {
        detector_id: DetectorId(1),
        detector_key: "ru.card.pan",
        severity: Severity::Critical,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "4276 3800 1234 5679",
        masked_preview: MaskedPreview::new("4276 **** **** 5679"),
        locator: Locator::file_byte_range("file:///secret.txt", 10, 29),
        confidence_bp: 9900,
        flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
    });

    let report = agg.to_external_report();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].detector_key, "ru.card.pan");
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].total_count, 1);
    assert_eq!(
        report.findings[0].masked_preview.as_str(),
        "4276 **** **** 5679"
    );
    assert!(
        report.findings[0]
            .flags
            .contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR)
    );
    assert!(report.findings[0].raw_value.is_none());

    let json = serde_json::to_string(&report).expect("serialize external report");
    let hmac_json = serde_json::to_string(h.as_bytes()).expect("serialize hmac bytes");
    assert!(!json.contains("value_hmac"));
    assert!(!json.contains("raw_value"));
    assert!(!json.contains("4276 3800 1234 5679"));
    assert!(!json.contains(&hmac_json));
    assert!(json.contains("4276 **** **** 5679"));
}

#[test]
fn read_plan_fast_scan_golden_collapse_and_errors() {
    const MIB_100: u64 = 100 * 1024 * 1024;
    const KIB_128: u64 = 128 * 1024;
    const KIB_64: u64 = 64 * 1024;

    // Invalid params.
    assert_eq!(
        ReadPlan::FastScan {
            seed: 42,
            num_windows: 0,
            window_size: KIB_64
        }
        .plan(MIB_100),
        Err(ReadPlanError::InvalidFastScanParams)
    );
    assert_eq!(
        ReadPlan::FastScan {
            seed: 42,
            num_windows: 6,
            window_size: 0
        }
        .plan(MIB_100),
        Err(ReadPlanError::InvalidFastScanParams)
    );

    // Full plan.
    assert_eq!(
        ReadPlan::Full.plan(0),
        Ok(ads_types::PlannedReads {
            windows: vec![],
            estimated: false
        })
    );
    assert_eq!(
        ReadPlan::Full.plan(KIB_128),
        Ok(ads_types::PlannedReads {
            windows: vec![ByteWindow {
                start: 0,
                end: KIB_128
            }],
            estimated: false
        })
    );

    // Collapse at 128 KiB <= 6 * 64 KiB.
    let collapsed = ReadPlan::FastScan {
        seed: 42,
        num_windows: 6,
        window_size: KIB_64,
    }
    .plan(KIB_128)
    .expect("collapse plan");
    assert!(!collapsed.estimated);
    assert_eq!(
        collapsed.windows,
        vec![ByteWindow {
            start: 0,
            end: KIB_128
        }]
    );

    // Golden 100 MiB, seed = 42, 6 x 64 KiB.
    let fast = ReadPlan::FastScan {
        seed: 42,
        num_windows: 6,
        window_size: KIB_64,
    };
    let plan_a = fast.plan(MIB_100).expect("100 MiB fast scan");
    let plan_b = fast.plan(MIB_100).expect("100 MiB fast scan repeat");
    assert_eq!(plan_a, plan_b);
    assert!(plan_a.estimated);
    assert_eq!(plan_a.windows.len(), 6);

    let total_sampled: u64 = plan_a.windows.iter().map(|w| w.len()).sum();
    assert_eq!(total_sampled, 6 * KIB_64);
    for pair in plan_a.windows.windows(2) {
        assert!(pair[0].end <= pair[1].start);
    }

    // Golden SplitMix64(42) offsets for 100 MiB / 6 strata of 17_476_266 bytes.
    let expected_starts = [
        9_186_667_u64,
        24_752_965_u64,
        48_089_952_u64,
        61_398_138_u64,
        76_308_013_u64,
        89_767_929_u64,
    ];
    let actual_starts: Vec<u64> = plan_a.windows.iter().map(|w| w.start).collect();
    assert_eq!(actual_starts, expected_starts);
}

#[test]
fn aggregator_per_object_cap_isolation_and_include_raw_toggle() {
    let master_key = [0x55u8; 32];
    let key_id = compute_key_id(&master_key);
    let mut agg = ValueAggregator::new(master_key, key_id)
        .with_max_locators_per_object(1)
        .with_include_raw_values(IncludeRawValues::Enabled);

    let h_a = agg.record(FindingInput {
        detector_id: DetectorId(2),
        detector_key: "ru.inn.12",
        severity: Severity::Medium,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "500100732259",
        masked_preview: MaskedPreview::new("5001******59"),
        locator: Locator::file_byte_range("file:///a.txt", 0, 12),
        confidence_bp: 9000,
        flags: FindingFlags::EMPTY,
    });
    let _ = agg.record(FindingInput {
        detector_id: DetectorId(2),
        detector_key: "ru.inn.12",
        severity: Severity::Medium,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "500100732259",
        masked_preview: MaskedPreview::new("5001******59"),
        locator: Locator::file_byte_range("file:///a.txt", 20, 32),
        confidence_bp: 9000,
        flags: FindingFlags::EMPTY,
    });
    let _ = agg.record(FindingInput {
        detector_id: DetectorId(2),
        detector_key: "ru.inn.12",
        severity: Severity::Medium,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "500100732259",
        masked_preview: MaskedPreview::new("5001******59"),
        locator: Locator::file_byte_range("file:///b.txt", 0, 12),
        confidence_bp: 9000,
        flags: FindingFlags::EMPTY,
    });

    assert!(
        agg.object_flags("file:///a.txt")
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
    );
    assert!(
        !agg.object_flags("file:///b.txt")
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
    );
    assert_eq!(agg.distinct_value(&h_a).unwrap().total_count, 3);
    assert_eq!(agg.occurrences().len(), 2);

    // Even if aggregator stored raw_value, Disabled projection strips it and never emits value_hmac.
    let disabled_report = agg.to_external_report_with(IncludeRawValues::Disabled);
    let disabled_json = serde_json::to_string(&disabled_report).unwrap();
    assert!(!disabled_json.contains("500100732259"));
    assert!(!disabled_json.contains("value_hmac"));

    let enabled_report = agg.to_external_report_with(IncludeRawValues::Enabled);
    let enabled_json = serde_json::to_string(&enabled_report).unwrap();
    assert!(enabled_json.contains("500100732259"));
    assert!(!enabled_json.contains("value_hmac"));
}

#[test]
fn aggregator_truncation_marks_all_distinct_summaries_for_same_object() {
    let master_key = [0x66u8; 32];
    let key_id = compute_key_id(&master_key);
    let mut agg = ValueAggregator::new(master_key, key_id).with_max_locators_per_object(2);

    let uri = "file:///multi.txt";
    let other_uri = "file:///untouched.txt";
    let h1 = agg.record(FindingInput {
        detector_id: DetectorId(0),
        detector_key: "ru.card.pan",
        severity: Severity::High,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "4276 3800 1234 5679",
        masked_preview: MaskedPreview::new("4276 **** **** 5679"),
        locator: Locator::file_byte_range(uri, 0, 19),
        confidence_bp: 9500,
        flags: FindingFlags::EMPTY,
    });
    let h2 = agg.record(FindingInput {
        detector_id: DetectorId(1),
        detector_key: "ru.inn.12",
        severity: Severity::Medium,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "500100732259",
        masked_preview: MaskedPreview::new("5001******59"),
        locator: Locator::file_byte_range(uri, 25, 37),
        confidence_bp: 9100,
        flags: FindingFlags::EMPTY,
    });
    let h_other = agg.record(FindingInput {
        detector_id: DetectorId(1),
        detector_key: "ru.inn.12",
        severity: Severity::Medium,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "500100732259",
        masked_preview: MaskedPreview::new("5001******59"),
        locator: Locator::file_byte_range(other_uri, 0, 12),
        confidence_bp: 9100,
        flags: FindingFlags::EMPTY,
    });
    // Third occurrence on `uri` triggers LOCATORS_TRUNCATED for `uri` only.
    let h1_again = agg.record(FindingInput {
        detector_id: DetectorId(0),
        detector_key: "ru.card.pan",
        severity: Severity::High,
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        raw_value: "4276-3800-1234-5679",
        masked_preview: MaskedPreview::new("4276-****-****-5679"),
        locator: Locator::file_byte_range(uri, 40, 59),
        confidence_bp: 9500,
        flags: FindingFlags::EMPTY,
    });
    assert_eq!(h1, h1_again);
    assert_ne!(h1, h2);

    let s1 = agg.object_summary(uri, &h1).unwrap();
    let s2 = agg.object_summary(uri, &h2).unwrap();
    let s_other = agg.object_summary(other_uri, &h_other).unwrap();
    assert_eq!(s1.count, 2);
    assert_eq!(s2.count, 1);
    assert!(s1.flags.contains(ObjectFlags::LOCATORS_TRUNCATED));
    assert!(s2.flags.contains(ObjectFlags::LOCATORS_TRUNCATED));
    assert!(!s_other.flags.contains(ObjectFlags::LOCATORS_TRUNCATED));
    assert_eq!(agg.occurrences().len(), 3);
}

#[test]
fn external_report_order_is_independent_of_master_key() {
    let run_with_key = |key_byte: u8| {
        let master_key = [key_byte; 32];
        let key_id = compute_key_id(&master_key);
        let mut agg = ValueAggregator::new(master_key, key_id);
        let samples = [
            ("det.alpha", Severity::Low, "val-1", "m-1"),
            ("det.beta", Severity::Critical, "val-2", "m-2"),
            ("det.gamma", Severity::High, "val-3", "m-3"),
            ("det.delta", Severity::High, "val-4", "m-4"),
            ("det.epsilon", Severity::Medium, "val-5", "m-5"),
            ("det.zeta", Severity::Critical, "val-6", "m-6"),
        ];
        for (idx, (det_key, severity, raw, masked)) in samples.iter().enumerate() {
            agg.record(FindingInput {
                detector_id: DetectorId(u16::try_from(idx).unwrap()),
                detector_key: det_key,
                severity: *severity,
                normalizer: Normalizer::Raw,
                normalizer_version: NORMALIZER_VERSION_V1,
                raw_value: raw,
                masked_preview: MaskedPreview::new(*masked),
                locator: Locator::file_byte_range(
                    "file:///order.txt",
                    idx as u64,
                    (idx + 1) as u64,
                ),
                confidence_bp: 9000,
                flags: FindingFlags::EMPTY,
            });
        }
        agg.to_external_report()
    };

    let base = run_with_key(1);
    for key_byte in 2u8..=16 {
        let other = run_with_key(key_byte);
        assert_eq!(
            base, other,
            "external report order must not depend on master_key ({key_byte})"
        );
    }
}

#[test]
fn utf8_overlap_window_property_sweep_cyrillic_and_emoji() {
    struct TestRng(u64);
    impl TestRng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn gen_range(&mut self, upper: usize) -> usize {
            usize::try_from(self.next() % (upper as u64)).unwrap()
        }
    }

    let alphabet = [
        'a', '9', ' ', '-', 'П', 'р', 'и', 'в', 'е', 'т', 'Я', 'ё', '€', '№', '😀', '🚀', '🦀',
        '🧪',
    ];
    let mut rng = TestRng(0xDEAD_BEEF_CAFE_BABE);

    for _case in 0..1_000 {
        let char_len = rng.gen_range(80);
        let mut s = String::new();
        for _ in 0..char_len {
            s.push(alphabet[rng.gen_range(alphabet.len())]);
        }
        let bytes = s.as_bytes();
        let target_chunk = [1, 2, 3, 4, 5, 7, 13, 64][rng.gen_range(8)];
        let left_ctx = [0, 1, 2, 5, 16][rng.gen_range(5)];
        let max_match_bytes = [0, 1, 4, 16, 64][rng.gen_range(5)];
        let right_ctx = [0, 1, 3, 12][rng.gen_range(4)];

        let windows =
            split_utf8_overlap_windows(bytes, target_chunk, left_ctx, max_match_bytes, right_ctx);

        if bytes.is_empty() {
            assert_eq!(windows, []);
            continue;
        }

        assert_ne!(windows, []);
        assert_eq!(windows.first().unwrap().core_start, 0);
        assert_eq!(windows.last().unwrap().core_end, bytes.len());
        assert!(windows.first().unwrap().is_bof);
        assert!(windows.last().unwrap().is_eof);

        for pair in windows.windows(2) {
            assert_eq!(pair[0].core_end, pair[1].core_start);
        }

        for w in &windows {
            assert!(w.core_start < w.core_end);
            assert!(w.window_start <= w.core_start);
            assert!(w.core_end <= w.window_end);
            assert!(w.window_end <= bytes.len());
            assert_eq!(w.is_bof, w.window_start == 0);
            assert_eq!(w.is_eof, w.window_end == bytes.len());

            // Must never split a UTF-8 code point in either core range or overlap window.
            assert!(core::str::from_utf8(&bytes[w.core_start..w.core_end]).is_ok());
            assert!(core::str::from_utf8(w.window_slice(bytes)).is_ok());

            // Non-empty left context whenever core_start > 0, even when left_ctx == 0.
            if w.core_start > 0 {
                assert!(w.window_start < w.core_start);
            }
            if w.window_start > 0 {
                assert!(!w.is_bof);
            }
            if w.window_end < bytes.len() {
                assert!(!w.is_eof);
            }
        }
    }
}

#[test]
fn utf8_overlap_window_preserves_boundaries_and_non_empty_left_ctx() {
    let text = "Привет😀4276 3800 1234 5679мир🚀";
    let bytes = text.as_bytes();
    let card_start = text.find("4276").unwrap();
    let card_end = card_start + "4276 3800 1234 5679".len();

    // core_start > 0 with left_ctx == 0 must expand at least 1 byte left, and outward past 4-byte emoji.
    let win = compute_core_overlap_window(
        bytes,
        CoreRange {
            start: card_start,
            end: card_end,
        },
        0,
        32,
        0,
    );
    assert!(win.window_start < win.core_start);
    assert!(!win.is_bof);
    assert!(core::str::from_utf8(win.window_slice(bytes)).is_ok());
    // Immediately before "4276" is the 4-byte emoji '😀', so left boundary must land at the start of '😀'.
    assert_eq!(&text[win.window_start..win.core_start], "😀");

    // Splitting into chunks guarantees valid UTF-8 chunks covering the whole buffer.
    let ranges = split_utf8_core_ranges(bytes, 5);
    assert_ne!(ranges, []);
    assert_eq!(ranges.first().unwrap().start, 0);
    assert_eq!(ranges.last().unwrap().end, bytes.len());
    for pair in ranges.windows(2) {
        assert_eq!(pair[0].end, pair[1].start);
    }
    for r in &ranges {
        assert!(core::str::from_utf8(&bytes[r.start..r.end]).is_ok());
    }

    let windows = split_utf8_overlap_windows(bytes, 5, 0, 16, 4);
    assert_eq!(windows.len(), ranges.len());
    assert!(windows.first().unwrap().is_bof);
    assert!(windows.last().unwrap().is_eof);
    for w in &windows {
        assert!(core::str::from_utf8(w.window_slice(bytes)).is_ok());
        assert_eq!(w.is_bof, w.window_start == 0);
        assert_eq!(w.is_eof, w.window_end == bytes.len());
        if w.core_start > 0 {
            assert!(w.window_start < w.core_start);
        }
    }
}

#[test]
fn stream_overlap_window_high_u64_offsets_and_adjacent_stripes() {
    let text = "НачалоПропуска_Привет😀€№4276 3800 1234 5679мир🚀🦀🧪_ХвостПропуска";
    let full = text.as_bytes();
    let base_offset = u64::from(u32::MAX) + 1_000;
    let total_len = base_offset + u64::try_from(full.len()).unwrap() + 500;

    let prev_core_start_rel = "НачалоПропуска_".len();
    let next_core_end_rel = text.find("_ХвостПропуска").unwrap();

    // Cut points inside 2-byte Cyrillic ('р'), 4-byte emoji ('😀'), and 3-byte symbols ('€').
    let cyr_cut = text.find("Привет").unwrap() + 3; // inside 'р'
    let emoji_cut = text.find('😀').unwrap() + 2; // inside 4-byte '😀'
    let euro_cut = text.find('€').unwrap() + 1; // inside 3-byte '€'

    let left_ctx = 4usize;
    let max_match_bytes = 16usize;
    let right_ctx = 2usize;

    for &cut_rel in &[cyr_cut, emoji_cut, euro_cut] {
        let cut_abs = base_offset + u64::try_from(cut_rel).unwrap();

        // Previous stripe covers [prev_core_start_rel, cut_rel) with an independent local buffer.
        let prev_buf_start_rel = 0usize;
        let prev_buf_end_rel = (cut_rel + max_match_bytes + right_ctx + 6).min(full.len());
        let prev_buf_start = base_offset + u64::try_from(prev_buf_start_rel).unwrap();
        let prev_buf = &full[prev_buf_start_rel..prev_buf_end_rel];
        let prev = align_stream_stripe_window(
            prev_buf,
            prev_buf_start,
            total_len,
            base_offset + u64::try_from(prev_core_start_rel).unwrap(),
            cut_abs,
            left_ctx,
            max_match_bytes,
            right_ctx,
        );

        // Next stripe starts at cut_abs, with an independent shifted local buffer.
        let next_buf_start_rel = cut_rel.saturating_sub(left_ctx.max(1) + 3);
        let next_buf_end_rel =
            (next_core_end_rel + max_match_bytes + right_ctx + 6).min(full.len());
        let next_buf_start = base_offset + u64::try_from(next_buf_start_rel).unwrap();
        let next_buf = &full[next_buf_start_rel..next_buf_end_rel];
        let next = align_stream_stripe_window(
            next_buf,
            next_buf_start,
            total_len,
            cut_abs,
            base_offset + u64::try_from(next_core_end_rel).unwrap(),
            left_ctx,
            max_match_bytes,
            right_ctx,
        );

        assert_eq!(prev.core_end, next.core_start);
        assert!(prev.core_end > cut_abs);
        assert!(text.is_char_boundary(usize::try_from(prev.core_end - base_offset).unwrap()));

        for (win, buf, buf_start) in [
            (prev, prev_buf, prev_buf_start),
            (next, next_buf, next_buf_start),
        ] {
            assert!(win.window_start <= win.core_start);
            assert!(win.core_start <= win.core_end);
            assert!(win.core_end <= win.window_end);
            assert_eq!(win.window_len(), win.window_end - win.window_start);
            assert!(!win.is_bof);
            assert!(!win.is_eof);

            let win_start_rel = usize::try_from(win.window_start - buf_start).unwrap();
            let win_end_rel = usize::try_from(win.window_end - buf_start).unwrap();
            let win_slice = &buf[win_start_rel..win_end_rel];
            assert!(core::str::from_utf8(win_slice).is_ok());

            let (rel_core_start, rel_core_end) = win.core_range_in_window();
            assert_eq!(
                u64::try_from(rel_core_start).unwrap(),
                win.core_start - win.window_start
            );
            assert_eq!(
                u64::try_from(rel_core_end).unwrap(),
                win.core_end - win.window_start
            );
            let core_start_in_full = usize::try_from(win.core_start - base_offset).unwrap();
            let core_end_in_full = usize::try_from(win.core_end - base_offset).unwrap();
            assert_eq!(
                &win_slice[rel_core_start..rel_core_end],
                &full[core_start_in_full..core_end_in_full]
            );
            assert!(win.contains_match_start(win.core_start));
            assert!(!win.contains_match_start(win.core_end));
            assert!(!win.contains_match_start(win.core_start - 1));
        }
    }
}

#[test]
fn stream_overlap_window_edge_cases() {
    let text = "Привет😀4276 3800 1234 5679мир🚀";
    let bytes = text.as_bytes();
    let total_len = u64::try_from(bytes.len()).unwrap();

    // Empty object
    let empty = align_stream_stripe_window(&[], 0, 0, 0, 0, 0, 16, 4);
    assert_eq!(
        empty,
        StreamOverlapWindow {
            core_start: 0,
            core_end: 0,
            window_start: 0,
            window_end: 0,
            is_bof: true,
            is_eof: true,
        }
    );
    assert_eq!(empty.window_len(), 0);
    assert_eq!(empty.core_range_in_window(), (0, 0));
    assert!(!empty.contains_match_start(0));

    // Single-stripe full object
    let full_win = align_stream_stripe_window(bytes, 0, total_len, 0, total_len, 0, 16, 4);
    assert_eq!(full_win.core_start, 0);
    assert_eq!(full_win.core_end, total_len);
    assert_eq!(full_win.window_start, 0);
    assert_eq!(full_win.window_end, total_len);
    assert!(full_win.is_bof);
    assert!(full_win.is_eof);
    assert_eq!(full_win.window_len(), total_len);

    // left_ctx == 0 with core_start > 0 must guarantee >= 1 byte left overlap and expand across '😀'
    let card_start = u64::try_from(text.find("4276").unwrap()).unwrap();
    let card_end = card_start + u64::try_from("4276 3800 1234 5679".len()).unwrap();
    let mid_win = align_stream_stripe_window(bytes, 0, total_len, card_start, card_end, 0, 4, 0);
    assert!(mid_win.window_start < mid_win.core_start);
    assert!(!mid_win.is_bof);
    assert!(!mid_win.is_eof);
    let emoji_start = u64::try_from(text.find('😀').unwrap()).unwrap();
    assert_eq!(mid_win.window_start, emoji_start);
    let ws = usize::try_from(mid_win.window_start).unwrap();
    let we = usize::try_from(mid_win.window_end).unwrap();
    assert!(core::str::from_utf8(&bytes[ws..we]).is_ok());

    // First stripe (raw_core_start == 0)
    let cut = u64::try_from(text.find('😀').unwrap() + 1).unwrap();
    let first = align_stream_stripe_window(bytes, 0, total_len, 0, cut, 8, 4, 0);
    assert_eq!(first.core_start, 0);
    assert_eq!(first.window_start, 0);
    assert!(first.is_bof);
    assert!(!first.is_eof);

    // Last stripe (raw_core_end == total_len)
    let last = align_stream_stripe_window(bytes, 0, total_len, cut, total_len, 4, 16, 8);
    assert_eq!(last.core_start, first.core_end);
    assert_eq!(last.core_end, total_len);
    assert_eq!(last.window_end, total_len);
    assert!(!last.is_bof);
    assert!(last.is_eof);
}

#[test]
fn stream_overlap_window_clamps_to_short_buffer_bounds() {
    let text = "Привет😀4276 3800мир🚀";
    let bytes = text.as_bytes();
    let total_len = u64::try_from(bytes.len()).unwrap();
    let emoji_start = text.find('😀').unwrap();
    let card_start = text.find("4276").unwrap();
    let card_end = card_start + "4276 3800".len();
    let rocket_start = text.find('🚀').unwrap();

    // Short left buffer starting on a char boundary (`raw_win_start < buf_start`).
    let left_boundary_buf_start = u64::try_from(emoji_start).unwrap();
    let left_boundary_win = align_stream_stripe_window(
        &bytes[emoji_start..],
        left_boundary_buf_start,
        total_len,
        u64::try_from(card_start).unwrap(),
        total_len,
        16,
        4,
        0,
    );
    assert_eq!(left_boundary_win.window_start, left_boundary_buf_start);
    assert!(!left_boundary_win.is_bof);
    assert!(left_boundary_win.is_eof);
    let ws = usize::try_from(left_boundary_win.window_start - left_boundary_buf_start).unwrap();
    let we = usize::try_from(left_boundary_win.window_end - left_boundary_buf_start).unwrap();
    assert!(core::str::from_utf8(&bytes[emoji_start..][ws..we]).is_ok());

    // Short left buffer starting mid-4-byte emoji (`buf[0]` is a continuation byte).
    let mid_emoji_rel = emoji_start + 1;
    let mid_emoji_buf_start = u64::try_from(mid_emoji_rel).unwrap();
    let short_left_win = align_stream_stripe_window(
        &bytes[mid_emoji_rel..],
        mid_emoji_buf_start,
        total_len,
        u64::try_from(card_start).unwrap(),
        total_len,
        16,
        4,
        0,
    );
    assert!(short_left_win.window_start >= mid_emoji_buf_start);
    assert!(short_left_win.window_start <= short_left_win.core_start);
    assert_eq!(
        short_left_win.window_start,
        u64::try_from(card_start).unwrap()
    );
    assert!(!short_left_win.is_bof);
    let ws = usize::try_from(short_left_win.window_start - mid_emoji_buf_start).unwrap();
    let we = usize::try_from(short_left_win.window_end - mid_emoji_buf_start).unwrap();
    assert!(core::str::from_utf8(&bytes[mid_emoji_rel..][ws..we]).is_ok());

    // Short right buffer truncated mid-4-byte rocket (`raw_win_end > buf_end` and `buf_end < total_len`).
    let short_end_rel = rocket_start + 2;
    let short_end_u64 = u64::try_from(short_end_rel).unwrap();
    let short_right_win = align_stream_stripe_window(
        &bytes[..short_end_rel],
        0,
        total_len,
        0,
        u64::try_from(card_end).unwrap(),
        0,
        64,
        16,
    );
    assert!(short_right_win.window_end <= short_end_u64);
    assert!(short_right_win.window_end >= short_right_win.core_end);
    assert!(!short_right_win.is_eof);
    assert_eq!(
        short_right_win.window_end,
        u64::try_from(rocket_start).unwrap()
    );
    let we = usize::try_from(short_right_win.window_end).unwrap();
    assert!(core::str::from_utf8(&bytes[..short_end_rel][..we]).is_ok());
}

fn utf8_multibyte_string() -> impl Strategy<Value = String> {
    let ascii = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('0', '9'),
        Just(' '),
        Just('-'),
    ];
    let cyrillic = prop_oneof![proptest::char::range('А', 'я'), Just('Ё'), Just('ё'),];
    let three_byte = prop_oneof![
        Just('€'),
        Just('№'),
        Just('₽'),
        Just('中'),
        Just('⌘'),
        Just('✓'),
    ];
    let four_byte = prop_oneof![Just('😀'), Just('🚀'), Just('🦀'), Just('🧪'), Just('𐍈'),];
    let ch = prop_oneof![ascii, cyrillic, three_byte, four_byte];
    proptest::collection::vec(ch, 0..=80).prop_map(|chars| chars.into_iter().collect())
}

fn overlap_window_case() -> impl Strategy<Value = (String, usize, usize, usize, usize, usize)> {
    utf8_multibyte_string().prop_flat_map(|text| {
        let len = text.len();
        (
            Just(text),
            0usize..=len,
            0usize..=len,
            prop_oneof![Just(0usize), 1usize..=64],
            0usize..=64,
            0usize..=64,
        )
    })
}

proptest! {
    #[test]
    fn proptest_compute_core_overlap_window_utf8_boundaries_and_left_ctx(
        (text, raw_a, raw_b, left_ctx, max_match_bytes, right_ctx) in overlap_window_case(),
    ) {
        let bytes = text.as_bytes();
        let core_start = raw_a.min(raw_b);
        let core_end = raw_a.max(raw_b);
        let core_range = CoreRange {
            start: core_start,
            end: core_end,
        };

        for ctx in [left_ctx, 0] {
            let win = compute_core_overlap_window(
                bytes,
                core_range,
                ctx,
                max_match_bytes,
                right_ctx,
            );

            prop_assert_eq!(win.core_start, core_start);
            prop_assert_eq!(win.core_end, core_end);
            prop_assert!(win.window_start <= win.core_start);
            prop_assert!(win.window_end >= win.core_end);
            prop_assert!(win.window_end <= text.len());

            prop_assert!(text.is_char_boundary(win.window_start));
            prop_assert!(text.is_char_boundary(win.window_end));

            prop_assert_eq!(win.is_bof, win.window_start == 0);
            prop_assert_eq!(win.is_eof, win.window_end == text.len());

            if core_start > 0 {
                prop_assert!(win.window_start < core_start);
                let raw_start = core_start.saturating_sub(ctx.max(1));
                prop_assert!(win.window_start <= raw_start);
                prop_assert!(raw_start - win.window_start <= 3);
            } else {
                prop_assert_eq!(win.window_start, 0);
            }

            let raw_end = core_end
                .saturating_add(max_match_bytes)
                .saturating_add(right_ctx)
                .min(text.len());
            prop_assert!(win.window_end >= raw_end);
            prop_assert!(win.window_end - raw_end <= 3);

            let window_str = &text[win.window_start..win.window_end];
            prop_assert!(core::str::from_utf8(win.window_slice(bytes)).is_ok());
            prop_assert_eq!(window_str.as_bytes(), win.window_slice(bytes));

            let (rel_start, rel_end) = win.core_range_in_window();
            prop_assert_eq!(win.window_start + rel_start, core_start);
            prop_assert_eq!(win.window_start + rel_end, core_end);
            prop_assert_eq!(
                &win.window_slice(bytes)[rel_start..rel_end],
                &bytes[core_start..core_end]
            );
        }
    }

    #[test]
    fn proptest_split_utf8_overlap_windows_invariants(
        text in utf8_multibyte_string(),
        target_chunk in 1usize..=64,
        left_ctx in prop_oneof![Just(0usize), 1usize..=32],
        max_match_bytes in 0usize..=32,
        right_ctx in 0usize..=32,
    ) {
        let bytes = text.as_bytes();
        let windows = split_utf8_overlap_windows(
            bytes,
            target_chunk,
            left_ctx,
            max_match_bytes,
            right_ctx,
        );

        if text.is_empty() {
            prop_assert!(windows.is_empty());
        } else {
            prop_assert!(!windows.is_empty());
            prop_assert_eq!(windows.first().unwrap().core_start, 0);
            prop_assert_eq!(windows.last().unwrap().core_end, text.len());
            prop_assert!(windows.first().unwrap().is_bof);
            prop_assert!(windows.last().unwrap().is_eof);

            for pair in windows.windows(2) {
                prop_assert_eq!(pair[0].core_end, pair[1].core_start);
            }

            for win in &windows {
                prop_assert!(win.core_start < win.core_end);
                prop_assert!(win.window_start <= win.core_start);
                prop_assert!(win.window_end >= win.core_end);
                prop_assert!(win.window_end <= text.len());

                prop_assert!(text.is_char_boundary(win.core_start));
                prop_assert!(text.is_char_boundary(win.core_end));
                prop_assert!(text.is_char_boundary(win.window_start));
                prop_assert!(text.is_char_boundary(win.window_end));

                prop_assert_eq!(win.is_bof, win.window_start == 0);
                prop_assert_eq!(win.is_eof, win.window_end == text.len());

                if win.core_start > 0 {
                    prop_assert!(win.window_start < win.core_start);
                    let raw_start = win.core_start.saturating_sub(left_ctx.max(1));
                    prop_assert!(win.window_start <= raw_start);
                    prop_assert!(raw_start - win.window_start <= 3);
                } else {
                    prop_assert_eq!(win.window_start, 0);
                }

                let raw_end = win
                    .core_end
                    .saturating_add(max_match_bytes)
                    .saturating_add(right_ctx)
                    .min(text.len());
                prop_assert!(win.window_end >= raw_end);
                prop_assert!(win.window_end - raw_end <= 3);

                let window_str = &text[win.window_start..win.window_end];
                prop_assert!(core::str::from_utf8(win.window_slice(bytes)).is_ok());
                prop_assert_eq!(window_str.as_bytes(), win.window_slice(bytes));

                let (rel_start, rel_end) = win.core_range_in_window();
                prop_assert_eq!(win.window_start + rel_start, win.core_start);
                prop_assert_eq!(win.window_start + rel_end, win.core_end);
                prop_assert_eq!(
                    &win.window_slice(bytes)[rel_start..rel_end],
                    &bytes[win.core_start..win.core_end]
                );
            }
        }
    }

    #[test]
    fn proptest_align_stream_stripe_window_adjacent_and_utf8_invariants(
        (text, raw_a, raw_b, left_ctx, max_match_bytes, right_ctx) in overlap_window_case(),
        high_offset in prop_oneof![Just(0u64), Just(u64::from(u32::MAX) + 1_024)],
        trim_to_eof in proptest::bool::ANY,
    ) {
        // Prepend/append valid UTF-8 padding so both `prev` (when `high_offset > 0`) and `next`
        // have sufficient left/right context inside `padded` to verify every window unconditionally.
        let left_prefix = "Привет😀€№_Привет😀€№_Привет😀€№_Привет😀€№_Привет😀€№_Привет😀€№_";
        let right_suffix = "_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€_мир🚀🦀🧪€";
        let padded = format!("{left_prefix}{text}{right_suffix}");
        let bytes = padded.as_bytes();
        let prefix_len = left_prefix.len();
        let total_len = high_offset + u64::try_from(bytes.len()).unwrap();

        let prev_core_start_rel = if high_offset == 0 { 0 } else { prefix_len };
        let cut_rel = prefix_len + raw_a.min(raw_b);
        let next_end_rel = if trim_to_eof {
            bytes.len()
        } else {
            prefix_len + raw_a.max(raw_b)
        };

        for ctx in [left_ctx, 0] {
            let left_pad = ctx.max(1) + 3;
            let right_pad = max_match_bytes + right_ctx + 6;

            let prev_buf_start_rel = prev_core_start_rel.saturating_sub(left_pad);
            let prev_buf_end_rel = (cut_rel + right_pad).min(bytes.len());
            let prev_buf_start = high_offset + u64::try_from(prev_buf_start_rel).unwrap();
            let prev_buf = &bytes[prev_buf_start_rel..prev_buf_end_rel];
            let prev = align_stream_stripe_window(
                prev_buf,
                prev_buf_start,
                total_len,
                high_offset + u64::try_from(prev_core_start_rel).unwrap(),
                high_offset + u64::try_from(cut_rel).unwrap(),
                ctx,
                max_match_bytes,
                right_ctx,
            );

            let next_buf_start_rel = cut_rel.saturating_sub(left_pad);
            let next_buf_end_rel = (next_end_rel + right_pad).min(bytes.len());
            let next_buf_start = high_offset + u64::try_from(next_buf_start_rel).unwrap();
            let next_buf = &bytes[next_buf_start_rel..next_buf_end_rel];
            let next = align_stream_stripe_window(
                next_buf,
                next_buf_start,
                total_len,
                high_offset + u64::try_from(cut_rel).unwrap(),
                high_offset + u64::try_from(next_end_rel).unwrap(),
                ctx,
                max_match_bytes,
                right_ctx,
            );

            prop_assert_eq!(prev.core_end, next.core_start);
            let aligned_cut_rel = usize::try_from(prev.core_end - high_offset).unwrap();
            prop_assert!(padded.is_char_boundary(aligned_cut_rel));

            for (win, buf, buf_start) in [
                (prev, prev_buf, prev_buf_start),
                (next, next_buf, next_buf_start),
            ] {
                let buf_end = buf_start + u64::try_from(buf.len()).unwrap();
                prop_assert!(buf_start <= win.window_start);
                prop_assert!(win.window_start <= win.core_start);
                prop_assert!(win.core_start <= win.core_end);
                prop_assert!(win.core_end <= win.window_end);
                prop_assert!(win.window_end <= buf_end);
                prop_assert!(win.window_end <= total_len);
                prop_assert_eq!(win.is_bof, win.window_start == 0);
                prop_assert_eq!(win.is_eof, win.window_end == total_len);

                if win.core_start > 0 {
                    prop_assert!(win.window_start < win.core_start);
                }

                let win_start_rel = usize::try_from(win.window_start - buf_start).unwrap();
                let win_end_rel = usize::try_from(win.window_end - buf_start).unwrap();
                prop_assert!(core::str::from_utf8(&buf[win_start_rel..win_end_rel]).is_ok());

                let (rel_start, rel_end) = win.core_range_in_window();
                prop_assert_eq!(
                    u64::try_from(rel_start).unwrap(),
                    win.core_start - win.window_start
                );
                prop_assert_eq!(
                    u64::try_from(rel_end).unwrap(),
                    win.core_end - win.window_start
                );
            }
        }
    }
}

#[test]
fn finding_flags_external_analyzer_and_from_bits_contract() {
    assert_eq!(FindingFlags::EXTERNAL_ANALYZER.bits(), 1 << 1);
    assert_eq!(
        FindingFlags::from_bits(FindingFlags::EMPTY.bits()),
        Some(FindingFlags::EMPTY)
    );
    assert_eq!(
        FindingFlags::from_bits(FindingFlags::UNVERIFIED_PLUGIN_ERROR.bits()),
        Some(FindingFlags::UNVERIFIED_PLUGIN_ERROR)
    );
    assert_eq!(
        FindingFlags::from_bits(FindingFlags::EXTERNAL_ANALYZER.bits()),
        Some(FindingFlags::EXTERNAL_ANALYZER)
    );
    let combined = FindingFlags::UNVERIFIED_PLUGIN_ERROR | FindingFlags::EXTERNAL_ANALYZER;
    assert_eq!(FindingFlags::from_bits(combined.bits()), Some(combined));
    assert!(combined.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
    assert!(combined.contains(FindingFlags::EXTERNAL_ANALYZER));
    assert_eq!(FindingFlags::from_bits(1 << 2), None);
    assert_eq!(FindingFlags::from_bits(1 << 31), None);
}

#[test]
fn locator_utf8_span_serde_json_roundtrip() {
    let seg = LocatorSegment::Utf8Span { start: 4, end: 24 };
    let json = serde_json::to_string(&seg).expect("serialize Utf8Span");
    let decoded: LocatorSegment = serde_json::from_str(&json).expect("deserialize Utf8Span");
    assert_eq!(decoded, seg);

    let unknown_json = r#"{"FutureUnknownSegment":{"x":1}}"#;
    assert!(serde_json::from_str::<LocatorSegment>(unknown_json).is_err());
}

fn reference_normalize_v1(normalizer: Normalizer, input: &str) -> String {
    const fn is_sep(ch: char) -> bool {
        matches!(
            ch,
            ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '-' | '_' | '.' | '/' | '(' | ')'
        )
    }
    match normalizer {
        Normalizer::Raw => String::from(input),
        Normalizer::DigitsOnly => input.chars().filter(char::is_ascii_digit).collect(),
        Normalizer::AsciiLower => input.to_ascii_lowercase(),
        Normalizer::TrimWhitespace => String::from(input.trim()),
        Normalizer::StripSeparators => input.chars().filter(|&ch| !is_sep(ch)).collect(),
        Normalizer::StripSeparatorsLower => {
            let mut out = String::with_capacity(input.len());
            for ch in input.chars() {
                if !is_sep(ch) {
                    out.extend(ch.to_lowercase());
                }
            }
            out
        }
        Normalizer::UnicodeLowerCollapseWs => {
            let trimmed = input.trim();
            let mut out = String::with_capacity(trimmed.len());
            for word in trimmed.split_whitespace() {
                if !out.is_empty() {
                    out.push(' ');
                }
                for ch in word.chars() {
                    out.extend(ch.to_lowercase());
                }
            }
            out
        }
    }
}

const ALL_NORMALIZERS: [Normalizer; 7] = [
    Normalizer::Raw,
    Normalizer::DigitsOnly,
    Normalizer::AsciiLower,
    Normalizer::TrimWhitespace,
    Normalizer::StripSeparators,
    Normalizer::StripSeparatorsLower,
    Normalizer::UnicodeLowerCollapseWs,
];

#[test]
fn normalize_into_and_normalize_cow_equivalence_and_buffer_reuse() {
    let corpus = [
        "",
        " ",
        "\t\n\u{00A0}\u{202F}\u{2003}",
        "4276380012345679",
        "4276-3800 1234/5679 (RU) ٠١",
        "key_abc-xyz_привет",
        "Key_AbC-XYZ_Привет",
        "  hello world  ",
        "\u{00A0}\t  hello   world \n\u{2003}",
        "de89370400440532013000",
        "DE89\u{00A0}3704\u{202F}0044-0532_0130.00/(test)",
        "а123вс77",
        "А 123 ВС-77",
        "иванов иван иванович",
        "  иванов иван иванович  ",
        "  ИВАНОВ   Иван\tИванович ",
        "\u{00A0}\t  ИВАНОВ\u{2003}\n  Иван\u{00A0}\u{202F} ",
        "İSTANBUL-01",
        "i\u{307}stanbul01",
        " İSTANBUL  TEST ",
        "ǅǈǊǲ",
        "ǆǉǌǳ",
        "ẞß Σσς Ёё 😀🦀",
        " 42\t76-38_00.12/34(56)79\n",
    ];

    let mut reusable = String::with_capacity(256);
    reusable.push_str("STALE_PREEXISTING_BUFFER_CONTENTS_MUST_BE_CLEARED");
    let initial_cap = reusable.capacity();
    let initial_ptr = reusable.as_ptr();

    for &norm in &ALL_NORMALIZERS {
        for &input in &corpus {
            let expected = reference_normalize_v1(norm, input);
            assert_eq!(
                norm.normalize(input),
                expected,
                "normalize mismatch for {norm:?} on {input:?}"
            );

            reusable.push_str("DIRTY_TAIL");
            norm.normalize_into(input, &mut reusable);
            assert_eq!(
                reusable, expected,
                "normalize_into mismatch for {norm:?} on {input:?}"
            );
            assert_eq!(
                reusable.capacity(),
                initial_cap,
                "normalize_into must reuse existing String capacity"
            );
            assert_eq!(
                reusable.as_ptr(),
                initial_ptr,
                "normalize_into must not reallocate when capacity is sufficient"
            );

            let cow = norm.normalize_cow(input);
            assert_eq!(
                cow.as_ref(),
                expected.as_str(),
                "normalize_cow mismatch for {norm:?} on {input:?}"
            );
            if matches!(norm, Normalizer::Raw | Normalizer::TrimWhitespace) {
                assert!(
                    matches!(cow, Cow::Borrowed(_)),
                    "{norm:?} must always return Cow::Borrowed for {input:?}"
                );
            }
        }
    }
}

#[test]
fn normalize_cow_borrowed_and_owned_fast_paths() {
    assert!(matches!(
        Normalizer::DigitsOnly.normalize_cow("4276380012345679"),
        Cow::Borrowed("4276380012345679")
    ));
    assert!(matches!(
        Normalizer::DigitsOnly.normalize_cow("4276-3800"),
        Cow::Owned(_)
    ));

    assert!(matches!(
        Normalizer::AsciiLower.normalize_cow("abc_123_Привет"),
        Cow::Borrowed("abc_123_Привет")
    ));
    assert!(matches!(
        Normalizer::AsciiLower.normalize_cow("Abc_123"),
        Cow::Owned(_)
    ));

    assert!(matches!(
        Normalizer::StripSeparators.normalize_cow("DE893704\n"),
        Cow::Borrowed("DE893704\n")
    ));
    assert!(matches!(
        Normalizer::StripSeparators.normalize_cow("DE89\u{202F}3704"),
        Cow::Owned(_)
    ));

    assert!(matches!(
        Normalizer::StripSeparatorsLower.normalize_cow("de893704абвё"),
        Cow::Borrowed("de893704абвё")
    ));
    assert!(matches!(
        Normalizer::StripSeparatorsLower.normalize_cow("ǅ"),
        Cow::Owned(_)
    ));

    assert!(matches!(
        Normalizer::UnicodeLowerCollapseWs.normalize_cow("  иванов иван  "),
        Cow::Borrowed("иванов иван")
    ));
    assert!(matches!(
        Normalizer::UnicodeLowerCollapseWs.normalize_cow("иванов  иван"),
        Cow::Owned(_)
    ));
    assert!(matches!(
        Normalizer::UnicodeLowerCollapseWs.normalize_cow("иванов\u{00A0}иван"),
        Cow::Owned(_)
    ));
}

#[test]
fn value_hmac_hasher_matches_compute_value_hmac_and_redacts_debug() {
    fn assert_send_sync_clone<T: Send + Sync + Clone>() {}
    assert_send_sync_clone::<ValueHmacHasher>();

    let master_key: [u8; 32] = core::array::from_fn(|i| u8::try_from(0xA0 + i).unwrap());
    let derived_key_id = compute_key_id(&master_key);
    let custom_key_id: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x10 + i).unwrap());

    let hasher_default = ValueHmacHasher::new(&master_key);
    assert_eq!(hasher_default.key_id(), &derived_key_id);

    let hasher_custom = ValueHmacHasher::with_key_id(&master_key, custom_key_id);
    assert_eq!(hasher_custom.key_id(), &custom_key_id);

    let cloned = hasher_default.clone();
    assert_eq!(cloned.key_id(), &derived_key_id);

    let detectors = [
        "",
        "a",
        "ab",
        "abc",
        "ru.card.pan",
        "ru.full_name.фио",
        "custom.long.detector.key.spanning.past.first.sha256.sixty.four.byte.block.boundary",
    ];
    let versions = [0u16, NORMALIZER_VERSION_V1, 2, u16::MAX];
    let mut payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"0".to_vec(),
        b"4276380012345679".to_vec(),
        "иванов иван иванович 😀🦀".as_bytes().to_vec(),
        "i\u{307}stanbul01".as_bytes().to_vec(),
    ];
    // Exercise SHA-256 64-byte block boundaries after the 38-byte `b"ads.v1" || key_id` prefix.
    for len in [1usize, 11, 12, 13, 25, 26, 27, 63, 64, 65, 127, 128, 257] {
        payloads.push((0..len).map(|i| u8::try_from(i % 251).unwrap()).collect());
    }

    for &det in &detectors {
        for &ver in &versions {
            for payload in &payloads {
                let expected_default =
                    compute_value_hmac(&master_key, &derived_key_id, det, ver, payload);
                let got_default = hasher_default.compute(det, ver, payload);
                let got_cloned = cloned.compute(det, ver, payload);
                assert_eq!(got_default.as_bytes(), expected_default.as_bytes());
                assert_eq!(got_cloned.as_bytes(), expected_default.as_bytes());

                let expected_custom =
                    compute_value_hmac(&master_key, &custom_key_id, det, ver, payload);
                let got_custom = hasher_custom.compute(det, ver, payload);
                assert_eq!(got_custom.as_bytes(), expected_custom.as_bytes());
            }
        }
    }

    // Debug output must redact key and MAC state, never leaking master_key or ipad/opad bytes.
    for dbg in [
        format!("{hasher_custom:?}"),
        format!("{hasher_custom:#?}"),
        format!("{hasher_default:?}"),
    ] {
        assert!(dbg.contains("ValueHmacHasher"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&format!("{master_key:?}")));

        let ipad: [u8; 32] = master_key.map(|b| b ^ 0x36);
        let opad: [u8; 32] = master_key.map(|b| b ^ 0x5c);
        assert!(!dbg.contains(&format!("{ipad:?}")));
        assert!(!dbg.contains(&format!("{opad:?}")));

        let mut hex_lower = String::with_capacity(64);
        let mut hex_upper = String::with_capacity(64);
        for b in master_key {
            let _ = write!(hex_lower, "{b:02x}");
            let _ = write!(hex_upper, "{b:02X}");
        }
        assert!(!dbg.contains(&hex_lower));
        assert!(!dbg.contains(&hex_upper));
    }
    assert_eq!(
        format!("{hasher_custom:?}"),
        format!("ValueHmacHasher {{ base_mac: \"[REDACTED]\", key_id: {custom_key_id:?}, .. }}")
    );
}

#[test]
fn record_field_contract_and_stack_array_compatibility() {
    fn assert_record_field_traits<
        T: core::fmt::Debug + Clone + Copy + PartialEq + Eq + core::hash::Hash + Default,
    >() {
    }
    assert_record_field_traits::<RecordField<'_>>();

    let col = String::from("card_number");
    let val = String::from("4276 3800 1234 5679");

    let f_lit = RecordField {
        name: &col,
        value: &val,
    };
    let f_new = ads_types::domain::RecordField::new(&col, &val);
    let f_copy = f_lit;

    assert_eq!(f_lit, f_new);
    assert_eq!(f_lit, f_copy);
    assert_eq!(f_lit.name, "card_number");
    assert_eq!(f_lit.value, "4276 3800 1234 5679");

    let def = RecordField::default();
    assert_eq!(def.name, "");
    assert_eq!(def.value, "");

    // Verify zero-alloc stack array initialization needed by Wave 4A (`[RecordField<'_>; 32]`).
    let mut stack_fields = [RecordField::default(); 32];
    stack_fields[0] = f_lit;
    assert_eq!(stack_fields[0].name, "card_number");
    assert_eq!(
        stack_fields[1],
        RecordField {
            name: "",
            value: ""
        }
    );
    assert!(format!("{f_lit:?}").contains("card_number"));
}

fn normalizer_fuzz_string() -> impl Strategy<Value = String> {
    let ch = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('A', 'Z'),
        proptest::char::range('0', '9'),
        proptest::char::range('А', 'я'),
        Just('Ё'),
        Just('ё'),
        Just(' '),
        Just('\t'),
        Just('\n'),
        Just('\u{00A0}'),
        Just('\u{202F}'),
        Just('\u{2003}'),
        Just('-'),
        Just('_'),
        Just('.'),
        Just('/'),
        Just('('),
        Just(')'),
        Just('İ'),
        Just('ı'),
        Just('ǅ'),
        Just('ǆ'),
        Just('ẞ'),
        Just('ß'),
        Just('Σ'),
        Just('ς'),
        Just('٠'),
        Just('😀'),
    ];
    proptest::collection::vec(ch, 0..=64).prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #[test]
    fn proptest_normalizer_into_and_cow_match_reference_v1(
        text in normalizer_fuzz_string(),
    ) {
        let mut out = String::from("PREFILLED_SCRATCH");
        for &norm in &ALL_NORMALIZERS {
            let expected = reference_normalize_v1(norm, &text);
            let owned = norm.normalize(&text);
            norm.normalize_into(&text, &mut out);
            let cow = norm.normalize_cow(&text);

            prop_assert_eq!(&owned, &expected);
            prop_assert_eq!(&out, &expected);
            prop_assert_eq!(cow.as_ref(), expected.as_str());
        }
    }

    #[test]
    fn proptest_value_hmac_hasher_matches_compute_value_hmac(
        master_key in proptest::array::uniform32(proptest::num::u8::ANY),
        custom_key_id in proptest::array::uniform32(proptest::num::u8::ANY),
        detector_key in normalizer_fuzz_string(),
        normalizer_version in proptest::num::u16::ANY,
        normalized_bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..=160),
    ) {
        let hasher_new = ValueHmacHasher::new(&master_key);
        let expected_new = compute_value_hmac(
            &master_key,
            hasher_new.key_id(),
            &detector_key,
            normalizer_version,
            &normalized_bytes,
        );
        let got_new = hasher_new.compute(&detector_key, normalizer_version, &normalized_bytes);
        prop_assert_eq!(got_new.as_bytes(), expected_new.as_bytes());

        let hasher_with_id = ValueHmacHasher::with_key_id(&master_key, custom_key_id);
        let expected_with_id = compute_value_hmac(
            &master_key,
            &custom_key_id,
            &detector_key,
            normalizer_version,
            &normalized_bytes,
        );
        let got_with_id =
            hasher_with_id.compute(&detector_key, normalizer_version, &normalized_bytes);
        prop_assert_eq!(got_with_id.as_bytes(), expected_with_id.as_bytes());
    }
}

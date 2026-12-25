//! Release performance baselines for `ads-detect` and `ads-engine-rust`
//! (`PERF-01`, `PERF-02`, `PERF-03`, `PERF-04`, `PERF-05`, `PERF-19`).
//!
//! Run with:
//! `cargo test --release -p ads-detect --test perf_baseline -- --ignored --nocapture`

#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

use std::alloc::System;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, DetectionPlan, DetectionScratch, RecordField, ScanProfile,
    ScratchBudget, scan_record_with_profile, scan_text_with_profile,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, AnchorGroup, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec,
    ScoringConfig, TokenAlphabet, TokenRule, TokenSequenceTemplate, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::Normalizer;
use ads_validate::{BinTable, FstSet, InMemoryDictionaryProvider, ValidatorSpec, WeightedCharMap};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

static BENCH_LOCK: Mutex<()> = Mutex::new(());

struct DetSpec<'a> {
    key: &'a str,
    category: &'a str,
    jurisdiction: &'a str,
    pattern: &'a str,
    boundary: BoundaryRule,
    normalizer: Normalizer,
    validators: Vec<ValidatorSpec>,
    recognizer: RecognizerSpec,
    scoring: ScoringConfig,
}

fn make_scoring(
    prior: f64,
    report_threshold: f64,
    pattern_llr: f64,
    left_ctx: usize,
    right_ctx: usize,
) -> ScoringConfig {
    ScoringConfig {
        prior,
        report_threshold,
        pattern_llr,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx,
        right_ctx,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    }
}

fn build_pack(
    pack_id: &str,
    dets: &[DetSpec<'_>],
    dicts: &InMemoryDictionaryProvider,
) -> Arc<Pack> {
    let sk = SigningKey::from_bytes(&[0x2A; 32]);
    let mut cbor_dets = Vec::with_capacity(dets.len());
    for d in dets {
        let validators_val = ciborium::Value::serialized(&d.validators).expect("validators cbor");
        let boundary_val = ciborium::Value::serialized(&d.boundary).expect("boundary cbor");
        let normalizer_val = ciborium::Value::serialized(&d.normalizer).expect("normalizer cbor");
        let recognizer_val = ciborium::Value::serialized(&d.recognizer).expect("recognizer cbor");
        let scoring_val = ciborium::Value::serialized(&d.scoring).expect("scoring cbor");
        let mask_val = ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        })
        .expect("mask cbor");
        cbor_dets.push(
            cbor!({
                "key" => d.key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => d.category,
                "jurisdiction" => d.jurisdiction,
                "pattern" => d.pattern,
                "capabilities_required" => [],
                "boundary" => boundary_val,
                "normalizer" => normalizer_val,
                "normalizer_version" => 1u64,
                "validators" => validators_val,
                "recognizer" => recognizer_val,
                "scoring" => scoring_val,
                "mask_default" => mask_val
            })
            .expect("det cbor"),
        );
    }

    let dict_val = ciborium::Value::serialized(dicts).expect("dicts cbor");
    let locales_val =
        ciborium::Value::serialized(&BTreeMap::<String, String>::new()).expect("locales cbor");
    let payload = cbor!({
        "pack_id" => pack_id,
        "pack_version" => "1.0.0",
        "min_engine_abi" => 2u64,
        "detectors" => cbor_dets,
        "dictionaries" => dict_val,
        "locales" => locales_val
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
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

    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);

    let mut trust = TrustStore::empty();
    trust.add_pubkey(vk.as_bytes()).expect("add pubkey");
    Arc::new(
        Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).expect("load test pack"),
    )
}

fn compile_plan(pack: Arc<Pack>) -> DetectionPlan {
    DetectionPlan::from_sources([(PackSourceKind::Builtin, pack)], &BTreeSet::new())
        .expect("compile DetectionPlan")
}

fn inn12_validators() -> Vec<ValidatorSpec> {
    vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 10,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
        ValidatorSpec::WeightedMod {
            weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 11,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ]
}

fn snils_validators() -> Vec<ValidatorSpec> {
    vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
            modulus: 101,
            secondary_mod: Some(100),
            check_digit_index: 9,
            check_len: 2,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ]
}

#[test]
#[ignore = "release performance baseline (PERF-01): cargo test --release -p ads-detect --test perf_baseline perf_01_scan_record_200k_x_20 -- --ignored --nocapture"]
fn perf_01_scan_record_200k_x_20() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let mut inn_scoring = make_scoring(-2.5, 0.70, -0.2, 48, 24);
    inn_scoring.field_weights.insert("inn".to_owned(), 4.5);
    inn_scoring
        .field_weights
        .insert("taxpayer_inn".to_owned(), 4.5);
    inn_scoring
        .field_token_weights
        .insert("inn".to_owned(), 4.0);
    inn_scoring
        .field_token_weights
        .insert("timestamp".to_owned(), -6.0);
    inn_scoring.full_cell_llr = 3.8;

    let mut card_scoring = make_scoring(-2.2, 0.70, 0.5, 48, 24);
    card_scoring
        .field_weights
        .insert("card_pan".to_owned(), 4.5);
    card_scoring
        .field_token_weights
        .insert("card".to_owned(), 3.5);
    card_scoring
        .field_token_weights
        .insert("pan".to_owned(), 4.0);
    card_scoring.full_cell_llr = 2.5;

    let mut email_scoring = make_scoring(0.0, 0.5, 2.5, 0, 0);
    email_scoring
        .peer_detector_weights
        .insert("auth.password".to_owned(), 2.0);

    let mut pass_scoring = make_scoring(-4.2, 0.80, 1.0, 0, 0);
    pass_scoring
        .field_token_weights
        .insert("secret".to_owned(), 2.0);
    pass_scoring
        .peer_detector_weights
        .insert("pii.email".to_owned(), 3.5);

    let dets = [
        DetSpec {
            key: "ru.inn.12",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"\d{12}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: inn12_validators(),
            recognizer: RecognizerSpec::Regex,
            scoring: inn_scoring,
        },
        DetSpec {
            key: "payment.card",
            category: "financial",
            jurisdiction: "global",
            pattern: r"(?:\d[ -]?){16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: vec![ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
            recognizer: RecognizerSpec::Regex,
            scoring: card_scoring,
        },
        DetSpec {
            key: "pii.email",
            category: "pii",
            jurisdiction: "global",
            pattern: r"[a-z0-9._%+-]{3,24}@[a-z0-9.-]{3,24}\.[a-z]{2,6}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::Regex,
            scoring: email_scoring,
        },
        DetSpec {
            key: "auth.password",
            category: "secret",
            jurisdiction: "global",
            pattern: r#"[^\s"':;<>]{8,32}"#,
            boundary: BoundaryRule::default(),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::CellValueOnly,
            scoring: pass_scoring,
        },
    ];

    let pack = build_pack(
        "ads.bench.perf01",
        &dets,
        &InMemoryDictionaryProvider::new(),
    );
    let plan = compile_plan(pack);
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).expect("4096 B min budget");
    let mut scratch = DetectionScratch::new(&plan, min_budget).expect("init 4096 B scratch");

    let cols: [&str; 20] = [
        "record_id",
        "created_at",
        "orderTimestamp",
        "department_code",
        "accountStatus",
        "regionName",
        "amount_rub",
        "currencyCode",
        "comment_text",
        "internalNotes",
        "customer_type",
        "branchId",
        "taxpayer_inn",
        "card_pan",
        "contactEmail",
        "loginSecret",
        "phone_ext",
        "empty_col_1",
        "empty_col_2",
        "empty_col_3",
    ];

    let clean_row: [RecordField<'static>; 20] = [
        RecordField {
            name: cols[0],
            value: "104857",
        },
        RecordField {
            name: cols[1],
            value: "2026-03-15",
        },
        RecordField {
            name: cols[2],
            value: "174204000012",
        },
        RecordField {
            name: cols[3],
            value: "FIN-04",
        },
        RecordField {
            name: cols[4],
            value: "ACTIVE",
        },
        RecordField {
            name: cols[5],
            value: "Moscow",
        },
        RecordField {
            name: cols[6],
            value: "14500.00",
        },
        RecordField {
            name: cols[7],
            value: "RUB",
        },
        RecordField {
            name: cols[8],
            value: "",
        },
        RecordField {
            name: cols[9],
            value: "",
        },
        RecordField {
            name: cols[10],
            value: "B2B",
        },
        RecordField {
            name: cols[11],
            value: "BR-77",
        },
        RecordField {
            name: cols[12],
            value: "",
        },
        RecordField {
            name: cols[13],
            value: "",
        },
        RecordField {
            name: cols[14],
            value: "",
        },
        RecordField {
            name: cols[15],
            value: "",
        },
        RecordField {
            name: cols[16],
            value: "402",
        },
        RecordField {
            name: cols[17],
            value: "",
        },
        RecordField {
            name: cols[18],
            value: "",
        },
        RecordField {
            name: cols[19],
            value: "",
        },
    ];

    let mut hit_row = clean_row;
    hit_row[12].value = "500100732259";
    hit_row[13].value = "4276-3800-1234-5679";
    hit_row[14].value = "ivanov@corp.example.ru";
    hit_row[15].value = "Tr0ub4dor&3!";

    // Warmup
    for idx in 0..1_000usize {
        let row = if idx % 64 == 63 { &hit_row } else { &clean_row };
        let out = scan_record_with_profile(&plan, &mut scratch, row, ScanProfile::Balanced, None)
            .expect("warmup scan_record");
        black_box(out.findings.len());
    }

    let total_rows: usize = 200_000;
    let total_cells = total_rows * cols.len();
    let mut total_findings = 0usize;

    let alloc_region = Region::new(GLOBAL);
    let started = Instant::now();
    for idx in 0..total_rows {
        let row = if idx % 64 == 63 { &hit_row } else { &clean_row };
        let out = scan_record_with_profile(&plan, &mut scratch, row, ScanProfile::Balanced, None)
            .expect("timed scan_record");
        total_findings += out.findings.len();
    }
    let elapsed = started.elapsed();
    let stats = alloc_region.change();

    assert_eq!(total_findings, (total_rows / 64) * 4);
    let secs = elapsed.as_secs_f64();
    let rows_per_sec = total_rows as f64 / secs;
    let cells_per_sec = total_cells as f64 / secs;
    let allocs_per_row = stats.allocations as f64 / total_rows as f64;

    eprintln!(
        "[PERF-01] scan_record_with_profile: rows={total_rows}, cols={}, scratch_budget_bytes={ADS_SCRATCH_MIN_BYTES}, wall_ms={:.2}, rows_per_sec={rows_per_sec:.0}, cells_per_sec={cells_per_sec:.0}, findings={total_findings}, heap_allocs={}, heap_reallocs={}, heap_bytes={}, allocs_per_row={allocs_per_row:.2}",
        cols.len(),
        secs * 1000.0,
        stats.allocations,
        stats.reallocations,
        stats.bytes_allocated,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-03): cargo test --release -p ads-detect --test perf_baseline perf_03_dense_numeric_context_validators -- --ignored --nocapture"]
fn perf_03_dense_numeric_context_validators() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let ctx_keywords = [
        ("инн", 4.5),
        ("inn", 4.5),
        ("налогоплательщик", 4.0),
        ("снилс", 4.5),
        ("snils", 4.5),
        ("карта", 4.2),
        ("card", 4.2),
        ("pan", 3.8),
        ("оплата", 3.2),
        ("payment", 3.2),
        ("iban", 4.5),
        ("счет", 3.0),
        ("account", 3.0),
        ("реквизиты", 3.5),
        ("billing", 3.0),
        ("клиент", 2.0),
    ];

    let make_ctx_scoring = || {
        let mut s = make_scoring(-2.8, 0.75, 0.1, 64, 48);
        for (kw, w) in ctx_keywords {
            s.context_weights.insert(kw.to_owned(), w);
        }
        s
    };

    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638", "546938"]));

    let dets = [
        DetSpec {
            key: "ru.inn.12",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"\d{12}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: inn12_validators(),
            recognizer: RecognizerSpec::Regex,
            scoring: make_ctx_scoring(),
        },
        DetSpec {
            key: "ru.snils",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"\d{3}-\d{3}-\d{3}[ ]\d{2}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: snils_validators(),
            recognizer: RecognizerSpec::Regex,
            scoring: make_ctx_scoring(),
        },
        DetSpec {
            key: "payment.card",
            category: "financial",
            jurisdiction: "global",
            pattern: r"\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: vec![
                ValidatorSpec::NotDegenerate,
                ValidatorSpec::BinTableLookup {
                    dict_ref: "card_bins".to_owned(),
                    prefix_lens: None,
                },
                ValidatorSpec::Luhn,
            ],
            recognizer: RecognizerSpec::Regex,
            scoring: make_ctx_scoring(),
        },
        DetSpec {
            key: "bank.iban",
            category: "financial",
            jurisdiction: "global",
            pattern: r"[A-Z]{2}\d{2}[A-Z0-9]{18}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::StripSeparators,
            validators: vec![ValidatorSpec::Iso7064Mod97 {
                rotate_prefix: 4,
                expected_rem: 1,
            }],
            recognizer: RecognizerSpec::Regex,
            scoring: make_ctx_scoring(),
        },
    ];

    let pack = build_pack("ads.bench.perf03", &dets, &dicts);
    let plan = compile_plan(pack);
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).expect("scratch");

    // Build a deterministic ~2 MiB block packed with ~98% checksum-failing numeric candidates
    // surrounded by context keywords, plus ~2% valid hits.
    let mut block = String::with_capacity(2 * 1024 * 1024 + 4096);
    let mut line_idx = 0usize;
    while block.len() < 2 * 1024 * 1024 {
        if line_idx % 50 == 49 {
            let _ = writeln!(
                block,
                "реквизиты клиента {line_idx}: ИНН 500100732259, карта 4276-3800-1234-5679, СНИЛС 112-233-445 95, iban DE89370400440532013000"
            );
        } else {
            let d = line_idx % 9;
            let _ = writeln!(
                block,
                "order billing {line_idx}: inn 50010073225{d}, card 4276-3800-1234-5670, snils 112-233-445 0{d}, iban DE89370400440532013001"
            );
        }
        line_idx += 1;
    }

    // Warmup
    let warm = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
        .expect("warmup");
    assert!(warm.findings.len() > 100);

    let iterations = 16usize;
    let total_bytes = block.len() * iterations;
    let mut total_findings = 0usize;

    let alloc_region = Region::new(GLOBAL);
    let started = Instant::now();
    for _ in 0..iterations {
        let out = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
            .expect("scan_text");
        total_findings += out.findings.len();
    }
    let elapsed = started.elapsed();
    let stats = alloc_region.change();

    let secs = elapsed.as_secs_f64();
    let mib = total_bytes as f64 / (1024.0 * 1024.0);
    let mib_per_sec = mib / secs;

    eprintln!(
        "[PERF-03] dense_numeric_context_validators: total_mib={mib:.2}, wall_ms={:.2}, mib_per_sec={mib_per_sec:.2}, findings={total_findings}, heap_allocs={}, heap_reallocs={}, heap_bytes={}",
        secs * 1000.0,
        stats.allocations,
        stats.reallocations,
        stats.bytes_allocated,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-02): cargo test --release -p ads-detect --test perf_baseline perf_02_token_lane_fio_sequences -- --ignored --nocapture"]
fn perf_02_token_lane_fio_sequences() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let mut dicts = InMemoryDictionaryProvider::new();
    let surnames = [
        "иванов",
        "петров",
        "сидоров",
        "смирнов",
        "кузнецов",
        "попов",
        "васильев",
        "соколов",
        "михайлов",
        "новиков",
    ];
    let given_names = [
        "иван",
        "петр",
        "александр",
        "дмитрий",
        "сергей",
        "андрей",
        "алексей",
        "максим",
        "евгений",
        "владимир",
    ];
    let stops = [
        "отдел",
        "город",
        "улица",
        "москва",
        "россия",
        "компания",
        "договор",
        "проект",
        "отчет",
        "филиал",
    ];
    let en_first = ["john", "jane", "michael", "sarah", "david", "emily"];
    let en_last = ["smith", "johnson", "williams", "brown", "jones", "miller"];

    dicts.insert_fst_set("ru.surnames", FstSet::from_entries(surnames));
    dicts.insert_fst_set("ru.given", FstSet::from_entries(given_names));
    dicts.insert_fst_set("ru.stops", FstSet::from_entries(stops));
    dicts.insert_fst_set("en.first", FstSet::from_entries(en_first));
    dicts.insert_fst_set("en.last", FstSet::from_entries(en_last));

    let fio_scoring = make_scoring(0.2, 0.70, 1.5, 0, 0);
    let dets = [
        DetSpec {
            key: "ru.person.fio_full",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"[А-ЯЁа-яё .\-]{5,96}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::TrimWhitespace,
            validators: Vec::new(),
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::CyrillicTitle,
                word_counts: vec![3],
                min_word_len: 2,
                max_word_len: 24,
                token_rules: vec![
                    TokenRule::Dict {
                        dict_ref: "ru.surnames".to_owned(),
                    },
                    TokenRule::Dict {
                        dict_ref: "ru.given".to_owned(),
                    },
                    TokenRule::SuffixAny {
                        suffixes: vec!["ович".to_owned(), "евич".to_owned(), "овна".to_owned()],
                    },
                ],
                stop_dict_ref: Some("ru.stops".to_owned()),
                allow_all_caps: true,
                allow_initials: true,
                allow_hyphenated: true,
                max_hyphen_parts: 3,
                sequences: vec![
                    TokenSequenceTemplate {
                        rules: vec![0, 1, 2],
                        allow_initials_mask: 0b110,
                        comma_after_index: None,
                    },
                    TokenSequenceTemplate {
                        rules: vec![1, 2, 0],
                        allow_initials_mask: 0b011,
                        comma_after_index: None,
                    },
                ],
            },
            scoring: fio_scoring.clone(),
        },
        DetSpec {
            key: "ru.person.fio_pair",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"[А-ЯЁа-яё .\-]{5,64}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::TrimWhitespace,
            validators: Vec::new(),
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::CyrillicTitle,
                word_counts: vec![2],
                min_word_len: 2,
                max_word_len: 24,
                token_rules: vec![
                    TokenRule::Dict {
                        dict_ref: "ru.surnames".to_owned(),
                    },
                    TokenRule::Dict {
                        dict_ref: "ru.given".to_owned(),
                    },
                ],
                stop_dict_ref: Some("ru.stops".to_owned()),
                allow_all_caps: false,
                allow_initials: true,
                allow_hyphenated: true,
                max_hyphen_parts: 2,
                sequences: Vec::new(),
            },
            scoring: fio_scoring.clone(),
        },
        DetSpec {
            key: "global.person.en_name",
            category: "pii",
            jurisdiction: "global",
            pattern: r"[A-Za-z .\-]{5,64}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::TrimWhitespace,
            validators: Vec::new(),
            recognizer: RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::LatinTitle,
                word_counts: vec![2],
                min_word_len: 2,
                max_word_len: 20,
                token_rules: vec![
                    TokenRule::Dict {
                        dict_ref: "en.first".to_owned(),
                    },
                    TokenRule::Dict {
                        dict_ref: "en.last".to_owned(),
                    },
                ],
                stop_dict_ref: None,
                allow_all_caps: false,
                allow_initials: true,
                allow_hyphenated: true,
                max_hyphen_parts: 2,
                sequences: Vec::new(),
            },
            scoring: fio_scoring,
        },
    ];

    let pack = build_pack("ads.bench.perf02", &dets, &dicts);
    let plan = compile_plan(pack);

    // Part A: 32 MiB Cyrillic + Latin prose scan
    let mut text_scratch = DetectionScratch::new(&plan, ScratchBudget::default()).expect("scratch");
    let mut block = String::with_capacity(2 * 1024 * 1024 + 4096);
    let mut i = 0usize;
    while block.len() < 2 * 1024 * 1024 {
        if i % 40 == 39 {
            let _ = writeln!(
                block,
                "Ответственный сотрудник филиала: Иванов Иван Сергеевич (контакт John Smith) согласовал документ."
            );
        } else {
            let _ = writeln!(
                block,
                "Город Москва Отдел Финансов Проект Север Договор поставки оборудования для регионального склада номер {i}."
            );
        }
        i += 1;
    }

    let _ = scan_text_with_profile(
        &plan,
        &mut text_scratch,
        &block,
        ScanProfile::Balanced,
        None,
    )
    .expect("warmup");

    let text_iters = 16usize;
    let total_text_bytes = block.len() * text_iters;
    let mut text_findings = 0usize;
    let text_region = Region::new(GLOBAL);
    let text_start = Instant::now();
    for _ in 0..text_iters {
        let out = scan_text_with_profile(
            &plan,
            &mut text_scratch,
            &block,
            ScanProfile::Balanced,
            None,
        )
        .expect("text scan");
        text_findings += out.findings.len();
    }
    let text_elapsed = text_start.elapsed();
    let text_stats = text_region.change();

    // Part B: 100k rows x 10 cols under strict 4096 B ScratchBudget
    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).expect("4096 B budget");
    let mut rec_scratch =
        DetectionScratch::new(&plan, min_budget).expect("4096 B TokenLane scratch");
    let clean_row: [RecordField<'static>; 10] = [
        RecordField {
            name: "id",
            value: "90012",
        },
        RecordField {
            name: "city",
            value: "Город Москва",
        },
        RecordField {
            name: "dept",
            value: "Отдел Логистики",
        },
        RecordField {
            name: "project",
            value: "Проект Восток",
        },
        RecordField {
            name: "status",
            value: "Согласовано",
        },
        RecordField {
            name: "manager",
            value: "Отчет Филиал",
        },
        RecordField {
            name: "partner",
            value: "Global Logistics",
        },
        RecordField {
            name: "region",
            value: "Central Region",
        },
        RecordField {
            name: "notes",
            value: "Без замечаний",
        },
        RecordField {
            name: "comment",
            value: "",
        },
    ];
    let mut hit_row = clean_row;
    hit_row[5].value = "Петров Александр Дмитриевич";
    hit_row[6].value = "Sarah Johnson";

    for r in 0..500usize {
        let row = if r % 32 == 31 { &hit_row } else { &clean_row };
        let _ = scan_record_with_profile(&plan, &mut rec_scratch, row, ScanProfile::Balanced, None)
            .expect("warmup rec");
    }

    let rec_rows = 100_000usize;
    let mut rec_findings = 0usize;
    let rec_region = Region::new(GLOBAL);
    let rec_start = Instant::now();
    for r in 0..rec_rows {
        let row = if r % 32 == 31 { &hit_row } else { &clean_row };
        let out =
            scan_record_with_profile(&plan, &mut rec_scratch, row, ScanProfile::Balanced, None)
                .expect("timed rec");
        rec_findings += out.findings.len();
    }
    let rec_elapsed = rec_start.elapsed();
    let rec_stats = rec_region.change();

    let text_mib = total_text_bytes as f64 / (1024.0 * 1024.0);
    eprintln!(
        "[PERF-02a] token_lane_text: total_mib={text_mib:.2}, wall_ms={:.2}, mib_per_sec={:.2}, findings={text_findings}, heap_allocs={}, heap_bytes={}",
        text_elapsed.as_secs_f64() * 1000.0,
        text_mib / text_elapsed.as_secs_f64(),
        text_stats.allocations,
        text_stats.bytes_allocated,
    );
    eprintln!(
        "[PERF-02b] token_lane_records: rows={rec_rows}, cols=10, scratch_budget_bytes={ADS_SCRATCH_MIN_BYTES}, wall_ms={:.2}, rows_per_sec={:.0}, findings={rec_findings}, heap_allocs={}, heap_bytes={}",
        rec_elapsed.as_secs_f64() * 1000.0,
        rec_rows as f64 / rec_elapsed.as_secs_f64(),
        rec_stats.allocations,
        rec_stats.bytes_allocated,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-04): cargo test --release -p ads-detect --test perf_baseline perf_04_regex_dfa_and_delimited_pair -- --ignored --nocapture"]
fn perf_04_regex_dfa_and_delimited_pair() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let scoring = make_scoring(0.2, 0.70, 2.0, 0, 0);
    let dets = [
        DetSpec {
            key: "sec.fixed_token",
            category: "secret",
            jurisdiction: "global",
            pattern: r"TOK-[A-Z0-9]{16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::Regex,
            scoring: scoring.clone(),
        },
        DetSpec {
            key: "pii.email_var",
            category: "pii",
            jurisdiction: "global",
            pattern: r"[a-z0-9._%+-]{4,20}@[a-z0-9.-]{4,20}\.[a-z]{2,6}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::Regex,
            scoring: scoring.clone(),
        },
        DetSpec {
            key: "cred.email_password_pair",
            category: "secret",
            jurisdiction: "global",
            pattern: r#"[^\s"':;<>]{8,24}"#,
            boundary: BoundaryRule::default(),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::DelimitedPair {
                left_pattern: r"[a-z0-9._%+-]{4,20}@[a-z0-9.-]{4,16}\.[a-z]{2,5}".to_owned(),
                left_boundary: BoundarySpec::WordAscii,
                delimiters: vec![":".to_owned(), ";".to_owned()],
                max_gap_bytes: 2,
            },
            scoring,
        },
    ];

    let pack = build_pack(
        "ads.bench.perf04",
        &dets,
        &InMemoryDictionaryProvider::new(),
    );
    let plan = compile_plan(pack);
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).expect("scratch");

    let mut block = String::with_capacity(2 * 1024 * 1024 + 4096);
    let mut idx = 0usize;
    while block.len() < 2 * 1024 * 1024 {
        if idx % 8 == 7 {
            let _ = writeln!(
                block,
                "evt={idx} auth user_{idx}@corp-mail.org:S3cr3tP@ss{idx:04}! token=TOK-A1B2C3D4E5F6G7H8 notify=ops_{idx}@monitoring.io"
            );
        } else {
            let _ = writeln!(
                block,
                "evt={idx} service=gateway status=200 latency_ms=14 path=/api/v2/items/{idx}/summary trace_id=abcdef0123456789"
            );
        }
        idx += 1;
    }

    let warm = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
        .expect("warmup");
    assert!(warm.findings.len() > 1_000);

    let iterations = 32usize;
    let total_bytes = block.len() * iterations;
    let mut total_findings = 0usize;

    let alloc_region = Region::new(GLOBAL);
    let started = Instant::now();
    for _ in 0..iterations {
        let out = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
            .expect("scan_text");
        total_findings += out.findings.len();
    }
    let elapsed = started.elapsed();
    let stats = alloc_region.change();

    let secs = elapsed.as_secs_f64();
    let mib = total_bytes as f64 / (1024.0 * 1024.0);
    eprintln!(
        "[PERF-04] regex_dfa_and_delimited_pair: total_mib={mib:.2}, wall_ms={:.2}, mib_per_sec={:.2}, findings={total_findings}, heap_allocs={}, heap_bytes={}",
        secs * 1000.0,
        mib / secs,
        stats.allocations,
        stats.bytes_allocated,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-05): cargo test --release -p ads-detect --test perf_baseline perf_05_folded_anchor_searcher_case_insensitive -- --ignored --nocapture"]
fn perf_05_folded_anchor_searcher_case_insensitive() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table(
        "doc.markers",
        BinTable::from_entries([
            "коммерческая тайна",
            "строго конфиденциально",
            "internal confidential",
            "restricted secret",
        ]),
    );

    let scoring = make_scoring(0.2, 0.70, 2.0, 0, 0);
    let dets = [
        DetSpec {
            key: "sec.kv_secret",
            category: "secret",
            jurisdiction: "global",
            pattern: r"[A-Za-z0-9_\-]{12,32}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::KeyValueAssign {
                keys: vec![
                    "api_key".to_owned(),
                    "client_secret".to_owned(),
                    "access_token".to_owned(),
                    "authorization".to_owned(),
                    "пароль".to_owned(),
                    "секрет".to_owned(),
                    "токен".to_owned(),
                ],
                operators: vec!["=".to_owned(), ":".to_owned()],
                allow_quoted: true,
                max_gap_bytes: 16,
                also_cell_only: false,
            },
            scoring: scoring.clone(),
        },
        DetSpec {
            key: "ru.passport_anchored",
            category: "pii",
            jurisdiction: "ru",
            pattern: r"\d{4}[ ]\d{6}",
            boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
            normalizer: Normalizer::DigitsOnly,
            validators: vec![ValidatorSpec::NotDegenerate],
            recognizer: RecognizerSpec::AnchoredWindow {
                anchor_groups: vec![
                    AnchorGroup {
                        literals: vec![
                            "паспорт".to_owned(),
                            "серия".to_owned(),
                            "удостоверение".to_owned(),
                            "passport".to_owned(),
                        ],
                        case_insensitive: true,
                    },
                    AnchorGroup {
                        literals: vec!["выдан".to_owned(), "номер".to_owned(), "issued".to_owned()],
                        case_insensitive: true,
                    },
                ],
                min_distinct_groups: 2,
                max_left_bytes: 128,
                max_right_bytes: 64,
            },
            scoring: scoring.clone(),
        },
        DetSpec {
            key: "doc.confidential_phrase",
            category: "classification",
            jurisdiction: "global",
            pattern: r"[A-Za-zА-ЯЁа-яё ]{10,64}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::TrimWhitespace,
            validators: Vec::new(),
            recognizer: RecognizerSpec::LiteralSet {
                dict_ref: "doc.markers".to_owned(),
                case_insensitive: true,
                word_stem_ru: false,
            },
            scoring: scoring.clone(),
        },
        DetSpec {
            key: "sec.bearer_prefix",
            category: "secret",
            jurisdiction: "global",
            pattern: r"(?:bearer_|токен_)[A-Za-z0-9]{16}",
            boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
            normalizer: Normalizer::Raw,
            validators: Vec::new(),
            recognizer: RecognizerSpec::PrefixAnchored {
                prefixes: vec!["bearer_".to_owned(), "токен_".to_owned()],
                case_insensitive: true,
            },
            scoring,
        },
    ];

    let pack = build_pack("ads.bench.perf05", &dets, &dicts);
    let plan = compile_plan(pack);
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).expect("scratch");

    let mut block = String::with_capacity(2 * 1024 * 1024 + 4096);
    let mut idx = 0usize;
    while block.len() < 2 * 1024 * 1024 {
        if idx % 32 == 31 {
            let _ = writeln!(
                block,
                "[{idx}] Конфигурация: ПАРОЛЬ = \"AbCdEf0123456789XyZ\", Паспорт серия и номер 4512 890123 выдан УВД, гриф: Коммерческая Тайна, auth=ТОКЕН_Abcd1234Efgh5678"
            );
        } else {
            let _ = writeln!(
                block,
                "[{idx}] Информационный журнал обработки запросов подсистемы аналитики и мониторинга состояния серверов региона Центр, статус соединения стабильный."
            );
        }
        idx += 1;
    }

    let warm = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
        .expect("warmup");
    assert!(warm.findings.len() > 200);

    let iterations = 32usize;
    let total_bytes = block.len() * iterations;
    let mut total_findings = 0usize;

    let alloc_region = Region::new(GLOBAL);
    let started = Instant::now();
    for _ in 0..iterations {
        let out = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
            .expect("scan_text");
        total_findings += out.findings.len();
    }
    let elapsed = started.elapsed();
    let stats = alloc_region.change();

    let secs = elapsed.as_secs_f64();
    let mib = total_bytes as f64 / (1024.0 * 1024.0);
    eprintln!(
        "[PERF-05] folded_anchor_searcher: total_mib={mib:.2}, wall_ms={:.2}, mib_per_sec={:.2}, findings={total_findings}, heap_allocs={}, heap_bytes={}",
        secs * 1000.0,
        mib / secs,
        stats.allocations,
        stats.bytes_allocated,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-19): cargo test --release -p ads-detect --test perf_baseline perf_19_multi_pack_context_scorer_120_detectors -- --ignored --nocapture --test-threads=1"]
fn perf_19_multi_pack_context_scorer_120_detectors() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    // 120 detectors across 4 packs (~600 unique context keywords total: mix of 2..=4 small
    // keyword sets and 6..=10 medium keyword sets, ASCII + Cyrillic, positive + negative weights).
    // Detectors are validator-less and rely on context_weights to cross report_threshold, so
    // PERF-03 fast-validator prefiltering does not skip score_folded_window.
    let prefixes = [
        "ACC", "REF", "DOC", "INV", "ORD", "TKT", "POL", "CLM", "EMP", "VND", "CUS", "PRJ", "CTR",
        "BIL", "PAY", "TRN", "LED", "AUD", "REG", "LIC",
    ];
    let pack_sources = [
        (PackSourceKind::Builtin, "ads.bench.perf19.pack0", 0usize),
        (PackSourceKind::External, "ads.bench.perf19.pack1", 30usize),
        (PackSourceKind::External, "ads.bench.perf19.pack2", 60usize),
        (PackSourceKind::External, "ads.bench.perf19.pack3", 90usize),
    ];

    let dicts = InMemoryDictionaryProvider::new();
    let mut sources = Vec::with_capacity(pack_sources.len());
    let mut total_keywords = 0usize;

    for &(source_kind, pack_id, base_idx) in &pack_sources {
        let mut owned_keys = Vec::with_capacity(30);
        let mut owned_patterns = Vec::with_capacity(30);
        let mut owned_scorings = Vec::with_capacity(30);

        for local_idx in 0..30usize {
            let det_idx = base_idx + local_idx;
            let pfx = prefixes[det_idx % prefixes.len()];
            let sub = det_idx / prefixes.len();
            owned_keys.push(format!("corp.ctx.det_{det_idx:03}"));
            owned_patterns.push(format!(r"{pfx}{sub}-[0-9]{{6}}"));

            let mut scoring = make_scoring(-2.6, 0.75, 0.2, 64, 48);
            // Half of rules get 3 keywords (Small tier), half get 7 keywords (Packed tier)
            // => 60 * 3 + 60 * 7 = 600 unique context keywords across the 120 detectors.
            let kw_count = if det_idx % 2 == 0 { 3 } else { 7 };
            for kw_slot in 0..kw_count {
                let kw = if kw_slot == 0 {
                    format!("ctxkw_{det_idx:03}_primary")
                } else if kw_slot == 1 {
                    format!("реквизит_{det_idx:03}")
                } else if kw_slot == kw_count - 1 {
                    format!("mock_{det_idx:03}")
                } else {
                    format!(" domain_{det_idx:03}_tag{kw_slot}")
                        .trim()
                        .to_owned()
                };
                let weight = if kw_slot == kw_count - 1 && kw_count > 3 {
                    -2.5
                } else {
                    4.2
                };
                scoring.context_weights.insert(kw, weight);
            }
            // Also share a few ambient keywords on disjoint detectors so the old plan-wide AC
            // experiences realistic cross-detector keyword hits in surrounding log prose.
            if det_idx >= 110 {
                for ambient in [
                    "service",
                    "gateway",
                    "account",
                    "billing",
                    "клиент",
                    "статус",
                    "обработка",
                    "регион",
                ] {
                    scoring.context_weights.insert(ambient.to_owned(), 1.5);
                }
            }
            total_keywords += scoring.context_weights.len();
            owned_scorings.push(scoring);
        }

        let det_specs: Vec<DetSpec<'_>> = (0..30usize)
            .map(|i| DetSpec {
                key: &owned_keys[i],
                category: "custom",
                jurisdiction: "global",
                pattern: &owned_patterns[i],
                boundary: BoundaryRule::symmetric(BoundarySpec::WordAscii),
                normalizer: Normalizer::Raw,
                validators: Vec::new(),
                recognizer: RecognizerSpec::Regex,
                scoring: owned_scorings[i].clone(),
            })
            .collect();

        let pack = build_pack(pack_id, &det_specs, &dicts);
        sources.push((source_kind, pack));
    }

    let compile_started = Instant::now();
    let plan = DetectionPlan::from_sources(sources, &BTreeSet::new())
        .expect("compile 120-detector multi-pack plan");
    let compile_ms = compile_started.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(plan.detector_count(), 120);

    let min_budget = ScratchBudget::new(ADS_SCRATCH_MIN_BYTES).expect("4096 B min budget");
    let _min_scratch =
        DetectionScratch::new(&plan, min_budget).expect("4096 B scratch on 120-detector plan");

    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).expect("scratch");

    // Build a deterministic ~2 MiB block packed with validator-less candidates for rules 0..100
    // surrounded by ambient RU/EN prose (which triggers cross-rule keywords from rules 110..120),
    // with ~4% positive context-matched hits.
    let mut block = String::with_capacity(2 * 1024 * 1024 + 4096);
    let mut line_idx = 0usize;
    while block.len() < 2 * 1024 * 1024 {
        let det_a = (line_idx * 3) % 100;
        let det_b = (line_idx * 3 + 1) % 100;
        let pfx_a = prefixes[det_a % prefixes.len()];
        let sub_a = det_a / prefixes.len();
        let pfx_b = prefixes[det_b % prefixes.len()];
        let sub_b = det_b / prefixes.len();
        let num = 100_000 + (line_idx % 900_000);

        if line_idx % 25 == 24 {
            let _ = writeln!(
                block,
                "service gateway статус регион {line_idx}: реквизит_{det_a:03} {pfx_a}{sub_a}-{num:06} обработка клиент ctxkw_{det_b:03}_primary {pfx_b}{sub_b}-{num:06}"
            );
        } else {
            let _ = writeln!(
                block,
                "service gateway billing account {line_idx}: клиент статус обработка регион ref={pfx_a}{sub_a}-{num:06} corr={pfx_b}{sub_b}-{num:06}"
            );
        }
        line_idx += 1;
    }

    let warm = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
        .expect("warmup");
    assert!(warm.findings.len() > 500);

    let iterations = 16usize;
    let total_bytes = block.len() * iterations;
    let mut total_findings = 0usize;

    let alloc_region = Region::new(GLOBAL);
    let started = Instant::now();
    for _ in 0..iterations {
        let out = scan_text_with_profile(&plan, &mut scratch, &block, ScanProfile::Balanced, None)
            .expect("scan_text");
        total_findings += out.findings.len();
    }
    let elapsed = started.elapsed();
    let stats = alloc_region.change();
    assert_eq!(total_findings, 20_640);

    let secs = elapsed.as_secs_f64();
    let mib = total_bytes as f64 / (1024.0 * 1024.0);
    let mib_per_sec = mib / secs;

    eprintln!(
        "[PERF-19] multi_pack_context_scorer_120_detectors: detectors=120, keywords={total_keywords}, compile_ms={compile_ms:.2}, total_mib={mib:.2}, wall_ms={:.2}, mib_per_sec={mib_per_sec:.2}, findings={total_findings}, heap_allocs={}, heap_reallocs={}, heap_bytes={}",
        secs * 1000.0,
        stats.allocations,
        stats.reallocations,
        stats.bytes_allocated,
    );
}

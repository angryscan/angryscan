//! Release performance baseline for `ads-pack` (`PERF-11`).
//!
//! Run with:
//! `cargo test --release -p ads-pack --test perf_baseline -- --ignored --nocapture`

#![allow(clippy::cast_precision_loss, clippy::too_many_lines)]

use std::alloc::System;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackError, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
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

static ALLOC_LOCK: Mutex<()> = Mutex::new(());

fn build_multi_detector_signed_pack(sk: &SigningKey, num_detectors: usize) -> (Vec<u8>, usize) {
    let mut dicts = InMemoryDictionaryProvider::new();
    let bins: Vec<String> = (0..1_500usize)
        .map(|i| format!("{:06}", 400_000 + i))
        .collect();
    dicts.insert_bin_table("card.bins", BinTable::from_entries(&bins));

    let tokens: Vec<String> = (0..2_500usize)
        .map(|i| format!("token_entry_{i:05}"))
        .collect();
    dicts.insert_fst_set("common.tokens", FstSet::from_entries(&tokens));

    let mut en_ftl = String::new();
    let mut ru_ftl = String::new();
    let mut detectors = Vec::with_capacity(num_detectors);

    for idx in 0..num_detectors {
        let key = format!("bench.det_{idx:03}");
        let slug = format!("bench-det_{idx:03}");
        let _ = writeln!(
            en_ftl,
            "detector-{slug}-name = Synthetic Detector {idx}\ndetector-{slug}-description = Benchmark detector {idx} for pack loader measurement."
        );
        let _ = writeln!(
            ru_ftl,
            "detector-{slug}-name = Синтетический детектор {idx}\ndetector-{slug}-description = Тестовый детектор {idx} для замера загрузки пака."
        );

        let mut scoring = ScoringConfig {
            prior: -2.2,
            report_threshold: 0.72,
            pattern_llr: 1.4,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 48,
            right_ctx: 32,
            full_cell_llr: 2.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: Some(0.35),
            external_llr_weight: 1.0,
        };
        for k in 0..6usize {
            scoring
                .field_weights
                .insert(format!("field_{idx}_{k}"), 3.5);
            scoring
                .context_weights
                .insert(format!("ctx_kw_{idx}_{k}"), 2.8);
            scoring.field_token_weights.insert(format!("tok_{k}"), 1.8);
        }

        let validators = if idx % 3 == 0 {
            vec![
                ValidatorSpec::NotDegenerate,
                ValidatorSpec::BinTableLookup {
                    dict_ref: "card.bins".to_owned(),
                    prefix_lens: None,
                },
                ValidatorSpec::Luhn,
            ]
        } else if idx % 3 == 1 {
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
            ]
        } else {
            vec![ValidatorSpec::ShannonEntropy {
                min_bits_per_char: 2.5,
            }]
        };

        let recognizer = if idx % 4 == 0 {
            RecognizerSpec::KeyValueAssign {
                keys: vec![format!("secret_key_{idx}"), format!("api_token_{idx}")],
                operators: vec!["=".to_owned(), ":".to_owned()],
                allow_quoted: true,
                max_gap_bytes: 16,
                also_cell_only: true,
            }
        } else {
            RecognizerSpec::Regex
        };

        let pattern = if idx % 3 == 0 {
            r"\d{16}".to_owned()
        } else if idx % 3 == 1 {
            r"\d{11}".to_owned()
        } else {
            format!("PRF{idx:03}-[A-Z0-9]{{12}}")
        };

        let boundary = BoundaryRule::symmetric(BoundarySpec::WordAscii);
        let normalizer = if idx % 3 == 2 {
            Normalizer::Raw
        } else {
            Normalizer::DigitsOnly
        };
        let mask = MaskConfig {
            strategy: MaskStrategy::PreserveFormat,
            keep_first: 4,
            keep_last: 2,
            mask_char: '*',
        };

        detectors.push(
            cbor!({
                "key" => key,
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "global",
                "pattern" => pattern,
                "capabilities_required" => [],
                "boundary" => ciborium::Value::serialized(&boundary).expect("boundary"),
                "normalizer" => ciborium::Value::serialized(&normalizer).expect("normalizer"),
                "normalizer_version" => 1u64,
                "validators" => ciborium::Value::serialized(&validators).expect("validators"),
                "recognizer" => ciborium::Value::serialized(&recognizer).expect("recognizer"),
                "scoring" => ciborium::Value::serialized(&scoring).expect("scoring"),
                "mask_default" => ciborium::Value::serialized(&mask).expect("mask")
            })
            .expect("detector cbor"),
        );
    }

    let mut locales = BTreeMap::new();
    locales.insert("en", en_ftl);
    locales.insert("ru", ru_ftl);

    let payload = cbor!({
        "pack_id" => "ads.bench.multi",
        "pack_version" => "2.0.0",
        "min_engine_abi" => 2u64,
        "detectors" => detectors,
        "dictionaries" => ciborium::Value::serialized(&dicts).expect("dicts"),
        "locales" => ciborium::Value::serialized(&locales).expect("locales")
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("write cbor");
    let uncompressed_len = cbor_bytes.len();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(uncompressed_len as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);

    (container, uncompressed_len)
}

#[test]
fn single_pass_cbor_decode_avoids_redundant_probe_scratch_buffer() {
    let _guard = ALLOC_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let mut trust = TrustStore::empty();
    trust
        .add_pubkey(sk.verifying_key().as_bytes())
        .expect("add pubkey");

    // Build a minimal 1-detector pack with a ~512 KiB locale string so each full
    // `ciborium::from_reader` pass must grow its internal scratch buffer by ~1 MiB.
    let mut big_ftl = String::with_capacity(520 * 1024);
    big_ftl.push_str("detector-bench-big-name = Big Locale Entry\n# ");
    big_ftl.push_str(&"x".repeat(512 * 1024));
    big_ftl.push('\n');

    let boundary = BoundaryRule::symmetric(BoundarySpec::WordAscii);
    let scoring = ScoringConfig {
        prior: -2.0,
        report_threshold: 0.7,
        pattern_llr: 1.5,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 32,
        right_ctx: 32,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    };
    let mask = MaskConfig {
        strategy: MaskStrategy::Redact,
        keep_first: 0,
        keep_last: 0,
        mask_char: '*',
    };
    let det = cbor!({
        "key" => "bench.big",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "pii",
        "jurisdiction" => "global",
        "pattern" => r"\d{12}",
        "capabilities_required" => [],
        "boundary" => ciborium::Value::serialized(&boundary).expect("boundary"),
        "normalizer" => ciborium::Value::serialized(&Normalizer::DigitsOnly).expect("normalizer"),
        "normalizer_version" => 1u64,
        "validators" => [],
        "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).expect("recognizer"),
        "scoring" => ciborium::Value::serialized(&scoring).expect("scoring"),
        "mask_default" => ciborium::Value::serialized(&mask).expect("mask")
    })
    .expect("detector cbor");

    let mut locales = BTreeMap::new();
    locales.insert("en", big_ftl);
    let dicts = InMemoryDictionaryProvider::new();
    let payload = cbor!({
        "pack_id" => "ads.bench.single_pass",
        "pack_version" => "2.0.0",
        "min_engine_abi" => 2u64,
        "detectors" => [det],
        "dictionaries" => ciborium::Value::serialized(&dicts).expect("dicts"),
        "locales" => ciborium::Value::serialized(&locales).expect("locales")
    })
    .expect("payload cbor");

    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(&payload, &mut cbor_bytes).expect("write cbor");
    let uncompressed_len = cbor_bytes.len();
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(uncompressed_len as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);

    let limits = PackLoadLimits::default();

    // Warm up one-time lazy statics before measuring per-load allocations.
    let warmup = Pack::from_bytes(&container, &trust, &limits).expect("warmup load");
    assert_eq!(warmup.detector_count(), 1);
    drop(warmup);

    let region = Region::new(GLOBAL);
    let pack = Pack::from_bytes(&container, &trust, &limits).expect("single-pass load");
    let stats = region.change();
    assert_eq!(pack.detector_count(), 1);
    drop(pack);

    // Decompress (~513 KiB) + 1x ciborium scratch (~1 MiB) + owned FTL String (~512 KiB)
    // stays around ~2.2 MiB, whereas a redundant pre-decode `PackAbiProbe` adds another
    // ~1 MiB of ciborium scratch allocations (> 3.1 MiB).
    let max_single_pass_bytes = 2_750_000usize;
    assert!(
        stats.bytes_allocated <= max_single_pass_bytes,
        "expected single-pass CBOR decode (<= {max_single_pass_bytes} bytes allocated), got {} bytes across {} allocations",
        stats.bytes_allocated,
        stats.allocations,
    );
}

#[test]
#[ignore = "release performance baseline (PERF-11): cargo test --release -p ads-pack --test perf_baseline -- --ignored --nocapture"]
fn perf_11_pack_from_bytes_multi_detector() {
    let _guard = ALLOC_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sk = SigningKey::from_bytes(&[0x33; 32]);
    let mut trust = TrustStore::empty();
    trust
        .add_pubkey(sk.verifying_key().as_bytes())
        .expect("add pubkey");

    let num_detectors = 120usize;
    let (container, uncompressed_len) = build_multi_detector_signed_pack(&sk, num_detectors);
    let limits = PackLoadLimits::default();

    // Guardrail check: tampered payload/signature must fail signature verification before decompression.
    let mut tampered = container.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    assert!(matches!(
        Pack::from_bytes(&tampered, &trust, &limits),
        Err(PackError::InvalidSignature)
    ));

    // Warmup
    for _ in 0..10 {
        let pack = Pack::from_bytes(&container, &trust, &limits).expect("warmup load");
        assert_eq!(pack.detector_count(), num_detectors);
        black_box(pack);
    }

    // Single-load allocation profile
    let single_region = Region::new(GLOBAL);
    let single_pack = Pack::from_bytes(&container, &trust, &limits).expect("single load");
    let single_stats = single_region.change();
    drop(single_pack);

    // Timed iterations
    let iterations = 300usize;
    let mut per_iter = Vec::with_capacity(iterations);
    let total_start = Instant::now();
    for _ in 0..iterations {
        let t0 = Instant::now();
        let pack = Pack::from_bytes(&container, &trust, &limits).expect("timed load");
        per_iter.push(t0.elapsed());
        black_box(pack.detector_count());
    }
    let total_elapsed = total_start.elapsed();
    per_iter.sort_unstable();
    let median: Duration = per_iter[iterations / 2];
    let p95: Duration = per_iter[(iterations * 95) / 100];

    let total_secs = total_elapsed.as_secs_f64();
    let loads_per_sec = iterations as f64 / total_secs;
    let decompressed_mib_per_sec =
        (uncompressed_len * iterations) as f64 / (1024.0 * 1024.0) / total_secs;

    eprintln!(
        "[PERF-11] Pack::from_bytes: detectors={num_detectors}, compressed_bytes={}, uncompressed_cbor_bytes={uncompressed_len}, iterations={iterations}, total_wall_ms={:.2}, median_us={:.1}, p95_us={:.1}, loads_per_sec={loads_per_sec:.1}, decompressed_mib_per_sec={decompressed_mib_per_sec:.2}, allocs_per_load={}, bytes_alloc_per_load={}",
        container.len(),
        total_secs * 1000.0,
        median.as_secs_f64() * 1_000_000.0,
        p95.as_secs_f64() * 1_000_000.0,
        single_stats.allocations,
        single_stats.bytes_allocated,
    );
}

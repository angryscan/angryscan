//! Release performance baseline for `ads-capi` (`PERF-12`).
//!
//! Run with:
//! `cargo test --release -p ads-capi --test perf_baseline -- --ignored --nocapture`

#![allow(unsafe_code, clippy::cast_precision_loss, clippy::too_many_lines)]

use std::alloc::System;
use std::collections::BTreeMap;
use std::ptr;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{ADSPACK_MAGIC, RecognizerSpec, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, WeightedCharMap};
use angryscan::{
    ads_findings_free, ads_findings_len, ads_findings_t, ads_pack_find_detector, ads_pack_free,
    ads_pack_load_bytes, ads_plan_free, ads_plan_new, ads_plan_t, ads_scan_record,
    ads_scratch_free, ads_scratch_new, ads_scratch_t, ads_verify_batch,
};
use angryscan_detect::runtime::{
    ADS_OK, ADS_TRUST_REPLACE_BUILTIN, ads_field_t, ads_pack_t, ads_pubkey_t, ads_slice_t,
    ads_verdict_result_t,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

static BENCH_LOCK: Mutex<()> = Mutex::new(());

fn build_capi_bench_pack() -> (Vec<u8>, ads_pubkey_t) {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let digit_boundary =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).expect("bound");
    let inn_validators = ciborium::Value::serialized(&vec![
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
    ])
    .expect("validators");
    let regex_rec = ciborium::Value::serialized(&RecognizerSpec::Regex).expect("rec");
    let mask = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::Redact,
        keep_first: 0,
        keep_last: 0,
        mask_char: '*',
    })
    .expect("mask");
    let dicts = ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).expect("dicts");
    let locales = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).expect("locales");

    let payload = cbor!({
        "pack_id" => "ads.bench.capi",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [
            {
                "key" => "ru.inn.12",
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => r"\d{12}",
                "capabilities_required" => [],
                "boundary" => digit_boundary,
                "normalizer" => "DigitsOnly",
                "normalizer_version" => 1u64,
                "validators" => inn_validators,
                "recognizer" => regex_rec,
                "scoring" => {
                    "prior" => -2.0,
                    "report_threshold" => 0.70,
                    "pattern_llr" => 0.2,
                    "field_weights" => { "inn" => 4.5 },
                    "context_weights" => {},
                    "full_cell_llr" => 3.5,
                    "left_ctx" => 32,
                    "right_ctx" => 32
                },
                "mask_default" => mask
            }
        ],
        "dictionaries" => dicts,
        "locales" => locales
    })
    .expect("payload");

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

    let pubkey = ads_pubkey_t {
        bytes: *vk.as_bytes(),
    };
    (container, pubkey)
}

fn make_field(name: &'static str, value: &'static str) -> ads_field_t {
    ads_field_t {
        name: name.as_ptr(),
        name_len: name.len(),
        value: value.as_ptr(),
        value_len: value.len(),
    }
}

fn make_slice(s: &'static str) -> ads_slice_t {
    ads_slice_t {
        ptr: s.as_ptr(),
        len: s.len(),
    }
}

#[test]
#[ignore = "release performance baseline (PERF-12): cargo test --release -p ads-capi --test perf_baseline -- --ignored --nocapture"]
fn perf_12_ffi_scan_record_and_verify_batch_100k() {
    let _guard = BENCH_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    let (pack_bytes, pubkey) = build_capi_bench_pack();
    let mut pack: *mut ads_pack_t = ptr::null_mut();
    // SAFETY: valid pack buffer, pubkey array of length 1, and out pointer.
    let rc = unsafe {
        ads_pack_load_bytes(
            pack_bytes.as_ptr(),
            pack_bytes.len(),
            &raw const pubkey,
            1,
            ADS_TRUST_REPLACE_BUILTIN,
            &raw mut pack,
        )
    };
    assert_eq!(rc, ADS_OK);
    assert!(!pack.is_null());

    let det_key = b"ru.inn.12";
    let mut det_id: u16 = 0;
    // SAFETY: valid pack handle, key bytes, and out pointer.
    let rc =
        unsafe { ads_pack_find_detector(pack, det_key.as_ptr(), det_key.len(), &raw mut det_id) };
    assert_eq!(rc, ADS_OK);

    let mut plan: *mut ads_plan_t = ptr::null_mut();
    // SAFETY: valid pack handle and out pointer.
    let rc = unsafe { ads_plan_new(pack, &raw mut plan) };
    assert_eq!(rc, ADS_OK);
    assert!(!plan.is_null());

    let mut scratch: *mut ads_scratch_t = ptr::null_mut();
    // SAFETY: valid plan handle and out pointer with 4096 B min budget.
    let rc = unsafe { ads_scratch_new(plan, 4096, &raw mut scratch) };
    assert_eq!(rc, ADS_OK);
    assert!(!scratch.is_null());

    let clean_fields = [
        make_field("record_id", "104857"),
        make_field("department", "FIN-04"),
        make_field("status", "ACTIVE"),
        make_field("inn", ""),
        make_field("notes", "quarterly settlement batch"),
    ];
    let hit_fields = [
        make_field("record_id", "104858"),
        make_field("department", "FIN-04"),
        make_field("status", "ACTIVE"),
        make_field("inn", "500100732259"),
        make_field("notes", "quarterly settlement batch"),
    ];

    // Warmup ads_scan_record
    for i in 0..1_000usize {
        let fields = if i % 64 == 63 {
            &hit_fields
        } else {
            &clean_fields
        };
        let mut findings: *mut ads_findings_t = ptr::null_mut();
        // SAFETY: valid plan, scratch, fields slice, and out pointer.
        let status = unsafe {
            ads_scan_record(
                plan,
                scratch,
                fields.as_ptr(),
                fields.len(),
                &raw mut findings,
            )
        };
        assert_eq!(status, ADS_OK);
        // SAFETY: findings returned by ads_scan_record.
        unsafe { ads_findings_free(findings) };
    }

    let scan_calls = 100_000usize;
    let mut total_findings = 0usize;
    let scan_region = Region::new(GLOBAL);
    let scan_start = Instant::now();
    for i in 0..scan_calls {
        let fields = if i % 64 == 63 {
            &hit_fields
        } else {
            &clean_fields
        };
        let mut findings: *mut ads_findings_t = ptr::null_mut();
        // SAFETY: valid plan, scratch, fields slice, and out pointer.
        let status = unsafe {
            ads_scan_record(
                plan,
                scratch,
                fields.as_ptr(),
                fields.len(),
                &raw mut findings,
            )
        };
        assert_eq!(status, ADS_OK);
        // SAFETY: findings returned by ads_scan_record.
        unsafe {
            total_findings += ads_findings_len(findings);
            ads_findings_free(findings);
        }
    }
    let scan_elapsed = scan_start.elapsed();
    let scan_stats = scan_region.change();
    assert_eq!(total_findings, scan_calls / 64);

    // Sub-benchmark 12b: 100k FFI calls to ads_verify_batch (8 items per call)
    let verify_items = [
        make_slice("500100732259"),
        make_slice("500100732250"),
        make_slice("5001-0073-2259"),
        make_slice("111111111111"),
        make_slice("500100732251"),
        make_slice("500100732252"),
        make_slice(" 5001 0073 2259 "),
        make_slice("500100732258"),
    ];
    let mut verdicts = [ads_verdict_result_t {
        verdict: 0,
        strength: 0,
    }; 8];

    for _ in 0..1_000usize {
        // SAFETY: valid pack, det_id, items array of length 8, and verdicts array of length 8.
        let status = unsafe {
            ads_verify_batch(
                pack,
                det_id,
                verify_items.as_ptr(),
                verify_items.len(),
                verdicts.as_mut_ptr(),
            )
        };
        assert_eq!(status, ADS_OK);
    }

    let verify_calls = 100_000usize;
    let verify_region = Region::new(GLOBAL);
    let verify_start = Instant::now();
    for _ in 0..verify_calls {
        // SAFETY: valid pack, det_id, items array of length 8, and verdicts array of length 8.
        let status = unsafe {
            ads_verify_batch(
                pack,
                det_id,
                verify_items.as_ptr(),
                verify_items.len(),
                verdicts.as_mut_ptr(),
            )
        };
        assert_eq!(status, ADS_OK);
    }
    let verify_elapsed = verify_start.elapsed();
    let verify_stats = verify_region.change();
    // ADS_VERDICT_PASS == 0, ADS_VERDICT_FAIL == 1 (let's verify exact discriminants: item 0 passes, item 1 fails)
    assert_ne!(verdicts[0].verdict, verdicts[1].verdict);
    assert_eq!(verdicts[0].verdict, verdicts[2].verdict);
    assert_eq!(verdicts[0].verdict, verdicts[6].verdict);

    // SAFETY: handles allocated above and used exclusively here.
    unsafe {
        ads_scratch_free(scratch);
        ads_plan_free(plan);
        ads_pack_free(pack);
    }

    let scan_secs = scan_elapsed.as_secs_f64();
    let verify_secs = verify_elapsed.as_secs_f64();
    let total_verify_items = verify_calls * verify_items.len();

    eprintln!(
        "[PERF-12a] ads_scan_record_100k: calls={scan_calls}, fields_per_call={}, wall_ms={:.2}, calls_per_sec={:.0}, ns_per_call={:.1}, findings={total_findings}, heap_allocs={}, heap_bytes={}, allocs_per_call={:.2}",
        clean_fields.len(),
        scan_secs * 1000.0,
        scan_calls as f64 / scan_secs,
        (scan_secs * 1_000_000_000.0) / scan_calls as f64,
        scan_stats.allocations,
        scan_stats.bytes_allocated,
        scan_stats.allocations as f64 / scan_calls as f64,
    );
    eprintln!(
        "[PERF-12b] ads_verify_batch_100k: calls={verify_calls}, items_per_call={}, total_items={total_verify_items}, wall_ms={:.2}, calls_per_sec={:.0}, items_per_sec={:.0}, ns_per_call={:.1}, heap_allocs={}, heap_bytes={}, allocs_per_call={:.2}",
        verify_items.len(),
        verify_secs * 1000.0,
        verify_calls as f64 / verify_secs,
        total_verify_items as f64 / verify_secs,
        (verify_secs * 1_000_000_000.0) / verify_calls as f64,
        verify_stats.allocations,
        verify_stats.bytes_allocated,
        verify_stats.allocations as f64 / verify_calls as f64,
    );
}

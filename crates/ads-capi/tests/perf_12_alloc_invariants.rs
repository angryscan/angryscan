//! Allocation and error-atomicity invariants for `PERF-12` (`ads-capi` & `ads-capi-detect`).

#![allow(unsafe_code, clippy::too_many_lines)]

use std::alloc::System;
use std::collections::BTreeMap;
use std::ptr;
use std::sync::{Mutex, PoisonError};

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{ADSPACK_MAGIC, RecognizerSpec, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, WeightedCharMap};
use angryscan::{
    ads_candidates_free, ads_candidates_get, ads_candidates_len, ads_candidates_t,
    ads_findings_free, ads_findings_get, ads_findings_len, ads_findings_t, ads_last_error_message,
    ads_pack_find_detector, ads_pack_free, ads_pack_load_bytes, ads_plan_free, ads_plan_new,
    ads_plan_new_multi, ads_plan_t, ads_scan_record, ads_scan_record_candidates,
    ads_scan_record_ex, ads_scratch_free, ads_scratch_new, ads_scratch_t, ads_verify,
    ads_verify_batch,
};
use angryscan_detect::runtime::{
    ADS_ERR_INVALID_ARGUMENT, ADS_OK, ADS_PROFILE_BALANCED, ADS_TRUST_REPLACE_BUILTIN,
    ads_candidate_view_t, ads_field_t, ads_finding_view_t, ads_pack_t, ads_pubkey_t,
    ads_scan_options_t, ads_slice_t, ads_verdict_result_t,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

static ALLOC_TEST_LOCK: Mutex<()> = Mutex::new(());

fn read_last_error_string() -> String {
    let mut len = 0usize;
    let _ = unsafe { ads_last_error_message(ptr::null_mut(), 0, &raw mut len) };
    let mut buf = vec![0u8; len.max(1)];
    let rc = unsafe { ads_last_error_message(buf.as_mut_ptr(), buf.len(), &raw mut len) };
    assert_eq!(rc, ADS_OK);
    assert!(len >= 1 && buf[len - 1] == 0);
    String::from_utf8(buf[..len - 1].to_vec()).expect("valid UTF-8 TLS error")
}

fn build_test_pack() -> (Vec<u8>, ads_pubkey_t) {
    let sk = SigningKey::from_bytes(&[0x42; 32]);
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
        "pack_id" => "ads.test.perf12",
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

const fn make_slice(s: &'static str) -> ads_slice_t {
    ads_slice_t {
        ptr: s.as_ptr(),
        len: s.len(),
    }
}

const fn make_field(name: &'static str, value: &'static str) -> ads_field_t {
    ads_field_t {
        name: name.as_ptr(),
        name_len: name.len(),
        value: value.as_ptr(),
        value_len: value.len(),
    }
}

#[test]
fn verify_batch_eliminates_per_item_allocations_and_preserves_atomic_2pass_errors() {
    let _guard = ALLOC_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    let (pack_bytes, pubkey) = build_test_pack();
    let mut pack: *mut ads_pack_t = ptr::null_mut();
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

    let mut det_id = 0u16;
    assert_eq!(
        unsafe { ads_pack_find_detector(pack, b"ru.inn.12".as_ptr(), 9, &raw mut det_id) },
        ADS_OK
    );

    // 1. Single-item ads_verify on already-normalized digits does 0 heap allocations.
    let mut single_out = ads_verdict_result_t {
        verdict: 99,
        strength: 99,
    };
    let _ = unsafe {
        ads_verify(
            pack,
            det_id,
            b"500100732259".as_ptr(),
            12,
            &raw mut single_out,
        )
    };
    let single_region = Region::new(GLOBAL);
    let rc = unsafe {
        ads_verify(
            pack,
            det_id,
            b"500100732259".as_ptr(),
            12,
            &raw mut single_out,
        )
    };
    let single_stats = single_region.change();
    assert_eq!(rc, ADS_OK);
    assert_eq!(
        single_stats.allocations, 0,
        "ads_verify on already-normalized input must not allocate"
    );

    // 2. 64-item batch (> 32) of pure digits: 0 heap allocations total (no Vec<&str>, no format!, no String).
    let pure_items: [ads_slice_t; 64] = std::array::from_fn(|i| {
        if i % 2 == 0 {
            make_slice("500100732259")
        } else {
            make_slice("500100732250")
        }
    });
    let mut out_verdicts = [ads_verdict_result_t {
        verdict: 0,
        strength: 0,
    }; 64];
    let pure_region = Region::new(GLOBAL);
    let rc = unsafe {
        ads_verify_batch(
            pack,
            det_id,
            pure_items.as_ptr(),
            pure_items.len(),
            out_verdicts.as_mut_ptr(),
        )
    };
    let pure_stats = pure_region.change();
    assert_eq!(rc, ADS_OK);
    assert_eq!(
        pure_stats.allocations, 0,
        "ads_verify_batch on 64 already-normalized items must perform 0 heap allocations"
    );
    for (i, item) in out_verdicts.iter().enumerate() {
        if i % 2 == 0 {
            assert_eq!(item.verdict, single_out.verdict);
        } else {
            assert_ne!(item.verdict, single_out.verdict);
        }
    }

    // 3. 64-item batch of short (<= 128 B) formatted spans: 0 heap allocations total via stack fast-path.
    let formatted_items: [ads_slice_t; 64] = std::array::from_fn(|i| {
        if i % 2 == 0 {
            make_slice("5001-0073-2259")
        } else {
            make_slice(" 5001 0073 2250 ")
        }
    });
    let fmt_region = Region::new(GLOBAL);
    let rc = unsafe {
        ads_verify_batch(
            pack,
            det_id,
            formatted_items.as_ptr(),
            formatted_items.len(),
            out_verdicts.as_mut_ptr(),
        )
    };
    let fmt_stats = fmt_region.change();
    assert_eq!(rc, ADS_OK);
    assert_eq!(
        fmt_stats.allocations, 0,
        "expected 0 heap allocations for <=128B formatted batch, got {}",
        fmt_stats.allocations
    );
    for (i, item) in out_verdicts.iter().enumerate() {
        if i % 2 == 0 {
            assert_eq!(item.verdict, single_out.verdict);
        } else {
            assert_ne!(item.verdict, single_out.verdict);
        }
    }

    // 3b. 64-item batch of > 128 B formatted spans: reuses a single norm_buf across all 64 items (<= 2 allocs, 0 per-item).
    let long_valid = format!("{}5001-0073-2259", " ".repeat(140));
    let long_invalid = format!("{}5001-0073-2250", " ".repeat(140));
    let long_items: [ads_slice_t; 64] = std::array::from_fn(|i| {
        let s = if i % 2 == 0 {
            long_valid.as_str()
        } else {
            long_invalid.as_str()
        };
        ads_slice_t {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    });
    let long_region = Region::new(GLOBAL);
    let rc = unsafe {
        ads_verify_batch(
            pack,
            det_id,
            long_items.as_ptr(),
            long_items.len(),
            out_verdicts.as_mut_ptr(),
        )
    };
    let long_stats = long_region.change();
    assert_eq!(rc, ADS_OK);
    assert!(
        long_stats.allocations <= 2,
        "expected single reused norm_buf (<= 2 allocs for 64 >128B items), got {}",
        long_stats.allocations
    );
    for (i, item) in out_verdicts.iter().enumerate() {
        if i % 2 == 0 {
            assert_eq!(item.verdict, single_out.verdict);
        } else {
            assert_ne!(item.verdict, single_out.verdict);
        }
    }

    // 4. Strict 2-pass atomicity: error in item 37 (out of 40) never mutates out_verdicts[0..40].
    let sentinel = ads_verdict_result_t {
        verdict: 0xDEAD_BEEF,
        strength: 0xCAFE_BABE,
    };
    let mut atomic_out = [sentinel; 40];
    let mut bad_utf8_items: [ads_slice_t; 40] = std::array::from_fn(|_| make_slice("500100732259"));
    let invalid_utf8 = [0xFFu8, 0xFEu8];
    bad_utf8_items[37] = ads_slice_t {
        ptr: invalid_utf8.as_ptr(),
        len: invalid_utf8.len(),
    };
    let rc = unsafe {
        ads_verify_batch(
            pack,
            det_id,
            bad_utf8_items.as_ptr(),
            bad_utf8_items.len(),
            atomic_out.as_mut_ptr(),
        )
    };
    assert_eq!(rc, ADS_ERR_INVALID_ARGUMENT);
    assert_eq!(read_last_error_string(), "items[37] contains invalid UTF-8");
    for (idx, v) in atomic_out.iter().enumerate() {
        assert_eq!(
            (v.verdict, v.strength),
            (sentinel.verdict, sentinel.strength),
            "out_verdicts[{idx}] must remain untouched on mid-batch UTF-8 error"
        );
    }

    let mut bad_null_items: [ads_slice_t; 40] = std::array::from_fn(|_| make_slice("500100732259"));
    bad_null_items[12] = ads_slice_t {
        ptr: ptr::null(),
        len: 5,
    };
    let rc = unsafe {
        ads_verify_batch(
            pack,
            det_id,
            bad_null_items.as_ptr(),
            bad_null_items.len(),
            atomic_out.as_mut_ptr(),
        )
    };
    assert_eq!(rc, ADS_ERR_INVALID_ARGUMENT);
    assert_eq!(
        read_last_error_string(),
        "items[12] pointer is null with non-zero length 5"
    );
    for (idx, v) in atomic_out.iter().enumerate() {
        assert_eq!(
            (v.verdict, v.strength),
            (sentinel.verdict, sentinel.strength),
            "out_verdicts[{idx}] must remain untouched on mid-batch null-slice error"
        );
    }

    unsafe { ads_pack_free(pack) };
}

#[test]
fn scan_record_stack_fast_path_and_vec_fallback_eliminate_ffi_parsing_allocations() {
    let _guard = ALLOC_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    // 1. Empty plan isolates FFI record-field parsing allocations from detector engine internals:
    //    32 fields with empty names must perform ONLY 1 heap allocation (the returned Box<ads_findings_t>).
    let mut empty_plan: *mut ads_plan_t = ptr::null_mut();
    assert_eq!(
        unsafe { ads_plan_new_multi(ptr::null(), 0, ptr::null(), &raw mut empty_plan) },
        ADS_OK
    );
    let mut empty_scratch: *mut ads_scratch_t = ptr::null_mut();
    assert_eq!(
        unsafe { ads_scratch_new(empty_plan, 4096, &raw mut empty_scratch) },
        ADS_OK
    );

    let stack_32_fields: [ads_field_t; 32] =
        std::array::from_fn(|_| make_field("", "clean cell payload"));
    // Warm scratch once
    {
        let mut warm_findings: *mut ads_findings_t = ptr::null_mut();
        assert_eq!(
            unsafe {
                ads_scan_record(
                    empty_plan,
                    empty_scratch,
                    stack_32_fields.as_ptr(),
                    stack_32_fields.len(),
                    &raw mut warm_findings,
                )
            },
            ADS_OK
        );
        unsafe { ads_findings_free(warm_findings) };
    }

    let mut findings: *mut ads_findings_t = ptr::null_mut();
    let stack_region = Region::new(GLOBAL);
    let rc = unsafe {
        ads_scan_record(
            empty_plan,
            empty_scratch,
            stack_32_fields.as_ptr(),
            stack_32_fields.len(),
            &raw mut findings,
        )
    };
    let stack_stats = stack_region.change();
    assert_eq!(rc, ADS_OK);
    assert_eq!(unsafe { ads_findings_len(findings) }, 0);
    unsafe { ads_findings_free(findings) };
    assert_eq!(
        stack_stats.allocations, 1,
        "32-field stack fast-path must perform 0 parsing allocations (only 1 Box<ads_findings_t>), got {}",
        stack_stats.allocations
    );

    // 33 fields (> 32) falls back to 1 Vec<RecordField> allocation + 1 Box<ads_findings_t> = 2 allocs (0 format! allocs).
    let heap_33_fields: [ads_field_t; 33] =
        std::array::from_fn(|_| make_field("", "clean cell payload"));
    let heap_region = Region::new(GLOBAL);
    let rc = unsafe {
        ads_scan_record(
            empty_plan,
            empty_scratch,
            heap_33_fields.as_ptr(),
            heap_33_fields.len(),
            &raw mut findings,
        )
    };
    let heap_stats = heap_region.change();
    assert_eq!(rc, ADS_OK);
    unsafe { ads_findings_free(findings) };
    assert_eq!(
        heap_stats.allocations, 2,
        "33-field Vec fallback must perform only 1 Vec + 1 Box<ads_findings_t> allocation (0 format! allocs), got {}",
        heap_stats.allocations
    );

    unsafe {
        ads_scratch_free(empty_scratch);
        ads_plan_free(empty_plan);
    }

    // 2. Real detector plan: verify <= 32, > 32 (40 fields), 0 fields, and exact error messages across
    //    ads_scan_record, ads_scan_record_ex, and ads_scan_record_candidates.
    let (pack_bytes, pubkey) = build_test_pack();
    let mut pack: *mut ads_pack_t = ptr::null_mut();
    assert_eq!(
        unsafe {
            ads_pack_load_bytes(
                pack_bytes.as_ptr(),
                pack_bytes.len(),
                &raw const pubkey,
                1,
                ADS_TRUST_REPLACE_BUILTIN,
                &raw mut pack,
            )
        },
        ADS_OK
    );
    let mut plan: *mut ads_plan_t = ptr::null_mut();
    assert_eq!(unsafe { ads_plan_new(pack, &raw mut plan) }, ADS_OK);
    let mut scratch: *mut ads_scratch_t = ptr::null_mut();
    assert_eq!(
        unsafe { ads_scratch_new(plan, 0, &raw mut scratch) },
        ADS_OK
    );

    // 0 fields: (NULL, 0) and (non-null, 0)
    assert_eq!(
        unsafe { ads_scan_record(plan, scratch, ptr::null(), 0, &raw mut findings) },
        ADS_OK
    );
    assert_eq!(unsafe { ads_findings_len(findings) }, 0);
    unsafe { ads_findings_free(findings) };

    assert_eq!(
        unsafe {
            ads_scan_record(
                plan,
                scratch,
                stack_32_fields.as_ptr(),
                0,
                &raw mut findings,
            )
        },
        ADS_OK
    );
    assert_eq!(unsafe { ads_findings_len(findings) }, 0);
    unsafe { ads_findings_free(findings) };

    // Boundary 32 fields: hit at index 31
    let mut fields_32: [ads_field_t; 32] =
        std::array::from_fn(|_| make_field("col", "clean value"));
    fields_32[31] = make_field("inn", "500100732259");
    assert_eq!(
        unsafe {
            ads_scan_record(
                plan,
                scratch,
                fields_32.as_ptr(),
                fields_32.len(),
                &raw mut findings,
            )
        },
        ADS_OK
    );
    assert_eq!(unsafe { ads_findings_len(findings) }, 1);
    let mut fview = ads_finding_view_t {
        detector_id: 0,
        severity: 0,
        field_index: 0,
        flags: 0,
        validator_strength: 0,
        start: 0,
        end: 0,
        confidence_bp: 0,
        _reserved: 0,
    };
    assert_eq!(
        unsafe { ads_findings_get(findings, 0, &raw mut fview) },
        ADS_OK
    );
    assert_eq!(fview.field_index, 31);
    unsafe { ads_findings_free(findings) };

    // Fallback 40 fields (> 32): hits at index 0 and index 39 across ads_scan_record_ex and ads_scan_record_candidates
    let mut fields_40: [ads_field_t; 40] =
        std::array::from_fn(|_| make_field("col", "clean value"));
    fields_40[0] = make_field("inn", "500100732259");
    fields_40[39] = make_field("inn", "500100732259");
    let opts = ads_scan_options_t {
        struct_size: std::mem::size_of::<ads_scan_options_t>(),
        profile: ADS_PROFILE_BALANCED,
        flags: 0,
    };
    assert_eq!(
        unsafe {
            ads_scan_record_ex(
                plan,
                scratch,
                fields_40.as_ptr(),
                fields_40.len(),
                &raw const opts,
                &raw mut findings,
            )
        },
        ADS_OK
    );
    assert_eq!(unsafe { ads_findings_len(findings) }, 2);
    assert_eq!(
        unsafe { ads_findings_get(findings, 0, &raw mut fview) },
        ADS_OK
    );
    assert_eq!(fview.field_index, 0);
    assert_eq!(
        unsafe { ads_findings_get(findings, 1, &raw mut fview) },
        ADS_OK
    );
    assert_eq!(fview.field_index, 39);
    unsafe { ads_findings_free(findings) };

    let mut cands: *mut ads_candidates_t = ptr::null_mut();
    assert_eq!(
        unsafe {
            ads_scan_record_candidates(
                plan,
                scratch,
                fields_40.as_ptr(),
                fields_40.len(),
                &raw const opts,
                &raw mut cands,
            )
        },
        ADS_OK
    );
    assert_eq!(unsafe { ads_candidates_len(cands) }, 2);
    let mut cview = ads_candidate_view_t {
        detector_id: 0,
        severity: 0,
        confidence_bp: 0,
        _reserved0: 0,
        field_index: 0,
        flags: 0,
        validator_strength: 0,
        candidate_flags: 0,
        start: 0,
        end: 0,
        raw_logit: 0.0,
    };
    assert_eq!(
        unsafe { ads_candidates_get(cands, 0, &raw mut cview) },
        ADS_OK
    );
    assert_eq!(cview.field_index, 0);
    assert_eq!(
        unsafe { ads_candidates_get(cands, 1, &raw mut cview) },
        ADS_OK
    );
    assert_eq!(cview.field_index, 39);
    unsafe { ads_candidates_free(cands) };

    // Exact error diagnostics preserved on both <= 32 and > 32 paths
    let bad_bytes = [0xFFu8];
    let mut bad_fields_32 = fields_32;
    bad_fields_32[14].name = bad_bytes.as_ptr();
    bad_fields_32[14].name_len = 1;
    assert_eq!(
        unsafe {
            ads_scan_record(
                plan,
                scratch,
                bad_fields_32.as_ptr(),
                bad_fields_32.len(),
                &raw mut findings,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        read_last_error_string(),
        "fields[14].name contains invalid UTF-8"
    );

    let mut bad_null_field = fields_32;
    bad_null_field[7].value = ptr::null();
    bad_null_field[7].value_len = 9;
    assert_eq!(
        unsafe {
            ads_scan_record(
                plan,
                scratch,
                bad_null_field.as_ptr(),
                bad_null_field.len(),
                &raw mut findings,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );
    assert_eq!(
        read_last_error_string(),
        "fields[7].value pointer is null with non-zero length 9"
    );

    let mut bad_fields_40 = fields_40;
    bad_fields_40[35].value = bad_bytes.as_ptr();
    bad_fields_40[35].value_len = 1;
    assert_eq!(
        unsafe {
            ads_scan_record_candidates(
                plan,
                scratch,
                bad_fields_40.as_ptr(),
                bad_fields_40.len(),
                ptr::null(),
                &raw mut cands,
            )
        },
        ADS_ERR_INVALID_ARGUMENT
    );
    assert!(cands.is_null());
    assert_eq!(
        read_last_error_string(),
        "fields[35].value contains invalid UTF-8"
    );

    unsafe {
        ads_scratch_free(scratch);
        ads_plan_free(plan);
        ads_pack_free(pack);
    }
}

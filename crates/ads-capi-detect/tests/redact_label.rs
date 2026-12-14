#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::ptr;

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{ADSPACK_MAGIC, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_validate::InMemoryDictionaryProvider;
use angryscan_detect::runtime::{
    ADS_MASK_REDACT_LABEL, ADS_TRUST_REPLACE_BUILTIN, ads_mask_config_t, ads_pack_t, ads_pubkey_t,
    ffi_free_box, mask_detector_impl, mask_impl, pack_find_detector_impl, pack_load_bytes_impl,
};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn build_signed_cbor_pack(sk: &SigningKey, payload: &ciborium::Value) -> Vec<u8> {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(payload, &mut cbor_bytes).expect("encode cbor");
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
    container
}

fn build_redact_label_test_pack() -> (Vec<u8>, ads_pubkey_t) {
    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let pubkey = ads_pubkey_t {
        bytes: sk.verifying_key().to_bytes(),
    };
    let dicts = ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap();
    let locales = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let boundary =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap();
    let redact_label_mask = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::RedactLabel,
        keep_first: 0,
        keep_last: 0,
        mask_char: '*',
    })
    .unwrap();
    let preserve_mask =
        ciborium::Value::serialized(&MaskConfig::preserve_format(2, 2, '*')).unwrap();

    let payload = cbor!({
        "pack_id" => "ads.redact_label_test",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [
            {
                "key" => "card.pan",
                "version" => "1.0.0",
                "severity" => "critical",
                "category" => "finance",
                "jurisdiction" => "global",
                "pattern" => r"\d{4}",
                "capabilities_required" => [],
                "boundary" => boundary.clone(),
                "normalizer" => "Raw",
                "normalizer_version" => 1u64,
                "validators" => [],
                "scoring" => {
                    "prior" => -1.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 2.0,
                    "field_weights" => {},
                    "context_weights" => {},
                    "left_ctx" => 0,
                    "right_ctx" => 0
                },
                "mask_default" => redact_label_mask.clone()
            },
            {
                "key" => "ru.full_name",
                "version" => "1.0.0",
                "severity" => "medium",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => r"[A-Z]{4}",
                "capabilities_required" => [],
                "boundary" => boundary.clone(),
                "normalizer" => "Raw",
                "normalizer_version" => 1u64,
                "validators" => [],
                "scoring" => {
                    "prior" => -1.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 2.0,
                    "field_weights" => {},
                    "context_weights" => {},
                    "left_ctx" => 0,
                    "right_ctx" => 0
                },
                "mask_default" => redact_label_mask
            },
            {
                "key" => "custom.preserve",
                "version" => "1.0.0",
                "severity" => "low",
                "category" => "test",
                "jurisdiction" => "global",
                "pattern" => r"\d{6}",
                "capabilities_required" => [],
                "boundary" => boundary,
                "normalizer" => "Raw",
                "normalizer_version" => 1u64,
                "validators" => [],
                "scoring" => {
                    "prior" => -1.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 2.0,
                    "field_weights" => {},
                    "context_weights" => {},
                    "left_ctx" => 0,
                    "right_ctx" => 0
                },
                "mask_default" => preserve_mask
            }
        ],
        "dictionaries" => dicts,
        "locales" => locales
    })
    .unwrap();

    (build_signed_cbor_pack(&sk, &payload), pubkey)
}

#[test]
fn runtime_mask_redact_label_returns_redacted_and_detector_formats_upper_snake_key() {
    assert_eq!(ADS_MASK_REDACT_LABEL, 5);

    let cfg = ads_mask_config_t {
        strategy: ADS_MASK_REDACT_LABEL,
        keep_first: 0,
        keep_last: 0,
        mask_char: u32::from('*'),
    };
    let input = b"4276-3800-1234-5679";
    let mut out = [0u8; 64];
    let mut out_len = 0usize;

    // SAFETY: Stack buffers and config pointer are valid for the duration of the call.
    unsafe {
        mask_impl(
            &raw const cfg,
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut out_len,
        )
    }
    .expect("mask_impl with ADS_MASK_REDACT_LABEL succeeds");
    assert_eq!(&out[..out_len], b"[REDACTED]");

    let mut empty_len = 99usize;
    // SAFETY: Null input with zero length and valid `out_len` pointer.
    unsafe {
        mask_impl(
            &raw const cfg,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &raw mut empty_len,
        )
    }
    .expect("mask_impl on empty input succeeds");
    assert_eq!(empty_len, 0);

    let (pack_bytes, pubkey) = build_redact_label_test_pack();
    let mut pack: *mut ads_pack_t = ptr::null_mut();
    // SAFETY: Valid pack byte slice, pubkey pointer, and output pack pointer.
    unsafe {
        pack_load_bytes_impl(
            pack_bytes.as_ptr(),
            pack_bytes.len(),
            &raw const pubkey,
            1,
            ADS_TRUST_REPLACE_BUILTIN,
            &raw mut pack,
        )
    }
    .expect("load signed redact_label pack");
    assert!(!pack.is_null());

    let mut card_id = u16::MAX;
    let mut name_id = u16::MAX;
    let mut preserve_id = u16::MAX;
    // SAFETY: `pack` is valid until `ffi_free_box` below.
    unsafe {
        pack_find_detector_impl(pack, b"card.pan".as_ptr(), 8, &raw mut card_id).unwrap();
        pack_find_detector_impl(pack, b"ru.full_name".as_ptr(), 12, &raw mut name_id).unwrap();
        pack_find_detector_impl(pack, b"custom.preserve".as_ptr(), 15, &raw mut preserve_id)
            .unwrap();

        mask_detector_impl(
            pack,
            card_id,
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut out_len,
        )
        .unwrap();
        assert_eq!(&out[..out_len], b"[CARD_PAN]");

        let name_val = "Иванов Иван".as_bytes();
        mask_detector_impl(
            pack,
            name_id,
            name_val.as_ptr(),
            name_val.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut out_len,
        )
        .unwrap();
        assert_eq!(&out[..out_len], b"[RU_FULL_NAME]");

        let preserve_val = b"123456";
        mask_detector_impl(
            pack,
            preserve_id,
            preserve_val.as_ptr(),
            preserve_val.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut out_len,
        )
        .unwrap();
        assert_eq!(&out[..out_len], b"12**56");

        ffi_free_box(pack);
    }
}

#[cfg(feature = "export-c-symbols")]
#[test]
fn capi_exports_ads_mask_and_ads_mask_detector_support_redact_label() {
    use angryscan_detect::exports::{
        ads_mask, ads_mask_detector, ads_pack_find_detector, ads_pack_free, ads_pack_load_bytes,
    };
    use angryscan_detect::runtime::ADS_OK;

    let cfg = ads_mask_config_t {
        strategy: ADS_MASK_REDACT_LABEL,
        keep_first: 0,
        keep_last: 0,
        mask_char: u32::from('*'),
    };
    let val = b"secret-token";
    let mut out = [0u8; 64];
    let mut out_len = 0usize;

    // SAFETY: Stack pointers are valid for the C-ABI call.
    let status = unsafe {
        ads_mask(
            &raw const cfg,
            val.as_ptr(),
            val.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut out_len,
        )
    };
    assert_eq!(status, ADS_OK);
    assert_eq!(&out[..out_len], b"[REDACTED]");

    let (pack_bytes, pubkey) = build_redact_label_test_pack();
    let mut pack: *mut ads_pack_t = ptr::null_mut();
    // SAFETY: Valid pack bytes, pubkey, and output pointer.
    unsafe {
        assert_eq!(
            ads_pack_load_bytes(
                pack_bytes.as_ptr(),
                pack_bytes.len(),
                &raw const pubkey,
                1,
                ADS_TRUST_REPLACE_BUILTIN,
                &raw mut pack,
            ),
            ADS_OK
        );
        let mut card_id = u16::MAX;
        assert_eq!(
            ads_pack_find_detector(pack, b"card.pan".as_ptr(), 8, &raw mut card_id),
            ADS_OK
        );
        assert_eq!(
            ads_mask_detector(
                pack,
                card_id,
                val.as_ptr(),
                val.len(),
                out.as_mut_ptr(),
                out.len(),
                &raw mut out_len,
            ),
            ADS_OK
        );
        assert_eq!(&out[..out_len], b"[CARD_PAN]");
        ads_pack_free(pack);
    }
}

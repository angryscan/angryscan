//! Comprehensive functional, chain-aggregation, and serde tests for `ads-validate`.

use std::sync::atomic::{AtomicUsize, Ordering};

use ads_types::{FindingFlags, Normalizer};
use ads_validate::{
    Base58Alphabet, BinTable, Crc16Variant, CustomValidator, DateOrder, FstSet,
    InMemoryDictionaryProvider, MAX_ANY_OF_DEPTH, NoopCustomValidator, NoopDictionaryProvider,
    SpanSelector, TokenMatchMode, ValidationResult, ValidatorSpec, ValidatorStrength, Verdict,
    WeightedCharMap, validate_base58check, validate_base58check_with_alphabet, validate_bech32,
    validate_bip39, validate_calendar_date, validate_calendar_date_range, validate_cashaddr,
    validate_chain, validate_crc16, validate_damm, validate_der_asn1_key, validate_iso7064_mod97,
    validate_jwt_header, validate_luhn, validate_luhn_with_prefix, validate_mod97, validate_node,
    validate_not_degenerate, validate_numeric_range, validate_pem_block, validate_secret_quality,
    validate_sequence_quality, validate_shannon_entropy, validate_token_set, validate_token_stats,
    validate_verhoeff, validate_weighted_mod,
};

struct CountingCustomValidator {
    calls: AtomicUsize,
    verdict: Verdict,
}

impl CountingCustomValidator {
    fn new(verdict: Verdict) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            verdict,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CustomValidator for CountingCustomValidator {
    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        self.calls.fetch_add(candidates.len(), Ordering::SeqCst);
        out_verdicts.fill(self.verdict);
    }
}

#[test]
fn not_degenerate_rejects_constant_monotonic_and_short() {
    assert_eq!(validate_not_degenerate(b""), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"a"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"00000000"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"1111111111"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"aaaaaaaa"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"123456789"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"1234567890"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"789012"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"987654321"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"210987"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"abcdef"), Verdict::Fail);
    assert_eq!(validate_not_degenerate(b"fedcba"), Verdict::Fail);
    assert_eq!(validate_not_degenerate("аааа".as_bytes()), Verdict::Fail);

    assert_eq!(validate_not_degenerate(b"4276380012345679"), Verdict::Pass);
    assert_eq!(validate_not_degenerate(b"500100732259"), Verdict::Pass);
    assert_eq!(validate_not_degenerate(b"12345670"), Verdict::Pass);
}

#[test]
fn luhn_validates_card_pan_and_rejects_bad_inputs() {
    assert_eq!(validate_luhn(b"4276380012345679"), Verdict::Pass);
    let normalized = Normalizer::DigitsOnly.normalize("4276 3800 1234 5679");
    assert_eq!(validate_luhn(normalized.as_bytes()), Verdict::Pass);

    assert_eq!(validate_luhn(b"4276380012345670"), Verdict::Fail);
    assert_eq!(validate_luhn(b""), Verdict::Fail);
    assert_eq!(validate_luhn(b"0"), Verdict::Fail);
    assert_eq!(validate_luhn(b"4276 3800 1234 5679"), Verdict::Fail);
    assert_eq!(validate_luhn(b"not-digits"), Verdict::Fail);
}

#[test]
fn weighted_mod_validates_inn_12() {
    let v11 = ValidatorSpec::WeightedMod {
        weights: vec![7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
        modulus: 11,
        secondary_mod: Some(10),
        check_digit_index: 10,
        check_len: 1,
        fallback_weights: None,
        fallback_trigger: None,
        char_map: WeightedCharMap::Digits,
        check_alphabet: None,
    };
    let v12 = ValidatorSpec::WeightedMod {
        weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
        modulus: 11,
        secondary_mod: Some(10),
        check_digit_index: 11,
        check_len: 1,
        fallback_weights: None,
        fallback_trigger: None,
        char_map: WeightedCharMap::Digits,
        check_alphabet: None,
    };
    let chain = [v11, v12];

    let valid = validate_chain(&chain, "ru.inn.12", b"500100732259", None, None);
    assert_eq!(
        valid,
        ValidationResult {
            verdict: Verdict::Pass,
            strength: ValidatorStrength::ChecksumOrCrypto,
            flags: FindingFlags::EMPTY,
        }
    );

    let invalid = validate_chain(&chain, "ru.inn.12", b"500100732250", None, None);
    assert_eq!(
        invalid,
        ValidationResult {
            verdict: Verdict::Fail,
            strength: ValidatorStrength::None,
            flags: FindingFlags::EMPTY,
        }
    );

    assert_eq!(
        validate_weighted_mod(b"123", &[1, 2], 0, None, 2),
        Verdict::Fail
    );
    assert_eq!(
        validate_weighted_mod(b"12a", &[1, 2], 10, None, 2),
        Verdict::Fail
    );
}

#[test]
fn mod97_validates_iban() {
    assert_eq!(validate_mod97(b"DE89370400440532013000"), Verdict::Pass);
    assert_eq!(validate_mod97(b"GB82WEST12345698765432"), Verdict::Pass);
    assert_eq!(
        validate_mod97(b"FR1420041010050500013M02606"),
        Verdict::Pass
    );

    assert_eq!(validate_mod97(b"DE89370400440532013001"), Verdict::Fail);
    assert_eq!(validate_mod97(b"1289370400440532013000"), Verdict::Fail);
    assert_eq!(validate_mod97(b"DEXX370400440532013000"), Verdict::Fail);
    assert_eq!(validate_mod97(b"DE893704004405"), Verdict::Fail);
    assert_eq!(validate_mod97(b""), Verdict::Fail);
}

#[test]
fn verhoeff_and_damm_validate_check_digits() {
    assert_eq!(validate_verhoeff(b"2363"), Verdict::Pass);
    assert_eq!(validate_verhoeff(b"2364"), Verdict::Fail);
    assert_eq!(validate_verhoeff(b"2336"), Verdict::Fail);
    assert_eq!(validate_verhoeff(b"12a4"), Verdict::Fail);
    assert_eq!(validate_verhoeff(b""), Verdict::Fail);

    assert_eq!(validate_damm(b"5724"), Verdict::Pass);
    assert_eq!(validate_damm(b"5725"), Verdict::Fail);
    assert_eq!(validate_damm(b"5274"), Verdict::Fail);
    assert_eq!(validate_damm(b"57a4"), Verdict::Fail);
    assert_eq!(validate_damm(b""), Verdict::Fail);
}

#[test]
fn base58check_validates_bitcoin_addresses() {
    assert_eq!(
        validate_base58check(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
        Verdict::Pass
    );
    assert_eq!(
        validate_base58check(b"1111111111111111111114oLvT2"),
        Verdict::Pass
    );

    assert_eq!(
        validate_base58check(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
        Verdict::Fail
    );
    assert_eq!(validate_base58check(b"0OIl"), Verdict::Fail);
    assert_eq!(validate_base58check(b""), Verdict::Fail);
}

#[test]
fn bech32_and_bech32m_validate() {
    assert_eq!(
        validate_bech32(b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        Verdict::Pass
    );
    assert_eq!(
        validate_bech32(b"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"),
        Verdict::Pass
    );
    assert_eq!(
        validate_bech32(b"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
        Verdict::Pass
    );

    assert_eq!(
        validate_bech32(b"Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        Verdict::Fail
    );
    assert_eq!(
        validate_bech32(b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"),
        Verdict::Fail
    );
    assert_eq!(
        validate_bech32(b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3tb"),
        Verdict::Fail
    );
    assert_eq!(validate_bech32(b"1qw508d6qejxtdg4"), Verdict::Fail);
    assert_eq!(validate_bech32(b"bc1qabc"), Verdict::Fail);
}

#[test]
fn calendar_date_handles_formats_and_leap_years() {
    assert_eq!(validate_calendar_date(b"2000-02-29"), Verdict::Pass);
    assert_eq!(validate_calendar_date(b"2024-02-29"), Verdict::Pass);
    assert_eq!(validate_calendar_date(b"2024/02/29"), Verdict::Pass);
    assert_eq!(validate_calendar_date(b"2024.02.29"), Verdict::Pass);
    assert_eq!(validate_calendar_date(b"20240229"), Verdict::Pass);
    assert_eq!(validate_calendar_date(b"29.02.2024"), Verdict::Pass);

    assert_eq!(validate_calendar_date(b"1900-02-29"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b"2023-02-29"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b"2024-04-31"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b"2024-13-01"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b"2024-00-10"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b"2024-01-00"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b"2024-01/01"), Verdict::Fail);
    assert_eq!(validate_calendar_date(b""), Verdict::Fail);
}

#[test]
fn shannon_entropy_measures_bits_per_char() {
    assert_eq!(validate_shannon_entropy(b"aaaaaaaaaa", 1.0), Verdict::Fail);
    assert_eq!(validate_shannon_entropy(b"", 0.0), Verdict::Fail);
    assert_eq!(
        validate_shannon_entropy(b"0123456789abcdef", 3.9),
        Verdict::Pass
    );
    assert_eq!(
        validate_shannon_entropy("АБВГДЕЖЗИЙКЛМНОП".as_bytes(), 3.9),
        Verdict::Pass
    );
    assert_eq!(
        validate_shannon_entropy("аааабббб".as_bytes(), 1.5),
        Verdict::Fail
    );
}

#[test]
fn bin_table_and_fst_set_lookups() {
    let bin = BinTable::from_entries(["427638", "54693800", "220070"]);
    assert!(bin.contains(b"427638"));
    assert!(!bin.contains(b"427639"));

    let fst = FstSet::from_entries(["alpha", "beta", "alphabet", "gamma"]);
    assert!(fst.contains(b"alpha"));
    assert!(fst.contains(b"alphabet"));
    assert!(!fst.contains(b"alph"));
    assert!(!fst.contains(b"delta"));

    let mut provider = InMemoryDictionaryProvider::new();
    provider.insert_bin_table("ru.bins", bin);
    provider.insert_fst_set("stop.words", fst);

    let bin_spec = ValidatorSpec::BinTableLookup {
        dict_ref: "ru.bins".to_owned(),
        prefix_lens: None,
    };
    assert_eq!(
        validate_node(
            &bin_spec,
            "card.pan",
            b"4276380012345679",
            Some(&provider),
            None
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(
            &bin_spec,
            "card.pan",
            b"5469380012345678",
            Some(&provider),
            None
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(
            &bin_spec,
            "card.pan",
            b"9999990012345678",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );

    let fst_spec = ValidatorSpec::FstSetMember {
        dict_ref: "stop.words".to_owned(),
        selector: None,
        negate: false,
    };
    assert_eq!(
        validate_node(&fst_spec, "tok", b"alphabet", Some(&provider), None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&fst_spec, "tok", b"unknown", Some(&provider), None),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &fst_spec,
            "tok",
            b"alphabet",
            Some(&NoopDictionaryProvider),
            None
        ),
        Verdict::Fail
    );

    let empty_bin = BinTable::from_entries::<[&[u8]; 0], &[u8]>([]);
    assert!(empty_bin.is_empty());
    assert!(!empty_bin.contains_any_prefix(b"123456", &[6, 8]));
    assert!(empty_bin.as_ref().get(usize::MAX).is_none());

    let empty_fst = FstSet::from_entries::<[&[u8]; 0], &[u8]>([]);
    assert!(empty_fst.is_empty());
    assert!(!empty_fst.contains(b"anything"));

    let empty_key_fst = FstSet::from_entries([b"".as_slice(), b"a".as_slice()]);
    assert_eq!(empty_key_fst.len(), 2);
    assert!(empty_key_fst.contains(b""));
    assert!(empty_key_fst.contains(b"a"));
    assert!(!empty_key_fst.contains(b"b"));
}

#[test]
fn jwt_header_and_pem_block_and_der_asn1_key() {
    let valid_jwt = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    assert_eq!(validate_jwt_header(valid_jwt), Verdict::Pass);

    // {"typ":"JWT"} -> eyJ0eXAiOiJKV1QifQ
    assert_eq!(
        validate_jwt_header(b"eyJ0eXAiOiJKV1QifQ.e30.sig"),
        Verdict::Fail
    );
    // {"alg":123} -> eyJhbGciOjEyM30
    assert_eq!(
        validate_jwt_header(b"eyJhbGciOjEyM30.e30.sig"),
        Verdict::Fail
    );
    // 2 segments only
    assert_eq!(
        validate_jwt_header(b"eyJhbGciOiJIUzI1NiJ9.e30"),
        Verdict::Fail
    );
    // empty signature
    assert_eq!(
        validate_jwt_header(b"eyJhbGciOiJIUzI1NiJ9.e30."),
        Verdict::Fail
    );

    let valid_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----";
    assert_eq!(validate_pem_block(valid_pem), Verdict::Pass);
    let mismatched_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PUBLIC KEY-----";
    assert_eq!(validate_pem_block(mismatched_pem), Verdict::Fail);
    let bad_b64_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAw!@#$\n-----END PRIVATE KEY-----";
    assert_eq!(validate_pem_block(bad_b64_pem), Verdict::Fail);
    let space_label_pem = b"-----BEGIN   -----\nAAAA\n-----END   -----";
    assert_eq!(validate_pem_block(space_label_pem), Verdict::Fail);
    let padded_label_pem = b"-----BEGIN  KEY-----\nAAAA\n-----END  KEY-----";
    assert_eq!(validate_pem_block(padded_label_pem), Verdict::Fail);

    // Valid PKCS#8 Ed25519 DER key (48 bytes)
    let mut valid_der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    valid_der.extend_from_slice(&[0xab; 32]);
    assert_eq!(validate_der_asn1_key(&valid_der), Verdict::Pass);

    // Non-canonical long length (0x81 0x03 for length 3)
    assert_eq!(
        validate_der_asn1_key(&[0x30, 0x81, 0x03, 0x02, 0x01, 0x00]),
        Verdict::Fail
    );
    // Indefinite length (0x80)
    assert_eq!(
        validate_der_asn1_key(&[0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00]),
        Verdict::Fail
    );
    // Empty SEQUENCE
    assert_eq!(validate_der_asn1_key(&[0x30, 0x00]), Verdict::Fail);
    // Wrong root tag (SET 0x31)
    assert_eq!(
        validate_der_asn1_key(&[0x31, 0x03, 0x02, 0x01, 0x00]),
        Verdict::Fail
    );
    // Non-canonical high-tag-number < 31 ([0x1f, 0x05])
    assert_eq!(
        validate_der_asn1_key(&[0x30, 0x04, 0x1f, 0x05, 0x01, 0x00]),
        Verdict::Fail
    );
    // BIT STRING with non-zero unused trailing bits
    assert_eq!(
        validate_der_asn1_key(&[0x30, 0x04, 0x03, 0x02, 0x01, 0x01]),
        Verdict::Fail
    );
    // Trailing byte
    valid_der.push(0x00);
    assert_eq!(validate_der_asn1_key(&valid_der), Verdict::Fail);
}

#[test]
fn chain_short_circuits_on_fail_strength_ordering_and_fail_open() {
    assert!(ValidatorStrength::ChecksumOrCrypto > ValidatorStrength::StructuralOrDictionary);
    assert!(ValidatorStrength::StructuralOrDictionary > ValidatorStrength::None);

    // Empty chain -> Pass, Strength::None
    assert_eq!(
        validate_chain(&[], "empty", b"anything", None, None),
        ValidationResult {
            verdict: Verdict::Pass,
            strength: ValidatorStrength::None,
            flags: FindingFlags::EMPTY,
        }
    );

    // Short-circuit: NotDegenerate fails, so CustomValidator is NEVER invoked
    let cv_counter = CountingCustomValidator::new(Verdict::Pass);
    let chain = [
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::CustomValidator {
            plugin_id: "corp.plugin".to_owned(),
        },
    ];
    let res = validate_chain(&chain, "corp.secret", b"000000", None, Some(&cv_counter));
    assert_eq!(res.verdict, Verdict::Fail);
    assert_eq!(res.strength, ValidatorStrength::None);
    assert_eq!(cv_counter.call_count(), 0);

    // Fail-open when CustomValidator returns Unknown (via Noop or timeout)
    let res_unknown = validate_chain(
        &chain,
        "corp.secret",
        b"42763800",
        None,
        Some(&NoopCustomValidator),
    );
    assert_eq!(
        res_unknown,
        ValidationResult {
            verdict: Verdict::Unknown,
            strength: ValidatorStrength::StructuralOrDictionary,
            flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
        }
    );

    // Only CustomValidator returning Unknown -> strength None + UNVERIFIED_PLUGIN_ERROR
    let only_custom = [ValidatorSpec::CustomValidator {
        plugin_id: "corp.plugin".to_owned(),
    }];
    let res_only_unknown = validate_chain(&only_custom, "corp.secret", b"42763800", None, None);
    assert_eq!(
        res_only_unknown,
        ValidationResult {
            verdict: Verdict::Unknown,
            strength: ValidatorStrength::None,
            flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
        }
    );

    // Confirmed CustomValidator -> ChecksumOrCrypto
    let res_confirmed = validate_chain(
        &only_custom,
        "corp.secret",
        b"42763800",
        None,
        Some(&cv_counter),
    );
    assert_eq!(
        res_confirmed,
        ValidationResult {
            verdict: Verdict::Pass,
            strength: ValidatorStrength::ChecksumOrCrypto,
            flags: FindingFlags::EMPTY,
        }
    );
    assert_eq!(cv_counter.call_count(), 1);

    // Unknown followed by Fail -> Fail > Unknown and no UNVERIFIED_PLUGIN_ERROR
    let unknown_then_fail = [
        ValidatorSpec::CustomValidator {
            plugin_id: "corp.plugin".to_owned(),
        },
        ValidatorSpec::NotDegenerate,
    ];
    let res_unknown_fail = validate_chain(
        &unknown_then_fail,
        "corp.secret",
        b"000000",
        None,
        Some(&NoopCustomValidator),
    );
    assert_eq!(
        res_unknown_fail,
        ValidationResult {
            verdict: Verdict::Fail,
            strength: ValidatorStrength::None,
            flags: FindingFlags::EMPTY,
        }
    );
}

#[test]
fn validator_spec_serde_matches_detector_schema() {
    let json = r#"[
        "NotDegenerate",
        "Luhn",
        "Mod97",
        "Verhoeff",
        "Damm",
        "Base58Check",
        "Bech32",
        "DerAsn1Key",
        "CalendarDate",
        "JwtHeader",
        "PemBlock",
        {"WeightedMod":{"weights":[7,2,4],"modulus":11,"secondary_mod":10,"check_digit_index":3}},
        {"WeightedMod":{"weights":[1,2],"modulus":10,"check_digit_index":2}},
        {"BinTableLookup":{"dict_ref":"ru.bins","prefix_lens":[6,8]}},
        {"BinTableLookup":{"dict_ref":"ru.bins"}},
        {"FstSetMember":{"dict_ref":"words"}},
        {"ShannonEntropy":{"min_bits_per_char":3.5}},
        {"CustomValidator":{"plugin_id":"corp.check"}}
    ]"#;
    let specs: Vec<ValidatorSpec> = serde_json::from_str(json).expect("deserialize ValidatorSpec");
    assert_eq!(specs.len(), 18);

    let bin_omitted = ValidatorSpec::BinTableLookup {
        dict_ref: "ru.bins".to_owned(),
        prefix_lens: None,
    };
    let bin_json = serde_json::to_string(&bin_omitted).expect("serialize BinTableLookup");
    assert_eq!(bin_json, r#"{"BinTableLookup":{"dict_ref":"ru.bins"}}"#);
    assert!(!bin_json.contains("null"));

    // Roundtrip works cleanly
    let serialized = serde_json::to_string(&specs).expect("serialize");
    let roundtrip: Vec<ValidatorSpec> = serde_json::from_str(&serialized).expect("re-deserialize");
    assert_eq!(specs, roundtrip);

    // Regression F3: multi-entry map must be rejected
    let multi_entry = r#"{"Base58Check": {"alphabet": "ripple"}, "Luhn": {}}"#;
    assert!(serde_json::from_str::<ValidatorSpec>(multi_entry).is_err());
}

#[test]
fn weighted_mod_snils_validates_two_check_digits_and_special_sums() {
    // SNILS: check_len == 2, including sums 100, 101, 201, 202 -> "00" and leading zero "05"
    let snils = ValidatorSpec::WeightedMod {
        weights: vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
        modulus: 101,
        secondary_mod: Some(100),
        check_digit_index: 9,
        check_len: 2,
        fallback_weights: None,
        fallback_trigger: None,
        char_map: WeightedCharMap::Digits,
        check_alphabet: None,
    };
    assert_eq!(
        validate_node(&snils, "ru.snils", b"11223344595", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&snils, "ru.snils", b"00000001305", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&snils, "ru.snils", b"92000000300", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&snils, "ru.snils", b"92000000400", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&snils, "ru.snils", b"99600020000", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&snils, "ru.snils", b"99600020100", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&snils, "ru.snils", b"99600020001", None, None),
        Verdict::Fail
    );
}

#[test]
fn weighted_mod_okpo_8_and_10_two_pass_fallback() {
    let okpo8 = ValidatorSpec::WeightedMod {
        weights: vec![1, 2, 3, 4, 5, 6, 7],
        modulus: 11,
        secondary_mod: Some(10),
        check_digit_index: 7,
        check_len: 1,
        fallback_weights: Some(vec![3, 4, 5, 6, 7, 8, 9]),
        fallback_trigger: Some(10),
        char_map: WeightedCharMap::Digits,
        check_alphabet: None,
    };
    assert_eq!(
        validate_node(&okpo8, "ru.okpo.8", b"00000017", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&okpo8, "ru.okpo.8", b"00010103", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&okpo8, "ru.okpo.8", b"90000200", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&okpo8, "ru.okpo.8", b"00010100", None, None),
        Verdict::Fail
    );

    let okpo10 = ValidatorSpec::WeightedMod {
        weights: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
        modulus: 11,
        secondary_mod: Some(10),
        check_digit_index: 9,
        check_len: 1,
        fallback_weights: Some(vec![3, 4, 5, 6, 7, 8, 9, 10, 1]),
        fallback_trigger: Some(10),
        char_map: WeightedCharMap::Digits,
        check_alphabet: None,
    };
    assert_eq!(
        validate_node(&okpo10, "ru.okpo.10", b"0000000019", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&okpo10, "ru.okpo.10", b"0001010003", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&okpo10, "ru.okpo.10", b"1000000014", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&okpo10, "ru.okpo.10", b"1000000015", None, None),
        Verdict::Fail
    );
}

#[test]
fn weighted_mod_vin_and_cn_rin_char_maps_and_alphabets() {
    let vin = ValidatorSpec::WeightedMod {
        weights: vec![8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2],
        modulus: 11,
        secondary_mod: None,
        check_digit_index: 8,
        check_len: 1,
        fallback_weights: None,
        fallback_trigger: None,
        char_map: WeightedCharMap::Iso3779Vin,
        check_alphabet: Some("0123456789X".to_owned()),
    };
    assert_eq!(
        validate_node(&vin, "pii.vin", b"1M8GDM9AXKP042788", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&vin, "pii.vin", b"1m8gdm9axkp042788", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&vin, "pii.vin", b"11111111111111111", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&vin, "pii.vin", b"1M8GDM9A0KP042788", None, None),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(&vin, "pii.vin", b"1I8GDM9AXKP042788", None, None),
        Verdict::Fail
    );

    let cn_rin = ValidatorSpec::WeightedMod {
        weights: vec![7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2],
        modulus: 11,
        secondary_mod: None,
        check_digit_index: 17,
        check_len: 1,
        fallback_weights: None,
        fallback_trigger: None,
        char_map: WeightedCharMap::Digits,
        check_alphabet: Some("10X98765432".to_owned()),
    };
    assert_eq!(
        validate_node(&cn_rin, "cn.rin", b"11010519491231002X", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&cn_rin, "cn.rin", b"11010519491231002x", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&cn_rin, "cn.rin", b"110105194912310029", None, None),
        Verdict::Fail
    );

    // Base36 mapping (F7)
    let base36 = ValidatorSpec::WeightedMod {
        weights: vec![1, 2, 3],
        modulus: 10,
        secondary_mod: None,
        check_digit_index: 3,
        check_len: 1,
        fallback_weights: None,
        fallback_trigger: None,
        char_map: WeightedCharMap::Base36,
        check_alphabet: None,
    };
    // 1*1 + A(10)*2 + z(35)*3 = 1 + 20 + 105 = 126 -> 6
    assert_eq!(
        validate_node(&base36, "b36", b"1Az6", None, None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&base36, "b36", b"1Az7", None, None),
        Verdict::Fail
    );
}

#[test]
fn luhn_mod10_and_iso7064_mod97_validate_npi_and_lei() {
    assert_eq!(
        validate_luhn_with_prefix(b"1234567893", Some("80840")),
        Verdict::Pass
    );
    assert_eq!(
        validate_luhn_with_prefix(b"1234567890", Some("80840")),
        Verdict::Fail
    );
    assert_eq!(
        validate_luhn_with_prefix(b"4276380012345679", None),
        Verdict::Pass
    );
    assert_eq!(validate_luhn_with_prefix(b"", Some("80840")), Verdict::Fail);

    let npi = ValidatorSpec::LuhnMod10 {
        prefix: Some("80840".to_owned()),
    };
    assert_eq!(
        validate_node(&npi, "us.npi", b"1234567893", None, None),
        Verdict::Pass
    );

    // LEI (rotate_prefix: 0, expected_rem: 1)
    assert_eq!(
        validate_iso7064_mod97(b"5493006MHB84DD0ZWV18", 0, 1),
        Verdict::Pass
    );
    assert_eq!(
        validate_iso7064_mod97(b"5493006MHB84DD0ZWV19", 0, 1),
        Verdict::Fail
    );
    // IBAN via Iso7064Mod97 (rotate_prefix: 4)
    assert_eq!(
        validate_iso7064_mod97(b"DE89370400440532013000", 4, 1),
        Verdict::Pass
    );
    let lei = ValidatorSpec::Iso7064Mod97 {
        rotate_prefix: 0,
        expected_rem: 1,
    };
    assert_eq!(
        validate_node(&lei, "finance.lei", b"5493006MHB84DD0ZWV18", None, None),
        Verdict::Pass
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn crypto_validators_cover_xrp_bch_bip39_and_ton() {
    // XRP Ripple Base58Check
    assert_eq!(
        validate_base58check_with_alphabet(b"rrrrrrrrrrrrrrrrrrrrrhoLvTp", Base58Alphabet::Ripple),
        Verdict::Pass
    );
    assert_eq!(
        validate_base58check_with_alphabet(
            b"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            Base58Alphabet::Ripple
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_base58check_with_alphabet(
            b"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi",
            Base58Alphabet::Ripple
        ),
        Verdict::Fail
    );

    // Bitcoin Cash CashAddr
    assert_eq!(
        validate_cashaddr(
            b"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            None
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_cashaddr(
            b"BITCOINCASH:QPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVY22GDX6A",
            None
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_cashaddr(
            b"qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            Some("bitcoincash")
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_cashaddr(b"qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", None),
        Verdict::Fail
    );
    // Mixed case rejected
    assert_eq!(
        validate_cashaddr(
            b"bitcoincash:Qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            None
        ),
        Verdict::Fail
    );
    // Corrupted checksum rejected
    assert_eq!(
        validate_cashaddr(
            b"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6p",
            None
        ),
        Verdict::Fail
    );

    // BIP-39 2048-word sorted BinTable
    let mut words = Vec::with_capacity(2048);
    for i in 0..2048usize {
        let w = match i {
            0 => "abandon".to_owned(),
            1 | 2 => format!("abao{i:04}"),
            3 => "about".to_owned(),
            4..=101 => format!("ac{i:04}"),
            102 => "art".to_owned(),
            _ => format!("b{i:04}"),
        };
        words.push(w);
    }
    let bip39_table = BinTable::from_entries(&words);
    assert_eq!(bip39_table.len(), 2048);
    assert_eq!(bip39_table.index_of(b"abandon"), Some(0));
    assert_eq!(bip39_table.index_of(b"about"), Some(3));
    assert_eq!(bip39_table.index_of(b"art"), Some(102));
    assert_eq!(bip39_table.iter().count(), 2048);

    let phrase12 = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let phrase12_upper = b"ABANDON abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT";
    let phrase12_bad = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    let phrase24 = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let phrase24_bad = b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    assert_eq!(validate_bip39(phrase12, &bip39_table), Verdict::Pass);
    assert_eq!(validate_bip39(phrase12_upper, &bip39_table), Verdict::Pass);
    assert_eq!(validate_bip39(phrase24, &bip39_table), Verdict::Pass);
    assert_eq!(validate_bip39(phrase12_bad, &bip39_table), Verdict::Fail);
    assert_eq!(validate_bip39(phrase24_bad, &bip39_table), Verdict::Fail);

    // TON CRC-16/XMODEM
    assert_eq!(
        validate_crc16(
            b"EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
            Crc16Variant::XmodemBase64Ton
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_crc16(
            b"EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2M",
            Crc16Variant::XmodemBase64Ton
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_crc16(
            b"EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2",
            Crc16Variant::XmodemBase64Ton
        ),
        Verdict::Fail
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn numeric_range_supports_all_selectors_and_negate() {
    assert_eq!(
        validate_numeric_range(b"42", &SpanSelector::Full, 1, 100, &[], false),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(b"-5", &SpanSelector::Full, -10, 0, &[], false),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(b"999", &SpanSelector::Full, 1, 100, &[999], false),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(b"42", &SpanSelector::Full, 1, 100, &[], true),
        Verdict::Fail
    );
    // Out of bounds / garbage ALWAYS fails even with negate: true
    assert_eq!(
        validate_numeric_range(b"abc", &SpanSelector::Full, 1, 100, &[], true),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(
            b"123",
            &SpanSelector::Slice { start: 0, end: 10 },
            1,
            100,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(
            b"xx42yy",
            &SpanSelector::Slice { start: 2, end: 4 },
            1,
            100,
            &[],
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(
            b"10,20,30",
            &SpanSelector::SplitAll {
                sep: ",".to_owned()
            },
            1,
            50,
            &[],
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(
            b"000-000-000",
            &SpanSelector::SplitAll {
                sep: "-".to_owned()
            },
            0,
            0,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(
            b"100-200-300",
            &SpanSelector::SplitAll {
                sep: "-".to_owned()
            },
            0,
            0,
            &[],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(
            b"10,20",
            &SpanSelector::SplitAll { sep: String::new() },
            1,
            50,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(
            b"77-42-99",
            &SpanSelector::SplitIndex {
                sep: "-".to_owned(),
                index: 1
            },
            40,
            45,
            &[],
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(
            b"77-42",
            &SpanSelector::SplitIndex {
                sep: "-".to_owned(),
                index: 5
            },
            40,
            45,
            &[],
            true
        ),
        Verdict::Fail
    );
}

#[test]
fn calendar_date_range_supports_orders_selectors_and_negate() {
    assert_eq!(
        validate_calendar_date_range(
            b"11010519491231002X",
            &SpanSelector::Slice { start: 6, end: 14 },
            DateOrder::Ymd,
            1900,
            2099,
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_calendar_date_range(
            b"29.02.2024",
            &SpanSelector::Full,
            DateOrder::Dmy,
            2000,
            2030,
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_calendar_date_range(
            b"02/29/2024",
            &SpanSelector::Full,
            DateOrder::Mdy,
            2000,
            2030,
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_calendar_date_range(
            b"2024-02-30",
            &SpanSelector::Full,
            DateOrder::Ymd,
            2000,
            2030,
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_calendar_date_range(
            b"1850-05-10",
            &SpanSelector::Full,
            DateOrder::Ymd,
            1900,
            2030,
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_calendar_date_range(
            b"2024-05-10",
            &SpanSelector::Full,
            DateOrder::Ymd,
            1900,
            2030,
            true
        ),
        Verdict::Fail
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn token_set_check_and_fst_negate() {
    let fst = FstSet::from_entries(["иванов", "иван", "иванович", "stop"]);
    let mut provider = InMemoryDictionaryProvider::new();
    provider.insert_fst_set("names", fst.clone());

    let fst_neg = ValidatorSpec::FstSetMember {
        dict_ref: "names".to_owned(),
        selector: None,
        negate: true,
    };
    assert_eq!(
        validate_node(&fst_neg, "name", b"petrov", Some(&provider), None),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(&fst_neg, "name", b"stop", Some(&provider), None),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &fst_neg,
            "name",
            b"petrov",
            Some(&NoopDictionaryProvider),
            None
        ),
        Verdict::Fail
    );

    assert_eq!(
        validate_token_set(
            "Иванов Иван Иванович".as_bytes(),
            &fst,
            TokenMatchMode::All,
            &[],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_set(
            "Иванов Пётр".as_bytes(),
            &fst,
            TokenMatchMode::All,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_token_set(
            "Иванов Пётр".as_bytes(),
            &fst,
            TokenMatchMode::Any,
            &[],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_set(
            "Пётр Сидоров".as_bytes(),
            &fst,
            TokenMatchMode::None,
            &[],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_set(
            "Иванов Иван".as_bytes(),
            &fst,
            TokenMatchMode::All,
            &[],
            false
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_token_set(
            "Сидоров Иван".as_bytes(),
            &fst,
            TokenMatchMode::All,
            &[1],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_set(
            "Сидоров Иван".as_bytes(),
            &fst,
            TokenMatchMode::All,
            &[2],
            true
        ),
        Verdict::Fail
    );
    let long_tok = "а".repeat(130);
    assert_eq!(
        validate_token_set(long_tok.as_bytes(), &fst, TokenMatchMode::All, &[], true),
        Verdict::Fail
    );
    assert_eq!(
        validate_token_set(b"   ", &fst, TokenMatchMode::All, &[], true),
        Verdict::Fail
    );

    // Cyrillic 'Ё' -> 'ё' case folding and missing dictionary (F7)
    let yo_fst = FstSet::from_entries(["ёлки", "ёж"]);
    assert_eq!(
        validate_token_set(
            "ЁЛКИ Ёж".as_bytes(),
            &yo_fst,
            TokenMatchMode::All,
            &[],
            true
        ),
        Verdict::Pass
    );
    let mut yo_provider = InMemoryDictionaryProvider::new();
    yo_provider.insert_fst_set("yo", yo_fst);
    let tsc_none = ValidatorSpec::TokenSetCheck {
        dict_ref: "yo".to_owned(),
        match_mode: TokenMatchMode::None,
        token_indices: vec![],
        case_fold: true,
        strip_punctuation: false,
        split_hyphenated: false,
        require_comma_after: None,
    };
    assert_eq!(
        validate_node(
            &tsc_none,
            "yo",
            b"test",
            Some(&NoopDictionaryProvider),
            None
        ),
        Verdict::Fail
    );
}

#[test]
fn token_stats_checks_counts_and_uniqueness() {
    assert_eq!(
        validate_token_stats("Иванов Иван Иванович".as_bytes(), 2, 4, 3),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_stats("Иван иван Иванов".as_bytes(), 2, 4, 3),
        Verdict::Fail
    );
    assert_eq!(validate_token_stats(b"one", 2, 4, 0), Verdict::Fail);
    // Rejects early when exceeding max_tokens even on large input (F1)
    let many_tokens = "a ".repeat(2048);
    assert_eq!(
        validate_token_stats(many_tokens.as_bytes(), 1, 4, 2),
        Verdict::Fail
    );
    // Max allowed tokens = 255 boundary
    let max_255 = (0..255)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        validate_token_stats(max_255.as_bytes(), 1, 255, 255),
        Verdict::Pass
    );
}

#[test]
fn sequence_and_secret_quality_reject_noise_and_placeholders() {
    assert_eq!(
        validate_sequence_quality(b"12344321", None, None, None, None, true, None, None),
        Verdict::Fail
    );
    assert_eq!(
        validate_sequence_quality(b"12121212", None, None, None, Some(4), false, None, None),
        Verdict::Fail
    );
    assert_eq!(
        validate_sequence_quality(b"00000012", None, None, Some(5000), None, false, None, None),
        Verdict::Fail
    );
    assert_eq!(
        validate_sequence_quality(b"aaabbb", Some(3), Some(2), None, None, false, None, None),
        Verdict::Fail
    );
    assert_eq!(
        validate_sequence_quality(
            b"79165550192",
            Some(5),
            Some(4),
            Some(5000),
            Some(4),
            true,
            Some(11),
            None
        ),
        Verdict::Pass
    );

    assert_eq!(
        validate_secret_quality(b"Tr0ub4dor&3!", 3, Some(2500), true),
        Verdict::Pass
    );
    assert_eq!(
        validate_secret_quality(b"changeme", 1, None, true),
        Verdict::Fail
    );
    assert_eq!(
        validate_secret_quality(b"${SECRET_KEY}", 2, None, true),
        Verdict::Fail
    );
    assert_eq!(
        validate_secret_quality(b"{{API_TOKEN}}", 2, None, true),
        Verdict::Fail
    );
    assert_eq!(
        validate_secret_quality(b"<YOUR_PASSWORD>", 2, None, true),
        Verdict::Fail
    );
    assert_eq!(
        validate_secret_quality(b"****", 1, None, true),
        Verdict::Fail
    );
    assert_eq!(
        validate_secret_quality(b"simplepass", 3, None, true),
        Verdict::Fail
    );

    // >384 unique non-ASCII code points in SequenceQuality (F6)
    let many_non_ascii: String = (0x0400u32..0x0600u32).filter_map(char::from_u32).collect();
    assert_eq!(
        validate_sequence_quality(
            many_non_ascii.as_bytes(),
            Some(5),
            Some(2),
            None,
            None,
            false,
            None,
            None,
        ),
        Verdict::Pass
    );

    // SecretQuality edge cases: reject_placeholders: false, min_entropy_bp boundary, dummy literals (F7)
    assert_eq!(
        validate_secret_quality(b"changeme", 1, None, false),
        Verdict::Pass
    );
    // "aabb" has 1.0 bits/char = 1000 millibits/char
    assert_eq!(
        validate_secret_quality(b"aabb", 1, Some(1000), false),
        Verdict::Pass
    );
    assert_eq!(
        validate_secret_quality(b"aabb", 1, Some(1001), false),
        Verdict::Fail
    );
    for dummy in [
        b"null".as_slice(),
        b"None",
        b"TRUE",
        b"false",
        b"your_api_key",
    ] {
        assert_eq!(validate_secret_quality(dummy, 1, None, true), Verdict::Fail);
    }
}

#[test]
fn any_of_respects_depth_precedence_and_passing_branch_strength() {
    assert_eq!(MAX_ANY_OF_DEPTH, 4);

    // Checksum branch fails, Structural branch passes -> overall Pass with StructuralOrDictionary!
    let mixed = [ValidatorSpec::AnyOf {
        validators: vec![ValidatorSpec::Luhn, ValidatorSpec::NotDegenerate],
    }];
    let res_struct = validate_chain(&mixed, "test", b"4276380012345670", None, None);
    assert_eq!(
        res_struct,
        ValidationResult {
            verdict: Verdict::Pass,
            strength: ValidatorStrength::StructuralOrDictionary,
            flags: FindingFlags::EMPTY,
        }
    );

    // Both pass -> ChecksumOrCrypto
    let res_crypto = validate_chain(&mixed, "test", b"4276380012345679", None, None);
    assert_eq!(
        res_crypto,
        ValidationResult {
            verdict: Verdict::Pass,
            strength: ValidatorStrength::ChecksumOrCrypto,
            flags: FindingFlags::EMPTY,
        }
    );

    // CustomValidator Unknown + Structural Pass -> Pass > Unknown
    let unknown_and_pass = [ValidatorSpec::AnyOf {
        validators: vec![
            ValidatorSpec::CustomValidator {
                plugin_id: "p".to_owned(),
            },
            ValidatorSpec::NotDegenerate,
        ],
    }];
    let res_pass_over_unk = validate_chain(&unknown_and_pass, "test", b"427638", None, None);
    assert_eq!(
        res_pass_over_unk,
        ValidationResult {
            verdict: Verdict::Pass,
            strength: ValidatorStrength::StructuralOrDictionary,
            flags: FindingFlags::EMPTY,
        }
    );

    // Unknown + Fail -> Unknown with None strength and UNVERIFIED_PLUGIN_ERROR
    let unknown_and_fail = [ValidatorSpec::AnyOf {
        validators: vec![
            ValidatorSpec::CustomValidator {
                plugin_id: "p".to_owned(),
            },
            ValidatorSpec::Luhn,
        ],
    }];
    let res_unk = validate_chain(&unknown_and_fail, "test", b"4276380012345670", None, None);
    assert_eq!(
        res_unk,
        ValidationResult {
            verdict: Verdict::Unknown,
            strength: ValidatorStrength::None,
            flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
        }
    );

    // Empty AnyOf -> Fail
    let empty_any = [ValidatorSpec::AnyOf { validators: vec![] }];
    assert_eq!(
        validate_chain(&empty_any, "test", b"427638", None, None).verdict,
        Verdict::Fail
    );

    // Depth 4 allowed, depth 5 rejected
    let d4 = ValidatorSpec::AnyOf {
        validators: vec![ValidatorSpec::AnyOf {
            validators: vec![ValidatorSpec::AnyOf {
                validators: vec![ValidatorSpec::AnyOf {
                    validators: vec![ValidatorSpec::NotDegenerate],
                }],
            }],
        }],
    };
    assert_eq!(d4.any_of_depth(), 4);
    assert_eq!(
        validate_node(&d4, "test", b"427638", None, None),
        Verdict::Pass
    );

    let d5 = ValidatorSpec::AnyOf {
        validators: vec![d4.clone()],
    };
    assert_eq!(d5.any_of_depth(), 5);
    assert_eq!(
        validate_node(&d5, "test", b"427638", None, None),
        Verdict::Fail
    );

    // Regression F2: a passing sibling branch must NOT mask an over-depth sibling branch
    let mixed_over_depth = ValidatorSpec::AnyOf {
        validators: vec![ValidatorSpec::NotDegenerate, d4],
    };
    assert_eq!(mixed_over_depth.any_of_depth(), 5);
    assert_eq!(
        validate_node(&mixed_over_depth, "test", b"427638", None, None),
        Verdict::Fail
    );
    assert_eq!(
        validate_chain(&[mixed_over_depth], "test", b"427638", None, None).verdict,
        Verdict::Fail
    );
}

#[test]
fn validator_spec_backwards_compat_and_new_variants_serde() {
    let json = r#"[
        "Base58Check",
        {"Base58Check": {}},
        {"Base58Check": {"alphabet": "bitcoin"}},
        {"Base58Check": {"alphabet": "ripple"}},
        {"WeightedMod": {"weights": [7,2,4], "modulus": 11, "check_digit_index": 3}},
        {"FstSetMember": {"dict_ref": "words"}},
        {"FstSetMember": {"dict_ref": "words", "selector": null}},
        {"FstSetMember": {"dict_ref": "words", "negate": true}},
        {"FstSetMember": {"dict_ref": "tlds", "selector": {"mode": "after_last", "sep": "."}}},
        {"FstSetMember": {"dict_ref": "tlds", "selector": {"mode": "after_last", "sep": "."}, "negate": true}},
        {"LuhnMod10": {"prefix": "80840"}},
        {"Iso7064Mod97": {"rotate_prefix": 0, "expected_rem": 1}},
        {"CashAddrChecksum": {"default_prefix": "bitcoincash"}},
        {"Bip39Checksum": {"dict_ref": "bip39_en"}},
        {"Crc16Checksum": {"variant": "xmodem_base64_ton"}},
        {"NumericRange": {"selector": {"mode": "slice", "start": 0, "end": 4}, "min": 1900, "max": 2099}},
        {"NumericRange": {"selector": {"mode": "after_last", "sep": "-"}, "min": 1, "max": 100}},
        {"CalendarDateRange": {"selector": {"mode": "split_index", "sep": "-", "index": 1}, "format": "ymd", "min_year": 1900, "max_year": 2099}},
        {"TokenSetCheck": {"dict_ref": "ru_names", "match_mode": "all", "case_fold": true}},
        {"TokenStats": {"min_tokens": 2, "max_tokens": 3, "min_unique_tokens": 2}},
        {"SequenceQuality": {"reject_palindrome": true, "max_zero_ratio_bp": 5000}},
        {"SecretQuality": {"min_char_classes": 3, "min_entropy_bp": 2500}},
        {"AnyOf": {"validators": ["Luhn", "NotDegenerate"]}}
    ]"#;
    let specs: Vec<ValidatorSpec> = serde_json::from_str(json).expect("deserialize new & M0 specs");
    assert_eq!(specs.len(), 23);
    assert_eq!(
        specs[5],
        ValidatorSpec::FstSetMember {
            dict_ref: "words".to_owned(),
            selector: None,
            negate: false,
        }
    );
    assert_eq!(specs[5], specs[6]);
    let omitted_fst_json =
        serde_json::to_string(&specs[5]).expect("serialize omitted FstSetMember");
    assert_eq!(omitted_fst_json, r#"{"FstSetMember":{"dict_ref":"words"}}"#);
    assert_eq!(
        specs[8],
        ValidatorSpec::FstSetMember {
            dict_ref: "tlds".to_owned(),
            selector: Some(SpanSelector::AfterLast {
                sep: ".".to_owned(),
            }),
            negate: false,
        }
    );
    assert_eq!(
        specs[0],
        ValidatorSpec::Base58Check {
            alphabet: Base58Alphabet::Bitcoin
        }
    );
    assert_eq!(specs[0], specs[1]);
    assert_eq!(specs[0], specs[2]);
    assert_eq!(
        specs[3],
        ValidatorSpec::Base58Check {
            alphabet: Base58Alphabet::Ripple
        }
    );

    let serialized = serde_json::to_string(&specs).expect("serialize");
    let roundtrip: Vec<ValidatorSpec> = serde_json::from_str(&serialized).expect("re-deserialize");
    assert_eq!(specs, roundtrip);

    // Regression F3: multi-entry map must be rejected
    let multi_entry = r#"{"Base58Check": {"alphabet": "ripple"}, "Luhn": {}}"#;
    assert!(serde_json::from_str::<ValidatorSpec>(multi_entry).is_err());
}

#[test]
fn token_set_check_long_folded_token_is_exact_and_never_fails_open() {
    let long_ascii_lower = "a".repeat(200);
    let long_ascii_upper = "A".repeat(200);
    let long_cyr_lower = "и".repeat(80); // 160 UTF-8 bytes (> 128)
    let long_cyr_upper = "И".repeat(80);

    let set = FstSet::from_entries([long_ascii_lower.as_str(), long_cyr_lower.as_str()]);

    assert_eq!(
        validate_token_set(
            long_ascii_upper.as_bytes(),
            &set,
            TokenMatchMode::None,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_token_set(
            long_ascii_upper.as_bytes(),
            &set,
            TokenMatchMode::All,
            &[],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_set(
            long_cyr_upper.as_bytes(),
            &set,
            TokenMatchMode::None,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_token_set(
            long_cyr_upper.as_bytes(),
            &set,
            TokenMatchMode::All,
            &[],
            true
        ),
        Verdict::Pass
    );
}

#[test]
fn bin_table_iter_handles_corrupt_bounds_consistently_and_supports_double_ended() {
    let table = BinTable::from_entries(["alpha", "beta", "gamma"]);
    let rev: Vec<&[u8]> = table.iter().rev().collect();
    assert_eq!(rev, vec![b"gamma".as_slice(), b"beta", b"alpha"]);

    let malformed = ads_validate::BinTableRef::from_parts(b"abc", &[0, 3, 999]);
    let mut iter = malformed.iter();
    assert_eq!(iter.len(), 2);
    assert_eq!(iter.next(), Some(b"abc".as_slice()));
    assert_eq!(iter.len(), 1);
    assert_eq!(iter.next(), None);
    assert_eq!(iter.len(), 0);
    assert_eq!(iter.size_hint(), (0, Some(0)));
}

#[test]
#[allow(clippy::too_many_lines)]
fn fst_set_member_after_last_and_blocklist_negate() {
    let mut provider = InMemoryDictionaryProvider::new();
    provider.insert_fst_set("tlds", FstSet::from_entries(["com", "org", "example"]));
    provider.insert_fst_set(
        "social_blocklist",
        FstSet::from_entries(["@media", "@admin", "@channel"]),
    );

    let tld_spec = ValidatorSpec::FstSetMember {
        dict_ref: "tlds".to_owned(),
        selector: Some(SpanSelector::AfterLast {
            sep: ".".to_owned(),
        }),
        negate: false,
    };
    assert_eq!(
        validate_node(
            &tld_spec,
            "pii.email",
            b"ivan@example.com",
            Some(&provider),
            None
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_node(
            &tld_spec,
            "pii.email",
            b"icon@2x.png",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &tld_spec,
            "pii.email",
            b"foo@bar.notatld",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(&tld_spec, "pii.email", b"nodot", Some(&provider), None),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &tld_spec,
            "pii.email",
            &[0xff, b'.', b'c', b'o', b'm'],
            Some(&provider),
            None
        ),
        Verdict::Pass
    );

    let tld_neg_spec = ValidatorSpec::FstSetMember {
        dict_ref: "tlds".to_owned(),
        selector: Some(SpanSelector::AfterLast {
            sep: ".".to_owned(),
        }),
        negate: true,
    };
    assert_eq!(
        validate_node(&tld_neg_spec, "pii.email", b"nodot", Some(&provider), None),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &tld_neg_spec,
            "pii.email",
            b"foo@bar.com",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &tld_neg_spec,
            "pii.email",
            b"foo@bar.xyz",
            Some(&provider),
            None
        ),
        Verdict::Pass
    );

    let empty_sep_neg_spec = ValidatorSpec::FstSetMember {
        dict_ref: "tlds".to_owned(),
        selector: Some(SpanSelector::AfterLast { sep: String::new() }),
        negate: true,
    };
    assert_eq!(
        validate_node(
            &empty_sep_neg_spec,
            "pii.email",
            b"foo@bar.xyz",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );

    let blocklist_spec = ValidatorSpec::FstSetMember {
        dict_ref: "social_blocklist".to_owned(),
        selector: None,
        negate: true,
    };
    assert_eq!(
        validate_node(
            &blocklist_spec,
            "pii.social",
            b"@media",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &blocklist_spec,
            "pii.social",
            b"@admin",
            Some(&provider),
            None
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_node(
            &blocklist_spec,
            "pii.social",
            b"@ivan_dev",
            Some(&provider),
            None
        ),
        Verdict::Pass
    );
}

#[test]
fn after_last_selector_numeric_calendar_and_bytes() {
    let dash_sel = SpanSelector::AfterLast {
        sep: "-".to_owned(),
    };
    assert_eq!(
        validate_numeric_range(b"ID-42", &dash_sel, 40, 45, &[], false),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(b"ID-01-42", &dash_sel, 40, 45, &[], false),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(b"ID-42-99", &dash_sel, 40, 45, &[], false),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(b"nodash", &dash_sel, 40, 45, &[], false),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(b"nodash", &dash_sel, 40, 45, &[], true),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(
            b"ID-42",
            &SpanSelector::AfterLast { sep: String::new() },
            40,
            45,
            &[],
            true
        ),
        Verdict::Fail
    );
    assert_eq!(
        validate_numeric_range(
            b"a::b::42",
            &SpanSelector::AfterLast {
                sep: "::".to_owned()
            },
            40,
            45,
            &[],
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(&[0xff, b'-', b'4', b'2'], &dash_sel, 40, 45, &[], false),
        Verdict::Pass
    );

    assert_eq!(
        validate_calendar_date_range(
            b"dob-29.02.2024",
            &dash_sel,
            DateOrder::Dmy,
            2000,
            2030,
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_calendar_date_range(
            b"x::y::15.05.2024",
            &SpanSelector::AfterLast {
                sep: "::".to_owned()
            },
            DateOrder::Dmy,
            2000,
            2030,
            false
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_calendar_date_range(b"nodash", &dash_sel, DateOrder::Dmy, 2000, 2030, true),
        Verdict::Fail
    );
    assert_eq!(
        validate_calendar_date_range(
            b"dob::1850-05-10",
            &SpanSelector::AfterLast {
                sep: "::".to_owned()
            },
            DateOrder::Ymd,
            1900,
            2030,
            true
        ),
        Verdict::Pass
    );
}

#[test]
fn custom_validator_fault_summary_default_and_ref_delegation() {
    struct SummaryValidator;

    impl CustomValidator for SummaryValidator {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            _candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            out_verdicts.fill(Verdict::Unknown);
        }

        fn fault_summary(&self, plugin_id: &str) -> Option<ads_types::PluginFaultSummary> {
            (plugin_id == "val.err").then(|| ads_types::PluginFaultSummary {
                plugin_id: String::from("val.err"),
                fault_count: 2,
                disabled_faulted: true,
                last_error: Some(String::from("boom")),
            })
        }
    }

    assert!(NoopCustomValidator.fault_summary("any").is_none());

    let val = SummaryValidator;
    let dyn_ref: &dyn CustomValidator = &val;
    let ref_of_ref: &&dyn CustomValidator = &dyn_ref;
    assert!(ref_of_ref.fault_summary("other").is_none());
    let summary = ref_of_ref
        .fault_summary("val.err")
        .expect("ref blanket impl must delegate fault_summary");
    assert_eq!(summary.plugin_id, "val.err");
    assert_eq!(summary.fault_count, 2);
    assert!(summary.disabled_faulted);
    assert_eq!(summary.last_error.as_deref(), Some("boom"));
}

#[test]
fn bip39_accepts_unicode_nbsp_and_nnbsp_separators() {
    // Build a minimal 2048-word table with "abandon" at idx 0 and "about" at idx 3
    let mut dict_words: Vec<String> = Vec::with_capacity(2048);
    dict_words.push(String::from("abandon"));
    dict_words.push(String::from("ability"));
    dict_words.push(String::from("able"));
    dict_words.push(String::from("about"));
    for i in 4..2048 {
        dict_words.push(format!("w{i:04}"));
    }
    let table = BinTable::from_entries(dict_words);
    let phrase = "abandon\u{00A0}abandon\u{202F}abandon\t abandon\nabandon abandon abandon abandon abandon abandon abandon about";
    assert_eq!(validate_bip39(phrase.as_bytes(), &table), Verdict::Pass);
}

#[test]
fn all_of_semantics_strength_depth_and_serde() {
    let all_pass = [ValidatorSpec::AllOf {
        validators: vec![ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
    }];
    let res = validate_chain(&all_pass, "card.pan", b"4276380012345679", None, None);
    assert_eq!(res.verdict, Verdict::Pass);
    assert_eq!(res.strength, ValidatorStrength::ChecksumOrCrypto);

    let one_fail = [ValidatorSpec::AllOf {
        validators: vec![ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
    }];
    let res_fail = validate_chain(&one_fail, "card.pan", b"4276380012345678", None, None);
    assert_eq!(res_fail.verdict, Verdict::Fail);

    let unknown_and_pass = [ValidatorSpec::AllOf {
        validators: vec![
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::CustomValidator {
                plugin_id: String::from("p1"),
            },
        ],
    }];
    let res_unk = validate_chain(&unknown_and_pass, "k", b"1357924680", None, None);
    assert_eq!(res_unk.verdict, Verdict::Unknown);
    assert_eq!(res_unk.strength, ValidatorStrength::None);

    let unknown_and_fail = [ValidatorSpec::AllOf {
        validators: vec![
            ValidatorSpec::CustomValidator {
                plugin_id: String::from("p1"),
            },
            ValidatorSpec::Luhn,
        ],
    }];
    assert_eq!(
        validate_chain(&unknown_and_fail, "k", b"4276380012345678", None, None).verdict,
        Verdict::Fail
    );

    let d4 = ValidatorSpec::AllOf {
        validators: vec![ValidatorSpec::AnyOf {
            validators: vec![ValidatorSpec::AllOf {
                validators: vec![ValidatorSpec::AnyOf {
                    validators: vec![ValidatorSpec::NotDegenerate],
                }],
            }],
        }],
    };
    assert_eq!(d4.any_of_depth(), 4);
    assert_eq!(
        validate_chain(std::slice::from_ref(&d4), "k", b"13579", None, None).verdict,
        Verdict::Pass
    );

    let d5 = ValidatorSpec::AllOf {
        validators: vec![d4],
    };
    assert_eq!(d5.any_of_depth(), 5);
    assert_eq!(
        validate_chain(&[d5], "k", b"13579", None, None).verdict,
        Verdict::Fail
    );

    let json = r#"{"AllOf":{"validators":["NotDegenerate","Luhn"]}}"#;
    let parsed: ValidatorSpec = serde_json::from_str(json).expect("deserialize AllOf");
    assert_eq!(parsed, all_pass[0]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn token_set_check_comma_punctuation_and_hyphenated_options() {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("us_first", FstSet::from_entries(["bryan", "john", "grant"]));
    dicts.insert_fst_set(
        "us_last",
        FstSet::from_entries(["brown", "smith", "jones", "grant"]),
    );

    // US full name wrapper: AnyOf([Last@[1], Last@[2], AllOf([Last@[0] require_comma_after=0, First@[1]])])
    let us_name_val = [ValidatorSpec::AnyOf {
        validators: vec![
            ValidatorSpec::TokenSetCheck {
                dict_ref: String::from("us_last"),
                match_mode: TokenMatchMode::All,
                token_indices: vec![1],
                case_fold: true,
                strip_punctuation: false,
                split_hyphenated: true,
                require_comma_after: None,
            },
            ValidatorSpec::TokenSetCheck {
                dict_ref: String::from("us_last"),
                match_mode: TokenMatchMode::All,
                token_indices: vec![2],
                case_fold: true,
                strip_punctuation: false,
                split_hyphenated: true,
                require_comma_after: None,
            },
            ValidatorSpec::AllOf {
                validators: vec![
                    ValidatorSpec::TokenSetCheck {
                        dict_ref: String::from("us_last"),
                        match_mode: TokenMatchMode::All,
                        token_indices: vec![0],
                        case_fold: true,
                        strip_punctuation: true,
                        split_hyphenated: true,
                        require_comma_after: Some(0),
                    },
                    ValidatorSpec::TokenSetCheck {
                        dict_ref: String::from("us_first"),
                        match_mode: TokenMatchMode::All,
                        token_indices: vec![1],
                        case_fold: true,
                        strip_punctuation: false,
                        split_hyphenated: true,
                        require_comma_after: None,
                    },
                ],
            },
        ],
    }];

    assert_eq!(
        validate_chain(
            &us_name_val,
            "us.full_name",
            b"Brown, Bryan",
            Some(&dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &us_name_val,
            "us.full_name",
            b"Smith, John",
            Some(&dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &us_name_val,
            "us.full_name",
            "Brown,\u{00A0}Bryan".as_bytes(),
            Some(&dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &us_name_val,
            "us.full_name",
            b"John Smith-Jones",
            Some(&dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &us_name_val,
            "us.full_name",
            b"Grant Permission",
            Some(&dicts),
            None
        )
        .verdict,
        Verdict::Fail
    );
    assert_eq!(
        validate_chain(
            &us_name_val,
            "us.full_name",
            b"John Smith-Server",
            Some(&dicts),
            None
        )
        .verdict,
        Verdict::Fail
    );
}

#[test]
fn calendar_date_range_dmy_text_ru_validates_leap_years_and_unicode_ws() {
    let spec = ValidatorSpec::CalendarDateRange {
        selector: SpanSelector::Full,
        format: DateOrder::DmyTextRu,
        min_year: 1900,
        max_year: 2030,
        negate: false,
    };

    for ok in [
        "21 августа 1959 г.",
        "21\u{00A0}августа\u{202F}1959\u{00A0}г.",
        "21 августа 1959 года",
        "21 августа 1959 г",
        "29 февраля 2024",
        "1 ЯНВАРЬ 2000",
        "31 декабря 2020 г.",
    ] {
        assert_eq!(
            validate_chain(
                std::slice::from_ref(&spec),
                "ru.birth_date",
                ok.as_bytes(),
                None,
                None
            )
            .verdict,
            Verdict::Pass,
            "expected Pass for {ok:?}"
        );
    }

    for bad in [
        "30 февраля 1990",
        "29 февраля 2023",
        "31 апреля 2020",
        "0 мая 2020",
        "21 августа 1850 г.",
        "21 августа 1959 г. extra",
        "21августа 1959",
    ] {
        assert_eq!(
            validate_chain(
                std::slice::from_ref(&spec),
                "ru.birth_date",
                bad.as_bytes(),
                None,
                None
            )
            .verdict,
            Verdict::Fail,
            "expected Fail for {bad:?}"
        );
    }

    // Even with negate = true, invalid calendar date "30 февраля 1990" must FAIL.
    assert_eq!(
        validate_calendar_date_range(
            "30 февраля 1990".as_bytes(),
            &SpanSelector::Full,
            DateOrder::DmyTextRu,
            1900,
            2030,
            true
        ),
        Verdict::Fail
    );

    let json = serde_json::to_string(&spec).expect("serialize DmyTextRu");
    assert!(json.contains("\"dmy_text_ru\""), "serialized: {json}");
}

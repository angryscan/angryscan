//! Comprehensive functional, chain-aggregation, and serde tests for `ads-validate`.

use std::sync::atomic::{AtomicUsize, Ordering};

use ads_types::{FindingFlags, Normalizer};
use ads_validate::{
    BinTable, CustomValidator, FstSet, InMemoryDictionaryProvider, NoopCustomValidator,
    NoopDictionaryProvider, ValidationResult, ValidatorSpec, ValidatorStrength, Verdict,
    validate_base58check, validate_bech32, validate_calendar_date, validate_chain, validate_damm,
    validate_der_asn1_key, validate_jwt_header, validate_luhn, validate_mod97, validate_node,
    validate_not_degenerate, validate_pem_block, validate_shannon_entropy, validate_verhoeff,
    validate_weighted_mod,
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
    };
    let v12 = ValidatorSpec::WeightedMod {
        weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
        modulus: 11,
        secondary_mod: Some(10),
        check_digit_index: 11,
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
}

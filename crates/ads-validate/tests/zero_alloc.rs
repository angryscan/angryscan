//! Single-threaded integration test verifying zero heap allocations on the validation hot path.

use std::alloc::System;

use ads_validate::{
    Base58Alphabet, BinTable, Crc16Variant, DateOrder, DictionaryProvider, FstSet,
    InMemoryDictionaryProvider, NoopCustomValidator, SpanSelector, TokenMatchMode, ValidatorSpec,
    Verdict, WeightedCharMap, validate_base58check, validate_base58check_with_alphabet,
    validate_bech32, validate_bip39, validate_calendar_date, validate_calendar_date_range,
    validate_cashaddr, validate_chain, validate_crc16, validate_damm, validate_der_asn1_key,
    validate_iso7064_mod97, validate_jwt_header, validate_luhn, validate_luhn_with_prefix,
    validate_mod97, validate_not_degenerate, validate_numeric_range, validate_pem_block,
    validate_secret_quality, validate_sequence_quality, validate_shannon_entropy,
    validate_token_set, validate_token_stats, validate_verhoeff, validate_weighted_mod,
};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

struct TestFixtures {
    dicts: InMemoryDictionaryProvider,
    chain_specs: Vec<ValidatorSpec>,
    inn_specs: Vec<ValidatorSpec>,
    snils_spec: Vec<ValidatorSpec>,
    okpo_spec: Vec<ValidatorSpec>,
    vin_spec: Vec<ValidatorSpec>,
    fst_spec: Vec<ValidatorSpec>,
    token_set_spec: Vec<ValidatorSpec>,
    any_of_spec: Vec<ValidatorSpec>,
    bip39_spec: Vec<ValidatorSpec>,
    numeric_range_spec: Vec<ValidatorSpec>,
    calendar_date_range_spec: Vec<ValidatorSpec>,
    dmy_text_ru_spec: Vec<ValidatorSpec>,
    all_of_spec: Vec<ValidatorSpec>,
    cashaddr_spec: Vec<ValidatorSpec>,
    crc16_spec: Vec<ValidatorSpec>,
    base58_ripple_spec: Vec<ValidatorSpec>,
    seq_quality_spec: Vec<ValidatorSpec>,
    secret_quality_spec: Vec<ValidatorSpec>,
    fst_neg_spec: Vec<ValidatorSpec>,
    fst_after_last_spec: Vec<ValidatorSpec>,
    fst_after_last_neg_spec: Vec<ValidatorSpec>,
    numeric_after_last_spec: Vec<ValidatorSpec>,
    split_all_selector: SpanSelector,
    entropy_spec: Vec<ValidatorSpec>,
    custom_spec: Vec<ValidatorSpec>,
    der_key: Vec<u8>,
}

#[allow(clippy::too_many_lines)]
fn build_test_fixtures() -> TestFixtures {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("ru.bins", BinTable::from_entries(["427638", "54693800"]));
    dicts.insert_fst_set(
        "tokens",
        FstSet::from_entries(["alpha", "secret-token", "иванов", "иван"]),
    );
    let mut words = Vec::with_capacity(2048);
    for i in 0..2048usize {
        let w = match i {
            0 => "abandon".to_owned(),
            1 | 2 => format!("abao{i:04}"),
            3 => "about".to_owned(),
            _ => format!("b{i:04}"),
        };
        words.push(w);
    }
    dicts.insert_bin_table("bip39_en", BinTable::from_entries(&words));

    let mut der_key = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der_key.extend_from_slice(&[0xab; 32]);

    TestFixtures {
        dicts,
        chain_specs: vec![
            ValidatorSpec::NotDegenerate,
            ValidatorSpec::BinTableLookup {
                dict_ref: "ru.bins".to_owned(),
                prefix_lens: None,
            },
            ValidatorSpec::Luhn,
        ],
        inn_specs: vec![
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
        ],
        snils_spec: vec![ValidatorSpec::WeightedMod {
            weights: vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
            modulus: 101,
            secondary_mod: Some(100),
            check_digit_index: 9,
            check_len: 2,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        }],
        okpo_spec: vec![ValidatorSpec::WeightedMod {
            weights: vec![1, 2, 3, 4, 5, 6, 7],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 7,
            check_len: 1,
            fallback_weights: Some(vec![3, 4, 5, 6, 7, 8, 9]),
            fallback_trigger: Some(10),
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        }],
        vin_spec: vec![ValidatorSpec::WeightedMod {
            weights: vec![8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2],
            modulus: 11,
            secondary_mod: None,
            check_digit_index: 8,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Iso3779Vin,
            check_alphabet: Some("0123456789X".to_owned()),
        }],
        fst_spec: vec![ValidatorSpec::FstSetMember {
            dict_ref: "tokens".to_owned(),
            selector: None,
            negate: false,
        }],
        token_set_spec: vec![
            ValidatorSpec::TokenSetCheck {
                dict_ref: "tokens".to_owned(),
                match_mode: TokenMatchMode::All,
                token_indices: vec![],
                case_fold: true,
                strip_punctuation: true,
                split_hyphenated: true,
                require_comma_after: None,
            },
            ValidatorSpec::TokenStats {
                min_tokens: 2,
                max_tokens: 4,
                min_unique_tokens: 2,
            },
        ],
        any_of_spec: vec![ValidatorSpec::AnyOf {
            validators: vec![
                ValidatorSpec::LuhnMod10 {
                    prefix: Some("80840".to_owned()),
                },
                ValidatorSpec::Iso7064Mod97 {
                    rotate_prefix: 0,
                    expected_rem: 1,
                },
            ],
        }],
        bip39_spec: vec![ValidatorSpec::Bip39Checksum {
            dict_ref: "bip39_en".to_owned(),
        }],
        numeric_range_spec: vec![ValidatorSpec::NumericRange {
            selector: SpanSelector::SplitAll {
                sep: ",".to_owned(),
            },
            min: 1,
            max: 50,
            allow_values: vec![],
            negate: false,
        }],
        calendar_date_range_spec: vec![ValidatorSpec::CalendarDateRange {
            selector: SpanSelector::Full,
            format: DateOrder::Dmy,
            min_year: 2000,
            max_year: 2030,
            negate: false,
        }],
        dmy_text_ru_spec: vec![ValidatorSpec::CalendarDateRange {
            selector: SpanSelector::Full,
            format: DateOrder::DmyTextRu,
            min_year: 1900,
            max_year: 2030,
            negate: false,
        }],
        all_of_spec: vec![ValidatorSpec::AllOf {
            validators: vec![ValidatorSpec::NotDegenerate, ValidatorSpec::NotDegenerate],
        }],
        cashaddr_spec: vec![ValidatorSpec::CashAddrChecksum {
            default_prefix: Some("bitcoincash".to_owned()),
        }],
        crc16_spec: vec![ValidatorSpec::Crc16Checksum {
            variant: Crc16Variant::XmodemBase64Ton,
        }],
        base58_ripple_spec: vec![ValidatorSpec::Base58Check {
            alphabet: Base58Alphabet::Ripple,
        }],
        seq_quality_spec: vec![ValidatorSpec::SequenceQuality {
            min_unique_chars: Some(5),
            max_same_char_count: Some(4),
            max_zero_ratio_bp: Some(5000),
            reject_periodic_max_period: Some(4),
            reject_palindrome: true,
            min_digits: Some(11),
            min_letters: None,
        }],
        secret_quality_spec: vec![ValidatorSpec::SecretQuality {
            min_char_classes: 3,
            min_entropy_bp: Some(2500),
            reject_placeholders: true,
        }],
        fst_neg_spec: vec![ValidatorSpec::FstSetMember {
            dict_ref: "tokens".to_owned(),
            selector: None,
            negate: true,
        }],
        fst_after_last_spec: vec![ValidatorSpec::FstSetMember {
            dict_ref: "tokens".to_owned(),
            selector: Some(SpanSelector::AfterLast {
                sep: ".".to_owned(),
            }),
            negate: false,
        }],
        fst_after_last_neg_spec: vec![ValidatorSpec::FstSetMember {
            dict_ref: "tokens".to_owned(),
            selector: Some(SpanSelector::AfterLast {
                sep: ".".to_owned(),
            }),
            negate: true,
        }],
        numeric_after_last_spec: vec![ValidatorSpec::NumericRange {
            selector: SpanSelector::AfterLast {
                sep: "-".to_owned(),
            },
            min: 1,
            max: 50,
            allow_values: vec![],
            negate: false,
        }],
        split_all_selector: SpanSelector::SplitAll {
            sep: ",".to_owned(),
        },
        entropy_spec: vec![ValidatorSpec::ShannonEntropy {
            min_bits_per_char: 3.5,
        }],
        custom_spec: vec![ValidatorSpec::CustomValidator {
            plugin_id: "corp.plugin".to_owned(),
        }],
        der_key,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_builtin_validators_perform_zero_heap_allocations() {
    let fx = build_test_fixtures();
    let jwt = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----";
    let noop_cv = NoopCustomValidator;

    // Measure allocations inside a single-threaded region.
    let reg = Region::new(GLOBAL);

    assert_eq!(validate_not_degenerate(b"4276380012345679"), Verdict::Pass);
    assert_eq!(validate_luhn(b"4276380012345679"), Verdict::Pass);
    assert_eq!(
        validate_weighted_mod(
            b"500100732259",
            &[7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
            11,
            Some(10),
            10
        ),
        Verdict::Pass
    );
    assert_eq!(validate_mod97(b"DE89370400440532013000"), Verdict::Pass);
    assert_eq!(validate_verhoeff(b"2363"), Verdict::Pass);
    assert_eq!(validate_damm(b"5724"), Verdict::Pass);
    assert_eq!(
        validate_base58check(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
        Verdict::Pass
    );
    assert_eq!(
        validate_bech32(b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        Verdict::Pass
    );
    assert_eq!(validate_calendar_date(b"2024-02-29"), Verdict::Pass);
    assert_eq!(
        validate_shannon_entropy(b"0123456789abcdef", 3.5),
        Verdict::Pass
    );
    assert_eq!(
        validate_shannon_entropy("АБВГДЕЖЗИЙКЛМНОП".as_bytes(), 3.5),
        Verdict::Pass
    );
    assert_eq!(validate_jwt_header(jwt), Verdict::Pass);
    assert_eq!(validate_pem_block(pem), Verdict::Pass);
    assert_eq!(validate_der_asn1_key(&fx.der_key), Verdict::Pass);

    assert_eq!(
        validate_luhn_with_prefix(b"1234567893", Some("80840")),
        Verdict::Pass
    );
    assert_eq!(
        validate_iso7064_mod97(b"5493006MHB84DD0ZWV18", 0, 1),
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
        validate_cashaddr(
            b"bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            None
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_crc16(
            b"EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
            Crc16Variant::XmodemBase64Ton
        ),
        Verdict::Pass
    );
    let bip39_table = fx.dicts.bin_table("bip39_en").unwrap();
    assert_eq!(
        validate_bip39(
            b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            bip39_table
        ),
        Verdict::Pass
    );
    assert_eq!(
        validate_numeric_range(b"10,20,30", &fx.split_all_selector, 1, 50, &[], false),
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
            "21\u{00A0}августа\u{202F}1959\u{00A0}г.".as_bytes(),
            &SpanSelector::Full,
            DateOrder::DmyTextRu,
            1900,
            2030,
            false
        ),
        Verdict::Pass
    );
    let fst = fx.dicts.fst_set("tokens").unwrap();
    assert_eq!(
        validate_token_set(
            "Иванов Иван".as_bytes(),
            fst,
            TokenMatchMode::All,
            &[],
            true
        ),
        Verdict::Pass
    );
    assert_eq!(
        ads_validate::validate_token_set_ext(
            "Иванов, Иван".as_bytes(),
            fst,
            TokenMatchMode::All,
            &[],
            true,
            true,
            true,
            Some(0),
        ),
        Verdict::Pass
    );
    let long_upper = [b'Z'; 200];
    assert_eq!(
        validate_token_set(&long_upper, fst, TokenMatchMode::None, &[], true),
        Verdict::Pass
    );
    assert_eq!(
        validate_token_stats("Иванов Иван".as_bytes(), 2, 4, 2),
        Verdict::Pass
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

    let r1 = validate_chain(
        &fx.chain_specs,
        "card.pan",
        b"4276380012345679",
        Some(&fx.dicts),
        None,
    );
    assert_eq!(r1.verdict, Verdict::Pass);
    let r2 = validate_chain(
        &fx.inn_specs,
        "ru.inn.12",
        b"500100732259",
        Some(&fx.dicts),
        None,
    );
    assert_eq!(r2.verdict, Verdict::Pass);
    assert_eq!(
        validate_chain(&fx.snils_spec, "ru.snils", b"99600020000", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.okpo_spec, "ru.okpo.8", b"00010103", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.vin_spec, "pii.vin", b"1M8GDM9AXKP042788", None, None).verdict,
        Verdict::Pass
    );
    let r3 = validate_chain(&fx.fst_spec, "tok", b"secret-token", Some(&fx.dicts), None);
    assert_eq!(r3.verdict, Verdict::Pass);
    assert_eq!(
        validate_chain(
            &fx.token_set_spec,
            "tok",
            "Иванов Иван".as_bytes(),
            Some(&fx.dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.any_of_spec, "any", b"1234567893", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.bip39_spec,
            "bip39",
            b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Some(&fx.dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.numeric_range_spec, "num", b"10,20,30", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.calendar_date_range_spec,
            "date",
            b"29.02.2024",
            None,
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.dmy_text_ru_spec,
            "date_ru",
            "21\u{00A0}августа\u{202F}1959\u{00A0}г.".as_bytes(),
            None,
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.all_of_spec, "all", b"13579", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.cashaddr_spec,
            "bch",
            b"qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a",
            None,
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.crc16_spec,
            "ton",
            b"EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
            None,
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.base58_ripple_spec,
            "xrp",
            b"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            None,
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.seq_quality_spec, "seq", b"79165550192", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(&fx.secret_quality_spec, "sec", b"Tr0ub4dor&3!", None, None).verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.fst_neg_spec,
            "tok",
            b"not-in-set",
            Some(&fx.dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.fst_after_last_spec,
            "tok",
            b"user.alpha",
            Some(&fx.dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.fst_after_last_neg_spec,
            "tok",
            b"user.omega",
            Some(&fx.dicts),
            None
        )
        .verdict,
        Verdict::Pass
    );
    assert_eq!(
        validate_chain(
            &fx.fst_after_last_neg_spec,
            "tok",
            b"nodot",
            Some(&fx.dicts),
            None
        )
        .verdict,
        Verdict::Fail
    );
    assert_eq!(
        validate_chain(&fx.numeric_after_last_spec, "num", b"ID-01-42", None, None).verdict,
        Verdict::Pass
    );
    let r4 = validate_chain(
        &fx.entropy_spec,
        "tok",
        b"0123456789abcdef",
        Some(&fx.dicts),
        None,
    );
    assert_eq!(r4.verdict, Verdict::Pass);
    let r5 = validate_chain(
        &fx.custom_spec,
        "corp",
        b"anything",
        Some(&fx.dicts),
        Some(&noop_cv),
    );
    assert_eq!(r5.verdict, Verdict::Unknown);

    let stats = reg.change();
    assert_eq!(
        stats.allocations, 0,
        "expected 0 allocations, got {stats:?}"
    );
    assert_eq!(
        stats.reallocations, 0,
        "expected 0 reallocations, got {stats:?}"
    );
    assert_eq!(
        stats.bytes_allocated, 0,
        "expected 0 bytes allocated, got {stats:?}"
    );
}

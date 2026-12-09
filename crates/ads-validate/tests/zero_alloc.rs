//! Single-threaded integration test verifying zero heap allocations on the validation hot path.

use std::alloc::System;

use ads_validate::{
    BinTable, FstSet, InMemoryDictionaryProvider, NoopCustomValidator, ValidatorSpec, Verdict,
    validate_base58check, validate_bech32, validate_calendar_date, validate_chain, validate_damm,
    validate_der_asn1_key, validate_jwt_header, validate_luhn, validate_mod97,
    validate_not_degenerate, validate_pem_block, validate_shannon_entropy, validate_verhoeff,
    validate_weighted_mod,
};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

struct TestFixtures {
    dicts: InMemoryDictionaryProvider,
    chain_specs: Vec<ValidatorSpec>,
    inn_specs: Vec<ValidatorSpec>,
    fst_spec: Vec<ValidatorSpec>,
    entropy_spec: Vec<ValidatorSpec>,
    custom_spec: Vec<ValidatorSpec>,
    der_key: Vec<u8>,
}

fn build_test_fixtures() -> TestFixtures {
    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("ru.bins", BinTable::from_entries(["427638", "54693800"]));
    dicts.insert_fst_set("tokens", FstSet::from_entries(["alpha", "secret-token"]));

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
            },
            ValidatorSpec::WeightedMod {
                weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8],
                modulus: 11,
                secondary_mod: Some(10),
                check_digit_index: 11,
            },
        ],
        fst_spec: vec![ValidatorSpec::FstSetMember {
            dict_ref: "tokens".to_owned(),
        }],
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
    let r3 = validate_chain(&fx.fst_spec, "tok", b"secret-token", Some(&fx.dicts), None);
    assert_eq!(r3.verdict, Verdict::Pass);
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

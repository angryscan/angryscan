//! Zero-allocation `no_std` candidate validators and `CustomValidator` contract.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod chain;
pub mod checksum;
pub mod dict;
pub mod structural;
pub mod types;

pub use chain::{validate_chain, validate_node};
pub use checksum::{
    validate_base58check, validate_base58check_with_alphabet, validate_bech32, validate_bip39,
    validate_cashaddr, validate_crc16, validate_damm, validate_der_asn1_key,
    validate_iso7064_mod97, validate_luhn, validate_luhn_with_prefix, validate_mod97,
    validate_verhoeff, validate_weighted_mod, validate_weighted_mod_ext,
};
pub use dict::{
    BinTable, BinTableIter, BinTableRef, DEFAULT_BIN_PREFIX_LENS, DictionaryLookup,
    DictionaryProvider, FstSet, FstSetRef, InMemoryDictionaryProvider, NoopDictionaryProvider,
};
pub use structural::{
    validate_calendar_date, validate_calendar_date_range, validate_fst_set_member,
    validate_jwt_header, validate_not_degenerate, validate_numeric_range, validate_pem_block,
    validate_secret_quality, validate_sequence_quality, validate_shannon_entropy,
    validate_token_set, validate_token_set_ext, validate_token_stats,
};
pub use types::{
    Base58Alphabet, Crc16Variant, CustomValidator, DateOrder, MAX_ANY_OF_DEPTH,
    NoopCustomValidator, SpanSelector, TokenMatchMode, ValidationResult, ValidatorSpec,
    ValidatorStrength, Verdict, WeightedCharMap,
};

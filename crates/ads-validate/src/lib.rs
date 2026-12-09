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
    validate_base58check, validate_bech32, validate_damm, validate_der_asn1_key, validate_luhn,
    validate_mod97, validate_verhoeff, validate_weighted_mod,
};
pub use dict::{
    BinTable, BinTableRef, DEFAULT_BIN_PREFIX_LENS, DictionaryLookup, DictionaryProvider, FstSet,
    FstSetRef, InMemoryDictionaryProvider, NoopDictionaryProvider,
};
pub use structural::{
    validate_calendar_date, validate_jwt_header, validate_not_degenerate, validate_pem_block,
    validate_shannon_entropy,
};
pub use types::{
    CustomValidator, NoopCustomValidator, ValidationResult, ValidatorSpec, ValidatorStrength,
    Verdict,
};

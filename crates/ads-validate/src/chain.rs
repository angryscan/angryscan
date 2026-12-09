//! Single-node and validator-chain evaluation with short-circuiting and fail-open aggregation.

use ads_types::FindingFlags;

use crate::checksum::{
    validate_base58check, validate_bech32, validate_damm, validate_der_asn1_key, validate_luhn,
    validate_mod97, validate_verhoeff, validate_weighted_mod,
};
use crate::dict::DEFAULT_BIN_PREFIX_LENS;
use crate::structural::{
    validate_calendar_date, validate_jwt_header, validate_not_degenerate, validate_pem_block,
    validate_shannon_entropy,
};
use crate::{
    CustomValidator, DictionaryProvider, ValidationResult, ValidatorSpec, ValidatorStrength,
    Verdict,
};

/// Evaluates a single [`ValidatorSpec`] node on `candidate`.
#[must_use]
pub fn validate_node(
    spec: &ValidatorSpec,
    detector_key: &str,
    candidate: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
) -> Verdict {
    match spec {
        ValidatorSpec::NotDegenerate => validate_not_degenerate(candidate),
        ValidatorSpec::Luhn => validate_luhn(candidate),
        ValidatorSpec::WeightedMod {
            weights,
            modulus,
            secondary_mod,
            check_digit_index,
        } => validate_weighted_mod(
            candidate,
            weights,
            *modulus,
            *secondary_mod,
            *check_digit_index,
        ),
        ValidatorSpec::Mod97 => validate_mod97(candidate),
        ValidatorSpec::Verhoeff => validate_verhoeff(candidate),
        ValidatorSpec::Damm => validate_damm(candidate),
        ValidatorSpec::Base58Check => validate_base58check(candidate),
        ValidatorSpec::Bech32 => validate_bech32(candidate),
        ValidatorSpec::DerAsn1Key => validate_der_asn1_key(candidate),
        ValidatorSpec::CalendarDate => validate_calendar_date(candidate),
        ValidatorSpec::JwtHeader => validate_jwt_header(candidate),
        ValidatorSpec::PemBlock => validate_pem_block(candidate),
        ValidatorSpec::BinTableLookup {
            dict_ref,
            prefix_lens,
        } => {
            let Some(table) = dictionaries.and_then(|d| d.bin_table(dict_ref)) else {
                return Verdict::Fail;
            };
            let lens = prefix_lens.as_deref().unwrap_or(DEFAULT_BIN_PREFIX_LENS);
            if table.contains_any_prefix(candidate, lens) {
                Verdict::Pass
            } else {
                Verdict::Fail
            }
        }
        ValidatorSpec::FstSetMember { dict_ref } => {
            let Some(set) = dictionaries.and_then(|d| d.fst_set(dict_ref)) else {
                return Verdict::Fail;
            };
            if set.contains(candidate) {
                Verdict::Pass
            } else {
                Verdict::Fail
            }
        }
        ValidatorSpec::ShannonEntropy { min_bits_per_char } => {
            validate_shannon_entropy(candidate, *min_bits_per_char)
        }
        ValidatorSpec::CustomValidator { plugin_id } => match custom_validator {
            Some(cv) => cv.validate_one(plugin_id, detector_key, candidate),
            None => Verdict::Unknown,
        },
    }
}

/// Evaluates `validators` in declaration order, short-circuiting on the first `Verdict::Fail`.
#[must_use]
pub fn validate_chain(
    validators: &[ValidatorSpec],
    detector_key: &str,
    candidate: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
) -> ValidationResult {
    let mut max_strength = ValidatorStrength::None;
    let mut saw_unknown = false;

    for spec in validators {
        match validate_node(
            spec,
            detector_key,
            candidate,
            dictionaries,
            custom_validator,
        ) {
            Verdict::Fail => {
                return ValidationResult {
                    verdict: Verdict::Fail,
                    strength: ValidatorStrength::None,
                    flags: FindingFlags::EMPTY,
                };
            }
            Verdict::Pass => {
                max_strength = max_strength.max(spec.strength());
            }
            Verdict::Unknown => {
                saw_unknown = true;
            }
        }
    }

    if saw_unknown {
        ValidationResult {
            verdict: Verdict::Unknown,
            strength: max_strength,
            flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
        }
    } else {
        ValidationResult {
            verdict: Verdict::Pass,
            strength: max_strength,
            flags: FindingFlags::EMPTY,
        }
    }
}

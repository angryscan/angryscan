//! Single-node and validator-chain evaluation with short-circuiting and fail-open aggregation.

use ads_types::FindingFlags;

use crate::checksum::{
    validate_base58check_with_alphabet, validate_bech32, validate_bip39, validate_cashaddr,
    validate_crc16, validate_damm, validate_der_asn1_key, validate_iso7064_mod97, validate_luhn,
    validate_luhn_with_prefix, validate_mod97, validate_verhoeff, validate_weighted_mod_ext,
};
use crate::dict::DEFAULT_BIN_PREFIX_LENS;
use crate::structural::{
    validate_calendar_date, validate_calendar_date_range, validate_fst_set_member,
    validate_jwt_header, validate_not_degenerate, validate_numeric_range, validate_pem_block,
    validate_secret_quality, validate_sequence_quality, validate_shannon_entropy,
    validate_token_set_ext, validate_token_stats,
};
use crate::{
    CustomValidator, DictionaryProvider, MAX_ANY_OF_DEPTH, SpanSelector, ValidationResult,
    ValidatorSpec, ValidatorStrength, Verdict,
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
    eval_node(
        spec,
        detector_key,
        candidate,
        dictionaries,
        custom_validator,
        0,
    )
    .0
}

fn exceeds_any_of_depth(spec: &ValidatorSpec, max_allowed: usize) -> bool {
    match spec {
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            max_allowed == 0
                || validators
                    .iter()
                    .any(|child| exceeds_any_of_depth(child, max_allowed - 1))
        }
        _ => false,
    }
}

fn eval_all_of(
    validators: &[ValidatorSpec],
    detector_key: &str,
    candidate: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    next_depth: usize,
) -> (Verdict, ValidatorStrength) {
    if next_depth > MAX_ANY_OF_DEPTH || validators.is_empty() {
        return (Verdict::Fail, ValidatorStrength::None);
    }

    let mut max_strength = ValidatorStrength::None;
    let mut saw_unknown = false;

    for branch in validators {
        let (verdict, strength) = eval_node(
            branch,
            detector_key,
            candidate,
            dictionaries,
            custom_validator,
            next_depth,
        );
        match verdict {
            Verdict::Fail => return (Verdict::Fail, ValidatorStrength::None),
            Verdict::Pass => {
                max_strength = max_strength.max(strength);
            }
            Verdict::Unknown => {
                saw_unknown = true;
            }
        }
    }

    if saw_unknown {
        (Verdict::Unknown, ValidatorStrength::None)
    } else {
        (Verdict::Pass, max_strength)
    }
}

fn eval_any_of(
    validators: &[ValidatorSpec],
    detector_key: &str,
    candidate: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    next_depth: usize,
) -> (Verdict, ValidatorStrength) {
    if next_depth > MAX_ANY_OF_DEPTH || validators.is_empty() {
        return (Verdict::Fail, ValidatorStrength::None);
    }

    let mut any_pass = false;
    let mut any_unknown = false;
    let mut best_pass_strength = ValidatorStrength::None;

    for branch in validators {
        let (verdict, strength) = eval_node(
            branch,
            detector_key,
            candidate,
            dictionaries,
            custom_validator,
            next_depth,
        );
        match verdict {
            Verdict::Pass => {
                any_pass = true;
                best_pass_strength = best_pass_strength.max(strength);
            }
            Verdict::Unknown => {
                any_unknown = true;
            }
            Verdict::Fail => {}
        }
    }

    if any_pass {
        (Verdict::Pass, best_pass_strength)
    } else if any_unknown {
        (Verdict::Unknown, ValidatorStrength::None)
    } else {
        (Verdict::Fail, ValidatorStrength::None)
    }
}

// Exhaustive flat dispatch across all ValidatorSpec variants (compile-time exhaustiveness check).
#[allow(clippy::too_many_lines)]
fn eval_node(
    spec: &ValidatorSpec,
    detector_key: &str,
    candidate: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    any_of_depth: usize,
) -> (Verdict, ValidatorStrength) {
    let verdict = match spec {
        ValidatorSpec::AnyOf { validators } => {
            if any_of_depth == 0 && exceeds_any_of_depth(spec, MAX_ANY_OF_DEPTH) {
                return (Verdict::Fail, ValidatorStrength::None);
            }
            return eval_any_of(
                validators,
                detector_key,
                candidate,
                dictionaries,
                custom_validator,
                any_of_depth + 1,
            );
        }
        ValidatorSpec::AllOf { validators } => {
            if any_of_depth == 0 && exceeds_any_of_depth(spec, MAX_ANY_OF_DEPTH) {
                return (Verdict::Fail, ValidatorStrength::None);
            }
            return eval_all_of(
                validators,
                detector_key,
                candidate,
                dictionaries,
                custom_validator,
                any_of_depth + 1,
            );
        }
        ValidatorSpec::NotDegenerate => validate_not_degenerate(candidate),
        ValidatorSpec::Luhn => validate_luhn(candidate),
        ValidatorSpec::LuhnMod10 { prefix } => {
            validate_luhn_with_prefix(candidate, prefix.as_deref())
        }
        ValidatorSpec::WeightedMod {
            weights,
            modulus,
            secondary_mod,
            check_digit_index,
            check_len,
            fallback_weights,
            fallback_trigger,
            char_map,
            check_alphabet,
        } => validate_weighted_mod_ext(
            candidate,
            weights,
            *modulus,
            *secondary_mod,
            *check_digit_index,
            *check_len,
            fallback_weights.as_deref(),
            *fallback_trigger,
            *char_map,
            check_alphabet.as_deref(),
        ),
        ValidatorSpec::Mod97 => validate_mod97(candidate),
        ValidatorSpec::Iso7064Mod97 {
            rotate_prefix,
            expected_rem,
        } => validate_iso7064_mod97(candidate, *rotate_prefix, *expected_rem),
        ValidatorSpec::Verhoeff => validate_verhoeff(candidate),
        ValidatorSpec::Damm => validate_damm(candidate),
        ValidatorSpec::Base58Check { alphabet } => {
            validate_base58check_with_alphabet(candidate, *alphabet)
        }
        ValidatorSpec::Bech32 => validate_bech32(candidate),
        ValidatorSpec::CashAddrChecksum { default_prefix } => {
            validate_cashaddr(candidate, default_prefix.as_deref())
        }
        ValidatorSpec::Bip39Checksum { dict_ref } => dictionaries
            .and_then(|d| d.bin_table(dict_ref))
            .map_or(Verdict::Fail, |table| validate_bip39(candidate, table)),
        ValidatorSpec::Crc16Checksum { variant } => validate_crc16(candidate, *variant),
        ValidatorSpec::DerAsn1Key => validate_der_asn1_key(candidate),
        ValidatorSpec::CalendarDate => validate_calendar_date(candidate),
        ValidatorSpec::JwtHeader => validate_jwt_header(candidate),
        ValidatorSpec::PemBlock => validate_pem_block(candidate),
        ValidatorSpec::BinTableLookup {
            dict_ref,
            prefix_lens,
        } => dictionaries
            .and_then(|d| d.bin_table(dict_ref))
            .map_or(Verdict::Fail, |table| {
                let lens = prefix_lens.as_deref().unwrap_or(DEFAULT_BIN_PREFIX_LENS);
                if table.contains_any_prefix(candidate, lens) {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                }
            }),
        ValidatorSpec::FstSetMember {
            dict_ref,
            selector,
            negate,
        } => dictionaries
            .and_then(|d| d.fst_set(dict_ref))
            .map_or(Verdict::Fail, |set| {
                let sel = selector.as_ref().unwrap_or(&SpanSelector::Full);
                validate_fst_set_member(candidate, set, sel, *negate)
            }),
        ValidatorSpec::NumericRange {
            selector,
            min,
            max,
            allow_values,
            negate,
        } => validate_numeric_range(candidate, selector, *min, *max, allow_values, *negate),
        ValidatorSpec::CalendarDateRange {
            selector,
            format,
            min_year,
            max_year,
            negate,
        } => validate_calendar_date_range(
            candidate, selector, *format, *min_year, *max_year, *negate,
        ),
        ValidatorSpec::TokenSetCheck {
            dict_ref,
            match_mode,
            token_indices,
            case_fold,
            strip_punctuation,
            split_hyphenated,
            require_comma_after,
        } => dictionaries
            .and_then(|d| d.fst_set(dict_ref))
            .map_or(Verdict::Fail, |set| {
                validate_token_set_ext(
                    candidate,
                    set,
                    *match_mode,
                    token_indices,
                    *case_fold,
                    *strip_punctuation,
                    *split_hyphenated,
                    *require_comma_after,
                )
            }),
        ValidatorSpec::TokenStats {
            min_tokens,
            max_tokens,
            min_unique_tokens,
        } => validate_token_stats(candidate, *min_tokens, *max_tokens, *min_unique_tokens),
        ValidatorSpec::SequenceQuality {
            min_unique_chars,
            max_same_char_count,
            max_zero_ratio_bp,
            reject_periodic_max_period,
            reject_palindrome,
            min_digits,
            min_letters,
        } => validate_sequence_quality(
            candidate,
            *min_unique_chars,
            *max_same_char_count,
            *max_zero_ratio_bp,
            *reject_periodic_max_period,
            *reject_palindrome,
            *min_digits,
            *min_letters,
        ),
        ValidatorSpec::SecretQuality {
            min_char_classes,
            min_entropy_bp,
            reject_placeholders,
        } => validate_secret_quality(
            candidate,
            *min_char_classes,
            *min_entropy_bp,
            *reject_placeholders,
        ),
        ValidatorSpec::ShannonEntropy { min_bits_per_char } => {
            validate_shannon_entropy(candidate, *min_bits_per_char)
        }
        ValidatorSpec::CustomValidator { plugin_id } => match custom_validator {
            Some(cv) => cv.validate_one(plugin_id, detector_key, candidate),
            None => Verdict::Unknown,
        },
    };

    let strength = if verdict == Verdict::Pass {
        spec.strength()
    } else {
        ValidatorStrength::None
    };
    (verdict, strength)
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
        let (verdict, strength) = eval_node(
            spec,
            detector_key,
            candidate,
            dictionaries,
            custom_validator,
            0,
        );
        match verdict {
            Verdict::Fail => {
                return ValidationResult {
                    verdict: Verdict::Fail,
                    strength: ValidatorStrength::None,
                    flags: FindingFlags::EMPTY,
                };
            }
            Verdict::Pass => {
                max_strength = max_strength.max(strength);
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

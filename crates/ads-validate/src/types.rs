//! Core validation verdicts, strength ordering, serde specifications, and plugin trait.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ads_types::{FindingFlags, PluginFaultSummary};
use serde::de::{self, IntoDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Maximum allowed nesting depth for [`ValidatorSpec::AnyOf`].
pub const MAX_ANY_OF_DEPTH: usize = 4;

/// Validation outcome aligned with `ADS_VERDICT_*` in `angryscan.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum Verdict {
    /// Candidate failed validation (`ADS_VERDICT_FAIL = 0`).
    Fail = 0,
    /// Candidate passed validation (`ADS_VERDICT_PASS = 1`).
    Pass = 1,
    /// Validation could not be completed, e.g. missing/faulted external plugin (`ADS_VERDICT_UNKNOWN = 2`).
    Unknown = 2,
}

impl Verdict {
    /// Returns the numeric representation matching `ADS_VERDICT_*` (`0..=2`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Converts a numeric `ADS_VERDICT_*` constant (`0..=2`) into [`Verdict`].
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Fail),
            1 => Some(Self::Pass),
            2 => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl TryFrom<u32> for Verdict {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_u32(value).ok_or(value)
    }
}

/// Strength of confirmed validation evidence, ordered `ChecksumOrCrypto > StructuralOrDictionary > None`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[repr(u32)]
pub enum ValidatorStrength {
    /// No confirmed validator passed, or validation yielded `Unknown` (`ADS_STRENGTH_NONE = 0`).
    #[default]
    None = 0,
    /// Structural or dictionary check confirmed (`ADS_STRENGTH_STRUCTURAL = 1`).
    StructuralOrDictionary = 1,
    /// Checksum, cryptographic, or confirmed external validator passed (`ADS_STRENGTH_CHECKSUM_CRYPTO = 2`).
    ChecksumOrCrypto = 2,
}

impl ValidatorStrength {
    /// Returns the numeric representation matching `ADS_STRENGTH_*` (`0..=2`).
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Converts a numeric `ADS_STRENGTH_*` constant (`0..=2`) into [`ValidatorStrength`].
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::StructuralOrDictionary),
            2 => Some(Self::ChecksumOrCrypto),
            _ => None,
        }
    }
}

impl TryFrom<u32> for ValidatorStrength {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::from_u32(value).ok_or(value)
    }
}

/// Combined outcome of evaluating a validator chain on a candidate span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ValidationResult {
    /// Overall verdict (`Fail > Unknown > Pass`).
    pub verdict: Verdict,
    /// Maximum [`ValidatorStrength`] among validators that returned `Verdict::Pass`.
    pub strength: ValidatorStrength,
    /// Flags produced during validation (sets `UNVERIFIED_PLUGIN_ERROR` on `Verdict::Unknown`).
    pub flags: FindingFlags,
}

/// Character-to-integer mapping used by [`ValidatorSpec::WeightedMod`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WeightedCharMap {
    /// ASCII digits `'0'..='9'` mapped to `0..=9`.
    #[default]
    Digits,
    /// ISO 3779 VIN transliteration (`'0'..='9'`, letters excluding `I`, `O`, `Q`, case-insensitive).
    Iso3779Vin,
    /// Base-36 mapping (`'0'..='9'` -> `0..=9`, `'A'..='Z'` / `'a'..='z'` -> `10..=35`).
    Base36,
}

impl WeightedCharMap {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_default(&self) -> bool {
        matches!(self, Self::Digits)
    }
}

/// Alphabet variant for [`ValidatorSpec::Base58Check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Base58Alphabet {
    /// Standard Bitcoin `Base58Check` alphabet (`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`).
    #[default]
    Bitcoin,
    /// Ripple (XRP) `Base58Check` alphabet (`rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`).
    Ripple,
}

/// CRC-16 algorithm and framing variant for [`ValidatorSpec::Crc16Checksum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Crc16Variant {
    /// TON 48-char Base64/Base64URL address with CRC-16/XMODEM over first 34 bytes.
    XmodemBase64Ton,
}

/// Sub-span selector for [`ValidatorSpec::FstSetMember`], [`ValidatorSpec::NumericRange`], and [`ValidatorSpec::CalendarDateRange`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum SpanSelector {
    /// Selects the entire candidate slice.
    Full,
    /// Selects the byte sub-slice `start..end` (out-of-bounds yields `Verdict::Fail`).
    Slice {
        /// Inclusive start byte offset.
        start: u16,
        /// Exclusive end byte offset.
        end: u16,
    },
    /// Splits by `sep` and applies the validator to every resulting part (empty `sep` yields `Verdict::Fail`).
    SplitAll {
        /// Non-empty delimiter string.
        sep: String,
    },
    /// Splits by `sep` and selects the 0-based `index`-th part (missing part yields `Verdict::Fail`).
    SplitIndex {
        /// Non-empty delimiter string.
        sep: String,
        /// Zero-based part index.
        index: u8,
    },
    /// Selects the sub-slice strictly after the last occurrence of `sep` (empty or missing `sep` yields `Verdict::Fail`).
    AfterLast {
        /// Non-empty delimiter string.
        sep: String,
    },
}

/// Date component ordering for [`ValidatorSpec::CalendarDateRange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DateOrder {
    /// Year-Month-Day (`YYYYMMDD` or `YYYY{sep}MM{sep}DD`).
    Ymd,
    /// Day-Month-Year (`DDMMYYYY` or `DD{sep}MM{sep}YYYY`).
    Dmy,
    /// Month-Day-Year (`MMDDYYYY` or `MM{sep}DD{sep}YYYY`).
    Mdy,
    /// Day-Month-Year with Russian nominative/genitive month names (`21 августа 1959 г.`).
    DmyTextRu,
}

/// Matching mode across selected tokens for [`ValidatorSpec::TokenSetCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenMatchMode {
    /// All selected tokens must be present in the `FstSet` (0 tokens yields `Verdict::Fail`).
    All,
    /// At least one selected token must be present in the `FstSet`.
    Any,
    /// None of the selected tokens may be present in the `FstSet` (0 tokens yields `Verdict::Fail`).
    None,
}

const fn default_one_u8() -> u8 {
    1
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_one_u8(v: &u8) -> bool {
    *v == 1
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

const fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_true(v: &bool) -> bool {
    *v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

/// Declarative validator node matching `$defs/validatorNode` in `detector.schema.json`.
#[derive(Debug, Clone, PartialEq)]
pub enum ValidatorSpec {
    /// Rejects empty, single-char, constant, and strictly monotonic (+1/-1) sequences.
    NotDegenerate,
    /// Modulo-10 Luhn checksum over ASCII digits.
    Luhn,
    /// Modulo-10 Luhn checksum with an optional virtual digit prefix (e.g. `"80840"` for US NPI).
    LuhnMod10 {
        /// Optional ASCII digit prefix prepended virtually before Luhn evaluation.
        prefix: Option<String>,
    },
    /// Weighted modulo check digit(s) over mapped characters.
    WeightedMod {
        /// Digit weights applied starting from index 0.
        weights: Vec<i32>,
        /// Primary Euclidean modulus (`>= 1`).
        modulus: u32,
        /// Optional secondary modulus applied to `rem` after primary modulus and optional fallback.
        secondary_mod: Option<u32>,
        /// Starting index of the check digit(s)/character in the candidate sequence.
        check_digit_index: usize,
        /// Number of check digits (`1` or `2`; default `1`, `2` for SNILS).
        check_len: u8,
        /// Optional second-pass weights used when first-pass `rem >= fallback_trigger`.
        fallback_weights: Option<Vec<i32>>,
        /// Optional threshold triggering `fallback_weights` before `secondary_mod`.
        fallback_trigger: Option<u32>,
        /// Character-to-value mapping for weighted positions (default `Digits`).
        char_map: WeightedCharMap,
        /// Optional check-character lookup alphabet indexed by `rem` (case-insensitive ASCII).
        check_alphabet: Option<String>,
    },
    /// ISO 7064 Mod 97-10 IBAN check.
    Mod97,
    /// Parametric ISO 7064 Mod 97 check with configurable prefix rotation and expected remainder (e.g. LEI).
    Iso7064Mod97 {
        /// Number of leading characters rotated to the end (`0` for LEI, `4` for IBAN).
        rotate_prefix: u8,
        /// Expected remainder modulo 97 (default `1`).
        expected_rem: u8,
    },
    /// Verhoeff dihedral group check digit over ASCII digits.
    Verhoeff,
    /// Damm order-10 quasigroup check digit over ASCII digits.
    Damm,
    /// `Base58Check` decode + double SHA-256 4-byte checksum using Bitcoin or Ripple alphabet.
    Base58Check {
        /// Base58 alphabet variant (default `Bitcoin`).
        alphabet: Base58Alphabet,
    },
    /// Bech32 / Bech32m (BIP-173 / BIP-350) checksum.
    Bech32,
    /// Bitcoin Cash `CashAddr` 40-bit polymod checksum.
    CashAddrChecksum {
        /// Prefix assumed when the candidate has no `prefix:` separator (e.g. `"bitcoincash"`).
        default_prefix: Option<String>,
    },
    /// BIP-39 mnemonic checksum against a 2048-word sorted [`crate::BinTable`].
    Bip39Checksum {
        /// Dictionary identifier of the 2048-word sorted `BinTable`.
        dict_ref: String,
    },
    /// CRC-16 checksum validation (e.g. TON Base64/Base64URL user-friendly addresses).
    Crc16Checksum {
        /// CRC-16 framing and polynomial variant.
        variant: Crc16Variant,
    },
    /// DER ASN.1 key structure validation (canonical lengths and inner TLVs).
    DerAsn1Key,
    /// Calendar date validation (`YYYY-MM-DD`, `YYYY/MM/DD`, `YYYY.MM.DD`, `YYYYMMDD`, `DD.MM.YYYY`).
    CalendarDate,
    /// JWT `header.payload.signature` base64url check with JSON object header containing string `"alg"`.
    JwtHeader,
    /// PEM `-----BEGIN <LABEL>-----` / `-----END <LABEL>-----` block with valid base64 body.
    PemBlock,
    /// Prefix binary lookup against a compiled [`crate::BinTable`] dictionary.
    BinTableLookup {
        /// Dictionary identifier inside the pack.
        dict_ref: String,
        /// Prefix lengths to probe (defaults to `[6, 8]` when omitted).
        prefix_lens: Option<Vec<u8>>,
    },
    /// Exact membership check against a compiled [`crate::FstSet`] dictionary.
    FstSetMember {
        /// Dictionary identifier inside the pack.
        dict_ref: String,
        /// Optional sub-span selector applied before probing the `FstSet` (`None` equals `Full`).
        selector: Option<SpanSelector>,
        /// When `true`, passes only when the selected span is absent from the dictionary.
        negate: bool,
    },
    /// Integer range validation over spans selected by [`SpanSelector`].
    NumericRange {
        /// Span selector extracting integer part(s).
        selector: SpanSelector,
        /// Inclusive lower bound.
        min: i64,
        /// Inclusive upper bound.
        max: i64,
        /// Additional discrete allowed integer values outside `min..=max`.
        allow_values: Vec<i64>,
        /// Inverts range membership for validly parsed integers (`SplitAll` requires no part in range).
        negate: bool,
    },
    /// Calendar date and year range validation over spans selected by [`SpanSelector`].
    CalendarDateRange {
        /// Span selector extracting date part(s).
        selector: SpanSelector,
        /// Expected date component order.
        format: DateOrder,
        /// Inclusive minimum valid year.
        min_year: u16,
        /// Inclusive maximum valid year.
        max_year: u16,
        /// Inverts year-range membership for valid calendar dates (invalid dates still fail).
        negate: bool,
    },
    /// Tokenized membership check against an [`crate::FstSet`] dictionary.
    TokenSetCheck {
        /// Dictionary identifier inside the pack.
        dict_ref: String,
        /// Quantification over selected tokens (`all`, `any`, or `none`).
        match_mode: TokenMatchMode,
        /// Optional 0-based token indices to check; empty checks all tokens.
        token_indices: Vec<u8>,
        /// Enables zero-alloc streaming Unicode lowercase folding when probing the `FstSet`.
        case_fold: bool,
        /// Strips leading and trailing ASCII punctuation from tokens before lookup.
        strip_punctuation: bool,
        /// Splits hyphenated tokens (e.g. `Smith-Jones`) across `FstSet` lookups.
        split_hyphenated: bool,
        /// Requires the token at this 0-based index to have a trailing comma `','`.
        require_comma_after: Option<u8>,
    },
    /// Token count and uniqueness check over whitespace-delimited tokens.
    TokenStats {
        /// Minimum allowed token count.
        min_tokens: u8,
        /// Maximum allowed token count.
        max_tokens: u8,
        /// Minimum required unique tokens (case-insensitive; `0` disables uniqueness check).
        min_unique_tokens: u8,
    },
    /// Zero-allocation structural quality filters (uniqueness, repeats, zero ratio, periodicity, palindrome).
    SequenceQuality {
        /// Minimum number of distinct characters required.
        min_unique_chars: Option<u8>,
        /// Maximum allowed occurrences of any single character.
        max_same_char_count: Option<u8>,
        /// Maximum allowed ratio of `'0'` characters in basis points (`0..=10_000`).
        max_zero_ratio_bp: Option<u16>,
        /// Rejects sequences periodic with period `1..=P` (when at least `2 * P` chars long).
        reject_periodic_max_period: Option<u8>,
        /// Rejects palindromic character sequences.
        reject_palindrome: bool,
        /// Minimum count of ASCII digits required.
        min_digits: Option<u8>,
        /// Minimum count of alphabetic characters required.
        min_letters: Option<u8>,
    },
    /// Secret quality check: character classes, Shannon entropy (`bits_per_char * 1000`), and placeholders.
    SecretQuality {
        /// Minimum distinct character classes among `{lower, upper, digit, symbol}` (`0..=4`).
        min_char_classes: u8,
        /// Minimum Shannon entropy in millibits per character (`bits_per_char * 1000`, e.g. `2500` = `2.5` bits/char).
        min_entropy_bp: Option<u16>,
        /// Rejects common placeholder tokens, template markers (`${...}`, `{{...}}`, `<...>`), and masks.
        reject_placeholders: bool,
    },
    /// Shannon entropy threshold in bits per UTF-8 code point.
    ShannonEntropy {
        /// Minimum required bits per character.
        min_bits_per_char: f32,
    },
    /// Disjunction of validator branches (`Pass > Unknown > Fail`, max nesting depth `4`).
    AnyOf {
        /// Candidate branches evaluated in order; strength comes strictly from passing branches.
        validators: Vec<ValidatorSpec>,
    },
    /// Conjunction of validator branches (`Fail > Unknown > Pass`, max nesting depth `4`).
    AllOf {
        /// Child validators that must all pass; strength is maximum across passing children.
        validators: Vec<ValidatorSpec>,
    },
    /// External plugin validator invoked via [`CustomValidator`].
    CustomValidator {
        /// Plugin identifier from the detector specification.
        plugin_id: String,
    },
}

impl ValidatorSpec {
    /// Returns the inherent strength class assigned to this node when it yields `Verdict::Pass`.
    ///
    /// For [`ValidatorSpec::AnyOf`], effective runtime strength is computed dynamically as the
    /// maximum strength strictly among branches returning `Verdict::Pass`.
    #[must_use]
    pub const fn strength(&self) -> ValidatorStrength {
        match self {
            Self::Luhn
            | Self::LuhnMod10 { .. }
            | Self::WeightedMod { .. }
            | Self::Mod97
            | Self::Iso7064Mod97 { .. }
            | Self::Verhoeff
            | Self::Damm
            | Self::Base58Check { .. }
            | Self::Bech32
            | Self::CashAddrChecksum { .. }
            | Self::Bip39Checksum { .. }
            | Self::Crc16Checksum { .. }
            | Self::DerAsn1Key
            | Self::CustomValidator { .. } => ValidatorStrength::ChecksumOrCrypto,

            Self::NotDegenerate
            | Self::CalendarDate
            | Self::JwtHeader
            | Self::PemBlock
            | Self::BinTableLookup { .. }
            | Self::FstSetMember { .. }
            | Self::NumericRange { .. }
            | Self::CalendarDateRange { .. }
            | Self::TokenSetCheck { .. }
            | Self::TokenStats { .. }
            | Self::SequenceQuality { .. }
            | Self::SecretQuality { .. }
            | Self::ShannonEntropy { .. } => ValidatorStrength::StructuralOrDictionary,

            Self::AnyOf { .. } | Self::AllOf { .. } => ValidatorStrength::None,
        }
    }

    /// Returns the composite (`AnyOf` / `AllOf`) nesting depth (`0` for leaf nodes, `1` for root composite).
    #[must_use]
    pub fn any_of_depth(&self) -> usize {
        match self {
            Self::AnyOf { validators } | Self::AllOf { validators } => {
                1 + validators.iter().map(Self::any_of_depth).max().unwrap_or(0)
            }
            _ => 0,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    remote = "ValidatorSpec",
    rename = "ValidatorSpec",
    deny_unknown_fields
)]
enum ValidatorSpecDef {
    NotDegenerate,
    Luhn,
    LuhnMod10 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    WeightedMod {
        weights: Vec<i32>,
        modulus: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secondary_mod: Option<u32>,
        check_digit_index: usize,
        #[serde(default = "default_one_u8", skip_serializing_if = "is_one_u8")]
        check_len: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_weights: Option<Vec<i32>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_trigger: Option<u32>,
        #[serde(default, skip_serializing_if = "WeightedCharMap::is_default")]
        char_map: WeightedCharMap,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check_alphabet: Option<String>,
    },
    Mod97,
    Iso7064Mod97 {
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        rotate_prefix: u8,
        #[serde(default = "default_one_u8", skip_serializing_if = "is_one_u8")]
        expected_rem: u8,
    },
    Verhoeff,
    Damm,
    Base58Check {
        #[serde(default)]
        alphabet: Base58Alphabet,
    },
    Bech32,
    CashAddrChecksum {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default_prefix: Option<String>,
    },
    Bip39Checksum {
        dict_ref: String,
    },
    Crc16Checksum {
        variant: Crc16Variant,
    },
    DerAsn1Key,
    CalendarDate,
    JwtHeader,
    PemBlock,
    BinTableLookup {
        dict_ref: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_lens: Option<Vec<u8>>,
    },
    FstSetMember {
        dict_ref: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<SpanSelector>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    NumericRange {
        selector: SpanSelector,
        min: i64,
        max: i64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow_values: Vec<i64>,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    CalendarDateRange {
        selector: SpanSelector,
        format: DateOrder,
        min_year: u16,
        max_year: u16,
        #[serde(default, skip_serializing_if = "is_false")]
        negate: bool,
    },
    TokenSetCheck {
        dict_ref: String,
        match_mode: TokenMatchMode,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        token_indices: Vec<u8>,
        #[serde(default, skip_serializing_if = "is_false")]
        case_fold: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        strip_punctuation: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        split_hyphenated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_comma_after: Option<u8>,
    },
    TokenStats {
        min_tokens: u8,
        max_tokens: u8,
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        min_unique_tokens: u8,
    },
    SequenceQuality {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_unique_chars: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_same_char_count: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_zero_ratio_bp: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reject_periodic_max_period: Option<u8>,
        #[serde(default, skip_serializing_if = "is_false")]
        reject_palindrome: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_digits: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_letters: Option<u8>,
    },
    SecretQuality {
        min_char_classes: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_entropy_bp: Option<u16>,
        #[serde(default = "default_true", skip_serializing_if = "is_true")]
        reject_placeholders: bool,
    },
    ShannonEntropy {
        min_bits_per_char: f32,
    },
    AnyOf {
        validators: Vec<ValidatorSpec>,
    },
    AllOf {
        validators: Vec<ValidatorSpec>,
    },
    CustomValidator {
        plugin_id: String,
    },
}

struct ValidatorSpecVisitor;

impl<'de> Visitor<'de> for ValidatorSpecVisitor {
    type Value = ValidatorSpec;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a ValidatorSpec unit string or single-entry variant map")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v == "Base58Check" {
            return Ok(ValidatorSpec::Base58Check {
                alphabet: Base58Alphabet::Bitcoin,
            });
        }
        ValidatorSpecDef::deserialize(v.into_deserializer())
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let spec = ValidatorSpecDef::deserialize(de::value::MapAccessDeserializer::new(&mut map))?;
        if map.next_key::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::custom(
                "expected single-entry ValidatorSpec variant map",
            ));
        }
        Ok(spec)
    }
}

impl<'de> Deserialize<'de> for ValidatorSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ValidatorSpecVisitor)
    }
}

impl Serialize for ValidatorSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Preserve M0 unit-variant encoding for default Base58Check (Bitcoin).
        if matches!(
            self,
            Self::Base58Check {
                alphabet: Base58Alphabet::Bitcoin
            }
        ) {
            return serializer.serialize_unit_variant("ValidatorSpec", 8, "Base58Check");
        }
        ValidatorSpecDef::serialize(self, serializer)
    }
}

/// Host-provided contract for external plugin validators.
pub trait CustomValidator {
    /// Returns `true` when this validator handles `plugin_id` (default: `true`).
    fn handles_plugin(&self, _plugin_id: &str) -> bool {
        true
    }

    /// Validates a batch of candidate slices for `(plugin_id, detector_key)` into `out_verdicts`.
    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    );

    /// Validates a single candidate slice using [`CustomValidator::validate_batch`].
    fn validate_one(&self, plugin_id: &str, detector_key: &str, candidate: &[u8]) -> Verdict {
        let mut verdicts = [Verdict::Unknown; 1];
        self.validate_batch(plugin_id, detector_key, &[candidate], &mut verdicts);
        verdicts[0]
    }

    /// Returns a diagnostic [`PluginFaultSummary`] snapshot for `plugin_id`, if available.
    fn fault_summary(&self, _plugin_id: &str) -> Option<PluginFaultSummary> {
        None
    }
}

impl<T: CustomValidator + ?Sized> CustomValidator for &T {
    fn handles_plugin(&self, plugin_id: &str) -> bool {
        (**self).handles_plugin(plugin_id)
    }

    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        (**self).validate_batch(plugin_id, detector_key, candidates, out_verdicts);
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        (**self).fault_summary(plugin_id)
    }
}

/// Default fail-open [`CustomValidator`] used when no plugin host is attached.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopCustomValidator;

impl CustomValidator for NoopCustomValidator {
    fn handles_plugin(&self, _plugin_id: &str) -> bool {
        false
    }

    fn validate_batch(
        &self,
        _plugin_id: &str,
        _detector_key: &str,
        _candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        out_verdicts.fill(Verdict::Unknown);
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fail => f.write_str("fail"),
            Self::Pass => f.write_str("pass"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

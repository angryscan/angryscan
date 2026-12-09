//! Core validation verdicts, strength ordering, serde specifications, and plugin trait.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ads_types::FindingFlags;
use serde::{Deserialize, Serialize};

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

/// Declarative validator node matching `$defs/validatorNode` in `detector.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ValidatorSpec {
    /// Rejects empty, single-char, constant, and strictly monotonic (+1/-1) sequences.
    NotDegenerate,
    /// Modulo-10 Luhn checksum over ASCII digits.
    Luhn,
    /// Weighted modulo check digit over ASCII digits.
    WeightedMod {
        /// Digit weights applied starting from index 0.
        weights: Vec<i32>,
        /// Primary Euclidean modulus (`>= 1`).
        modulus: u32,
        /// Optional secondary modulus applied to `sum.rem_euclid(modulus)`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secondary_mod: Option<u32>,
        /// Index of the check digit in the normalized ASCII digit sequence.
        check_digit_index: usize,
    },
    /// ISO 7064 Mod 97-10 IBAN check.
    Mod97,
    /// Verhoeff dihedral group check digit over ASCII digits.
    Verhoeff,
    /// Damm order-10 quasigroup check digit over ASCII digits.
    Damm,
    /// `Base58Check` decode + double SHA-256 4-byte checksum.
    Base58Check,
    /// Bech32 / Bech32m (BIP-173 / BIP-350) checksum.
    Bech32,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_lens: Option<Vec<u8>>,
    },
    /// Exact membership check against a compiled [`crate::FstSet`] dictionary.
    FstSetMember {
        /// Dictionary identifier inside the pack.
        dict_ref: String,
    },
    /// Shannon entropy threshold in bits per UTF-8 code point.
    ShannonEntropy {
        /// Minimum required bits per character.
        min_bits_per_char: f32,
    },
    /// External plugin validator invoked via [`CustomValidator`].
    CustomValidator {
        /// Plugin identifier from the detector specification.
        plugin_id: String,
    },
}

impl ValidatorSpec {
    /// Returns the inherent strength class assigned to this node when it yields `Verdict::Pass`.
    #[must_use]
    pub const fn strength(&self) -> ValidatorStrength {
        match self {
            Self::Luhn
            | Self::WeightedMod { .. }
            | Self::Mod97
            | Self::Verhoeff
            | Self::Damm
            | Self::Base58Check
            | Self::Bech32
            | Self::DerAsn1Key
            | Self::CustomValidator { .. } => ValidatorStrength::ChecksumOrCrypto,

            Self::NotDegenerate
            | Self::CalendarDate
            | Self::JwtHeader
            | Self::PemBlock
            | Self::BinTableLookup { .. }
            | Self::FstSetMember { .. }
            | Self::ShannonEntropy { .. } => ValidatorStrength::StructuralOrDictionary,
        }
    }
}

/// Host-provided contract for external plugin validators.
pub trait CustomValidator {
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
}

impl<T: CustomValidator + ?Sized> CustomValidator for &T {
    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        (**self).validate_batch(plugin_id, detector_key, candidates, out_verdicts);
    }
}

/// Default fail-open [`CustomValidator`] used when no plugin host is attached.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopCustomValidator;

impl CustomValidator for NoopCustomValidator {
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

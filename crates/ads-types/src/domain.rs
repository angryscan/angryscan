//! Core domain identifiers, flags, severity, HMAC wrapper, masked preview, record field, and plugin fault types.

use alloc::string::String;
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Deref};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Maximum number of active detectors in a `Pack` or `Plan`.
///
/// Valid [`DetectorId`] values lie in `0..MAX_DETECTORS` (`0..=65_534`).
pub const MAX_DETECTORS: usize = 65_535;

/// Dense 16-bit identifier for an active detector inside a `Pack` or `Plan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct DetectorId(pub u16);

impl DetectorId {
    /// Highest valid active detector identifier (`MAX_DETECTORS - 1`).
    pub const MAX_ID: u16 = 65_534;

    /// Constructs a [`DetectorId`] if `id` is within the valid range `0..65_535`.
    #[must_use]
    pub const fn new(id: u16) -> Option<Self> {
        if (id as usize) < MAX_DETECTORS {
            Some(Self(id))
        } else {
            None
        }
    }

    /// Returns `true` if the identifier is within `0..MAX_DETECTORS`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 as usize) < MAX_DETECTORS
    }

    /// Returns the raw `u16` identifier.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the identifier widened to `usize` for slice indexing.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }
}

impl From<DetectorId> for u16 {
    fn from(value: DetectorId) -> Self {
        value.0
    }
}

impl fmt::Display for DetectorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Bitflags describing per-finding verification and plugin status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct FindingFlags(u32);

impl FindingFlags {
    /// No finding flags set.
    pub const EMPTY: Self = Self(0);
    /// Alias for [`FindingFlags::EMPTY`].
    pub const NONE: Self = Self(0);
    /// Finding passed thresholds while an external `CustomValidator` returned `Unknown` (fail-open).
    pub const UNVERIFIED_PLUGIN_ERROR: Self = Self(1 << 0);
    /// Finding originated from or was promoted by an external `Analyzer` plugin (e.g. ML/NER).
    pub const EXTERNAL_ANALYZER: Self = Self(1 << 1);

    /// Constructs flags from a raw `u32` bitmask, preserving all bits.
    #[must_use]
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    /// Constructs flags from a raw `u32` bitmask if only known flags are set.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        let known = Self::UNVERIFIED_PLUGIN_ERROR.0 | Self::EXTERNAL_ANALYZER.0;
        if bits & !known == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the underlying `u32` bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when no flag bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Sets all bits from `other` into `self`.
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears all bits from `other` in `self`.
    pub const fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for FindingFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for FindingFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for FindingFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for FindingFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Bitflags describing per-object storage and locator truncation status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ObjectFlags(u32);

impl ObjectFlags {
    /// No object flags set.
    pub const EMPTY: Self = Self(0);
    /// Alias for [`ObjectFlags::EMPTY`].
    pub const NONE: Self = Self(0);
    /// Stored `Occurrence` locators for this object reached `max_locators_per_object` and were capped.
    pub const LOCATORS_TRUNCATED: Self = Self(1 << 0);
    /// Object was scanned in `FastScan` sampling mode (`estimated = true`).
    pub const FAST_SCANNED: Self = Self(1 << 1);
    /// At least one final finding on this object carries [`FindingFlags::UNVERIFIED_PLUGIN_ERROR`].
    pub const HAS_UNVERIFIED_FINDINGS: Self = Self(1 << 2);
    /// Root OOXML container carries a digital signature (`_xmlsignatures/` or
    /// digital-signature relationships/content-types).
    pub const DIGITALLY_SIGNED: Self = Self(1 << 3);

    /// Constructs flags from a raw `u32` bitmask, preserving all bits.
    #[must_use]
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    /// Constructs flags from a raw `u32` bitmask if only known flags are set.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        let known = Self::LOCATORS_TRUNCATED.0
            | Self::FAST_SCANNED.0
            | Self::HAS_UNVERIFIED_FINDINGS.0
            | Self::DIGITALLY_SIGNED.0;
        if bits & !known == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the underlying `u32` bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when no flag bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Sets all bits from `other` into `self`.
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears all bits from `other` in `self`.
    pub const fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for ObjectFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ObjectFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for ObjectFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for ObjectFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Finding severity ordered from `Low` (1) to `Critical` (4), matching `ADS_SEVERITY_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u16)]
pub enum Severity {
    /// Low severity (`ADS_SEVERITY_LOW = 1`).
    Low = 1,
    /// Medium severity (`ADS_SEVERITY_MEDIUM = 2`).
    Medium = 2,
    /// High severity (`ADS_SEVERITY_HIGH = 3`).
    High = 3,
    /// Critical severity (`ADS_SEVERITY_CRITICAL = 4`).
    Critical = 4,
}

impl Severity {
    /// Returns the numeric representation matching `ADS_SEVERITY_*` (1..=4).
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Converts a numeric `ADS_SEVERITY_*` value (`1..=4`) into [`Severity`].
    #[must_use]
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::Low),
            2 => Some(Self::Medium),
            3 => Some(Self::High),
            4 => Some(Self::Critical),
            _ => None,
        }
    }
}

impl TryFrom<u16> for Severity {
    type Error = ();

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_u16(value).ok_or(())
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(label)
    }
}

/// 256-bit keyed HMAC-SHA256 digest used for normalized value deduplication.
///
/// Equality comparison is constant-time, and [`fmt::Debug`] redacts the digest bytes.
/// Must never be serialized into user-facing external reports.
#[derive(Clone, Copy, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Hmac256(pub [u8; 32]);

impl Hmac256 {
    /// Returns the underlying 32-byte digest slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for Hmac256 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl core::hash::Hash for Hmac256 {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Debug for Hmac256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Hmac256").field(&"[REDACTED]").finish()
    }
}

impl From<[u8; 32]> for Hmac256 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Masked representation of a finding suitable for user-facing reports.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct MaskedPreview(pub String);

impl MaskedPreview {
    /// Creates a new [`MaskedPreview`] from any string-like value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the masked preview as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for MaskedPreview {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for MaskedPreview {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for MaskedPreview {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for MaskedPreview {
    fn from(value: &str) -> Self {
        Self(String::from(value))
    }
}

impl fmt::Display for MaskedPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Summary of faults observed for an external validator or runtime plugin during a scan.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PluginFaultSummary {
    /// Identifier of the plugin from its manifest.
    pub plugin_id: String,
    /// Total number of faults recorded for this plugin.
    pub fault_count: u64,
    /// Whether the supervisor transitioned this plugin to `DisabledFaulted`.
    pub disabled_faulted: bool,
    /// Optional diagnostic message from the most recent fault.
    pub last_error: Option<String>,
}

/// Named field/column input passed to record-level scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RecordField<'a> {
    /// Column or field name (matched case-insensitively against `field_weights` / `field_token_weights`).
    pub name: &'a str,
    /// UTF-8 field value to scan.
    pub value: &'a str,
}

impl<'a> RecordField<'a> {
    /// Creates a new [`RecordField`] borrowing `name` and `value`.
    #[must_use]
    pub const fn new(name: &'a str, value: &'a str) -> Self {
        Self { name, value }
    }
}

//! Error types, limits, and regex dialect identifiers for `ads-pattern`.

use alloc::string::String;
use core::fmt;
use serde::{Deserialize, Serialize};

/// Maximum permitted byte length for a single regex match (`ADS_MAX_MATCH_BYTES`).
pub const MAX_MATCH_BYTES: usize = 4096;

/// Target regular-expression dialect for pattern export.
///
/// Numeric discriminants match `ADS_DIALECT_*` constants in `spec/c/angryscan.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum Dialect {
    /// Rust `regex` crate (`ADS_DIALECT_RUST_REGEX = 1`).
    RustRegex = 1,
    /// Vectorscan / Hyperscan (`ADS_DIALECT_VECTORSCAN = 2`).
    Vectorscan = 2,
    /// Google RE2 (`ADS_DIALECT_RE2 = 3`).
    RE2 = 3,
    /// PCRE2 (`ADS_DIALECT_PCRE2 = 4`).
    PCRE2 = 4,
    /// PostgreSQL ARE (`ADS_DIALECT_POSTGRESQL = 5`).
    PostgreSQL = 5,
    /// `ClickHouse` (`ADS_DIALECT_CLICKHOUSE = 6`).
    ClickHouse = 6,
}

impl Dialect {
    /// Returns the numeric `ADS_DIALECT_*` code defined in `spec/c/angryscan.h`.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Converts an `ADS_DIALECT_*` integer code into a [`Dialect`].
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::RustRegex),
            2 => Some(Self::Vectorscan),
            3 => Some(Self::RE2),
            4 => Some(Self::PCRE2),
            5 => Some(Self::PostgreSQL),
            6 => Some(Self::ClickHouse),
            _ => None,
        }
    }

    /// Returns `true` for the five linear-time regex dialects (`PCRE2` returns `false`).
    #[must_use]
    pub const fn is_linear(self) -> bool {
        !matches!(self, Self::PCRE2)
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RustRegex => f.write_str("RustRegex"),
            Self::Vectorscan => f.write_str("Vectorscan"),
            Self::RE2 => f.write_str("RE2"),
            Self::PCRE2 => f.write_str("PCRE2"),
            Self::PostgreSQL => f.write_str("PostgreSQL"),
            Self::ClickHouse => f.write_str("ClickHouse"),
        }
    }
}

/// Errors produced when parsing, analyzing, or exporting a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatternError {
    /// Pattern syntax is malformed at byte offset `position`.
    SyntaxError {
        /// Byte offset in the pattern string where parsing failed.
        position: usize,
        /// Human-readable syntax diagnostic.
        message: String,
    },
    /// Pattern uses a non-linear construct or `pcre2` detector cannot export to a linear dialect.
    RequiresPcre2Capability {
        /// Description of the construct or capability requirement.
        construct: String,
    },
    /// A `pcre2` detector did not declare an explicit `max_match_bytes` bound.
    MissingMaxMatchBytes,
    /// Computed or declared `max_match_bytes` is invalid (`0`) or exceeds `limit`.
    MaxMatchBytesExceeded {
        /// Computed or declared byte bound.
        computed_or_declared: usize,
        /// Maximum allowed byte bound.
        limit: usize,
    },
    /// A valid linear construct cannot be represented in the requested target [`Dialect`].
    UnsupportedInDialect {
        /// Target dialect that rejected the feature.
        dialect: Dialect,
        /// Name or representation of the unsupported feature.
        feature: String,
    },
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError { position, message } => {
                write!(f, "pattern syntax error at byte {position}: {message}")
            }
            Self::RequiresPcre2Capability { construct } => {
                write!(f, "construct requires \"pcre2\" capability: {construct}")
            }
            Self::MissingMaxMatchBytes => {
                f.write_str("pcre2 detector must declare an explicit max_match_bytes (1..=4096)")
            }
            Self::MaxMatchBytesExceeded {
                computed_or_declared,
                limit,
            } => write!(
                f,
                "max_match_bytes {computed_or_declared} is invalid or exceeds limit {limit}"
            ),
            Self::UnsupportedInDialect { dialect, feature } => {
                write!(f, "feature `{feature}` is unsupported in dialect {dialect}")
            }
        }
    }
}

impl core::error::Error for PatternError {}

/// Error returned when a [`crate::PatternScratch`] exceeds its configured byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScratchBudgetExceeded {
    /// Required total byte size of the scratch buffer for the target pattern.
    pub required_bytes: usize,
    /// Configured maximum byte budget.
    pub max_bytes: usize,
}

impl fmt::Display for ScratchBudgetExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pattern scratch budget exceeded: requires {} bytes, limit {} bytes",
            self.required_bytes, self.max_bytes
        )
    }
}

impl core::error::Error for ScratchBudgetExceeded {}

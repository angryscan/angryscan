//! Error types and scratch memory budget contracts for `ads-detect`.

use std::fmt;

use ads_engine_rust::EngineError;
use ads_pack::PackError;
use ads_pattern::PatternError;

/// Minimum allowed non-zero scratch buffer budget in bytes (`4 KiB`).
pub const ADS_SCRATCH_MIN_BYTES: usize = 4096;

/// Default per-thread scratch buffer budget in bytes (`4 MiB`).
pub const DEFAULT_SCRATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Bounded per-scan scratch budget applied strictly to candidate and working buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ScratchBudget {
    /// Maximum allowed working buffer bytes (`>= ADS_SCRATCH_MIN_BYTES`).
    pub max_bytes: usize,
}

impl ScratchBudget {
    /// Creates a validated [`ScratchBudget`].
    ///
    /// - `0` selects [`DEFAULT_SCRATCH_MAX_BYTES`] (`4 MiB`).
    /// - `0 < max_bytes < ADS_SCRATCH_MIN_BYTES` returns [`DetectError::ScratchLimitExceeded`].
    pub const fn new(max_bytes: usize) -> Result<Self, DetectError> {
        if max_bytes == 0 {
            return Ok(Self {
                max_bytes: DEFAULT_SCRATCH_MAX_BYTES,
            });
        }
        if max_bytes < ADS_SCRATCH_MIN_BYTES {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: max_bytes,
                limit: ADS_SCRATCH_MIN_BYTES,
            });
        }
        Ok(Self { max_bytes })
    }

    /// Returns the configured maximum scratch budget in bytes.
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }
}

impl Default for ScratchBudget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_SCRATCH_MAX_BYTES,
        }
    }
}

/// Errors produced during plan compilation, scratch allocation, and synchronous scanning.
#[derive(Debug)]
pub enum DetectError {
    /// Scratch budget request was below `ADS_SCRATCH_MIN_BYTES` or working buffers exceeded `max_bytes`.
    ScratchLimitExceeded {
        /// Requested bytes or observed working buffer usage in bytes.
        used_or_requested: usize,
        /// Minimum allowed budget or configured `max_bytes` limit.
        limit: usize,
    },
    /// Supplied scratch belongs to a different compiled program (`plan_id` mismatch).
    PlanMismatch {
        /// `plan_id` of the supplied `Program`.
        expected_plan_id: u64,
        /// `plan_id` stored in the supplied `Scratch`.
        actual_plan_id: u64,
    },
    /// Active detector count exceeds `ads_types::MAX_DETECTORS` (`65_535`).
    TooManyDetectors {
        /// Observed detector count.
        count: usize,
        /// Maximum supported detector count (`65_535`).
        max: usize,
    },
    /// Invalid plan configuration or argument (e.g. empty or colliding `UserSignature`).
    InvalidArgument(String),
    /// User regex pattern failed `ads-pattern` linear compilation or safety validation.
    InvalidPattern {
        /// Key of the user regex rule that failed validation.
        key: String,
        /// Underlying `ads-pattern` error.
        source: PatternError,
    },
    /// Detector requires a host capability unsupported by the pure-Rust engine (e.g. `"pcre2"`).
    UnsupportedCapability(String),
    /// Error propagated from `.adspack` loading or capability-aware overlay resolution.
    Pack(PackError),
}

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScratchLimitExceeded {
                used_or_requested,
                limit,
            } => write!(
                f,
                "scratch budget limit exceeded: {used_or_requested} bytes vs limit {limit} bytes"
            ),
            Self::PlanMismatch {
                expected_plan_id,
                actual_plan_id,
            } => write!(
                f,
                "scratch plan mismatch: expected plan_id {expected_plan_id}, got {actual_plan_id}"
            ),
            Self::TooManyDetectors { count, max } => {
                write!(
                    f,
                    "too many active detectors: {count} exceeds maximum {max}"
                )
            }
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidPattern { key, source } => {
                write!(f, "invalid pattern for '{key}': {source}")
            }
            Self::UnsupportedCapability(cap) => write!(f, "unsupported capability: {cap}"),
            Self::Pack(err) => write!(f, "pack error: {err}"),
        }
    }
}

impl std::error::Error for DetectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pack(err) => Some(err),
            Self::InvalidPattern { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<PackError> for DetectError {
    fn from(err: PackError) -> Self {
        match err {
            PackError::TooManyDetectors { count, max } => Self::TooManyDetectors { count, max },
            other => Self::Pack(other),
        }
    }
}

impl From<EngineError> for DetectError {
    fn from(err: EngineError) -> Self {
        match err {
            EngineError::ScratchLimitExceeded {
                used_or_requested,
                limit,
            } => Self::ScratchLimitExceeded {
                used_or_requested,
                limit,
            },
            EngineError::PlanMismatch {
                expected_plan_id,
                actual_plan_id,
            } => Self::PlanMismatch {
                expected_plan_id,
                actual_plan_id,
            },
            EngineError::CompileError(msg) => Self::InvalidArgument(msg),
        }
    }
}

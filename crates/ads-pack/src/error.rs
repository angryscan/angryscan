//! Error types for `.adspack` loading, trust verification, and overlay resolution.

use std::fmt;
use std::io;

/// Errors returned when parsing, verifying, or loading a `.adspack` container or resolving an overlay.
#[derive(Debug)]
pub enum PackError {
    /// Invalid magic, out-of-bounds `header_len`, or arithmetic overflow in container framing.
    MalformedHeader(String),
    /// Non-zero `flags` field in the `.adspack` header.
    UnsupportedFlags(u32),
    /// Input buffer ended before the fixed header or declared payload length.
    Truncated,
    /// Input buffer contains extra bytes past the declared `header_len + 64 + compressed_len`.
    TrailingBytes,
    /// Compressed or decompressed payload exceeded configured [`crate::PackLoadLimits`].
    PackTooLarge {
        /// Observed or declared byte count.
        actual: u64,
        /// Configured limit in bytes.
        limit: usize,
    },
    /// Header `key_id` is not present in the caller's [`crate::TrustStore`].
    UnknownSigningKey([u8; 32]),
    /// Ed25519 signature verification failed over `header || compressed_payload`.
    InvalidSignature,
    /// Decompressed byte count did not match `uncompressed_len` in the signed header.
    LengthMismatch {
        /// Signed `uncompressed_len` from header.
        expected: u64,
        /// Actual decompressed byte length.
        actual: u64,
    },
    /// Decompression failure, malformed CBOR, invalid SemVer/PatternSpec, bad `normalizer_version`, or invalid FTL.
    CorruptCbor(String),
    /// Pack declares `min_engine_abi` newer than [`crate::CURRENT_ENGINE_ABI`].
    UnsupportedEngineAbi {
        /// Minimum engine ABI required by the pack.
        required: u16,
        /// Maximum engine ABI supported by this loader.
        supported: u16,
    },
    /// Two detectors inside the same pack share the same canonical `key`.
    DuplicateDetectorKey(String),
    /// Detector count exceeds `ads_types::MAX_DETECTORS` (`65_535`).
    TooManyDetectors {
        /// Observed detector count.
        count: usize,
        /// Maximum supported detector count (`65_535`).
        max: usize,
    },
    /// Underlying filesystem I/O error.
    Io(io::Error),
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader(msg) => write!(f, "malformed .adspack header: {msg}"),
            Self::UnsupportedFlags(flags) => write!(f, "unsupported .adspack flags: {flags:#x}"),
            Self::Truncated => f.write_str("truncated .adspack container"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes in .adspack container"),
            Self::PackTooLarge { actual, limit } => {
                write!(f, "pack size {actual} exceeds limit {limit} bytes")
            }
            Self::UnknownSigningKey(key_id) => {
                write!(f, "unknown signing key id: {}", hex::encode(key_id))
            }
            Self::InvalidSignature => f.write_str("invalid Ed25519 pack signature"),
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "decompressed length mismatch: expected {expected} bytes, got {actual}"
                )
            }
            Self::CorruptCbor(msg) => write!(f, "corrupt pack payload: {msg}"),
            Self::UnsupportedEngineAbi {
                required,
                supported,
            } => write!(
                f,
                "unsupported engine ABI {required}: loader supports <= {supported}"
            ),
            Self::DuplicateDetectorKey(key) => write!(f, "duplicate detector key: {key}"),
            Self::TooManyDetectors { count, max } => {
                write!(f, "too many detectors: {count} exceeds maximum {max}")
            }
            Self::Io(err) => write!(f, "pack I/O error: {err}"),
        }
    }
}

impl std::error::Error for PackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PackError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Errors produced when parsing or validating Ed25519 keys and hex strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// Hex string was not 64 hex characters after optional `\r?\n` trimming.
    InvalidLength(usize),
    /// String contained non-hex characters.
    InvalidHex,
    /// 32-byte value is not a valid Ed25519 public verifying key.
    InvalidEd25519Key,
    /// Input contained no Ed25519 public keys (empty or comments only).
    EmptyKeyList,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => {
                write!(f, "expected 64-character hex key, got {len} characters")
            }
            Self::InvalidHex => f.write_str("key contains invalid hexadecimal characters"),
            Self::InvalidEd25519Key => f.write_str("bytes do not form a valid Ed25519 public key"),
            Self::EmptyKeyList => f.write_str("no Ed25519 public keys found in input"),
        }
    }
}

impl std::error::Error for KeyError {}

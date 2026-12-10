//! Error and warning types for the `.adspack` compiler and L0 test-vector gate.

use std::fmt;
use std::io;
use std::path::PathBuf;

use ads_pattern::PatternError;

use crate::error::KeyError;

/// Errors produced while validating or compiling a detector source directory into `.adspack`.
#[derive(Debug)]
pub enum CompileError {
    /// Underlying filesystem error.
    Io(io::Error),
    /// Missing or invalid `pack.toml` manifest.
    InvalidManifest(String),
    /// No detector YAML files were found under `detectors/`.
    NoDetectorsFound,
    /// Detector file failed YAML parsing.
    InvalidYaml {
        /// Path of the offending detector file.
        file: PathBuf,
        /// Parser diagnostic.
        details: String,
    },
    /// Detector file violated `spec/schema/detector.schema.json`.
    InvalidSchema {
        /// Path of the offending detector file.
        file: PathBuf,
        /// Schema validation errors.
        details: String,
    },
    /// Detector failed `Pattern IR` or `max_match_bytes` validation.
    InvalidPattern {
        /// Path of the offending detector file.
        file: PathBuf,
        /// Detector key.
        key: String,
        /// Pattern error.
        source: PatternError,
    },
    /// Duplicate `key` across detector definitions.
    DuplicateDetectorKey(String),
    /// Detector referenced an invalid `dict_ref` identifier.
    InvalidDictionaryRef {
        /// Detector key.
        detector_key: String,
        /// Offending `dict_ref`.
        dict_ref: String,
    },
    /// Referenced dictionary file `dictionaries/<dict_ref>.txt` does not exist.
    MissingDictionary {
        /// Detector key.
        detector_key: String,
        /// Missing `dict_ref`.
        dict_ref: String,
        /// Expected file path.
        path: PathBuf,
    },
    /// Same `dict_ref` is referenced with conflicting compile-time normalization modes.
    ConflictingDictionaryMode {
        /// Offending `dict_ref`.
        dict_ref: String,
        /// Normalization mode of the first reference.
        first_mode: String,
        /// Conflicting normalization mode of a subsequent reference.
        second_mode: String,
    },
    /// Fluent `.ftl` file failed language tag, duplicate, or syntax validation.
    InvalidLocale {
        /// Locale file path.
        file: PathBuf,
        /// Error details.
        details: String,
    },
    /// Required Fluent locale file (`locales/<locale>.ftl`) is missing when `require_locales` is enabled.
    MissingLocaleFile {
        /// Missing BCP-47 locale tag (`"ru"` or `"en"`).
        locale: String,
    },
    /// Required Fluent detector localization message is missing or has an empty value.
    MissingLocaleKey {
        /// Locale tag (`"ru"` or `"en"`).
        locale: String,
        /// Canonical detector key.
        detector_key: String,
        /// Missing or empty Fluent message identifier.
        message_id: String,
    },
    /// Detector failed the L0 test vector gate (`tp` or `fp`).
    TestVectorGateFailed {
        /// Detector key.
        detector_key: String,
        /// Vector group (`"tp"` or `"fp"`).
        kind: &'static str,
        /// Zero-based index inside the vector array.
        index: usize,
        /// Failure explanation.
        reason: String,
    },
    /// Detector count exceeds `MAX_DETECTORS` (`65_535`).
    TooManyDetectors {
        /// Observed count.
        count: usize,
        /// Maximum allowed (`65_535`).
        max: usize,
    },
    /// Invalid signing key file contents.
    InvalidKey(KeyError),
    /// CBOR or zstd encoding failure.
    Encoding(String),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidManifest(msg) => write!(f, "invalid pack.toml: {msg}"),
            Self::NoDetectorsFound => f.write_str("no detector YAML files found under detectors/"),
            Self::InvalidYaml { file, details } => {
                write!(f, "invalid YAML in {}: {details}", file.display())
            }
            Self::InvalidSchema { file, details } => {
                write!(
                    f,
                    "detector.schema.json validation failed for {}: {details}",
                    file.display()
                )
            }
            Self::InvalidPattern { file, key, source } => {
                write!(
                    f,
                    "invalid pattern in {} (key '{key}'): {source}",
                    file.display()
                )
            }
            Self::DuplicateDetectorKey(key) => write!(f, "duplicate detector key '{key}'"),
            Self::InvalidDictionaryRef {
                detector_key,
                dict_ref,
            } => {
                write!(
                    f,
                    "detector '{detector_key}' has invalid dict_ref '{dict_ref}'"
                )
            }
            Self::MissingDictionary {
                detector_key,
                dict_ref,
                path,
            } => {
                write!(
                    f,
                    "detector '{detector_key}' references missing dictionary '{dict_ref}' (expected {})",
                    path.display()
                )
            }
            Self::ConflictingDictionaryMode {
                dict_ref,
                first_mode,
                second_mode,
            } => {
                write!(
                    f,
                    "dictionary '{dict_ref}' referenced with conflicting modes: {first_mode} vs {second_mode}"
                )
            }
            Self::InvalidLocale { file, details } => {
                write!(f, "invalid locale file {}: {details}", file.display())
            }
            Self::MissingLocaleFile { locale } => {
                write!(f, "missing required locale file 'locales/{locale}.ftl'")
            }
            Self::MissingLocaleKey {
                locale,
                detector_key,
                message_id,
            } => {
                write!(
                    f,
                    "missing or empty Fluent message '{message_id}' in locale '{locale}' for detector '{detector_key}'"
                )
            }
            Self::TestVectorGateFailed {
                detector_key,
                kind,
                index,
                reason,
            } => {
                write!(
                    f,
                    "L0 test gate failed for '{detector_key}' ({kind}[{index}]): {reason}"
                )
            }
            Self::TooManyDetectors { count, max } => {
                write!(f, "too many detectors: {count} exceeds maximum {max}")
            }
            Self::InvalidKey(err) => write!(f, "invalid signing key: {err}"),
            Self::Encoding(msg) => write!(f, "pack encoding failed: {msg}"),
        }
    }
}

impl std::error::Error for CompileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidPattern { source, .. } => Some(source),
            Self::InvalidKey(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for CompileError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<KeyError> for CompileError {
    fn from(err: KeyError) -> Self {
        Self::InvalidKey(err)
    }
}

/// Non-fatal diagnostic warning emitted during L0 corpus validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileWarning {
    /// Linear L0 pattern matching skipped because detector requires `"pcre2"`.
    Pcre2MatchingSkipped {
        /// Detector key.
        detector_key: String,
    },
    /// External `CustomValidator` node skipped during L0 corpus gate.
    CustomValidatorSkipped {
        /// Detector key.
        detector_key: String,
        /// Plugin IDs skipped.
        plugin_ids: Vec<String>,
    },
    /// A test vector's validator check was skipped due to absent built-in validators.
    TestVectorValidatorSkipped {
        /// Detector key.
        detector_key: String,
        /// Vector kind (`"tp"`, `"fp"`, or `"tp/fp"`).
        kind: &'static str,
        /// Zero-based index.
        index: usize,
        /// Reason for skipping.
        reason: String,
    },
    /// A contextual, tabular, or non-regex `fp` test vector was deferred from L0 to the L1 `ads-detect` gate.
    TestVectorDeferredToL1 {
        /// Detector key.
        detector_key: String,
        /// Zero-based index inside `tests.fp`.
        vector_index: usize,
        /// Reason for deferring to L1.
        reason: String,
    },
}

impl fmt::Display for CompileWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pcre2MatchingSkipped { detector_key } => {
                write!(
                    f,
                    "[{detector_key}] PCRE2 detector: skipping linear L0 pattern matching"
                )
            }
            Self::CustomValidatorSkipped {
                detector_key,
                plugin_ids,
            } => {
                write!(
                    f,
                    "[{detector_key}] skipping CustomValidator plugins {plugin_ids:?} during L0 gate"
                )
            }
            Self::TestVectorValidatorSkipped {
                detector_key,
                kind,
                index,
                reason,
            } => {
                write!(
                    f,
                    "[{detector_key}] skipped {kind}[{index}] validation: {reason}"
                )
            }
            Self::TestVectorDeferredToL1 {
                detector_key,
                vector_index,
                reason,
            } => {
                write!(
                    f,
                    "[{detector_key}] deferred fp[{vector_index}] to L1 gate: {reason}"
                )
            }
        }
    }
}

//! Error types for workspace configuration, profile/job loading, and scan index operations.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use ads_pack::PackError;
use ads_pattern::PatternError;

/// Errors produced by `ads-config` operations.
#[derive(Debug)]
pub enum ConfigError {
    /// Filesystem I/O failure.
    Io {
        /// Associated filesystem path, if applicable.
        path: Option<PathBuf>,
        /// Underlying OS I/O error.
        source: io::Error,
    },
    /// TOML deserialization or unknown-field rejection error.
    TomlParse {
        /// Associated config file path, if applicable.
        path: Option<PathBuf>,
        /// Human-readable parser diagnostic.
        message: String,
    },
    /// TOML serialization error.
    TomlSerialize {
        /// Human-readable serializer error.
        message: String,
    },
    /// JSON deserialization error.
    JsonParse {
        /// Associated JSON file path, if applicable.
        path: Option<PathBuf>,
        /// Human-readable parser diagnostic.
        message: String,
    },
    /// JSON serialization error.
    JsonSerialize {
        /// Human-readable serializer error.
        message: String,
    },
    /// Config or index `schema_version` does not match the supported version (`1`).
    UnsupportedSchemaVersion {
        /// Associated file path, if applicable.
        path: Option<PathBuf>,
        /// Expected schema version.
        expected: u32,
        /// Actual schema version found in the file.
        actual: u32,
    },
    /// Profile, job, or scan identifier failed path-traversal / syntax validation.
    InvalidId {
        /// Rejected identifier string.
        id: String,
        /// Reason the identifier was rejected.
        reason: String,
    },
    /// Semantic validation error inside a config, trust, profile, or job document.
    InvalidConfig {
        /// Validation failure description.
        reason: String,
    },
    /// Required home/profile environment variable is missing for `Installed` mode.
    MissingHomeDir {
        /// Target platform label (`linux/unix`, `macos`, or `windows`).
        platform: &'static str,
    },
    /// Passphrase key provider mode was configured without supplying a runtime passphrase.
    MissingPassphrase,
    /// Plaintext secret or embedded URI/DSN credentials were found where only a typed reference is allowed.
    PlaintextSecretRejected {
        /// Configuration field or dot-path where the plaintext secret appeared.
        field: String,
        /// Safe diagnostic explanation without echoing the secret value.
        reason: String,
    },
    /// Typed [`crate::SecretRef`] string had an invalid scheme target or syntax.
    InvalidSecretRef {
        /// Rejected reference string (must already carry a known scheme prefix).
        raw: String,
        /// Reason the secret reference was rejected.
        reason: String,
    },
    /// `.adspack` loading or Ed25519 trust verification failed.
    Pack {
        /// Associated `.adspack` file path, if applicable.
        path: Option<PathBuf>,
        /// Underlying pack loader error.
        source: PackError,
    },
    /// User regex pattern failed `ads-pattern` linear compilation or safety validation.
    InvalidPattern {
        /// Key of the user regex rule that failed validation.
        key: String,
        /// Underlying `ads-pattern` error.
        source: PatternError,
    },
    /// Rule group cannot be deleted because one or more profiles still reference it.
    RuleGroupInUse {
        /// Identifier of the rule group being deleted.
        group_id: String,
        /// Sorted identifiers of profiles referencing this rule group.
        profile_ids: Vec<String>,
    },
}

impl ConfigError {
    pub(crate) fn io(path: impl AsRef<Path>, source: io::Error) -> Self {
        Self::Io {
            path: Some(path.as_ref().to_path_buf()),
            source,
        }
    }

    pub(crate) fn pack(path: impl AsRef<Path>, source: PackError) -> Self {
        Self::Pack {
            path: Some(path.as_ref().to_path_buf()),
            source,
        }
    }

    pub(crate) fn with_path(self, path: &Path) -> Self {
        match self {
            Self::UnsupportedSchemaVersion {
                path: None,
                expected,
                actual,
            } => Self::UnsupportedSchemaVersion {
                path: Some(path.to_path_buf()),
                expected,
                actual,
            },
            other => other,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "I/O error at {}: {source}", path.display()),
            Self::Io { path: None, source } => write!(f, "I/O error: {source}"),
            Self::TomlParse {
                path: Some(path),
                message,
            } => write!(f, "failed to parse TOML {}: {message}", path.display()),
            Self::TomlParse {
                path: None,
                message,
            } => write!(f, "failed to parse TOML: {message}"),
            Self::TomlSerialize { message } => write!(f, "failed to serialize TOML: {message}"),
            Self::JsonParse {
                path: Some(path),
                message,
            } => write!(f, "failed to parse JSON {}: {message}", path.display()),
            Self::JsonParse {
                path: None,
                message,
            } => write!(f, "failed to parse JSON: {message}"),
            Self::JsonSerialize { message } => write!(f, "failed to serialize JSON: {message}"),
            Self::UnsupportedSchemaVersion {
                path: Some(path),
                expected,
                actual,
            } => write!(
                f,
                "unsupported schema_version {actual} in {} (expected {expected})",
                path.display()
            ),
            Self::UnsupportedSchemaVersion {
                path: None,
                expected,
                actual,
            } => write!(
                f,
                "unsupported schema_version {actual} (expected {expected})"
            ),
            Self::InvalidId { id, reason } => write!(f, "invalid config id '{id}': {reason}"),
            Self::InvalidConfig { reason } => write!(f, "invalid configuration: {reason}"),
            Self::MissingHomeDir { platform } => {
                write!(f, "cannot determine home directory for {platform}")
            }
            Self::MissingPassphrase => {
                f.write_str("passphrase key provider requires a runtime passphrase")
            }
            Self::PlaintextSecretRejected { field, reason } => {
                write!(f, "plaintext secret rejected in '{field}': {reason}")
            }
            Self::InvalidSecretRef { raw, reason } => {
                write!(f, "invalid secret reference '{raw}': {reason}")
            }
            Self::Pack {
                path: Some(path),
                source,
            } => write!(f, "failed to load pack {}: {source}", path.display()),
            Self::Pack { path: None, source } => write!(f, "pack error: {source}"),
            Self::InvalidPattern { key, source } => {
                write!(f, "invalid pattern for '{key}': {source}")
            }
            Self::RuleGroupInUse {
                group_id,
                profile_ids,
            } => write!(
                f,
                "rule group '{group_id}' is referenced by profiles: {}",
                profile_ids.join(", ")
            ),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Pack { source, .. } => Some(source),
            Self::InvalidPattern { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<io::Error> for ConfigError {
    fn from(source: io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

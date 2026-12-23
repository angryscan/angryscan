//! TUF v1.0.x metadata types, limits, and error definitions.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use ed25519_dalek::VerifyingKey;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::BundleError;
use crate::manifest::{PluginAbi, PluginKind};
use crate::tuf::canonical::to_canonical_json_bytes;

/// Maximum permitted byte length of a TUF `root.json` document (`1 MiB`).
pub const MAX_ROOT_BYTES: usize = 1024 * 1024;

/// Maximum permitted byte length of a TUF `timestamp.json` document (`256 KiB`).
pub const MAX_TIMESTAMP_BYTES: usize = 256 * 1024;

/// Maximum permitted byte length of a TUF `snapshot.json` document (`4 MiB`).
pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum permitted byte length of a TUF `targets.json` document (`8 MiB`).
pub const MAX_TARGETS_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of sequential `N+1.root.json` rotations permitted in a single refresh.
pub const MAX_ROOT_ROTATIONS: usize = 32;

/// Errors produced during TUF v1.0.x verification, transport access, or target installation.
#[derive(Debug)]
pub enum TufError {
    /// OLPC Canonical JSON serialization failed (e.g. float number or control character `U+0000..=U+001F`).
    CanonicalJson(String),
    /// RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) failed parsing or calendar validation.
    InvalidTimestamp(String),
    /// Metadata JSON is malformed or violates TUF v1.0.x schema constraints (`_type`, `spec_version`, `version`, hashes, etc.).
    InvalidMetadata {
        /// TUF role or metadata path.
        role: String,
        /// Diagnostic details.
        details: String,
    },
    /// Envelope `signatures` array contains duplicate `keyid` entries.
    DuplicateKeyId {
        /// TUF role being verified.
        role: String,
        /// Duplicate `keyid`.
        keyid: String,
    },
    /// Declared `keyid` in `root.keys` does not match `sha256(canonical_json(KeySpec))`.
    KeyIdMismatch {
        /// Key ID declared as the map key in `root.keys`.
        keyid: String,
        /// Computed SHA-256 key ID of the key specification.
        computed: String,
    },
    /// Role specifies `threshold == 0` (must be `>= 1`).
    InvalidThreshold {
        /// Role name.
        role: String,
        /// Configured threshold.
        threshold: u64,
    },
    /// Fewer than `threshold` valid unique-key signatures verified over canonical `signed` payload.
    InsufficientSignatures {
        /// Role name.
        role: String,
        /// Number of valid unique-key signatures observed.
        valid: u64,
        /// Required threshold.
        threshold: u64,
    },
    /// Next root metadata skipped or regressed from `prev.version + 1`.
    RootVersionGap {
        /// Expected root version (`prev + 1`).
        expected: u64,
        /// Observed root version in metadata.
        found: u64,
    },
    /// More than [`MAX_ROOT_ROTATIONS`] root updates were offered in one refresh.
    MaxRootRotationsExceeded {
        /// Configured rotation cap.
        max: usize,
    },
    /// Metadata version regressed compared to cached trusted state.
    RollbackDetected {
        /// Role or meta entry name.
        role: String,
        /// Previously trusted version.
        previous: u64,
        /// Newly observed version.
        found: u64,
    },
    /// Previously known metadata entry disappeared from `snapshot.meta`.
    SnapshotMetaRemoved {
        /// Missing metadata filename.
        path: String,
    },
    /// Metadata `expires` timestamp is at or before the current UTC time.
    MetadataExpired {
        /// Role name.
        role: String,
        /// Metadata expiration Unix timestamp (seconds).
        expires_unix: u64,
        /// Current UTC Unix timestamp (seconds).
        now_unix: u64,
    },
    /// Fetched file byte length did not match the trusted metadata `length`.
    LengthMismatch {
        /// Relative path or target name.
        path: String,
        /// Expected byte length.
        expected: u64,
        /// Observed byte length.
        actual: u64,
    },
    /// Fetched file SHA-256 digest did not match the trusted metadata `hashes.sha256`.
    HashMismatch {
        /// Relative path or target name.
        path: String,
        /// Expected hex SHA-256 digest.
        expected: String,
        /// Observed hex SHA-256 digest.
        actual: String,
    },
    /// Metadata or target stream exceeded its configured maximum byte limit.
    SizeLimitExceeded {
        /// Relative path or role name.
        path: String,
        /// Enforced byte limit.
        max_bytes: u64,
    },
    /// Target name failed strict single-segment `.adsbundle` validation.
    UnsafeTargetName(String),
    /// Requested target does not exist in `targets.json`.
    TargetNotFound(String),
    /// Requested metadata or target path was not found in the transport.
    NotFound(String),
    /// Transport-level error (e.g. unsafe path, symlink refusal, or external transport error).
    Transport(String),
    /// Bootstrap `root.json` did not satisfy trust anchor authorization.
    UnauthorizedBootstrapRoot(String),
    /// Verified `.adsbundle` `index.json` modules did not match `targets.json` `custom` descriptors.
    BundleMetadataMismatch(String),
    /// `.adsbundle` cryptographic or archive verification error.
    Bundle(BundleError),
    /// Filesystem I/O error.
    Io(io::Error),
}

impl fmt::Display for TufError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CanonicalJson(msg) => write!(f, "OLPC canonical JSON error: {msg}"),
            Self::InvalidTimestamp(msg) => write!(f, "invalid RFC 3339 UTC timestamp: {msg}"),
            Self::InvalidMetadata { role, details } => {
                write!(f, "invalid TUF metadata for '{role}': {details}")
            }
            Self::DuplicateKeyId { role, keyid } => {
                write!(f, "duplicate signature keyid '{keyid}' in TUF '{role}'")
            }
            Self::KeyIdMismatch { keyid, computed } => {
                write!(
                    f,
                    "TUF root keyid mismatch: declared '{keyid}', computed '{computed}'"
                )
            }
            Self::InvalidThreshold { role, threshold } => {
                write!(
                    f,
                    "invalid TUF threshold {threshold} for role '{role}' (must be >= 1)"
                )
            }
            Self::InsufficientSignatures {
                role,
                valid,
                threshold,
            } => write!(
                f,
                "insufficient valid TUF signatures for '{role}': got {valid}, need {threshold}"
            ),
            Self::RootVersionGap { expected, found } => {
                write!(
                    f,
                    "TUF root version gap: expected version {expected}, found {found}"
                )
            }
            Self::MaxRootRotationsExceeded { max } => {
                write!(f, "TUF root rotation chain exceeded maximum of {max} steps")
            }
            Self::RollbackDetected {
                role,
                previous,
                found,
            } => write!(
                f,
                "TUF rollback detected for '{role}': cached version {previous}, found {found}"
            ),
            Self::SnapshotMetaRemoved { path } => {
                write!(
                    f,
                    "TUF snapshot rollback: previously tracked metadata '{path}' was removed"
                )
            }
            Self::MetadataExpired {
                role,
                expires_unix,
                now_unix,
            } => write!(
                f,
                "TUF '{role}' metadata expired at {expires_unix} (now {now_unix})"
            ),
            Self::LengthMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "TUF length mismatch for '{path}': expected {expected} bytes, got {actual}"
            ),
            Self::HashMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "TUF SHA-256 mismatch for '{path}': expected {expected}, got {actual}"
            ),
            Self::SizeLimitExceeded { path, max_bytes } => {
                write!(
                    f,
                    "TUF payload '{path}' exceeded maximum size of {max_bytes} bytes"
                )
            }
            Self::UnsafeTargetName(name) => write!(f, "unsafe TUF target name: '{name}'"),
            Self::TargetNotFound(name) => {
                write!(f, "TUF target '{name}' not found in targets.json")
            }
            Self::NotFound(path) => write!(f, "TUF resource not found: '{path}'"),
            Self::Transport(msg) => write!(f, "TUF transport error: {msg}"),
            Self::UnauthorizedBootstrapRoot(msg) => {
                write!(f, "unauthorized bootstrap TUF root.json: {msg}")
            }
            Self::BundleMetadataMismatch(msg) => {
                write!(f, "TUF target custom metadata mismatch: {msg}")
            }
            Self::Bundle(err) => write!(f, "TUF bundle verification error: {err}"),
            Self::Io(err) => write!(f, "TUF I/O error: {err}"),
        }
    }
}

impl std::error::Error for TufError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bundle(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for TufError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<BundleError> for TufError {
    fn from(err: BundleError) -> Self {
        Self::Bundle(err)
    }
}

/// Signed TUF metadata envelope (`signatures` + `signed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope<T> {
    /// Detached Ed25519 signatures over OLPC Canonical JSON of `signed`.
    pub signatures: Vec<TufSignature>,
    /// Signed TUF role metadata object.
    pub signed: T,
}

/// Single signature entry inside [`SignedEnvelope::signatures`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufSignature {
    /// Lowercase hex SHA-256 key identifier (`compute_keyid`).
    pub keyid: String,
    /// Hex-encoded 64-byte Ed25519 signature.
    pub sig: String,
}

/// Public key payload inside [`KeySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyVal {
    /// Hex-encoded 32-byte Ed25519 public key.
    pub public: String,
}

/// TUF v1.0.x Ed25519 public key specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySpec {
    /// Key algorithm type (must be `"ed25519"`).
    pub keytype: String,
    /// Signature scheme (must be `"ed25519"`).
    pub scheme: String,
    /// Public key value container.
    pub keyval: KeyVal,
}

impl KeySpec {
    /// Parses and validates this key specification as a 32-byte Ed25519 [`VerifyingKey`].
    pub fn to_verifying_key(&self) -> Result<VerifyingKey, TufError> {
        if self.keytype != "ed25519" || self.scheme != "ed25519" {
            return Err(TufError::InvalidMetadata {
                role: String::from("root"),
                details: format!(
                    "unsupported keytype/scheme '{}/{}' (only ed25519/ed25519 is supported)",
                    self.keytype, self.scheme
                ),
            });
        }
        let bytes = decode_hex_fixed::<32>(&self.keyval.public).ok_or_else(|| {
            TufError::InvalidMetadata {
                role: String::from("root"),
                details: String::from("invalid 32-byte hex Ed25519 public key"),
            }
        })?;
        VerifyingKey::from_bytes(&bytes).map_err(|_| TufError::InvalidMetadata {
            role: String::from("root"),
            details: String::from("invalid Ed25519 public key point"),
        })
    }
}

/// Computes the TUF v1.0.x `keyid` as lowercase hex `sha256(canonical_json(key_spec))`.
pub fn compute_keyid(key_spec: &KeySpec) -> Result<String, TufError> {
    let canonical = to_canonical_json_bytes(key_spec)?;
    Ok(hex::encode(Sha256::digest(&canonical)))
}

/// Role key authorization and signature threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    /// Authorized `keyid`s for this role.
    pub keyids: Vec<String>,
    /// Minimum number of valid unique-key signatures required (`>= 1`).
    pub threshold: u64,
}

/// Top-level role definitions inside [`RootMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRoles {
    /// Root role delegation.
    pub root: RoleSpec,
    /// Timestamp role delegation.
    pub timestamp: RoleSpec,
    /// Snapshot role delegation.
    pub snapshot: RoleSpec,
    /// Targets role delegation.
    pub targets: RoleSpec,
}

/// TUF v1.0.x `root.json` signed metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootMetadata {
    /// Role type discriminator (must be `"root"`).
    #[serde(rename = "_type")]
    pub role_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.<digits>"`).
    pub spec_version: String,
    /// Strictly positive monotonically increasing version (`>= 1`).
    pub version: u64,
    /// RFC 3339 UTC expiration timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub expires: String,
    /// Whether snapshot/targets/target paths use consistent-snapshot version/hash prefixes.
    pub consistent_snapshot: bool,
    /// Map of `keyid -> KeySpec`.
    pub keys: BTreeMap<String, KeySpec>,
    /// Top-level role delegations.
    pub roles: RootRoles,
}

/// SHA-256 hash container required on snapshot, targets, and target entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufHashes {
    /// Hex-encoded 32-byte SHA-256 digest.
    pub sha256: String,
}

/// Metadata entry inside [`TimestampMetadata::meta`] (e.g. `"snapshot.json"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampMetaFile {
    /// Expected snapshot metadata version (`>= 1`).
    pub version: u64,
    /// Exact expected byte length.
    pub length: u64,
    /// Required SHA-256 digest.
    pub hashes: TufHashes,
}

/// TUF v1.0.x `timestamp.json` signed metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampMetadata {
    /// Role type discriminator (must be `"timestamp"`).
    #[serde(rename = "_type")]
    pub role_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.<digits>"`).
    pub spec_version: String,
    /// Strictly positive monotonically increasing version (`>= 1`).
    pub version: u64,
    /// RFC 3339 UTC expiration timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub expires: String,
    /// Tracked metadata files (must contain `"snapshot.json"`).
    pub meta: BTreeMap<String, TimestampMetaFile>,
}

/// Metadata entry inside [`SnapshotMetadata::meta`] (e.g. `"targets.json"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetaFile {
    /// Expected targets metadata version (`>= 1`).
    pub version: u64,
    /// Exact expected byte length.
    pub length: u64,
    /// Required SHA-256 digest.
    pub hashes: TufHashes,
}

/// TUF v1.0.x `snapshot.json` signed metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    /// Role type discriminator (must be `"snapshot"`).
    #[serde(rename = "_type")]
    pub role_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.<digits>"`).
    pub spec_version: String,
    /// Strictly positive monotonically increasing version (`>= 1`).
    pub version: u64,
    /// RFC 3339 UTC expiration timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub expires: String,
    /// Tracked metadata files (must contain `"targets.json"`).
    pub meta: BTreeMap<String, SnapshotMetaFile>,
}

/// Module descriptor embedded in `targets.json` `custom.modules` for `.adsbundle` targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufModuleDescriptor {
    /// Unique module identifier.
    pub id: String,
    /// Semantic version.
    pub version: Version,
    /// Module kind.
    pub kind: PluginKind,
    /// Module ABI (`wasm-wit` or `native-c-abi`).
    pub abi: PluginAbi,
    /// Target triple (or `"wasm32-wasip2"`).
    pub target_triple: String,
    /// Compatible core version requirement.
    pub requires_core: VersionReq,
}

/// Custom metadata payload attached to an `.adsbundle` entry in `targets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetBundleCustom {
    /// Modules expected to be declared in the `.adsbundle`'s signed `index.json`.
    pub modules: Vec<TufModuleDescriptor>,
}

/// Target file entry inside [`TargetsMetadata::targets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetFileMeta {
    /// Exact expected target file byte length.
    pub length: u64,
    /// Required SHA-256 digest.
    pub hashes: TufHashes,
    /// Optional `.adsbundle` module descriptors for double-verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<TargetBundleCustom>,
}

/// TUF v1.0.x `targets.json` signed metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsMetadata {
    /// Role type discriminator (must be `"targets"`).
    #[serde(rename = "_type")]
    pub role_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.<digits>"`).
    pub spec_version: String,
    /// Strictly positive monotonically increasing version (`>= 1`).
    pub version: u64,
    /// RFC 3339 UTC expiration timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub expires: String,
    /// Target files keyed by strict `.adsbundle` basename.
    pub targets: BTreeMap<String, TargetFileMeta>,
}

/// Raw JSON bytes for all four verified TUF top-level metadata files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufMetadataRaw {
    /// Raw verified `root.json` bytes.
    pub root: Vec<u8>,
    /// Raw verified `timestamp.json` bytes.
    pub timestamp: Vec<u8>,
    /// Raw verified `snapshot.json` bytes.
    pub snapshot: Vec<u8>,
    /// Raw verified `targets.json` bytes.
    pub targets: Vec<u8>,
}

/// Complete set of verified TUF metadata (both raw JSON bytes and parsed structs)
/// suitable for atomic persistence by higher layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufMetadataBundle {
    /// Raw JSON bytes of the four verified roles.
    pub raw: TufMetadataRaw,
    /// Parsed `root.json`.
    pub root: RootMetadata,
    /// Parsed `timestamp.json`.
    pub timestamp: TimestampMetadata,
    /// Parsed `snapshot.json`.
    pub snapshot: SnapshotMetadata,
    /// Parsed `targets.json`.
    pub targets: TargetsMetadata,
}

pub(crate) fn is_supported_spec_version(version: &str) -> bool {
    if version == "1.0" {
        return true;
    }
    if let Some(patch) = version.strip_prefix("1.0.") {
        return !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

pub(crate) fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    if hex_str.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(hex_str, &mut out).ok()?;
    Some(out)
}

pub(crate) fn is_valid_sha256_hex(hex_str: &str) -> bool {
    decode_hex_fixed::<32>(hex_str).is_some()
}

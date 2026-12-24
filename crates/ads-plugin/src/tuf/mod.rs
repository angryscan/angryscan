//! Pure-Rust TUF v1.0.x core verifier, transport abstraction, and static repository builder.
//!
//! Zero network, TLS, async, or RNG dependencies — operates purely on Ed25519 signatures,
//! SHA-256 digests, OLPC Canonical JSON, and explicit UTC timestamps.

pub mod builder;
pub mod canonical;
pub mod client;
pub mod rfc3339;
pub mod transport;
pub mod types;

pub use canonical::{canonical_json_bytes, to_canonical_json_bytes};
pub use client::{TufClient, validate_target_name, verify_bootstrap_root};
pub use rfc3339::{format_rfc3339_utc, parse_rfc3339_utc};
pub use transport::{FileTufTransport, TufTransport};
pub use types::{
    KeySpec, KeyVal, MAX_ROOT_BYTES, MAX_ROOT_ROTATIONS, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES,
    MAX_TIMESTAMP_BYTES, RoleSpec, RootMetadata, RootRoles, SignedEnvelope, SnapshotMetaFile,
    SnapshotMetadata, TargetBundleCustom, TargetFileMeta, TargetsMetadata, TimestampMetaFile,
    TimestampMetadata, TufError, TufHashes, TufMetadataBundle, TufMetadataRaw, TufModuleDescriptor,
    TufSignature, compute_keyid,
};

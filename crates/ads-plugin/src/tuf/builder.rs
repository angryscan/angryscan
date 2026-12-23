//! Public pure-Rust TUF v1.0.x metadata and static repository builder (0 RNG dependencies).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::tuf::canonical::to_canonical_json_bytes;
use crate::tuf::client::validate_target_name;
use crate::tuf::rfc3339::format_rfc3339_utc;
use crate::tuf::types::{
    KeySpec, KeyVal, RoleSpec, RootMetadata, RootRoles, SignedEnvelope, SnapshotMetaFile,
    SnapshotMetadata, TargetBundleCustom, TargetFileMeta, TargetsMetadata, TimestampMetaFile,
    TimestampMetadata, TufError, TufHashes, TufSignature, compute_keyid,
};

const TUF_SPEC_VERSION: &str = "1.0.31";

/// Signing keys and threshold configuration for a single TUF top-level role.
#[derive(Debug, Clone, Copy)]
pub struct RoleKeys<'a> {
    /// Signing keys authorized for the role.
    pub keys: &'a [&'a SigningKey],
    /// Minimum required valid signatures (`>= 1`).
    pub threshold: u64,
}

/// Builds a TUF Ed25519 [`KeySpec`] from a [`VerifyingKey`].
#[must_use]
pub fn key_spec_from_verifying_key(vk: &VerifyingKey) -> KeySpec {
    KeySpec {
        keytype: String::from("ed25519"),
        scheme: String::from("ed25519"),
        keyval: KeyVal {
            public: hex::encode(vk.as_bytes()),
        },
    }
}

/// Builds a TUF Ed25519 [`KeySpec`] from a [`SigningKey`].
#[must_use]
pub fn key_spec_from_signing_key(sk: &SigningKey) -> KeySpec {
    key_spec_from_verifying_key(&sk.verifying_key())
}

/// Signs any TUF role metadata struct over its OLPC Canonical JSON representation
/// and serializes the resulting [`SignedEnvelope`].
pub fn sign_metadata<T: Serialize>(
    signed: T,
    signing_keys: &[&SigningKey],
) -> Result<Vec<u8>, TufError> {
    let canonical = to_canonical_json_bytes(&signed)?;
    let mut signatures = Vec::with_capacity(signing_keys.len());
    let mut seen_keyids = BTreeSet::new();

    for sk in signing_keys {
        let key_spec = key_spec_from_signing_key(sk);
        let keyid = compute_keyid(&key_spec)?;
        if !seen_keyids.insert(keyid.clone()) {
            continue;
        }
        let sig = sk.sign(&canonical);
        signatures.push(TufSignature {
            keyid,
            sig: hex::encode(sig.to_bytes()),
        });
    }

    let envelope = SignedEnvelope { signatures, signed };
    serde_json::to_vec(&envelope).map_err(|e| TufError::InvalidMetadata {
        role: String::from("envelope"),
        details: e.to_string(),
    })
}

fn register_role_keys(
    role_name: &str,
    role: RoleKeys<'_>,
    all_keys: &mut BTreeMap<String, KeySpec>,
) -> Result<RoleSpec, TufError> {
    if role.threshold < 1 {
        return Err(TufError::InvalidThreshold {
            role: role_name.to_owned(),
            threshold: role.threshold,
        });
    }
    let mut keyids = Vec::with_capacity(role.keys.len());
    let mut seen = BTreeSet::new();
    for sk in role.keys {
        let spec = key_spec_from_signing_key(sk);
        let keyid = compute_keyid(&spec)?;
        all_keys.insert(keyid.clone(), spec);
        if seen.insert(keyid.clone()) {
            keyids.push(keyid);
        }
    }
    Ok(RoleSpec {
        keyids,
        threshold: role.threshold,
    })
}

/// Constructs a [`RootMetadata`] document with explicit role keys, thresholds, and expiration.
pub fn build_root_metadata(
    version: u64,
    expires_unix_secs: u64,
    consistent_snapshot: bool,
    root: RoleKeys<'_>,
    timestamp: RoleKeys<'_>,
    snapshot: RoleKeys<'_>,
    targets: RoleKeys<'_>,
) -> Result<RootMetadata, TufError> {
    let mut keys = BTreeMap::new();
    let root_role = register_role_keys("root", root, &mut keys)?;
    let timestamp_role = register_role_keys("timestamp", timestamp, &mut keys)?;
    let snapshot_role = register_role_keys("snapshot", snapshot, &mut keys)?;
    let targets_role = register_role_keys("targets", targets, &mut keys)?;

    Ok(RootMetadata {
        role_type: String::from("root"),
        spec_version: String::from(TUF_SPEC_VERSION),
        version,
        expires: format_rfc3339_utc(expires_unix_secs),
        consistent_snapshot,
        keys,
        roles: RootRoles {
            root: root_role,
            timestamp: timestamp_role,
            snapshot: snapshot_role,
            targets: targets_role,
        },
    })
}

/// Computes a [`TargetFileMeta`] (`length` + lowercase hex `sha256`) from raw target bytes.
#[must_use]
pub fn target_file_meta_from_bytes(
    bytes: &[u8],
    custom: Option<TargetBundleCustom>,
) -> TargetFileMeta {
    TargetFileMeta {
        length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        hashes: TufHashes {
            sha256: hex::encode(Sha256::digest(bytes)),
        },
        custom,
    }
}

/// Constructs a [`TargetsMetadata`] document.
#[must_use]
pub fn build_targets_metadata(
    version: u64,
    expires_unix_secs: u64,
    targets: BTreeMap<String, TargetFileMeta>,
) -> TargetsMetadata {
    TargetsMetadata {
        role_type: String::from("targets"),
        spec_version: String::from(TUF_SPEC_VERSION),
        version,
        expires: format_rfc3339_utc(expires_unix_secs),
        targets,
    }
}

/// Constructs a [`SnapshotMetadata`] document referencing `targets.json`.
#[must_use]
pub fn build_snapshot_metadata(
    version: u64,
    expires_unix_secs: u64,
    targets_version: u64,
    targets_bytes: &[u8],
) -> SnapshotMetadata {
    let mut meta = BTreeMap::new();
    meta.insert(
        String::from("targets.json"),
        SnapshotMetaFile {
            version: targets_version,
            length: u64::try_from(targets_bytes.len()).unwrap_or(u64::MAX),
            hashes: TufHashes {
                sha256: hex::encode(Sha256::digest(targets_bytes)),
            },
        },
    );
    SnapshotMetadata {
        role_type: String::from("snapshot"),
        spec_version: String::from(TUF_SPEC_VERSION),
        version,
        expires: format_rfc3339_utc(expires_unix_secs),
        meta,
    }
}

/// Constructs a [`TimestampMetadata`] document referencing `snapshot.json`.
#[must_use]
pub fn build_timestamp_metadata(
    version: u64,
    expires_unix_secs: u64,
    snapshot_version: u64,
    snapshot_bytes: &[u8],
) -> TimestampMetadata {
    let mut meta = BTreeMap::new();
    meta.insert(
        String::from("snapshot.json"),
        TimestampMetaFile {
            version: snapshot_version,
            length: u64::try_from(snapshot_bytes.len()).unwrap_or(u64::MAX),
            hashes: TufHashes {
                sha256: hex::encode(Sha256::digest(snapshot_bytes)),
            },
        },
    );
    TimestampMetadata {
        role_type: String::from("timestamp"),
        spec_version: String::from(TUF_SPEC_VERSION),
        version,
        expires: format_rfc3339_utc(expires_unix_secs),
        meta,
    }
}

/// Writes a complete static TUF repository layout (`metadata/` and `targets/`) to `repo_dir`.
///
/// When `consistent_snapshot` is `true`, writes `metadata/{v}.snapshot.json`,
/// `metadata/{v}.targets.json`, and `targets/{sha256}.{filename}`.
/// When `consistent_snapshot` is `false`, writes `metadata/snapshot.json`,
/// `metadata/targets.json`, and `targets/{filename}`.
#[allow(clippy::too_many_arguments)]
pub fn write_static_repo(
    repo_dir: &Path,
    consistent_snapshot: bool,
    root_versions: &[(u64, &[u8])],
    timestamp_bytes: &[u8],
    snapshot_version: u64,
    snapshot_bytes: &[u8],
    targets_version: u64,
    targets_bytes: &[u8],
    targets: &[(&str, &[u8])],
) -> Result<(), TufError> {
    for (name, _) in targets {
        validate_target_name(name)?;
    }

    let metadata_dir = repo_dir.join("metadata");
    let targets_dir = repo_dir.join("targets");
    std::fs::create_dir_all(&metadata_dir)?;
    std::fs::create_dir_all(&targets_dir)?;

    for (ver, bytes) in root_versions {
        std::fs::write(metadata_dir.join(format!("{ver}.root.json")), bytes)?;
    }
    std::fs::write(metadata_dir.join("timestamp.json"), timestamp_bytes)?;

    if consistent_snapshot {
        std::fs::write(
            metadata_dir.join(format!("{snapshot_version}.snapshot.json")),
            snapshot_bytes,
        )?;
        std::fs::write(
            metadata_dir.join(format!("{targets_version}.targets.json")),
            targets_bytes,
        )?;
        for (name, bytes) in targets {
            let sha = hex::encode(Sha256::digest(bytes));
            std::fs::write(targets_dir.join(format!("{sha}.{name}")), bytes)?;
        }
    } else {
        std::fs::write(metadata_dir.join("snapshot.json"), snapshot_bytes)?;
        std::fs::write(metadata_dir.join("targets.json"), targets_bytes)?;
        for (name, bytes) in targets {
            std::fs::write(targets_dir.join(name), bytes)?;
        }
    }

    Ok(())
}

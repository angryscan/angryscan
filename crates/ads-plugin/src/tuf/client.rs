//! TUF v1.0.x client verifier (§5.3–5.7) and double-verified `.adsbundle` target installer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::Signature;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::manifest::{PluginAbi, PluginKind};
use crate::registry::{
    BundleStreamLimits, InstalledBundle, MAX_REGISTRY_INDEX_BYTES, RegistryIndex,
    RegistryTrustStore, install_adsbundle_to_modules_dir_with_index_check, is_safe_single_segment,
};
use crate::tuf::canonical::canonical_json_bytes;
use crate::tuf::rfc3339::parse_rfc3339_utc;
use crate::tuf::transport::TufTransport;
use crate::tuf::types::{
    KeySpec, MAX_ROOT_BYTES, MAX_ROOT_ROTATIONS, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES,
    MAX_TIMESTAMP_BYTES, RoleSpec, RootMetadata, SnapshotMetadata, TargetBundleCustom,
    TargetsMetadata, TimestampMetadata, TufError, TufMetadataBundle, TufMetadataRaw, TufSignature,
    decode_hex_fixed, is_supported_spec_version, is_valid_sha256_hex,
};

static TARGET_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Validates a target name as a strict single-segment `.adsbundle` filename before any transport call.
pub fn validate_target_name(target_name: &str) -> Result<(), TufError> {
    if !is_safe_single_segment(target_name)
        || !target_name.ends_with(".adsbundle")
        || target_name == ".adsbundle"
    {
        return Err(TufError::UnsafeTargetName(target_name.to_owned()));
    }
    Ok(())
}

/// Verifies a bootstrap `root.json` against its own root threshold and trust anchors.
///
/// When `trust_root_unverified` is `false`, requires at least one valid root signing key to match
/// `explicit_pubkey` (if provided) or `trust_store.contains_verifying_key_bytes` (otherwise).
pub fn verify_bootstrap_root(
    root_bytes: &[u8],
    trust_store: &RegistryTrustStore,
    explicit_pubkey: Option<&[u8; 32]>,
    trust_root_unverified: bool,
) -> Result<RootMetadata, TufError> {
    if root_bytes.len() > MAX_ROOT_BYTES {
        return Err(TufError::SizeLimitExceeded {
            path: String::from("root.json"),
            max_bytes: MAX_ROOT_BYTES as u64,
        });
    }

    let envelope = parse_signed_envelope::<RootMetadata>(root_bytes, "root")?;
    validate_root_metadata(&envelope.signed, &envelope.raw_signed)?;
    let valid_pubkeys = verify_envelope_signatures(
        &envelope.signatures,
        &envelope.canonical_signed,
        &envelope.signed.roles.root,
        &envelope.signed.keys,
        "root",
    )?;

    if !trust_root_unverified {
        let authorized = if let Some(expected_pk) = explicit_pubkey {
            valid_pubkeys.iter().any(|pk| pk == expected_pk)
        } else {
            valid_pubkeys
                .iter()
                .any(|pk| trust_store.contains_verifying_key_bytes(pk))
        };
        if !authorized {
            return Err(TufError::UnauthorizedBootstrapRoot(String::from(
                "no valid root signing key matched the configured trust store or explicit pubkey",
            )));
        }
    }

    Ok(envelope.signed)
}

/// Stateful TUF v1.0.x client maintaining verified root/timestamp/snapshot/targets metadata.
#[derive(Debug, Clone)]
pub struct TufClient {
    root_raw: Vec<u8>,
    root: RootMetadata,
    timestamp_raw: Option<Vec<u8>>,
    timestamp: Option<TimestampMetadata>,
    snapshot_raw: Option<Vec<u8>>,
    snapshot: Option<SnapshotMetadata>,
    targets_raw: Option<Vec<u8>>,
    targets: Option<TargetsMetadata>,
}

impl TufClient {
    /// Bootstraps a new [`TufClient`] from an initial `root.json`, enforcing self-signature
    /// and trust-anchor verification unless `trust_root_unverified` is `true`.
    pub fn from_bootstrap_root(
        root_bytes: Vec<u8>,
        trust_store: &RegistryTrustStore,
        explicit_pubkey: Option<&[u8; 32]>,
        trust_root_unverified: bool,
    ) -> Result<Self, TufError> {
        let root = verify_bootstrap_root(
            &root_bytes,
            trust_store,
            explicit_pubkey,
            trust_root_unverified,
        )?;
        Ok(Self {
            root_raw: root_bytes,
            root,
            timestamp_raw: None,
            timestamp: None,
            snapshot_raw: None,
            snapshot: None,
            targets_raw: None,
            targets: None,
        })
    }

    /// Restores a [`TufClient`] from an already-pinned trusted `root.json`.
    pub fn from_trusted_root(root_bytes: Vec<u8>) -> Result<Self, TufError> {
        let root = verify_bootstrap_root(&root_bytes, &RegistryTrustStore::empty(), None, true)?;
        Ok(Self {
            root_raw: root_bytes,
            root,
            timestamp_raw: None,
            timestamp: None,
            snapshot_raw: None,
            snapshot: None,
            targets_raw: None,
            targets: None,
        })
    }

    /// Restores a [`TufClient`] from previously persisted raw JSON metadata buffers,
    /// cryptographically verifying the full chain (`root` -> `timestamp` -> `snapshot` -> `targets`)
    /// without checking `expires` so expired caches can be refreshed.
    pub fn from_cached_raw(raw: TufMetadataRaw) -> Result<Self, TufError> {
        let root = verify_bootstrap_root(&raw.root, &RegistryTrustStore::empty(), None, true)?;
        let timestamp = verify_timestamp_bytes(&root, "timestamp.json", &raw.timestamp)?;
        let snapshot = verify_snapshot_bytes(&root, &timestamp, "snapshot.json", &raw.snapshot)?;
        let targets = verify_targets_bytes(&root, &snapshot, "targets.json", &raw.targets)?;

        Ok(Self {
            root_raw: raw.root,
            root,
            timestamp_raw: Some(raw.timestamp),
            timestamp: Some(timestamp),
            snapshot_raw: Some(raw.snapshot),
            snapshot: Some(snapshot),
            targets_raw: Some(raw.targets),
            targets: Some(targets),
        })
    }

    /// Restores a [`TufClient`] from a previously persisted [`TufMetadataBundle`],
    /// verifying all four raw JSON metadata documents and ensuring the parsed fields match.
    pub fn from_cached_bundle(bundle: TufMetadataBundle) -> Result<Self, TufError> {
        let client = Self::from_cached_raw(bundle.raw)?;
        if client.root != bundle.root {
            return Err(TufError::InvalidMetadata {
                role: String::from("root"),
                details: String::from("parsed root metadata does not match raw root.json"),
            });
        }
        if client.timestamp.as_ref() != Some(&bundle.timestamp) {
            return Err(TufError::InvalidMetadata {
                role: String::from("timestamp"),
                details: String::from(
                    "parsed timestamp metadata does not match raw timestamp.json",
                ),
            });
        }
        if client.snapshot.as_ref() != Some(&bundle.snapshot) {
            return Err(TufError::InvalidMetadata {
                role: String::from("snapshot"),
                details: String::from("parsed snapshot metadata does not match raw snapshot.json"),
            });
        }
        if client.targets.as_ref() != Some(&bundle.targets) {
            return Err(TufError::InvalidMetadata {
                role: String::from("targets"),
                details: String::from("parsed targets metadata does not match raw targets.json"),
            });
        }
        Ok(client)
    }

    /// Returns the currently trusted [`RootMetadata`].
    #[must_use]
    pub const fn root(&self) -> &RootMetadata {
        &self.root
    }

    /// Returns the currently cached [`TimestampMetadata`], if any.
    #[must_use]
    pub const fn timestamp(&self) -> Option<&TimestampMetadata> {
        self.timestamp.as_ref()
    }

    /// Returns the currently cached [`SnapshotMetadata`], if any.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&SnapshotMetadata> {
        self.snapshot.as_ref()
    }

    /// Returns the currently cached [`TargetsMetadata`], if any.
    #[must_use]
    pub const fn targets(&self) -> Option<&TargetsMetadata> {
        self.targets.as_ref()
    }

    /// Returns the complete [`TufMetadataBundle`] if all four roles are populated.
    #[must_use]
    pub fn metadata_bundle(&self) -> Option<TufMetadataBundle> {
        Some(TufMetadataBundle {
            raw: TufMetadataRaw {
                root: self.root_raw.clone(),
                timestamp: self.timestamp_raw.clone()?,
                snapshot: self.snapshot_raw.clone()?,
                targets: self.targets_raw.clone()?,
            },
            root: self.root.clone(),
            timestamp: self.timestamp.clone()?,
            snapshot: self.snapshot.clone()?,
            targets: self.targets.clone()?,
        })
    }

    /// Executes the full TUF v1.0.x metadata refresh workflow (§5.3–5.6) without mutating
    /// existing trusted state if any verification step fails.
    pub fn refresh(
        &mut self,
        transport: &dyn TufTransport,
        now_unix_secs: u64,
    ) -> Result<TufMetadataBundle, TufError> {
        let (cur_root, cur_root_raw, ts_or_snap_role_changed) =
            refresh_root(&self.root, &self.root_raw, transport, now_unix_secs)?;

        // TUF §5.3.11: Reset cached timestamp/snapshot if either role's keyids or threshold changed.
        let cached_ts = if ts_or_snap_role_changed {
            None
        } else {
            self.timestamp.as_ref()
        };
        let cached_ts_raw = if ts_or_snap_role_changed {
            None
        } else {
            self.timestamp_raw.as_deref()
        };
        let cached_snap = if ts_or_snap_role_changed {
            None
        } else {
            self.snapshot.as_ref()
        };

        let (ts_meta, ts_raw) = refresh_timestamp(
            &cur_root,
            cached_ts,
            cached_ts_raw,
            cached_snap,
            transport,
            now_unix_secs,
        )?;
        let (snap_meta, snap_raw) =
            refresh_snapshot(&cur_root, &ts_meta, cached_snap, transport, now_unix_secs)?;
        let (targets_meta, targets_raw) = refresh_targets(
            &cur_root,
            &snap_meta,
            self.targets.as_ref(),
            self.targets_raw.as_deref(),
            transport,
            now_unix_secs,
        )?;

        // Commit updated state atomically only after every verification check succeeded.
        self.root_raw.clone_from(&cur_root_raw);
        self.root = cur_root.clone();
        self.timestamp_raw = Some(ts_raw.clone());
        self.timestamp = Some(ts_meta.clone());
        self.snapshot_raw = Some(snap_raw.clone());
        self.snapshot = Some(snap_meta.clone());
        self.targets_raw = Some(targets_raw.clone());
        self.targets = Some(targets_meta.clone());

        Ok(TufMetadataBundle {
            raw: TufMetadataRaw {
                root: cur_root_raw,
                timestamp: ts_raw,
                snapshot: snap_raw,
                targets: targets_raw,
            },
            root: cur_root,
            timestamp: ts_meta,
            snapshot: snap_meta,
            targets: targets_meta,
        })
    }

    /// Streams, hashes, double-verifies (TUF target hash + `.adsbundle` `index.sig` + `custom`
    /// module descriptors), and installs `target_name` into `modules_dir`.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_and_install_target(
        &self,
        target_name: &str,
        transport: &dyn TufTransport,
        modules_dir: &Path,
        staging_dir: &Path,
        trust_store: &RegistryTrustStore,
        limits: &BundleStreamLimits,
        now_unix_secs: u64,
    ) -> Result<InstalledBundle, TufError> {
        // Validate target name strictly BEFORE any transport or filesystem interaction.
        validate_target_name(target_name)?;

        // TUF §5.7 freeze protection: require all 4 roles to be present and unexpired at
        // `now_unix_secs` before contacting the transport (important when restored from cache).
        let targets = self.ensure_all_roles_unexpired(now_unix_secs)?;

        let target_meta = targets
            .targets
            .get(target_name)
            .ok_or_else(|| TufError::TargetNotFound(target_name.to_owned()))?;

        let rel_path = if self.root.consistent_snapshot {
            format!(
                "targets/{}.{target_name}",
                target_meta.hashes.sha256.to_ascii_lowercase()
            )
        } else {
            format!("targets/{target_name}")
        };

        // Pre-transport upper bound check against BundleStreamLimits to avoid downloading
        // arbitrarily large archives that would fail bundle streaming limits anyway.
        let max_archive_bytes = max_bundle_archive_bytes(limits);
        if target_meta.length > max_archive_bytes {
            return Err(TufError::SizeLimitExceeded {
                path: rel_path,
                max_bytes: max_archive_bytes,
            });
        }

        std::fs::create_dir_all(staging_dir)?;
        let (temp_guard, file) = TempFileGuard::create_in(staging_dir)?;
        let (written_bytes, actual_sha256) = {
            let mut hashing_writer = HashingWriter::new(file, target_meta.length);
            let reported = match transport.fetch_target_to_writer(
                &rel_path,
                target_meta.length,
                &mut hashing_writer,
            ) {
                Ok(n) => n,
                Err(_) if hashing_writer.limit_exceeded => {
                    return Err(TufError::SizeLimitExceeded {
                        path: rel_path,
                        max_bytes: target_meta.length,
                    });
                }
                Err(err) => return Err(err),
            };
            hashing_writer.flush()?;
            let (written, sha) = hashing_writer.finish();
            if reported != written {
                return Err(TufError::LengthMismatch {
                    path: rel_path,
                    expected: written,
                    actual: reported,
                });
            }
            (written, sha)
        };

        if written_bytes != target_meta.length {
            return Err(TufError::LengthMismatch {
                path: rel_path,
                expected: target_meta.length,
                actual: written_bytes,
            });
        }
        if !actual_sha256.eq_ignore_ascii_case(&target_meta.hashes.sha256) {
            return Err(TufError::HashMismatch {
                path: rel_path,
                expected: target_meta.hashes.sha256.clone(),
                actual: actual_sha256,
            });
        }

        // Double verification: verify .adsbundle index.sig + index.json, check targets.json
        // custom module descriptors, and extract into modules_dir on a single open file handle.
        let installed = install_adsbundle_to_modules_dir_with_index_check(
            temp_guard.path(),
            modules_dir,
            trust_store,
            limits,
            |verified_index| -> Result<(), TufError> {
                if let Some(ref custom) = target_meta.custom {
                    verify_custom_matches_index(target_name, custom, verified_index)?;
                }
                Ok(())
            },
        )?;

        // TempFileGuard deletes the temporary .adsbundle file on drop.
        drop(temp_guard);
        Ok(installed)
    }

    fn ensure_all_roles_unexpired(&self, now_unix_secs: u64) -> Result<&TargetsMetadata, TufError> {
        let timestamp = self
            .timestamp
            .as_ref()
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("timestamp"),
                details: String::from("timestamp metadata has not been refreshed yet"),
            })?;
        let snapshot = self
            .snapshot
            .as_ref()
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("snapshot"),
                details: String::from("snapshot metadata has not been refreshed yet"),
            })?;
        let targets = self
            .targets
            .as_ref()
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("targets"),
                details: String::from("targets metadata has not been refreshed yet"),
            })?;
        check_not_expired("root", &self.root.expires, now_unix_secs)?;
        check_not_expired("timestamp", &timestamp.expires, now_unix_secs)?;
        check_not_expired("snapshot", &snapshot.expires, now_unix_secs)?;
        check_not_expired("targets", &targets.expires, now_unix_secs)?;
        Ok(targets)
    }
}

struct ParsedEnvelope<T> {
    signatures: Vec<TufSignature>,
    signed: T,
    raw_signed: Value,
    canonical_signed: Vec<u8>,
}

fn verify_timestamp_bytes(
    root: &RootMetadata,
    path: &str,
    ts_raw: &[u8],
) -> Result<TimestampMetadata, TufError> {
    if ts_raw.len() > MAX_TIMESTAMP_BYTES {
        return Err(TufError::SizeLimitExceeded {
            path: path.to_owned(),
            max_bytes: MAX_TIMESTAMP_BYTES as u64,
        });
    }
    let ts_env = parse_signed_envelope::<TimestampMetadata>(ts_raw, "timestamp")?;
    validate_timestamp_metadata(&ts_env.signed)?;
    let _ = verify_envelope_signatures(
        &ts_env.signatures,
        &ts_env.canonical_signed,
        &root.roles.timestamp,
        &root.keys,
        "timestamp",
    )?;
    Ok(ts_env.signed)
}

fn verify_snapshot_bytes(
    root: &RootMetadata,
    ts_meta: &TimestampMetadata,
    path: &str,
    snap_raw: &[u8],
) -> Result<SnapshotMetadata, TufError> {
    let ts_snap_file =
        ts_meta
            .meta
            .get("snapshot.json")
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("timestamp"),
                details: String::from("missing meta[\"snapshot.json\"]"),
            })?;
    if ts_snap_file.length > MAX_SNAPSHOT_BYTES as u64 || snap_raw.len() > MAX_SNAPSHOT_BYTES {
        return Err(TufError::SizeLimitExceeded {
            path: path.to_owned(),
            max_bytes: MAX_SNAPSHOT_BYTES as u64,
        });
    }
    verify_exact_length_and_sha256(
        path,
        snap_raw,
        ts_snap_file.length,
        &ts_snap_file.hashes.sha256,
    )?;
    let snap_env = parse_signed_envelope::<SnapshotMetadata>(snap_raw, "snapshot")?;
    validate_snapshot_metadata(&snap_env.signed)?;
    let _ = verify_envelope_signatures(
        &snap_env.signatures,
        &snap_env.canonical_signed,
        &root.roles.snapshot,
        &root.keys,
        "snapshot",
    )?;
    let snap_meta = snap_env.signed;
    if snap_meta.version != ts_snap_file.version {
        return Err(TufError::InvalidMetadata {
            role: String::from("snapshot"),
            details: format!(
                "snapshot version {} does not match timestamp meta version {}",
                snap_meta.version, ts_snap_file.version
            ),
        });
    }
    Ok(snap_meta)
}

fn verify_targets_bytes(
    root: &RootMetadata,
    snap_meta: &SnapshotMetadata,
    path: &str,
    targets_raw: &[u8],
) -> Result<TargetsMetadata, TufError> {
    let snap_targets_file =
        snap_meta
            .meta
            .get("targets.json")
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("snapshot"),
                details: String::from("missing meta[\"targets.json\"]"),
            })?;
    if snap_targets_file.length > MAX_TARGETS_BYTES as u64 || targets_raw.len() > MAX_TARGETS_BYTES
    {
        return Err(TufError::SizeLimitExceeded {
            path: path.to_owned(),
            max_bytes: MAX_TARGETS_BYTES as u64,
        });
    }
    verify_exact_length_and_sha256(
        path,
        targets_raw,
        snap_targets_file.length,
        &snap_targets_file.hashes.sha256,
    )?;
    let targets_env = parse_signed_envelope::<TargetsMetadata>(targets_raw, "targets")?;
    validate_targets_metadata(&targets_env.signed)?;
    let _ = verify_envelope_signatures(
        &targets_env.signatures,
        &targets_env.canonical_signed,
        &root.roles.targets,
        &root.keys,
        "targets",
    )?;
    let targets_meta = targets_env.signed;
    if targets_meta.version != snap_targets_file.version {
        return Err(TufError::InvalidMetadata {
            role: String::from("targets"),
            details: format!(
                "targets version {} does not match snapshot meta version {}",
                targets_meta.version, snap_targets_file.version
            ),
        });
    }
    Ok(targets_meta)
}

fn refresh_root(
    initial_root: &RootMetadata,
    initial_root_raw: &[u8],
    transport: &dyn TufTransport,
    now_unix_secs: u64,
) -> Result<(RootMetadata, Vec<u8>, bool), TufError> {
    let mut cur_root = initial_root.clone();
    let mut cur_root_raw = initial_root_raw.to_vec();
    let mut ts_or_snap_role_changed = false;
    let mut rotations: usize = 0;

    loop {
        let next_ver =
            cur_root
                .version
                .checked_add(1)
                .ok_or_else(|| TufError::InvalidMetadata {
                    role: String::from("root"),
                    details: String::from("root version overflow"),
                })?;
        let path = format!("metadata/{next_ver}.root.json");
        let next_bytes = match transport.fetch_metadata(&path, MAX_ROOT_BYTES) {
            Ok(bytes) => bytes,
            Err(TufError::NotFound(_)) => break,
            Err(err) => return Err(err),
        };

        if rotations >= MAX_ROOT_ROTATIONS {
            return Err(TufError::MaxRootRotationsExceeded {
                max: MAX_ROOT_ROTATIONS,
            });
        }
        if next_bytes.len() > MAX_ROOT_BYTES {
            return Err(TufError::SizeLimitExceeded {
                path,
                max_bytes: MAX_ROOT_BYTES as u64,
            });
        }

        let next_env = parse_signed_envelope::<RootMetadata>(&next_bytes, "root")?;
        validate_root_metadata(&next_env.signed, &next_env.raw_signed)?;
        if next_env.signed.version != next_ver {
            return Err(TufError::RootVersionGap {
                expected: next_ver,
                found: next_env.signed.version,
            });
        }

        let _ = verify_envelope_signatures(
            &next_env.signatures,
            &next_env.canonical_signed,
            &cur_root.roles.root,
            &cur_root.keys,
            "root",
        )?;
        let _ = verify_envelope_signatures(
            &next_env.signatures,
            &next_env.canonical_signed,
            &next_env.signed.roles.root,
            &next_env.signed.keys,
            "root",
        )?;

        if role_spec_changed(&cur_root.roles.timestamp, &next_env.signed.roles.timestamp)
            || role_spec_changed(&cur_root.roles.snapshot, &next_env.signed.roles.snapshot)
        {
            ts_or_snap_role_changed = true;
        }

        cur_root = next_env.signed;
        cur_root_raw = next_bytes;
        rotations += 1;
    }

    // TUF §5.3.10: Verify expiration only on the final root.
    check_not_expired("root", &cur_root.expires, now_unix_secs)?;
    Ok((cur_root, cur_root_raw, ts_or_snap_role_changed))
}

fn refresh_timestamp(
    root: &RootMetadata,
    cached_ts: Option<&TimestampMetadata>,
    cached_ts_raw: Option<&[u8]>,
    cached_snap: Option<&SnapshotMetadata>,
    transport: &dyn TufTransport,
    now_unix_secs: u64,
) -> Result<(TimestampMetadata, Vec<u8>), TufError> {
    let ts_raw = transport.fetch_metadata("metadata/timestamp.json", MAX_TIMESTAMP_BYTES)?;
    if ts_raw.len() > MAX_TIMESTAMP_BYTES {
        return Err(TufError::SizeLimitExceeded {
            path: String::from("metadata/timestamp.json"),
            max_bytes: MAX_TIMESTAMP_BYTES as u64,
        });
    }
    let ts_env = parse_signed_envelope::<TimestampMetadata>(&ts_raw, "timestamp")?;
    validate_timestamp_metadata(&ts_env.signed)?;
    let _ = verify_envelope_signatures(
        &ts_env.signatures,
        &ts_env.canonical_signed,
        &root.roles.timestamp,
        &root.keys,
        "timestamp",
    )?;
    let ts_meta = ts_env.signed;
    let ts_snap_file =
        ts_meta
            .meta
            .get("snapshot.json")
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("timestamp"),
                details: String::from("missing meta[\"snapshot.json\"]"),
            })?;

    if let Some(prev_ts) = cached_ts {
        if ts_meta.version < prev_ts.version {
            return Err(TufError::RollbackDetected {
                role: String::from("timestamp"),
                previous: prev_ts.version,
                found: ts_meta.version,
            });
        }
        if ts_meta.version == prev_ts.version {
            let canonical_differs = cached_ts_raw
                .map(|raw| canonical_signed_from_raw(raw, "timestamp"))
                .transpose()?
                .is_some_and(|prev_canon| prev_canon != ts_env.canonical_signed);
            if ts_meta != *prev_ts || canonical_differs {
                return Err(TufError::InvalidMetadata {
                    role: String::from("timestamp"),
                    details: format!(
                        "same-version equivocation detected for timestamp version {}: signed content differs from cached metadata",
                        ts_meta.version
                    ),
                });
            }
        }
        if let Some(prev_snap_ref) = prev_ts.meta.get("snapshot.json") {
            if ts_snap_file.version < prev_snap_ref.version {
                return Err(TufError::RollbackDetected {
                    role: String::from("timestamp.meta[snapshot.json]"),
                    previous: prev_snap_ref.version,
                    found: ts_snap_file.version,
                });
            }
            if ts_snap_file.version == prev_snap_ref.version {
                if ts_snap_file.length != prev_snap_ref.length {
                    return Err(TufError::LengthMismatch {
                        path: String::from("snapshot.json"),
                        expected: prev_snap_ref.length,
                        actual: ts_snap_file.length,
                    });
                }
                if !ts_snap_file
                    .hashes
                    .sha256
                    .eq_ignore_ascii_case(&prev_snap_ref.hashes.sha256)
                {
                    return Err(TufError::HashMismatch {
                        path: String::from("snapshot.json"),
                        expected: prev_snap_ref.hashes.sha256.clone(),
                        actual: ts_snap_file.hashes.sha256.clone(),
                    });
                }
            }
        }
    }
    if let Some(prev_snap) = cached_snap
        && ts_snap_file.version < prev_snap.version
    {
        return Err(TufError::RollbackDetected {
            role: String::from("snapshot"),
            previous: prev_snap.version,
            found: ts_snap_file.version,
        });
    }
    check_not_expired("timestamp", &ts_meta.expires, now_unix_secs)?;
    Ok((ts_meta, ts_raw))
}

fn refresh_snapshot(
    root: &RootMetadata,
    ts_meta: &TimestampMetadata,
    cached_snap: Option<&SnapshotMetadata>,
    transport: &dyn TufTransport,
    now_unix_secs: u64,
) -> Result<(SnapshotMetadata, Vec<u8>), TufError> {
    let ts_snap_file =
        ts_meta
            .meta
            .get("snapshot.json")
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("timestamp"),
                details: String::from("missing meta[\"snapshot.json\"]"),
            })?;
    if ts_snap_file.length > MAX_SNAPSHOT_BYTES as u64 {
        return Err(TufError::SizeLimitExceeded {
            path: String::from("snapshot.json"),
            max_bytes: MAX_SNAPSHOT_BYTES as u64,
        });
    }
    let snap_path = if root.consistent_snapshot {
        format!("metadata/{}.snapshot.json", ts_snap_file.version)
    } else {
        String::from("metadata/snapshot.json")
    };
    let snap_raw = transport.fetch_metadata(&snap_path, MAX_SNAPSHOT_BYTES)?;
    verify_exact_length_and_sha256(
        &snap_path,
        &snap_raw,
        ts_snap_file.length,
        &ts_snap_file.hashes.sha256,
    )?;

    let snap_env = parse_signed_envelope::<SnapshotMetadata>(&snap_raw, "snapshot")?;
    validate_snapshot_metadata(&snap_env.signed)?;
    let _ = verify_envelope_signatures(
        &snap_env.signatures,
        &snap_env.canonical_signed,
        &root.roles.snapshot,
        &root.keys,
        "snapshot",
    )?;
    let snap_meta = snap_env.signed;
    if snap_meta.version != ts_snap_file.version {
        return Err(TufError::InvalidMetadata {
            role: String::from("snapshot"),
            details: format!(
                "snapshot version {} does not match timestamp meta version {}",
                snap_meta.version, ts_snap_file.version
            ),
        });
    }
    if let Some(prev_snap) = cached_snap {
        if snap_meta.version < prev_snap.version {
            return Err(TufError::RollbackDetected {
                role: String::from("snapshot"),
                previous: prev_snap.version,
                found: snap_meta.version,
            });
        }
        for (meta_name, prev_entry) in &prev_snap.meta {
            let Some(new_entry) = snap_meta.meta.get(meta_name) else {
                return Err(TufError::SnapshotMetaRemoved {
                    path: meta_name.clone(),
                });
            };
            if new_entry.version < prev_entry.version {
                return Err(TufError::RollbackDetected {
                    role: format!("snapshot.meta[{meta_name}]"),
                    previous: prev_entry.version,
                    found: new_entry.version,
                });
            }
            if new_entry.version == prev_entry.version {
                if new_entry.length != prev_entry.length {
                    return Err(TufError::LengthMismatch {
                        path: meta_name.clone(),
                        expected: prev_entry.length,
                        actual: new_entry.length,
                    });
                }
                if !new_entry
                    .hashes
                    .sha256
                    .eq_ignore_ascii_case(&prev_entry.hashes.sha256)
                {
                    return Err(TufError::HashMismatch {
                        path: meta_name.clone(),
                        expected: prev_entry.hashes.sha256.clone(),
                        actual: new_entry.hashes.sha256.clone(),
                    });
                }
            }
        }
    }
    check_not_expired("snapshot", &snap_meta.expires, now_unix_secs)?;
    Ok((snap_meta, snap_raw))
}

fn refresh_targets(
    root: &RootMetadata,
    snap_meta: &SnapshotMetadata,
    cached_targets: Option<&TargetsMetadata>,
    cached_targets_raw: Option<&[u8]>,
    transport: &dyn TufTransport,
    now_unix_secs: u64,
) -> Result<(TargetsMetadata, Vec<u8>), TufError> {
    let snap_targets_file =
        snap_meta
            .meta
            .get("targets.json")
            .ok_or_else(|| TufError::InvalidMetadata {
                role: String::from("snapshot"),
                details: String::from("missing meta[\"targets.json\"]"),
            })?;
    if snap_targets_file.length > MAX_TARGETS_BYTES as u64 {
        return Err(TufError::SizeLimitExceeded {
            path: String::from("targets.json"),
            max_bytes: MAX_TARGETS_BYTES as u64,
        });
    }
    let targets_path = if root.consistent_snapshot {
        format!("metadata/{}.targets.json", snap_targets_file.version)
    } else {
        String::from("metadata/targets.json")
    };
    let targets_raw = transport.fetch_metadata(&targets_path, MAX_TARGETS_BYTES)?;
    verify_exact_length_and_sha256(
        &targets_path,
        &targets_raw,
        snap_targets_file.length,
        &snap_targets_file.hashes.sha256,
    )?;

    let targets_env = parse_signed_envelope::<TargetsMetadata>(&targets_raw, "targets")?;
    validate_targets_metadata(&targets_env.signed)?;
    let _ = verify_envelope_signatures(
        &targets_env.signatures,
        &targets_env.canonical_signed,
        &root.roles.targets,
        &root.keys,
        "targets",
    )?;
    let targets_meta = targets_env.signed;
    if targets_meta.version != snap_targets_file.version {
        return Err(TufError::InvalidMetadata {
            role: String::from("targets"),
            details: format!(
                "targets version {} does not match snapshot meta version {}",
                targets_meta.version, snap_targets_file.version
            ),
        });
    }
    if let Some(prev_targets) = cached_targets {
        if targets_meta.version < prev_targets.version {
            return Err(TufError::RollbackDetected {
                role: String::from("targets"),
                previous: prev_targets.version,
                found: targets_meta.version,
            });
        }
        if targets_meta.version == prev_targets.version {
            let canonical_differs = cached_targets_raw
                .map(|raw| canonical_signed_from_raw(raw, "targets"))
                .transpose()?
                .is_some_and(|prev_canon| prev_canon != targets_env.canonical_signed);
            if targets_meta != *prev_targets || canonical_differs {
                return Err(TufError::InvalidMetadata {
                    role: String::from("targets"),
                    details: format!(
                        "same-version equivocation detected for targets version {}: signed content differs from cached metadata",
                        targets_meta.version
                    ),
                });
            }
        }
    }
    check_not_expired("targets", &targets_meta.expires, now_unix_secs)?;
    Ok((targets_meta, targets_raw))
}

fn parse_signed_envelope<T: DeserializeOwned>(
    bytes: &[u8],
    role: &str,
) -> Result<ParsedEnvelope<T>, TufError> {
    let raw_val: Value = serde_json::from_slice(bytes).map_err(|e| TufError::InvalidMetadata {
        role: role.to_owned(),
        details: format!("JSON parse error: {e}"),
    })?;
    let obj = raw_val
        .as_object()
        .ok_or_else(|| TufError::InvalidMetadata {
            role: role.to_owned(),
            details: String::from("TUF metadata envelope must be a JSON object"),
        })?;
    let sigs_val = obj
        .get("signatures")
        .ok_or_else(|| TufError::InvalidMetadata {
            role: role.to_owned(),
            details: String::from("missing 'signatures' field"),
        })?;
    let signed_val = obj.get("signed").ok_or_else(|| TufError::InvalidMetadata {
        role: role.to_owned(),
        details: String::from("missing 'signed' field"),
    })?;

    // Compute canonical JSON strictly over the raw `signed` JSON Value from the input document.
    let canonical_signed = canonical_json_bytes(signed_val)?;

    let signatures: Vec<TufSignature> =
        serde_json::from_value(sigs_val.clone()).map_err(|e| TufError::InvalidMetadata {
            role: role.to_owned(),
            details: format!("invalid 'signatures' array: {e}"),
        })?;
    let signed: T =
        serde_json::from_value(signed_val.clone()).map_err(|e| TufError::InvalidMetadata {
            role: role.to_owned(),
            details: format!("invalid 'signed' object: {e}"),
        })?;

    Ok(ParsedEnvelope {
        signatures,
        signed,
        raw_signed: signed_val.clone(),
        canonical_signed,
    })
}

fn verify_envelope_signatures(
    signatures: &[TufSignature],
    canonical_signed: &[u8],
    role_spec: &RoleSpec,
    keys: &BTreeMap<String, KeySpec>,
    role: &str,
) -> Result<Vec<[u8; 32]>, TufError> {
    if role_spec.threshold < 1 {
        return Err(TufError::InvalidThreshold {
            role: role.to_owned(),
            threshold: role_spec.threshold,
        });
    }

    let mut seen_keyids: BTreeSet<&str> = BTreeSet::new();
    for sig in signatures {
        if !seen_keyids.insert(sig.keyid.as_str()) {
            return Err(TufError::DuplicateKeyId {
                role: role.to_owned(),
                keyid: sig.keyid.clone(),
            });
        }
    }

    let allowed_keyids: BTreeSet<&str> = role_spec.keyids.iter().map(String::as_str).collect();
    let mut seen_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut valid_pubkeys: Vec<[u8; 32]> = Vec::new();

    for sig in signatures {
        if !allowed_keyids.contains(sig.keyid.as_str()) {
            continue;
        }
        let Some(key_spec) = keys.get(&sig.keyid) else {
            continue;
        };
        let Ok(vk) = key_spec.to_verifying_key() else {
            continue;
        };
        let Some(sig_bytes) = decode_hex_fixed::<64>(&sig.sig) else {
            continue;
        };
        let ed_sig = Signature::from_bytes(&sig_bytes);
        if vk.verify_strict(canonical_signed, &ed_sig).is_ok() {
            let pk_bytes = *vk.as_bytes();
            if seen_pubkeys.insert(pk_bytes) {
                valid_pubkeys.push(pk_bytes);
            }
        }
    }

    let valid_count = u64::try_from(valid_pubkeys.len()).unwrap_or(u64::MAX);
    if valid_count < role_spec.threshold {
        return Err(TufError::InsufficientSignatures {
            role: role.to_owned(),
            valid: valid_count,
            threshold: role_spec.threshold,
        });
    }

    Ok(valid_pubkeys)
}

fn validate_common_fields(
    role_name: &str,
    role_type: &str,
    spec_version: &str,
    version: u64,
    expires: &str,
) -> Result<(), TufError> {
    if role_type != role_name {
        return Err(TufError::InvalidMetadata {
            role: role_name.to_owned(),
            details: format!("unexpected _type '{role_type}' (expected '{role_name}')"),
        });
    }
    if !is_supported_spec_version(spec_version) {
        return Err(TufError::InvalidMetadata {
            role: role_name.to_owned(),
            details: format!("unsupported spec_version '{spec_version}' (expected 1.0.*)"),
        });
    }
    if version < 1 {
        return Err(TufError::InvalidMetadata {
            role: role_name.to_owned(),
            details: String::from("version must be >= 1"),
        });
    }
    let _ = parse_rfc3339_utc(expires)?;
    Ok(())
}

fn validate_root_metadata(root: &RootMetadata, raw_signed: &Value) -> Result<(), TufError> {
    validate_common_fields(
        "root",
        &root.role_type,
        &root.spec_version,
        root.version,
        &root.expires,
    )?;

    for (role_name, spec) in [
        ("root", &root.roles.root),
        ("timestamp", &root.roles.timestamp),
        ("snapshot", &root.roles.snapshot),
        ("targets", &root.roles.targets),
    ] {
        if spec.threshold < 1 {
            return Err(TufError::InvalidThreshold {
                role: role_name.to_owned(),
                threshold: spec.threshold,
            });
        }
    }

    let raw_keys = raw_signed
        .get("keys")
        .and_then(Value::as_object)
        .ok_or_else(|| TufError::InvalidMetadata {
            role: String::from("root"),
            details: String::from("missing or non-object 'keys' field"),
        })?;

    for (declared_keyid, key_spec) in &root.keys {
        let _ = key_spec.to_verifying_key()?;
        let raw_key_val =
            raw_keys
                .get(declared_keyid)
                .ok_or_else(|| TufError::InvalidMetadata {
                    role: String::from("root"),
                    details: format!("missing raw key entry for '{declared_keyid}'"),
                })?;
        let canonical_key = canonical_json_bytes(raw_key_val)?;
        let computed = hex::encode(Sha256::digest(&canonical_key));
        if declared_keyid != &computed {
            return Err(TufError::KeyIdMismatch {
                keyid: declared_keyid.clone(),
                computed,
            });
        }
    }

    Ok(())
}

fn validate_timestamp_metadata(ts: &TimestampMetadata) -> Result<(), TufError> {
    validate_common_fields(
        "timestamp",
        &ts.role_type,
        &ts.spec_version,
        ts.version,
        &ts.expires,
    )?;
    let snap = ts
        .meta
        .get("snapshot.json")
        .ok_or_else(|| TufError::InvalidMetadata {
            role: String::from("timestamp"),
            details: String::from("missing meta[\"snapshot.json\"]"),
        })?;
    if snap.version < 1 {
        return Err(TufError::InvalidMetadata {
            role: String::from("timestamp"),
            details: String::from("snapshot.json version must be >= 1"),
        });
    }
    if !is_valid_sha256_hex(&snap.hashes.sha256) {
        return Err(TufError::InvalidMetadata {
            role: String::from("timestamp"),
            details: String::from("invalid sha256 hex for snapshot.json"),
        });
    }
    Ok(())
}

fn validate_snapshot_metadata(snap: &SnapshotMetadata) -> Result<(), TufError> {
    validate_common_fields(
        "snapshot",
        &snap.role_type,
        &snap.spec_version,
        snap.version,
        &snap.expires,
    )?;
    let targets = snap
        .meta
        .get("targets.json")
        .ok_or_else(|| TufError::InvalidMetadata {
            role: String::from("snapshot"),
            details: String::from("missing meta[\"targets.json\"]"),
        })?;
    if targets.version < 1 {
        return Err(TufError::InvalidMetadata {
            role: String::from("snapshot"),
            details: String::from("targets.json version must be >= 1"),
        });
    }
    for (name, entry) in &snap.meta {
        if entry.version < 1 {
            return Err(TufError::InvalidMetadata {
                role: String::from("snapshot"),
                details: format!("meta[\"{name}\"] version must be >= 1"),
            });
        }
        if !is_valid_sha256_hex(&entry.hashes.sha256) {
            return Err(TufError::InvalidMetadata {
                role: String::from("snapshot"),
                details: format!("invalid sha256 hex for meta[\"{name}\"]"),
            });
        }
    }
    Ok(())
}

fn validate_targets_metadata(targets: &TargetsMetadata) -> Result<(), TufError> {
    validate_common_fields(
        "targets",
        &targets.role_type,
        &targets.spec_version,
        targets.version,
        &targets.expires,
    )?;
    for (name, entry) in &targets.targets {
        if !is_valid_sha256_hex(&entry.hashes.sha256) {
            return Err(TufError::InvalidMetadata {
                role: String::from("targets"),
                details: format!("invalid sha256 hex for target '{name}'"),
            });
        }
    }
    Ok(())
}

fn check_not_expired(role: &str, expires: &str, now_unix_secs: u64) -> Result<(), TufError> {
    let expires_unix = parse_rfc3339_utc(expires)?;
    if expires_unix <= now_unix_secs {
        return Err(TufError::MetadataExpired {
            role: role.to_owned(),
            expires_unix,
            now_unix: now_unix_secs,
        });
    }
    Ok(())
}

fn role_spec_changed(old: &RoleSpec, new: &RoleSpec) -> bool {
    if old.threshold != new.threshold {
        return true;
    }
    let old_ids: BTreeSet<&str> = old.keyids.iter().map(String::as_str).collect();
    let new_ids: BTreeSet<&str> = new.keyids.iter().map(String::as_str).collect();
    old_ids != new_ids
}

fn verify_exact_length_and_sha256(
    path: &str,
    bytes: &[u8],
    expected_length: u64,
    expected_sha256: &str,
) -> Result<(), TufError> {
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_len != expected_length {
        return Err(TufError::LengthMismatch {
            path: path.to_owned(),
            expected: expected_length,
            actual: actual_len,
        });
    }
    let actual_sha = hex::encode(Sha256::digest(bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(TufError::HashMismatch {
            path: path.to_owned(),
            expected: expected_sha256.to_owned(),
            actual: actual_sha,
        });
    }
    Ok(())
}

fn canonical_signed_from_raw(bytes: &[u8], role: &str) -> Result<Vec<u8>, TufError> {
    let raw_val: Value = serde_json::from_slice(bytes).map_err(|e| TufError::InvalidMetadata {
        role: role.to_owned(),
        details: format!("JSON parse error: {e}"),
    })?;
    let signed_val = raw_val
        .as_object()
        .and_then(|obj| obj.get("signed"))
        .ok_or_else(|| TufError::InvalidMetadata {
            role: role.to_owned(),
            details: String::from("missing 'signed' field"),
        })?;
    canonical_json_bytes(signed_val)
}

fn max_bundle_archive_bytes(limits: &BundleStreamLimits) -> u64 {
    // Upper bound for a valid `.adsbundle` tar archive:
    // - cumulative artifact payload bytes (`max_total_bytes`)
    // - `index.json` capped at `MAX_REGISTRY_INDEX_BYTES`
    // - `index.sig` (64 bytes)
    // - per-entry tar header + optional PAX/GNU extended header + 512B block padding
    // - 1024-byte tar EOF trailer
    const TAR_ENTRY_OVERHEAD_BYTES: u64 = 2048;
    const TAR_EOF_BYTES: u64 = 1024;
    const INDEX_SIG_BYTES: u64 = 64;

    let max_index =
        u64::try_from(limits.max_index_bytes.min(MAX_REGISTRY_INDEX_BYTES)).unwrap_or(u64::MAX);
    let max_entries = u64::try_from(limits.max_entries).unwrap_or(u64::MAX);
    let entry_overhead = max_entries.saturating_mul(TAR_ENTRY_OVERHEAD_BYTES);

    limits
        .max_total_bytes
        .saturating_add(max_index)
        .saturating_add(INDEX_SIG_BYTES)
        .saturating_add(entry_overhead)
        .saturating_add(TAR_EOF_BYTES)
}

fn verify_custom_matches_index(
    target_name: &str,
    custom: &TargetBundleCustom,
    index: &RegistryIndex,
) -> Result<(), TufError> {
    type DescriptorTuple<'a> = (
        &'a str,
        &'a semver::Version,
        &'a str,
        PluginKind,
        PluginAbi,
        &'a semver::VersionReq,
    );

    let mut expected: Vec<DescriptorTuple<'_>> = custom
        .modules
        .iter()
        .map(|m| {
            (
                m.id.as_str(),
                &m.version,
                m.target_triple.as_str(),
                m.kind,
                m.abi,
                &m.requires_core,
            )
        })
        .collect();
    expected.sort_unstable_by(|a, b| {
        (a.0, a.1, a.2, a.3, a.4)
            .cmp(&(b.0, b.1, b.2, b.3, b.4))
            .then_with(|| a.5.to_string().cmp(&b.5.to_string()))
    });

    let mut actual: Vec<DescriptorTuple<'_>> = index
        .modules
        .iter()
        .map(|m| {
            (
                m.id.as_str(),
                &m.version,
                m.target_triple.as_str(),
                m.kind,
                m.abi,
                &m.requires_core,
            )
        })
        .collect();
    actual.sort_unstable_by(|a, b| {
        (a.0, a.1, a.2, a.3, a.4)
            .cmp(&(b.0, b.1, b.2, b.3, b.4))
            .then_with(|| a.5.to_string().cmp(&b.5.to_string()))
    });

    if expected != actual {
        return Err(TufError::BundleMetadataMismatch(format!(
            "target '{target_name}' targets.json custom modules {expected:?} do not match verified bundle index.json modules {actual:?}"
        )));
    }
    Ok(())
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
    limit_exceeded: bool,
}

impl<W> HashingWriter<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
            limit_exceeded: false,
        }
    }

    fn finish(self) -> (u64, String) {
        (self.written, hex::encode(self.hasher.finalize()))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next_written = self
            .written
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        if next_written > self.max_bytes {
            self.limit_exceeded = true;
            return Err(io::Error::other("TUF target stream exceeded max_bytes"));
        }
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self
            .written
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn create_in(parent: &Path) -> io::Result<(Self, File)> {
        let pid = std::process::id();
        loop {
            let seq = TARGET_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".tuf-target-{pid}-{seq}.adsbundle.tmp"));
            match File::options()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => return Ok((Self { path: candidate }, file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

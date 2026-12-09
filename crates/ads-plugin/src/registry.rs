//! Offline verification of signed module registries (`index.json` + `index.sig`)
//! and uncompressed POSIX `tar` `.adsbundle` archives across all product editions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::LazyLock;

use ed25519_dalek::{Signature, VerifyingKey};
use semver::{Version, VersionReq};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::BundleError;
use crate::ipc::{ExecutionMode, NativeTrustOrigin, select_execution_mode};
use crate::manifest::{PluginAbi, PluginKind};

const REGISTRY_INDEX_SCHEMA_JSON: &str =
    include_str!("../../../spec/schema/registry-index.schema.json");
const ED25519_SIGNATURE_LEN: usize = 64;

static REGISTRY_INDEX_VALIDATOR: LazyLock<Result<jsonschema::Validator, String>> =
    LazyLock::new(|| {
        let schema_val: Value = serde_json::from_str(REGISTRY_INDEX_SCHEMA_JSON)
            .map_err(|e| format!("internal registry-index.schema.json error: {e}"))?;
        jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema_val)
            .map_err(|e| format!("internal registry-index.schema.json compile error: {e}"))
    });

/// Trusted Ed25519 public keys for verifying `.adsbundle` `index.sig` signatures.
#[derive(Debug, Clone, Default)]
pub struct RegistryTrustStore {
    official_keys: Vec<VerifyingKey>,
    admin_keys: Vec<VerifyingKey>,
}

impl RegistryTrustStore {
    /// Creates an empty [`RegistryTrustStore`].
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            official_keys: Vec::new(),
            admin_keys: Vec::new(),
        }
    }

    /// Adds an official ADS release Ed25519 public key (grants `NativeInProcess` trust).
    pub fn add_official_pubkey(&mut self, pubkey: &[u8; 32]) -> Result<(), BundleError> {
        let vk =
            VerifyingKey::from_bytes(pubkey).map_err(|_| BundleError::InvalidRegistrySignature)?;
        self.official_keys.push(vk);
        Ok(())
    }

    /// Adds an administrator-configured Ed25519 public key (grants `NativeInProcess` trust).
    pub fn add_admin_pubkey(&mut self, pubkey: &[u8; 32]) -> Result<(), BundleError> {
        let vk =
            VerifyingKey::from_bytes(pubkey).map_err(|_| BundleError::InvalidRegistrySignature)?;
        self.admin_keys.push(vk);
        Ok(())
    }

    /// Verifies `sig_bytes` over `message`, returning the trust origin if a trusted key matches.
    #[must_use]
    pub fn verify_signature(&self, message: &[u8], sig_bytes: &[u8]) -> Option<NativeTrustOrigin> {
        let sig = Signature::from_slice(sig_bytes).ok()?;
        if self
            .official_keys
            .iter()
            .any(|vk| vk.verify_strict(message, &sig).is_ok())
        {
            return Some(NativeTrustOrigin::OfficialRelease);
        }
        if self
            .admin_keys
            .iter()
            .any(|vk| vk.verify_strict(message, &sig).is_ok())
        {
            return Some(NativeTrustOrigin::AdminKey);
        }
        None
    }
}

/// Parsed, schema-validated `index.json` inside an `.adsbundle` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryIndex {
    /// Registry index format version (`1`).
    pub schema_version: u32,
    /// Generation timestamp (`RFC 3339`).
    pub generated_at: String,
    /// Declared module artifacts in the bundle.
    pub modules: Vec<RegistryModuleEntry>,
}

/// Single module descriptor entry inside `index.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryModuleEntry {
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
    /// Strict basename under `artifacts/` inside the `.adsbundle` tar.
    pub filename: String,
    /// Expected lowercase/uppercase hex SHA-256 digest of the artifact.
    pub sha256_hex: String,
    /// Expected exact artifact size in bytes.
    pub size_bytes: u64,
    /// Compatible core version requirement.
    pub requires_core: VersionReq,
}

#[derive(Debug, Deserialize)]
struct RawRegistryIndex {
    schema_version: u32,
    generated_at: String,
    modules: Vec<RawModuleEntry>,
}

#[derive(Debug, Deserialize)]
struct RawModuleEntry {
    id: String,
    version: String,
    kind: PluginKind,
    abi: PluginAbi,
    target_triple: String,
    filename: String,
    sha256_hex: String,
    size_bytes: u64,
    requires_core: String,
}

/// Fully verified `.adsbundle` contents ready for installation or execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    /// Validated `index.json`.
    pub index: RegistryIndex,
    /// Cryptographic provenance of the `index.sig` signature.
    pub trust_origin: NativeTrustOrigin,
    /// Verified artifact payloads keyed by `filename` (under `artifacts/<filename>`).
    pub artifacts: BTreeMap<String, Vec<u8>>,
}

impl VerifiedBundle {
    /// Determines the mandatory [`ExecutionMode`] for `module` under this bundle's trust provenance.
    #[must_use]
    pub const fn execution_mode_for(&self, module: &RegistryModuleEntry) -> ExecutionMode {
        select_execution_mode(module.abi, self.trust_origin)
    }
}

/// Verifies an in-memory uncompressed POSIX `tar` `.adsbundle` archive offline.
pub fn verify_adsbundle_bytes(
    bytes: &[u8],
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedBundle, BundleError> {
    verify_adsbundle_reader(Cursor::new(bytes), trust_store)
}

/// Verifies an uncompressed POSIX `tar` `.adsbundle` file on disk offline.
pub fn verify_adsbundle_file(
    path: impl AsRef<Path>,
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedBundle, BundleError> {
    let file = File::open(path)?;
    verify_adsbundle_reader(file, trust_store)
}

/// Verifies an uncompressed POSIX `tar` `.adsbundle` stream offline.
pub fn verify_adsbundle_reader<R: Read>(
    reader: R,
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedBundle, BundleError> {
    let mut archive = tar::Archive::new(reader);
    let mut seen_paths = BTreeSet::new();
    let mut index_json_bytes: Option<Vec<u8>> = None;
    let mut index_sig_bytes: Option<Vec<u8>> = None;
    let mut raw_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let entries = archive.entries()?;
    for entry_res in entries {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        let raw_path_bytes = entry.path_bytes();
        let raw_path = std::str::from_utf8(raw_path_bytes.as_ref())
            .map_err(|_| BundleError::UnsafeBundlePath(String::from("<non-utf8 path>")))?
            .to_owned();

        if entry_type != tar::EntryType::Regular {
            return Err(BundleError::UnsafeBundlePath(format!(
                "non-regular tar entry '{raw_path}' ({entry_type:?})"
            )));
        }
        if !is_safe_tar_path(&raw_path) {
            return Err(BundleError::UnsafeBundlePath(raw_path));
        }
        if !seen_paths.insert(raw_path.clone()) {
            return Err(BundleError::DuplicateBundleEntry(raw_path));
        }

        if raw_path == "index.sig" {
            let declared_size = entry.header().size()?;
            if declared_size != ED25519_SIGNATURE_LEN as u64 {
                return Err(BundleError::InvalidRegistrySignature);
            }
            let mut buf = Vec::with_capacity(ED25519_SIGNATURE_LEN);
            entry
                .take((ED25519_SIGNATURE_LEN as u64) + 1)
                .read_to_end(&mut buf)?;
            if buf.len() != ED25519_SIGNATURE_LEN {
                return Err(BundleError::InvalidRegistrySignature);
            }
            index_sig_bytes = Some(buf);
            continue;
        }

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;

        match raw_path.as_str() {
            "index.json" => index_json_bytes = Some(buf),
            _ => {
                raw_entries.insert(raw_path, buf);
            }
        }
    }

    let sig_bytes = index_sig_bytes.ok_or(BundleError::InvalidRegistrySignature)?;
    if sig_bytes.len() != ED25519_SIGNATURE_LEN {
        return Err(BundleError::InvalidRegistrySignature);
    }

    let index_bytes = index_json_bytes
        .ok_or_else(|| BundleError::InvalidRegistryIndex(String::from("missing index.json")))?;

    let trust_origin = trust_store
        .verify_signature(&index_bytes, &sig_bytes)
        .ok_or(BundleError::InvalidRegistrySignature)?;

    let index = parse_and_validate_index(&index_bytes)?;
    let artifacts = verify_bundle_artifacts(&index, raw_entries)?;

    Ok(VerifiedBundle {
        index,
        trust_origin,
        artifacts,
    })
}

fn verify_bundle_artifacts(
    index: &RegistryIndex,
    raw_entries: BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>, BundleError> {
    let mut expected_filenames = BTreeSet::new();
    for module in &index.modules {
        if !expected_filenames.insert(module.filename.clone()) {
            return Err(BundleError::DuplicateArtifactFilename(
                module.filename.clone(),
            ));
        }
    }

    let mut artifacts_by_filename: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (entry_path, data) in raw_entries {
        let Some(filename) = entry_path.strip_prefix("artifacts/") else {
            return Err(BundleError::UnexpectedBundleEntry(entry_path));
        };
        if filename.contains('/') || !expected_filenames.contains(filename) {
            return Err(BundleError::UnexpectedBundleEntry(entry_path));
        }
        artifacts_by_filename.insert(filename.to_owned(), data);
    }

    for module in &index.modules {
        let data = artifacts_by_filename
            .get(&module.filename)
            .ok_or_else(|| BundleError::MissingBundleArtifact(module.filename.clone()))?;

        let actual_size = data.len() as u64;
        if actual_size != module.size_bytes {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: module.filename.clone(),
                expected: format!("{} bytes", module.size_bytes),
                actual: format!("{actual_size} bytes"),
            });
        }

        let actual_sha = hex::encode(Sha256::digest(data));
        if !actual_sha.eq_ignore_ascii_case(&module.sha256_hex) {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: module.filename.clone(),
                expected: module.sha256_hex.clone(),
                actual: actual_sha,
            });
        }
    }

    Ok(artifacts_by_filename)
}

fn is_safe_tar_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.ends_with('/')
        || path.contains(['\\', '\0', ':'])
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn parse_and_validate_index(index_bytes: &[u8]) -> Result<RegistryIndex, BundleError> {
    let json_val: Value = serde_json::from_slice(index_bytes)
        .map_err(|e| BundleError::InvalidRegistryIndex(format!("JSON parse error: {e}")))?;

    let validator = REGISTRY_INDEX_VALIDATOR
        .as_ref()
        .map_err(|msg| BundleError::InvalidRegistryIndex(msg.clone()))?;

    let errors: Vec<String> = validator
        .iter_errors(&json_val)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    if !errors.is_empty() {
        return Err(BundleError::InvalidRegistryIndex(errors.join("; ")));
    }

    let raw: RawRegistryIndex = serde_json::from_value(json_val)
        .map_err(|e| BundleError::InvalidRegistryIndex(format!("index decode error: {e}")))?;

    let mut modules = Vec::with_capacity(raw.modules.len());
    for m in raw.modules {
        let version = Version::parse(&m.version).map_err(|e| {
            BundleError::InvalidRegistryIndex(format!("invalid version '{}': {e}", m.version))
        })?;
        let requires_core = VersionReq::parse(&m.requires_core).map_err(|e| {
            BundleError::InvalidRegistryIndex(format!(
                "invalid requires_core '{}': {e}",
                m.requires_core
            ))
        })?;
        modules.push(RegistryModuleEntry {
            id: m.id,
            version,
            kind: m.kind,
            abi: m.abi,
            target_triple: m.target_triple,
            filename: m.filename,
            sha256_hex: m.sha256_hex,
            size_bytes: m.size_bytes,
            requires_core,
        });
    }

    Ok(RegistryIndex {
        schema_version: raw.schema_version,
        generated_at: raw.generated_at,
        modules,
    })
}

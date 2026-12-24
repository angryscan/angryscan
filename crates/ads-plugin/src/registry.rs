//! Offline verification of signed module registries (`index.json` + `index.sig`)
//! and uncompressed POSIX `tar` `.adsbundle` archives across all product editions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Maximum permitted byte length of `index.json` inside an `.adsbundle` (`16 MiB`).
pub const MAX_REGISTRY_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Streaming I/O chunk size (`64 KiB`) used when hashing and extracting `.adsbundle` artifacts.
pub const BUNDLE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Default maximum byte size permitted for a single `.adsbundle` module artifact (`512 MiB`).
pub const DEFAULT_MAX_BUNDLE_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum cumulative byte size permitted across all module artifacts in an `.adsbundle` (`2 GiB`).
pub const DEFAULT_MAX_BUNDLE_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default maximum number of tar entries permitted in an `.adsbundle` archive (`10_000`).
pub const DEFAULT_MAX_BUNDLE_ENTRIES: usize = 10_000;

static STAGING_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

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

    /// Returns `true` if `pubkey` matches the 32-byte Ed25519 verifying key bytes of any
    /// trusted official or administrator key in this store.
    #[must_use]
    pub fn contains_verifying_key_bytes(&self, pubkey: &[u8; 32]) -> bool {
        self.official_keys
            .iter()
            .chain(self.admin_keys.iter())
            .any(|vk| vk.as_bytes() == pubkey)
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

/// Single companion artifact descriptor inside [`RegistryModuleEntry::companions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryCompanionEntry {
    /// Strict basename under `artifacts/` inside the `.adsbundle` tar.
    pub filename: String,
    /// Expected lowercase/uppercase hex SHA-256 digest of the companion artifact.
    pub sha256_hex: String,
    /// Expected exact companion artifact size in bytes.
    pub size_bytes: u64,
    /// Optional safe relative install path under `<module_dir>` (defaults to `filename`).
    pub install_relpath: Option<String>,
}

impl RegistryCompanionEntry {
    /// Returns the effective install path relative to `<module_dir>`.
    #[must_use]
    pub fn effective_install_relpath(&self) -> &str {
        self.install_relpath.as_deref().unwrap_or(&self.filename)
    }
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
    /// Optional companion artifacts installed under `<module_dir>`.
    pub companions: Vec<RegistryCompanionEntry>,
}

#[derive(Debug, Deserialize)]
struct RawRegistryIndex {
    schema_version: u32,
    generated_at: String,
    modules: Vec<RawModuleEntry>,
}

#[derive(Debug, Deserialize)]
struct RawCompanionEntry {
    filename: String,
    sha256_hex: String,
    size_bytes: u64,
    #[serde(default)]
    install_relpath: Option<String>,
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
    #[serde(default)]
    companions: Vec<RawCompanionEntry>,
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

/// Resource bounds enforced by [`verify_adsbundle_file_streaming`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleStreamLimits {
    /// Maximum permitted `index.json` byte length (hard-capped at [`MAX_REGISTRY_INDEX_BYTES`]).
    pub max_index_bytes: usize,
    /// Maximum permitted byte size for any single module artifact.
    pub max_artifact_bytes: u64,
    /// Maximum permitted cumulative byte size across all module artifacts in the bundle.
    pub max_total_bytes: u64,
    /// Maximum permitted number of tar entries in the bundle.
    pub max_entries: usize,
}

impl Default for BundleStreamLimits {
    fn default() -> Self {
        Self {
            max_index_bytes: MAX_REGISTRY_INDEX_BYTES,
            max_artifact_bytes: DEFAULT_MAX_BUNDLE_ARTIFACT_BYTES,
            max_total_bytes: DEFAULT_MAX_BUNDLE_TOTAL_BYTES,
            max_entries: DEFAULT_MAX_BUNDLE_ENTRIES,
        }
    }
}

/// Verified `.adsbundle` contents extracted and atomically installed into a destination directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledBundle {
    /// Validated `index.json`.
    pub index: RegistryIndex,
    /// Cryptographic provenance of the `index.sig` signature.
    pub trust_origin: NativeTrustOrigin,
    /// Installed artifact file paths keyed by `filename` (under `artifacts/<filename>`).
    pub artifacts: BTreeMap<String, PathBuf>,
}

impl InstalledBundle {
    /// Determines the mandatory [`ExecutionMode`] for `module` under this bundle's trust provenance.
    #[must_use]
    pub const fn execution_mode_for(&self, module: &RegistryModuleEntry) -> ExecutionMode {
        select_execution_mode(module.abi, self.trust_origin)
    }
}

/// Verifies and installs an uncompressed POSIX `tar` `.adsbundle` file using two streaming passes
/// with `O(1)` artifact memory overhead.
///
/// Pass 1 scans headers, validates tar path safety and uniqueness, reads only `index.json`
/// (bounded by `limits.max_index_bytes.min(MAX_REGISTRY_INDEX_BYTES)`) and `index.sig` (64 bytes),
/// verifies the Ed25519 signature and JSON schema, and checks declared artifact entries/sizes
/// before touching `dest_dir`.
///
/// Pass 2 streams each `artifacts/<filename>` in [`BUNDLE_STREAM_CHUNK_BYTES`] (64 KiB) chunks
/// into a temporary staging directory inside `dest_dir`, computing `SHA-256` on the fly, and
/// atomically commits the verified files (cleaning up any temporary files on error).
pub fn verify_adsbundle_file_streaming(
    path: impl AsRef<Path>,
    dest_dir: impl AsRef<Path>,
    trust_store: &RegistryTrustStore,
    limits: &BundleStreamLimits,
) -> Result<InstalledBundle, BundleError> {
    let mut file = File::open(path.as_ref())?;
    let pass1 = verify_bundle_pass1(&mut file, trust_store, limits)?;
    extract_and_verify_pass2(&mut file, dest_dir.as_ref(), pass1, limits, false)
}

/// Verifies pass 1 (`index.sig`, `index.json` schema, and tar header structure), runs
/// `check_index` against the verified [`RegistryIndex`], and atomically installs the `.adsbundle`
/// into `modules_dir` using the same open file handle (eliminating duplicate pass-1 scans and
/// TOCTOU windows).
pub(crate) fn install_adsbundle_to_modules_dir_with_index_check<E, F>(
    path: impl AsRef<Path>,
    modules_dir: impl AsRef<Path>,
    trust_store: &RegistryTrustStore,
    limits: &BundleStreamLimits,
    check_index: F,
) -> Result<InstalledBundle, E>
where
    E: From<BundleError>,
    F: FnOnce(&RegistryIndex) -> Result<(), E>,
{
    let mut file = File::open(path.as_ref()).map_err(BundleError::from)?;
    let pass1 = verify_bundle_pass1(&mut file, trust_store, limits)?;
    check_index(&pass1.index)?;
    extract_and_verify_pass2(&mut file, modules_dir.as_ref(), pass1, limits, true).map_err(E::from)
}

/// Verifies an uncompressed POSIX `tar` `.adsbundle` and atomically installs each module into
/// `<modules_dir>/<module_id>/` along with its `companions` (by `install_relpath` or `filename`)
/// and signed `bundle-index.json` / `bundle-index.sig`.
///
/// Any signature, schema, path-safety, duplicate-target, or digest/size error cleans up staging
/// and leaves `modules_dir` untouched.
pub fn install_adsbundle_to_modules_dir(
    path: impl AsRef<Path>,
    modules_dir: impl AsRef<Path>,
    trust_store: &RegistryTrustStore,
    limits: &BundleStreamLimits,
) -> Result<InstalledBundle, BundleError> {
    let mut file = File::open(path.as_ref())?;
    let pass1 = verify_bundle_pass1(&mut file, trust_store, limits)?;
    extract_and_verify_pass2(&mut file, modules_dir.as_ref(), pass1, limits, true)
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
        let (raw_path, declared_size) = validate_tar_entry_header(&entry, &mut seen_paths)?;

        if raw_path == "index.sig" {
            index_sig_bytes = Some(read_index_sig_entry(entry, declared_size)?);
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

#[derive(Clone, Copy)]
struct ExpectedArtifact<'a> {
    filename: &'a str,
    sha256_hex: &'a str,
    size_bytes: u64,
}

fn is_reserved_module_filename(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or(rel);
    first.eq_ignore_ascii_case("bundle-index.json")
        || first.eq_ignore_ascii_case("bundle-index.sig")
}

fn register_module_target<'a>(
    files: &mut BTreeSet<&'a str>,
    dirs: &mut BTreeSet<&'a str>,
    target: &'a str,
) -> Result<(), BundleError> {
    if files.contains(target) {
        return Err(BundleError::DuplicateArtifactFilename(target.to_owned()));
    }
    if dirs.contains(target) {
        return Err(BundleError::UnsafeBundlePath(target.to_owned()));
    }
    let mut prefix_end = 0usize;
    while let Some(rel_slash) = target[prefix_end..].find('/') {
        let dir = &target[..prefix_end + rel_slash];
        if files.contains(dir) {
            return Err(BundleError::UnsafeBundlePath(target.to_owned()));
        }
        dirs.insert(dir);
        prefix_end += rel_slash + 1;
    }
    files.insert(target);
    Ok(())
}

pub(crate) fn is_safe_single_segment(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0', ':'])
}

fn validate_index_entries(
    index: &RegistryIndex,
) -> Result<BTreeMap<&str, ExpectedArtifact<'_>>, BundleError> {
    let mut expected_by_filename: BTreeMap<&str, ExpectedArtifact<'_>> = BTreeMap::new();
    let mut per_module_targets: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();

    for module in &index.modules {
        if !is_safe_single_segment(&module.id) {
            return Err(BundleError::UnsafeBundlePath(module.id.clone()));
        }
        if !is_safe_single_segment(&module.filename)
            || is_reserved_module_filename(&module.filename)
        {
            return Err(BundleError::UnsafeBundlePath(module.filename.clone()));
        }
        if expected_by_filename
            .insert(
                module.filename.as_str(),
                ExpectedArtifact {
                    filename: module.filename.as_str(),
                    sha256_hex: module.sha256_hex.as_str(),
                    size_bytes: module.size_bytes,
                },
            )
            .is_some()
        {
            return Err(BundleError::DuplicateArtifactFilename(
                module.filename.clone(),
            ));
        }

        let (module_files, module_dirs) = per_module_targets.entry(module.id.as_str()).or_default();
        register_module_target(module_files, module_dirs, module.filename.as_str())?;

        for comp in &module.companions {
            if !is_safe_single_segment(&comp.filename) {
                return Err(BundleError::UnsafeBundlePath(comp.filename.clone()));
            }
            let target = comp.effective_install_relpath();
            if !is_safe_relative_path(target) || is_reserved_module_filename(target) {
                return Err(BundleError::UnsafeBundlePath(target.to_owned()));
            }
            if expected_by_filename
                .insert(
                    comp.filename.as_str(),
                    ExpectedArtifact {
                        filename: comp.filename.as_str(),
                        sha256_hex: comp.sha256_hex.as_str(),
                        size_bytes: comp.size_bytes,
                    },
                )
                .is_some()
            {
                return Err(BundleError::DuplicateArtifactFilename(
                    comp.filename.clone(),
                ));
            }
            register_module_target(module_files, module_dirs, target)?;
        }
    }

    Ok(expected_by_filename)
}

fn verify_bundle_artifacts(
    index: &RegistryIndex,
    raw_entries: BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>, BundleError> {
    let expected_artifacts = validate_index_entries(index)?;

    let mut artifacts_by_filename: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (entry_path, data) in raw_entries {
        let Some(filename) = entry_path.strip_prefix("artifacts/") else {
            return Err(BundleError::UnexpectedBundleEntry(entry_path));
        };
        if filename.contains('/') || !expected_artifacts.contains_key(filename) {
            return Err(BundleError::UnexpectedBundleEntry(entry_path));
        }
        artifacts_by_filename.insert(filename.to_owned(), data);
    }

    for expected in expected_artifacts.values() {
        let data = artifacts_by_filename
            .get(expected.filename)
            .ok_or_else(|| BundleError::MissingBundleArtifact(expected.filename.to_owned()))?;

        let actual_size = data.len() as u64;
        if actual_size != expected.size_bytes {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: expected.filename.to_owned(),
                expected: format!("{} bytes", expected.size_bytes),
                actual: format!("{actual_size} bytes"),
            });
        }

        let actual_sha = hex::encode(Sha256::digest(data));
        if !actual_sha.eq_ignore_ascii_case(expected.sha256_hex) {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: expected.filename.to_owned(),
                expected: expected.sha256_hex.to_owned(),
                actual: actual_sha,
            });
        }
    }

    Ok(artifacts_by_filename)
}

pub(crate) fn is_safe_relative_path(path: &str) -> bool {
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

/// Verifies a signed `bundle-index.json` + `bundle-index.sig` pair offline against
/// `trust_store`, validates the JSON schema and module/companion path safety, and returns the
/// parsed [`RegistryIndex`] along with its [`NativeTrustOrigin`].
pub fn verify_signed_registry_index(
    index_bytes: &[u8],
    sig_bytes: &[u8],
    trust_store: &RegistryTrustStore,
) -> Result<(RegistryIndex, NativeTrustOrigin), BundleError> {
    if index_bytes.len() > MAX_REGISTRY_INDEX_BYTES {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "index.json size {} exceeds limit of {MAX_REGISTRY_INDEX_BYTES} bytes",
            index_bytes.len()
        )));
    }
    if sig_bytes.len() != ED25519_SIGNATURE_LEN {
        return Err(BundleError::InvalidRegistrySignature);
    }
    let trust_origin = trust_store
        .verify_signature(index_bytes, sig_bytes)
        .ok_or(BundleError::InvalidRegistrySignature)?;
    let index = parse_and_validate_index(index_bytes)?;
    let _ = validate_index_entries(&index)?;
    Ok((index, trust_origin))
}

/// Test-only helper that parses and schema-validates an unsigned `bundle-index.json`
/// (including module and companion path safety checks) without verifying an Ed25519 signature.
///
/// Must NEVER be used in production paths; callers must assign [`NativeTrustOrigin::Untrusted`]
/// and enforce out-of-process isolation.
pub fn parse_unsigned_registry_index_for_test(
    index_bytes: &[u8],
) -> Result<RegistryIndex, BundleError> {
    if index_bytes.len() > MAX_REGISTRY_INDEX_BYTES {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "index.json size {} exceeds limit of {MAX_REGISTRY_INDEX_BYTES} bytes",
            index_bytes.len()
        )));
    }
    let index = parse_and_validate_index(index_bytes)?;
    let _ = validate_index_entries(&index)?;
    Ok(index)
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
        let companions = m
            .companions
            .into_iter()
            .map(|c| RegistryCompanionEntry {
                filename: c.filename,
                sha256_hex: c.sha256_hex,
                size_bytes: c.size_bytes,
                install_relpath: c.install_relpath,
            })
            .collect();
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
            companions,
        });
    }

    Ok(RegistryIndex {
        schema_version: raw.schema_version,
        generated_at: raw.generated_at,
        modules,
    })
}

struct Pass1Result {
    index: RegistryIndex,
    trust_origin: NativeTrustOrigin,
    index_json_bytes: Vec<u8>,
    index_sig_bytes: Vec<u8>,
}

struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    fn create_in(parent: &Path) -> io::Result<Self> {
        let pid = std::process::id();
        loop {
            let seq = STAGING_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".adsbundle-staging-{pid}-{seq}"));
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        armed: true,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup_now(mut self) -> io::Result<()> {
        self.armed = false;
        std::fs::remove_dir_all(&self.path)
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn validate_tar_entry_header<R: Read>(
    entry: &tar::Entry<'_, R>,
    seen_paths: &mut BTreeSet<String>,
) -> Result<(String, u64), BundleError> {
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
    if !is_safe_relative_path(&raw_path) {
        return Err(BundleError::UnsafeBundlePath(raw_path));
    }
    if !seen_paths.insert(raw_path.clone()) {
        return Err(BundleError::DuplicateBundleEntry(raw_path));
    }
    let declared_size = entry.size();
    Ok((raw_path, declared_size))
}

fn read_index_sig_entry<R: Read>(
    entry: tar::Entry<'_, R>,
    declared_size: u64,
) -> Result<Vec<u8>, BundleError> {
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
    Ok(buf)
}

fn read_bounded_index_json<R: Read>(
    entry: tar::Entry<'_, R>,
    declared_size: u64,
    max_index_bytes: usize,
) -> Result<Vec<u8>, BundleError> {
    let max_u64 = u64::try_from(max_index_bytes).unwrap_or(u64::MAX);
    if declared_size > max_u64 {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "index.json size {declared_size} exceeds limit of {max_index_bytes} bytes"
        )));
    }
    let cap = usize::try_from(declared_size)
        .unwrap_or(max_index_bytes)
        .min(BUNDLE_STREAM_CHUNK_BYTES);
    let mut buf = Vec::with_capacity(cap);
    entry
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_index_bytes {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "index.json size exceeds limit of {max_index_bytes} bytes"
        )));
    }
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) != declared_size {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "truncated index.json: expected {declared_size} bytes, got {}",
            buf.len()
        )));
    }
    Ok(buf)
}

fn verify_bundle_pass1(
    file: &mut File,
    trust_store: &RegistryTrustStore,
    limits: &BundleStreamLimits,
) -> Result<Pass1Result, BundleError> {
    let effective_max_index = limits.max_index_bytes.min(MAX_REGISTRY_INDEX_BYTES);
    let reader = BufReader::with_capacity(BUNDLE_STREAM_CHUNK_BYTES, file);
    let mut archive = tar::Archive::new(reader);

    let mut seen_paths = BTreeSet::new();
    let mut index_json_bytes: Option<Vec<u8>> = None;
    let mut index_sig_bytes: Option<Vec<u8>> = None;
    let mut verified_origin: Option<NativeTrustOrigin> = None;
    let mut entry_declared_sizes: BTreeMap<String, u64> = BTreeMap::new();
    let mut entry_count: usize = 0;

    for entry_res in archive.entries_with_seek()? {
        entry_count = entry_count.saturating_add(1);
        if entry_count > limits.max_entries {
            return Err(BundleError::InvalidRegistryIndex(format!(
                "bundle entry count {entry_count} exceeds max_entries {}",
                limits.max_entries
            )));
        }
        let entry = entry_res?;
        let (raw_path, declared_size) = validate_tar_entry_header(&entry, &mut seen_paths)?;

        match raw_path.as_str() {
            "index.sig" => {
                let sig = read_index_sig_entry(entry, declared_size)?;
                if let Some(index_bytes) = index_json_bytes.as_deref() {
                    let origin = trust_store
                        .verify_signature(index_bytes, &sig)
                        .ok_or(BundleError::InvalidRegistrySignature)?;
                    verified_origin = Some(origin);
                }
                index_sig_bytes = Some(sig);
            }
            "index.json" => {
                let json = read_bounded_index_json(entry, declared_size, effective_max_index)?;
                if let Some(sig) = index_sig_bytes.as_deref() {
                    let origin = trust_store
                        .verify_signature(&json, sig)
                        .ok_or(BundleError::InvalidRegistrySignature)?;
                    verified_origin = Some(origin);
                }
                index_json_bytes = Some(json);
            }
            _ => {
                // Skip payload via seek without allocating artifact bytes in RAM.
                entry_declared_sizes.insert(raw_path, declared_size);
            }
        }
    }

    let sig_bytes = index_sig_bytes.ok_or(BundleError::InvalidRegistrySignature)?;
    let index_bytes = index_json_bytes
        .ok_or_else(|| BundleError::InvalidRegistryIndex(String::from("missing index.json")))?;
    let trust_origin = verified_origin.ok_or(BundleError::InvalidRegistrySignature)?;

    let index = parse_and_validate_index(&index_bytes)?;
    validate_pass1_manifest(&index, &entry_declared_sizes, limits)?;

    Ok(Pass1Result {
        index,
        trust_origin,
        index_json_bytes: index_bytes,
        index_sig_bytes: sig_bytes,
    })
}

fn validate_pass1_manifest(
    index: &RegistryIndex,
    entry_declared_sizes: &BTreeMap<String, u64>,
    limits: &BundleStreamLimits,
) -> Result<(), BundleError> {
    let expected_artifacts = validate_index_entries(index)?;

    let mut declared_by_filename: BTreeMap<&str, u64> = BTreeMap::new();
    for (entry_path, &declared_size) in entry_declared_sizes {
        let Some(filename) = entry_path.strip_prefix("artifacts/") else {
            return Err(BundleError::UnexpectedBundleEntry(entry_path.clone()));
        };
        if filename.contains('/') || !expected_artifacts.contains_key(filename) {
            return Err(BundleError::UnexpectedBundleEntry(entry_path.clone()));
        }
        declared_by_filename.insert(filename, declared_size);
    }

    let mut total_declared_bytes: u64 = 0;
    for expected in expected_artifacts.values() {
        let Some(&declared_size) = declared_by_filename.get(expected.filename) else {
            return Err(BundleError::MissingBundleArtifact(
                expected.filename.to_owned(),
            ));
        };
        if expected.size_bytes > limits.max_artifact_bytes {
            return Err(BundleError::InvalidRegistryIndex(format!(
                "artifact '{}' declared size {} exceeds max_artifact_bytes {}",
                expected.filename, expected.size_bytes, limits.max_artifact_bytes
            )));
        }
        total_declared_bytes = total_declared_bytes
            .checked_add(expected.size_bytes)
            .ok_or_else(|| {
                BundleError::InvalidRegistryIndex(String::from("total bundle size overflow"))
            })?;
        if total_declared_bytes > limits.max_total_bytes {
            return Err(BundleError::InvalidRegistryIndex(format!(
                "total bundle artifact size {total_declared_bytes} exceeds max_total_bytes {}",
                limits.max_total_bytes
            )));
        }
        if declared_size != expected.size_bytes {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: expected.filename.to_owned(),
                expected: format!("{} bytes", expected.size_bytes),
                actual: format!("{declared_size} bytes"),
            });
        }
    }

    Ok(())
}

fn extract_and_verify_pass2(
    file: &mut File,
    dest_dir: &Path,
    pass1: Pass1Result,
    limits: &BundleStreamLimits,
    per_module_layout: bool,
) -> Result<InstalledBundle, BundleError> {
    file.seek(SeekFrom::Start(0))?;
    std::fs::create_dir_all(dest_dir)?;
    let staging = StagingDirGuard::create_in(dest_dir)?;
    let staged_artifacts_dir = staging.path().join("artifacts");
    std::fs::create_dir(&staged_artifacts_dir)?;

    let expected_artifacts = validate_index_entries(&pass1.index)?;

    let reader = BufReader::with_capacity(BUNDLE_STREAM_CHUNK_BYTES, file);
    let mut archive = tar::Archive::new(reader);
    let mut seen_paths = BTreeSet::new();
    let mut extracted_filenames = BTreeSet::new();
    let mut chunk_buf = vec![0u8; BUNDLE_STREAM_CHUNK_BYTES];
    let mut total_written: u64 = 0;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let (raw_path, _declared_size) = validate_tar_entry_header(&entry, &mut seen_paths)?;
        if raw_path == "index.json" || raw_path == "index.sig" {
            continue;
        }
        let Some(filename) = raw_path.strip_prefix("artifacts/") else {
            return Err(BundleError::UnexpectedBundleEntry(raw_path));
        };
        if filename.contains('/') {
            return Err(BundleError::UnexpectedBundleEntry(raw_path));
        }
        let Some(&expected) = expected_artifacts.get(filename) else {
            return Err(BundleError::UnexpectedBundleEntry(raw_path));
        };
        stream_verify_artifact(
            &mut entry,
            expected,
            &staged_artifacts_dir,
            limits,
            &mut chunk_buf,
            &mut total_written,
        )?;
        extracted_filenames.insert(expected.filename.to_owned());
    }

    for filename in expected_artifacts.keys() {
        if !extracted_filenames.contains(*filename) {
            return Err(BundleError::MissingBundleArtifact((*filename).to_owned()));
        }
    }

    let artifacts = if per_module_layout {
        commit_staged_modules_layout(
            staging.path(),
            dest_dir,
            &pass1.index.modules,
            &pass1.index_json_bytes,
            &pass1.index_sig_bytes,
        )?
    } else {
        commit_staged_flat_artifacts(staging.path(), dest_dir, &pass1.index.modules)?
    };
    staging.cleanup_now()?;

    Ok(InstalledBundle {
        index: pass1.index,
        trust_origin: pass1.trust_origin,
        artifacts,
    })
}

fn stream_verify_artifact<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    expected: ExpectedArtifact<'_>,
    staged_artifacts_dir: &Path,
    limits: &BundleStreamLimits,
    chunk_buf: &mut [u8],
    total_written: &mut u64,
) -> Result<(), BundleError> {
    let staged_path = staged_artifacts_dir.join(expected.filename);
    let mut out_file = File::create(&staged_path)?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    let max_allowed = expected.size_bytes.min(limits.max_artifact_bytes);

    loop {
        let n = match entry.read(chunk_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };

        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        let next_written =
            written
                .checked_add(n_u64)
                .ok_or_else(|| BundleError::ArtifactDigestMismatch {
                    filename: expected.filename.to_owned(),
                    expected: format!("{} bytes", expected.size_bytes),
                    actual: String::from("size overflow"),
                })?;
        if next_written > max_allowed {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: expected.filename.to_owned(),
                expected: format!("{} bytes", expected.size_bytes),
                actual: format!(">= {next_written} bytes"),
            });
        }

        let next_total = total_written.checked_add(n_u64).ok_or_else(|| {
            BundleError::InvalidRegistryIndex(String::from("total bundle size overflow"))
        })?;
        if next_total > limits.max_total_bytes {
            return Err(BundleError::InvalidRegistryIndex(format!(
                "total bundle artifact size {next_total} exceeds max_total_bytes {}",
                limits.max_total_bytes
            )));
        }

        *total_written = next_total;
        written = next_written;
        hasher.update(&chunk_buf[..n]);
        out_file.write_all(&chunk_buf[..n])?;
    }

    out_file.flush()?;
    drop(out_file);

    if written != expected.size_bytes {
        return Err(BundleError::ArtifactDigestMismatch {
            filename: expected.filename.to_owned(),
            expected: format!("{} bytes", expected.size_bytes),
            actual: format!("{written} bytes"),
        });
    }

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected.sha256_hex) {
        return Err(BundleError::ArtifactDigestMismatch {
            filename: expected.filename.to_owned(),
            expected: expected.sha256_hex.to_owned(),
            actual: actual_sha,
        });
    }

    Ok(())
}

fn backup_existing_dest(
    dst: &Path,
    backups_dir: &Path,
    filename: &str,
) -> Result<Option<PathBuf>, BundleError> {
    backup_existing_dest_with(dst, backups_dir, filename, |src, bkp| {
        std::fs::hard_link(src, bkp)
    })
}

fn backup_existing_dest_with<F>(
    dst: &Path,
    backups_dir: &Path,
    filename: &str,
    hard_link_fn: F,
) -> Result<Option<PathBuf>, BundleError>
where
    F: FnOnce(&Path, &Path) -> io::Result<()>,
{
    let meta = match dst.symlink_metadata() {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    if meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            format!("destination path '{}' is a directory", dst.display()),
        )
        .into());
    }

    std::fs::create_dir_all(backups_dir)?;
    let bkp = backups_dir.join(filename);
    if meta.file_type().is_symlink() {
        std::fs::rename(dst, &bkp)?;
    } else if let Err(link_err) = hard_link_fn(dst, &bkp) {
        if matches!(
            link_err.kind(),
            io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
        ) {
            std::fs::rename(dst, &bkp)?;
        } else {
            return Err(link_err.into());
        }
    }
    Ok(Some(bkp))
}

fn commit_staged_flat_artifacts(
    staging_dir: &Path,
    dest_dir: &Path,
    modules: &[RegistryModuleEntry],
) -> Result<BTreeMap<String, PathBuf>, BundleError> {
    let artifacts_dir = staging_dir.join("artifacts");
    let backups_dir = staging_dir.join("backups");
    let mut committed: Vec<(PathBuf, PathBuf, Option<PathBuf>)> = Vec::new();
    let mut artifacts = BTreeMap::new();

    for module in modules {
        for filename in std::iter::once(module.filename.as_str())
            .chain(module.companions.iter().map(|c| c.filename.as_str()))
        {
            let src = artifacts_dir.join(filename);
            let dst = dest_dir.join(filename);
            let backup = match backup_existing_dest(&dst, &backups_dir, filename) {
                Ok(bkp) => bkp,
                Err(err) => {
                    rollback_committed(&committed);
                    return Err(err);
                }
            };

            if let Err(err) = std::fs::rename(&src, &dst) {
                if let Some(ref bkp) = backup {
                    let _ = std::fs::rename(bkp, &dst);
                }
                rollback_committed(&committed);
                return Err(err.into());
            }

            committed.push((src, dst.clone(), backup));
            artifacts.insert(filename.to_owned(), dst);
        }
    }

    Ok(artifacts)
}

fn commit_staged_modules_layout(
    staging_dir: &Path,
    modules_dir: &Path,
    modules: &[RegistryModuleEntry],
    index_json_bytes: &[u8],
    index_sig_bytes: &[u8],
) -> Result<BTreeMap<String, PathBuf>, BundleError> {
    commit_staged_modules_layout_with(
        staging_dir,
        modules_dir,
        modules,
        index_json_bytes,
        index_sig_bytes,
        |src, dst| std::fs::rename(src, dst),
    )
}

fn commit_staged_modules_layout_with<F>(
    staging_dir: &Path,
    modules_dir: &Path,
    modules: &[RegistryModuleEntry],
    index_json_bytes: &[u8],
    index_sig_bytes: &[u8],
    mut commit_rename: F,
) -> Result<BTreeMap<String, PathBuf>, BundleError>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    let artifacts_dir = staging_dir.join("artifacts");
    let staged_modules_root = staging_dir.join("modules");
    let backups_dir = staging_dir.join("backups");
    std::fs::create_dir(&staged_modules_root)?;

    let mut unique_module_ids: BTreeSet<&str> = BTreeSet::new();
    let mut artifacts = BTreeMap::new();

    for module in modules {
        let staged_mod_dir = staged_modules_root.join(&module.id);
        if unique_module_ids.insert(module.id.as_str()) {
            std::fs::create_dir_all(&staged_mod_dir)?;
            std::fs::write(staged_mod_dir.join("bundle-index.json"), index_json_bytes)?;
            std::fs::write(staged_mod_dir.join("bundle-index.sig"), index_sig_bytes)?;
        }

        let dest_mod_dir = modules_dir.join(&module.id);
        let main_src = artifacts_dir.join(&module.filename);
        let main_staged = staged_mod_dir.join(&module.filename);
        std::fs::rename(&main_src, &main_staged)?;
        artifacts.insert(module.filename.clone(), dest_mod_dir.join(&module.filename));

        for comp in &module.companions {
            let rel = comp.effective_install_relpath();
            let comp_src = artifacts_dir.join(&comp.filename);
            let comp_staged = staged_mod_dir.join(rel);
            if let Some(parent) = comp_staged.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::rename(&comp_src, &comp_staged)?;
            artifacts.insert(comp.filename.clone(), dest_mod_dir.join(rel));
        }
    }

    std::fs::create_dir_all(&backups_dir)?;

    let mut committed: Vec<(PathBuf, PathBuf, Option<PathBuf>)> =
        Vec::with_capacity(unique_module_ids.len());
    for module_id in unique_module_ids {
        let src = staged_modules_root.join(module_id);
        let dst = modules_dir.join(module_id);
        let backup = match dst.symlink_metadata() {
            Ok(_) => {
                let bkp = backups_dir.join(module_id);
                if let Err(err) = std::fs::rename(&dst, &bkp) {
                    rollback_committed(&committed);
                    return Err(err.into());
                }
                Some(bkp)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => {
                rollback_committed(&committed);
                return Err(err.into());
            }
        };

        if let Err(err) = commit_rename(&src, &dst) {
            if let Some(ref bkp) = backup {
                let _ = std::fs::rename(bkp, &dst);
            }
            rollback_committed(&committed);
            return Err(err.into());
        }
        committed.push((src, dst, backup));
    }

    Ok(artifacts)
}

fn rollback_committed(committed: &[(PathBuf, PathBuf, Option<PathBuf>)]) {
    for (src, dst, backup) in committed.iter().rev() {
        // Move the newly installed directory back into staging first so `dst` is vacated
        // before restoring any pre-existing directory backup (POSIX/Windows `rename` rejects
        // overwriting a non-empty directory).
        let _ = std::fs::rename(dst, src);
        if let Some(bkp) = backup {
            let _ = std::fs::rename(bkp, dst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_existing_dest_falls_back_to_rename_on_unsupported_and_permission_denied() {
        let tmp = tempfile::TempDir::new().expect("tempdir");

        for kind in [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied] {
            let dir = tmp.path().join(format!("{kind:?}"));
            let backups_dir = dir.join("backups");
            std::fs::create_dir_all(&dir).expect("create dir");
            let dst = dir.join("plugin.so");
            std::fs::write(&dst, b"old-bytes").expect("write dst");

            let bkp = backup_existing_dest_with(&dst, &backups_dir, "plugin.so", |_, _| {
                Err(io::Error::new(kind, "simulated hard_link failure"))
            })
            .expect("fallback rename should succeed")
            .expect("backup path expected");

            assert!(!dst.exists(), "dst should have been moved to backup");
            assert_eq!(std::fs::read(&bkp).expect("read backup"), b"old-bytes");
        }

        // Unhandled hard_link error kinds still propagate.
        let err_dir = tmp.path().join("other-err");
        let err_backups = err_dir.join("backups");
        std::fs::create_dir_all(&err_dir).expect("create err_dir");
        let err_dst = err_dir.join("plugin.so");
        std::fs::write(&err_dst, b"keep-bytes").expect("write err_dst");

        let err = backup_existing_dest_with(&err_dst, &err_backups, "plugin.so", |_, _| {
            Err(io::Error::other("disk fault"))
        })
        .expect_err("non-fallback hard_link error should propagate");
        assert!(matches!(
            err,
            BundleError::Io(ref io_err) if io_err.kind() == io::ErrorKind::Other
        ));
        assert_eq!(
            std::fs::read(&err_dst).expect("dst preserved"),
            b"keep-bytes"
        );
    }

    #[test]
    fn rollback_committed_restores_overwritten_non_empty_module_directory() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let modules_dir = tmp.path().join("modules");
        let staging_dir = tmp.path().join("staging");
        let staged_modules_root = staging_dir.join("modules");
        let backups_dir = staging_dir.join("backups");

        let src = staged_modules_root.join("mod-a");
        let dst = modules_dir.join("mod-a");
        let bkp = backups_dir.join("mod-a");

        std::fs::create_dir_all(&dst).expect("create existing module dir");
        std::fs::write(dst.join("plugin.so"), b"v1-so").expect("write v1 so");
        std::fs::write(dst.join("bundle-index.json"), b"v1-index").expect("write v1 index");

        std::fs::create_dir_all(&src).expect("create staged module dir");
        std::fs::write(src.join("plugin.so"), b"v2-so").expect("write v2 so");
        std::fs::write(src.join("bundle-index.json"), b"v2-index").expect("write v2 index");

        // Simulate commit of module 1 overwriting existing non-empty `dst`:
        std::fs::create_dir_all(&backups_dir).expect("create backups dir");
        std::fs::rename(&dst, &bkp).expect("move old dst to backup");
        std::fs::rename(&src, &dst).expect("move staged module into dst");

        // Subsequent failure triggers rollback of already-committed entries:
        let committed = vec![(src.clone(), dst.clone(), Some(bkp))];
        rollback_committed(&committed);

        assert_eq!(
            std::fs::read(dst.join("plugin.so")).expect("restored v1 so"),
            b"v1-so"
        );
        assert_eq!(
            std::fs::read(dst.join("bundle-index.json")).expect("restored v1 index"),
            b"v1-index"
        );
        assert!(
            src.join("plugin.so").exists(),
            "staged dir should return to staging"
        );
    }

    #[test]
    fn commit_staged_modules_layout_rolls_back_first_module_when_second_commit_fails() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let modules_dir = tmp.path().join("modules");
        let staging_dir = tmp.path().join("staging");
        let artifacts_dir = staging_dir.join("artifacts");
        std::fs::create_dir_all(&artifacts_dir).expect("create artifacts dir");

        // Pre-existing installed first module directory (`mod-a`) with prior version files.
        let existing_a = modules_dir.join("mod-a");
        std::fs::create_dir_all(&existing_a).expect("create existing mod-a");
        std::fs::write(existing_a.join("mod-a.so"), b"old-mod-a").expect("write old mod-a");
        std::fs::write(existing_a.join("bundle-index.json"), b"old-index")
            .expect("write old index");
        std::fs::write(existing_a.join("manifest.toml"), b"old-manifest")
            .expect("write old manifest");

        // Stage two modules (`mod-a` and `mod-b`) for upgrade/install.
        std::fs::write(artifacts_dir.join("mod-a.so"), b"new-mod-a").expect("stage mod-a");
        std::fs::write(artifacts_dir.join("mod-a.manifest.toml"), b"new-manifest")
            .expect("stage mod-a manifest");
        std::fs::write(artifacts_dir.join("mod-b.so"), b"new-mod-b").expect("stage mod-b");

        let modules = vec![
            RegistryModuleEntry {
                id: String::from("mod-a"),
                version: Version::new(2, 0, 0),
                kind: PluginKind::Extractor,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                filename: String::from("mod-a.so"),
                sha256_hex: String::from("00"),
                size_bytes: 9,
                requires_core: VersionReq::parse(">=0.1.0").expect("req"),
                companions: vec![RegistryCompanionEntry {
                    filename: String::from("mod-a.manifest.toml"),
                    sha256_hex: String::from("00"),
                    size_bytes: 12,
                    install_relpath: Some(String::from("manifest.toml")),
                }],
            },
            RegistryModuleEntry {
                id: String::from("mod-b"),
                version: Version::new(1, 0, 0),
                kind: PluginKind::Exporter,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                filename: String::from("mod-b.so"),
                sha256_hex: String::from("00"),
                size_bytes: 9,
                requires_core: VersionReq::parse(">=0.1.0").expect("req"),
                companions: Vec::new(),
            },
        ];

        let mut commit_calls = 0usize;
        let err = commit_staged_modules_layout_with(
            &staging_dir,
            &modules_dir,
            &modules,
            b"new-index",
            b"new-sig",
            |src, dst| {
                commit_calls += 1;
                if commit_calls == 2 {
                    Err(io::Error::other("simulated second module commit fault"))
                } else {
                    std::fs::rename(src, dst)
                }
            },
        )
        .expect_err("second module commit failure must abort install");
        assert!(matches!(
            err,
            BundleError::Io(ref io_err) if io_err.kind() == io::ErrorKind::Other
        ));

        // First module directory must contain exact original files, not partial upgrade files.
        assert_eq!(
            std::fs::read(existing_a.join("mod-a.so")).expect("mod-a.so restored"),
            b"old-mod-a"
        );
        assert_eq!(
            std::fs::read(existing_a.join("bundle-index.json")).expect("old index restored"),
            b"old-index"
        );
        assert_eq!(
            std::fs::read(existing_a.join("manifest.toml")).expect("old manifest restored"),
            b"old-manifest"
        );
        assert!(
            !modules_dir.join("mod-b").exists(),
            "failed second module must not leave partial directory in modules_dir"
        );
    }

    #[test]
    fn commit_staged_modules_layout_rolls_back_first_module_when_backups_dir_creation_fails() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let modules_dir = tmp.path().join("modules");
        let staging_dir = tmp.path().join("staging");
        let artifacts_dir = staging_dir.join("artifacts");
        std::fs::create_dir_all(&artifacts_dir).expect("create artifacts dir");

        // `mod-a` does NOT exist yet in `modules_dir`, while `mod-b` already exists.
        let existing_b = modules_dir.join("mod-b");
        std::fs::create_dir_all(&existing_b).expect("create existing mod-b");
        std::fs::write(existing_b.join("mod-b.so"), b"old-mod-b").expect("write old mod-b");

        // Place a regular file at `staging_dir/backups` so `create_dir_all(&backups_dir)` fails.
        std::fs::write(staging_dir.join("backups"), b"not-a-directory")
            .expect("create backups obstacle file");

        std::fs::write(artifacts_dir.join("mod-a.so"), b"new-mod-a").expect("stage mod-a");
        std::fs::write(artifacts_dir.join("mod-b.so"), b"new-mod-b").expect("stage mod-b");

        let modules = vec![
            RegistryModuleEntry {
                id: String::from("mod-a"),
                version: Version::new(1, 0, 0),
                kind: PluginKind::Extractor,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                filename: String::from("mod-a.so"),
                sha256_hex: String::from("00"),
                size_bytes: 9,
                requires_core: VersionReq::parse(">=0.1.0").expect("req"),
                companions: Vec::new(),
            },
            RegistryModuleEntry {
                id: String::from("mod-b"),
                version: Version::new(2, 0, 0),
                kind: PluginKind::Exporter,
                abi: PluginAbi::NativeCAbi,
                target_triple: String::from("x86_64-unknown-linux-gnu"),
                filename: String::from("mod-b.so"),
                sha256_hex: String::from("00"),
                size_bytes: 9,
                requires_core: VersionReq::parse(">=0.1.0").expect("req"),
                companions: Vec::new(),
            },
        ];

        let err = commit_staged_modules_layout_with(
            &staging_dir,
            &modules_dir,
            &modules,
            b"new-index",
            b"new-sig",
            |src, dst| std::fs::rename(src, dst),
        )
        .expect_err("backups_dir creation failure must abort install");
        assert!(matches!(err, BundleError::Io(_)));

        assert!(
            !modules_dir.join("mod-a").exists(),
            "first module must not be left partially installed when backups_dir creation fails"
        );
        assert_eq!(
            std::fs::read(existing_b.join("mod-b.so")).expect("old mod-b preserved"),
            b"old-mod-b"
        );
    }
}

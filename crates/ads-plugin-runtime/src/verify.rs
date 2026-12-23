//! Runtime verification of installed plugin module directories (`<plugins_modules_dir>/<id>/`)
//! against signed `bundle-index.json` + `bundle-index.sig` before loading executable code.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

use ads_plugin::{
    BUNDLE_STREAM_CHUNK_BYTES, BundleError, MAX_REGISTRY_INDEX_BYTES, NativeTrustOrigin,
    RegistryIndex, RegistryModuleEntry, RegistryTrustStore, parse_unsigned_registry_index_for_test,
    verify_signed_registry_index,
};
use sha2::{Digest, Sha256};

const ED25519_SIG_LEN: usize = 64;

/// Size threshold (`4 MiB`) above which artifacts and companions are deferred during
/// [`verify_installed_module_dir_lazy`] and verified via `O_NOFOLLOW` + `fstat` cache +
/// streaming `SHA-256` before `load + init()`.
pub const LAZY_COMPANION_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

/// `fstat` identity tuple `(dev, ino, size, mtime_ns, ctime_ns)` used to cache streaming
/// `SHA-256` verification results for large (`> 4 MiB`) companions and artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileStatFingerprint {
    /// Device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// Exact byte size (`st_size`).
    pub size: u64,
    /// Modification timestamp in nanoseconds since UNIX epoch.
    pub mtime_ns: i128,
    /// Status-change timestamp in nanoseconds since UNIX epoch.
    pub ctime_ns: i128,
}

/// Thread-safe `fstat`-keyed cache of verified `SHA-256` digests for deferred `> 4 MiB` files.
#[derive(Debug, Default)]
pub struct DeferredDigestCache {
    entries: Mutex<HashMap<FileStatFingerprint, String>>,
}

static GLOBAL_DEFERRED_DIGEST_CACHE: LazyLock<DeferredDigestCache> =
    LazyLock::new(DeferredDigestCache::new);

impl DeferredDigestCache {
    /// Creates an empty digest cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the process-wide default digest cache.
    #[must_use]
    pub fn global() -> &'static Self {
        &GLOBAL_DEFERRED_DIGEST_CACHE
    }

    /// Clears all cached digest entries.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Returns the number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn matches(&self, fp: &FileStatFingerprint, expected_sha256_hex: &str) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(fp)
            .is_some_and(|cached| cached.eq_ignore_ascii_case(expected_sha256_hex))
    }

    fn insert(&self, fp: FileStatFingerprint, sha256_hex: String) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(fp, sha256_hex);
    }
}

/// Metadata for a large (`> 4 MiB`) module artifact or companion whose streaming `SHA-256`
/// verification was deferred during [`verify_installed_module_dir_lazy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredVerifiedFile {
    /// Safe relative path inside `module_dir`.
    pub relpath: String,
    /// Reported filename for [`BundleError::ArtifactDigestMismatch`].
    pub reported_filename: String,
    /// Resolved path inside `module_dir`.
    pub path: PathBuf,
    /// Expected exact byte size from signed `bundle-index.json`.
    pub expected_size: u64,
    /// Expected hex `SHA-256` digest from signed `bundle-index.json`.
    pub expected_sha256_hex: String,
}

/// Statistics returned by [`LazyVerifiedInstalledModule::verify_deferred_files`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeferredVerifyStats {
    /// Number of deferred files whose contents were streamed and hashed with `SHA-256`.
    pub hashed_files: usize,
    /// Number of deferred files satisfied from the `fstat` `(dev, ino, size, mtime_ns, ctime_ns)` cache.
    pub cache_hits: usize,
}

/// Result of [`verify_installed_module_dir_lazy`]: `bundle-index.{json,sig}` and small files
/// (`<= threshold`) are verified immediately, while large files (`> threshold`) are deferred
/// until preflight (`ensure_initialized()`).
///
/// The inner [`VerifiedInstalledModule`] is intentionally private until
/// [`Self::verify_deferred_files`] or [`Self::verify_deferred_files_with_cache`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LazyVerifiedInstalledModule {
    verified: VerifiedInstalledModule,
    /// Artifacts/companions larger than the lazy threshold awaiting preflight fd verification.
    deferred_files: Vec<DeferredVerifiedFile>,
}

impl LazyVerifiedInstalledModule {
    /// Returns the verified registry metadata entry from signed `bundle-index.json`.
    #[must_use]
    pub const fn module(&self) -> &RegistryModuleEntry {
        &self.verified.module
    }

    /// Returns the cryptographic trust provenance of `bundle-index.sig`.
    #[must_use]
    pub const fn trust_origin(&self) -> NativeTrustOrigin {
        self.verified.trust_origin
    }

    /// Returns the canonical path to `<plugins_modules_dir>/<id>/`.
    #[must_use]
    pub fn module_dir(&self) -> &Path {
        &self.verified.module_dir
    }

    /// Returns the resolved companion paths keyed by `effective_install_relpath()`.
    #[must_use]
    pub const fn companion_paths(&self) -> &BTreeMap<String, PathBuf> {
        &self.verified.companion_paths
    }

    /// Returns the artifacts/companions larger than the lazy threshold awaiting preflight verification.
    #[must_use]
    pub fn deferred_files(&self) -> &[DeferredVerifiedFile] {
        &self.deferred_files
    }

    /// Verifies all deferred `> 4 MiB` files using the process-wide `fstat` digest cache,
    /// returning the fully verified [`VerifiedInstalledModule`] reference and verification stats.
    pub fn verify_deferred_files(
        &self,
    ) -> Result<(&VerifiedInstalledModule, DeferredVerifyStats), BundleError> {
        self.verify_deferred_files_with_cache(DeferredDigestCache::global())
    }

    /// Verifies all deferred `> 4 MiB` files using `cache` (`O_NOFOLLOW` + `fstat` + streaming `SHA-256`),
    /// returning the fully verified [`VerifiedInstalledModule`] reference and verification stats.
    pub fn verify_deferred_files_with_cache(
        &self,
        cache: &DeferredDigestCache,
    ) -> Result<(&VerifiedInstalledModule, DeferredVerifyStats), BundleError> {
        let mut stats = DeferredVerifyStats::default();
        for file in &self.deferred_files {
            let hit = verify_deferred_file_with_cache(&self.verified.module_dir, file, cache)?;
            if hit {
                stats.cache_hits = stats.cache_hits.saturating_add(1);
            } else {
                stats.hashed_files = stats.hashed_files.saturating_add(1);
            }
        }
        Ok((&self.verified, stats))
    }
}

/// Verified installed plugin directory ready to be loaded by `NativeInProcess`,
/// `NativeOutOfProcess`, or `WasmSandbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInstalledModule {
    /// Verified metadata entry matching `(module_id, target_triple)` in `bundle-index.json`.
    pub module: RegistryModuleEntry,
    /// Cryptographic trust provenance of `bundle-index.sig`.
    pub trust_origin: NativeTrustOrigin,
    /// Canonical absolute path to `<plugins_modules_dir>/<id>/`.
    pub module_dir: PathBuf,
    /// Canonical path to the verified main module binary inside `module_dir`.
    pub artifact_path: PathBuf,
    /// Verified companion file paths keyed by `effective_install_relpath()`.
    pub companion_paths: BTreeMap<String, PathBuf>,
}

/// Verifies an installed plugin directory `<plugins_modules_dir>/<id>/` at runtime before loading:
///
/// 1. Reads `bundle-index.json` (`<= MAX_REGISTRY_INDEX_BYTES`) and `bundle-index.sig` (64 bytes),
///    rejecting symlinks and non-regular files.
/// 2. Verifies the Ed25519 signature against `trust_store` and validates `bundle-index.json`
///    against `registry-index.schema.json`.
/// 3. Locates strictly the single entry matching `(module_id, target_triple)`, ignoring any
///    sibling modules present in a multi-module bundle index.
/// 4. Streams `SHA-256` and exact `size_bytes` for the main artifact and all `companions` by
///    their `effective_install_relpath()`, rejecting symlinks and path traversal at every segment.
pub fn verify_installed_module_dir(
    module_dir: impl AsRef<Path>,
    module_id: &str,
    target_triple: &str,
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedInstalledModule, BundleError> {
    verify_installed_module_dir_with_threshold(
        module_dir,
        module_id,
        target_triple,
        trust_store,
        u64::MAX,
    )
    .map(|lazy| lazy.verified)
}

/// Lazily verifies an installed plugin directory `<plugins_modules_dir>/<id>/` for `Workspace::open`:
///
/// 1. Immediately verifies `bundle-index.json` + `bundle-index.sig` against `trust_store`.
/// 2. Immediately verifies all artifacts and companions with `size_bytes <= LAZY_COMPANION_THRESHOLD_BYTES` (`4 MiB`).
/// 3. For any artifact or companion with `size_bytes > 4 MiB`, checks only safe path / non-symlink
///    regular file metadata without opening, reading, or hashing the file; records it in
///    [`LazyVerifiedInstalledModule::deferred_files`] for preflight verification before `load + init()`.
pub fn verify_installed_module_dir_lazy(
    module_dir: impl AsRef<Path>,
    module_id: &str,
    target_triple: &str,
    trust_store: &RegistryTrustStore,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    verify_installed_module_dir_with_threshold(
        module_dir,
        module_id,
        target_triple,
        trust_store,
        LAZY_COMPANION_THRESHOLD_BYTES,
    )
}

/// Same as [`verify_installed_module_dir_lazy`] with an explicit byte threshold.
pub fn verify_installed_module_dir_with_threshold(
    module_dir: impl AsRef<Path>,
    module_id: &str,
    target_triple: &str,
    trust_store: &RegistryTrustStore,
    lazy_threshold_bytes: u64,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    let canonical_dir = canonicalize_real_module_dir(module_dir.as_ref())?;

    let index_bytes = read_bounded_regular_file(
        &canonical_dir,
        "bundle-index.json",
        MAX_REGISTRY_INDEX_BYTES,
        BundleError::InvalidRegistryIndex,
    )?;
    let sig_bytes =
        match read_bounded_regular_file(&canonical_dir, "bundle-index.sig", ED25519_SIG_LEN, |_| {
            BundleError::InvalidRegistrySignature
        }) {
            Ok(bytes) => bytes,
            Err(BundleError::MissingBundleArtifact(_)) => {
                return Err(BundleError::InvalidRegistrySignature);
            }
            Err(err) => return Err(err),
        };

    let (index, trust_origin) =
        verify_signed_registry_index(&index_bytes, &sig_bytes, trust_store)?;

    verify_module_files_from_index(
        canonical_dir,
        index,
        trust_origin,
        module_id,
        target_triple,
        lazy_threshold_bytes,
    )
}

/// Test-only helper that validates `bundle-index.json` schema and streams exact `size_bytes` +
/// `SHA-256` verification of the main artifact and companions without verifying `bundle-index.sig`,
/// marking the result with [`NativeTrustOrigin::Untrusted`].
///
/// Must NEVER be used in production paths without explicit test opt-in and forced out-of-process
/// isolation.
pub fn verify_installed_module_dir_lazy_unsigned_for_test(
    module_dir: impl AsRef<Path>,
    module_id: &str,
    target_triple: &str,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    verify_installed_module_dir_with_threshold_unsigned_for_test(
        module_dir,
        module_id,
        target_triple,
        LAZY_COMPANION_THRESHOLD_BYTES,
    )
}

/// Test-only counterpart of [`verify_installed_module_dir_with_threshold`] without Ed25519
/// signature verification, returning [`NativeTrustOrigin::Untrusted`].
pub fn verify_installed_module_dir_with_threshold_unsigned_for_test(
    module_dir: impl AsRef<Path>,
    module_id: &str,
    target_triple: &str,
    lazy_threshold_bytes: u64,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    let canonical_dir = canonicalize_real_module_dir(module_dir.as_ref())?;
    let index_bytes = read_bounded_regular_file(
        &canonical_dir,
        "bundle-index.json",
        MAX_REGISTRY_INDEX_BYTES,
        BundleError::InvalidRegistryIndex,
    )?;
    let index = parse_unsigned_registry_index_for_test(&index_bytes)?;

    verify_module_files_from_index(
        canonical_dir,
        index,
        NativeTrustOrigin::Untrusted,
        module_id,
        target_triple,
        lazy_threshold_bytes,
    )
}

fn canonicalize_real_module_dir(dir_ref: &Path) -> Result<PathBuf, BundleError> {
    let dir_meta = fs::symlink_metadata(dir_ref)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(BundleError::UnsafeBundlePath(format!(
            "module directory '{}' must be a real directory",
            dir_ref.display()
        )));
    }
    Ok(fs::canonicalize(dir_ref)?)
}

fn verify_module_files_from_index(
    canonical_dir: PathBuf,
    index: RegistryIndex,
    trust_origin: NativeTrustOrigin,
    module_id: &str,
    target_triple: &str,
    lazy_threshold_bytes: u64,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    let mut matching = index
        .modules
        .into_iter()
        .filter(|m| m.id == module_id && m.target_triple == target_triple);
    let Some(module) = matching.next() else {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "module '{module_id}' for target '{target_triple}' not found in bundle-index.json"
        )));
    };
    if matching.next().is_some() {
        return Err(BundleError::InvalidRegistryIndex(format!(
            "duplicate module entry for '{module_id}' ({target_triple}) in bundle-index.json"
        )));
    }

    let mut deferred_files = Vec::new();
    let artifact_path = if module.size_bytes > lazy_threshold_bytes {
        let path = resolve_safe_regular_path(&canonical_dir, &module.filename)?;
        deferred_files.push(DeferredVerifiedFile {
            relpath: module.filename.clone(),
            reported_filename: module.filename.clone(),
            path: path.clone(),
            expected_size: module.size_bytes,
            expected_sha256_hex: module.sha256_hex.clone(),
        });
        path
    } else {
        verify_file_under_module_dir(
            &canonical_dir,
            &module.filename,
            &module.filename,
            module.size_bytes,
            &module.sha256_hex,
        )?
    };

    let mut companion_paths = BTreeMap::new();
    for comp in &module.companions {
        let rel = comp.effective_install_relpath();
        let path = if comp.size_bytes > lazy_threshold_bytes {
            let path = resolve_safe_regular_path(&canonical_dir, rel)?;
            deferred_files.push(DeferredVerifiedFile {
                relpath: rel.to_owned(),
                reported_filename: comp.filename.clone(),
                path: path.clone(),
                expected_size: comp.size_bytes,
                expected_sha256_hex: comp.sha256_hex.clone(),
            });
            path
        } else {
            verify_file_under_module_dir(
                &canonical_dir,
                rel,
                &comp.filename,
                comp.size_bytes,
                &comp.sha256_hex,
            )?
        };
        companion_paths.insert(rel.to_owned(), path);
    }

    Ok(LazyVerifiedInstalledModule {
        verified: VerifiedInstalledModule {
            module,
            trust_origin,
            module_dir: canonical_dir,
            artifact_path,
            companion_paths,
        },
        deferred_files,
    })
}

fn is_safe_relpath(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.ends_with('/')
        || rel.contains(['\\', '\0', ':'])
    {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn resolve_safe_regular_path(canonical_dir: &Path, relpath: &str) -> Result<PathBuf, BundleError> {
    if !is_safe_relpath(relpath) {
        return Err(BundleError::UnsafeBundlePath(relpath.to_owned()));
    }

    let mut current = canonical_dir.to_path_buf();
    let segments: Vec<&str> = relpath.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(BundleError::MissingBundleArtifact(relpath.to_owned()));
            }
            Err(err) => return Err(err.into()),
        };
        if meta.file_type().is_symlink() {
            return Err(BundleError::UnsafeBundlePath(format!(
                "symlink disallowed inside module directory: '{relpath}'"
            )));
        }
        let is_last = idx + 1 == segments.len();
        if is_last {
            if !meta.is_file() {
                return Err(BundleError::UnsafeBundlePath(format!(
                    "expected regular file at '{relpath}'"
                )));
            }
        } else if !meta.is_dir() {
            return Err(BundleError::UnsafeBundlePath(format!(
                "expected directory component in '{relpath}'"
            )));
        }
    }

    Ok(current)
}

fn read_bounded_regular_file<F>(
    canonical_dir: &Path,
    filename: &str,
    max_bytes: usize,
    on_oversize: F,
) -> Result<Vec<u8>, BundleError>
where
    F: FnOnce(String) -> BundleError,
{
    let path = resolve_safe_regular_path(canonical_dir, filename)?;
    let meta = fs::symlink_metadata(&path)?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(on_oversize(format!(
            "{filename} size {} exceeds limit of {max_bytes} bytes",
            meta.len()
        )));
    }
    let file = File::open(&path)?;
    let mut buf = Vec::new();
    file.take(max_u64.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(on_oversize(format!(
            "{filename} size exceeds limit of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

fn open_regular_nofollow(path: &Path, relpath: &str) -> Result<File, BundleError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(BundleError::MissingBundleArtifact(relpath.to_owned()));
        }
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(BundleError::UnsafeBundlePath(format!(
                "symlink disallowed inside module directory: '{relpath}'"
            )));
        }
        Err(err) => return Err(err.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(BundleError::UnsafeBundlePath(format!(
            "expected regular file at '{relpath}'"
        )));
    }
    Ok(file)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn stat_fingerprint(meta: &fs::Metadata) -> Option<FileStatFingerprint> {
    use std::os::unix::fs::MetadataExt;
    let mtime_ns = i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec());
    let ctime_ns = i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec());
    Some(FileStatFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mtime_ns,
        ctime_ns,
    })
}

#[cfg(not(unix))]
fn stat_fingerprint(_meta: &fs::Metadata) -> Option<FileStatFingerprint> {
    None
}

fn stream_verify_open_file(
    file: &mut File,
    reported_filename: &str,
    expected_size: u64,
    expected_sha256_hex: &str,
) -> Result<String, BundleError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BUNDLE_STREAM_CHUNK_BYTES];
    let mut actual_size: u64 = 0;

    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        actual_size =
            actual_size
                .checked_add(n_u64)
                .ok_or_else(|| BundleError::ArtifactDigestMismatch {
                    filename: reported_filename.to_owned(),
                    expected: format!("{expected_size} bytes"),
                    actual: String::from("size overflow"),
                })?;
        if actual_size > expected_size {
            return Err(BundleError::ArtifactDigestMismatch {
                filename: reported_filename.to_owned(),
                expected: format!("{expected_size} bytes"),
                actual: format!(">= {actual_size} bytes"),
            });
        }
        hasher.update(&buf[..n]);
    }

    if actual_size != expected_size {
        return Err(BundleError::ArtifactDigestMismatch {
            filename: reported_filename.to_owned(),
            expected: format!("{expected_size} bytes"),
            actual: format!("{actual_size} bytes"),
        });
    }

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256_hex) {
        return Err(BundleError::ArtifactDigestMismatch {
            filename: reported_filename.to_owned(),
            expected: expected_sha256_hex.to_owned(),
            actual: actual_sha,
        });
    }

    Ok(actual_sha)
}

fn verify_deferred_file_with_cache(
    canonical_dir: &Path,
    deferred: &DeferredVerifiedFile,
    cache: &DeferredDigestCache,
) -> Result<bool, BundleError> {
    let path = resolve_safe_regular_path(canonical_dir, &deferred.relpath)?;
    let mut file = open_regular_nofollow(&path, &deferred.relpath)?;
    let meta = file.metadata()?;
    if meta.len() != deferred.expected_size {
        return Err(BundleError::ArtifactDigestMismatch {
            filename: deferred.reported_filename.clone(),
            expected: format!("{} bytes", deferred.expected_size),
            actual: format!("{} bytes", meta.len()),
        });
    }
    let fp = stat_fingerprint(&meta);
    if let Some(fp) = fp
        && cache.matches(&fp, &deferred.expected_sha256_hex)
    {
        return Ok(true);
    }

    let actual_sha = stream_verify_open_file(
        &mut file,
        &deferred.reported_filename,
        deferred.expected_size,
        &deferred.expected_sha256_hex,
    )?;
    if let Some(fp) = fp {
        cache.insert(fp, actual_sha);
    }
    Ok(false)
}

fn verify_file_under_module_dir(
    canonical_dir: &Path,
    relpath: &str,
    reported_filename: &str,
    expected_size: u64,
    expected_sha256_hex: &str,
) -> Result<PathBuf, BundleError> {
    let path = resolve_safe_regular_path(canonical_dir, relpath)?;
    let mut file = open_regular_nofollow(&path, relpath)?;
    let _ = stream_verify_open_file(
        &mut file,
        reported_filename,
        expected_size,
        expected_sha256_hex,
    )?;
    Ok(path)
}

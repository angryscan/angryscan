//! Runtime verification of installed plugin module directories (`<plugins_modules_dir>/<id>/`)
//! against signed `bundle-index.json` + `bundle-index.sig` before loading executable code.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ads_plugin::{
    BUNDLE_STREAM_CHUNK_BYTES, BundleError, MAX_REGISTRY_INDEX_BYTES, NativeTrustOrigin,
    RegistryModuleEntry, RegistryTrustStore, verify_signed_registry_index,
};
use sha2::{Digest, Sha256};

const ED25519_SIG_LEN: usize = 64;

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
    let dir_ref = module_dir.as_ref();
    let dir_meta = fs::symlink_metadata(dir_ref)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(BundleError::UnsafeBundlePath(format!(
            "module directory '{}' must be a real directory",
            dir_ref.display()
        )));
    }
    let canonical_dir = fs::canonicalize(dir_ref)?;

    let index_bytes = read_bounded_regular_file(
        &canonical_dir,
        "bundle-index.json",
        MAX_REGISTRY_INDEX_BYTES,
        BundleError::InvalidRegistryIndex,
    )?;
    let sig_bytes =
        read_bounded_regular_file(&canonical_dir, "bundle-index.sig", ED25519_SIG_LEN, |_| {
            BundleError::InvalidRegistrySignature
        })?;

    let (index, trust_origin) =
        verify_signed_registry_index(&index_bytes, &sig_bytes, trust_store)?;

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

    let artifact_path = verify_file_under_module_dir(
        &canonical_dir,
        &module.filename,
        &module.filename,
        module.size_bytes,
        &module.sha256_hex,
    )?;

    let mut companion_paths = BTreeMap::new();
    for comp in &module.companions {
        let rel = comp.effective_install_relpath();
        let path = verify_file_under_module_dir(
            &canonical_dir,
            rel,
            &comp.filename,
            comp.size_bytes,
            &comp.sha256_hex,
        )?;
        companion_paths.insert(rel.to_owned(), path);
    }

    Ok(VerifiedInstalledModule {
        module,
        trust_origin,
        module_dir: canonical_dir,
        artifact_path,
        companion_paths,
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

fn verify_file_under_module_dir(
    canonical_dir: &Path,
    relpath: &str,
    reported_filename: &str,
    expected_size: u64,
    expected_sha256_hex: &str,
) -> Result<PathBuf, BundleError> {
    let path = resolve_safe_regular_path(canonical_dir, relpath)?;
    let mut file = File::open(&path)?;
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

    Ok(path)
}

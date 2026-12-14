//! Encrypted workspace secret vault (`secrets/vault.enc`) with `HKDF-SHA256` + `XChaCha20-Poly1305`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fs4::fs_std::FileExt;
use hkdf::Hkdf;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::key::{
    KeyProviderError, KeySource, LedgerMasterKey, check_key_file_permissions,
    write_atomic_restricted_file_replace,
};

/// 8-byte magic prefix for encrypted `vault.enc` files (`ADSVLT01`).
pub const VAULT_MAGIC: [u8; 8] = *b"ADSVLT01";
/// Supported binary envelope format version.
pub const VAULT_FORMAT_VERSION: u16 = 1;
/// KDF algorithm identifier for `HKDF-SHA256`.
pub const VAULT_KDF_HKDF_SHA256: u8 = 1;
/// AEAD algorithm identifier for `XChaCha20-Poly1305`.
pub const VAULT_AEAD_XCHACHA20_POLY1305: u8 = 1;
/// Fixed header length in bytes (also passed as AEAD AAD).
pub const VAULT_HEADER_LEN: usize = 104;
/// Maximum permitted `vault.enc` file size in bytes (`16 MiB`).
pub const MAX_VAULT_FILE_BYTES: usize = 16 * 1024 * 1024;

const VAULT_AEAD_TAG_LEN: usize = 16;
const VAULT_KEK_INFO: &[u8] = b"ads.v1.secret_vault.kek";
const VAULT_PAYLOAD_SCHEMA_VERSION: u32 = 1;
const VAULT_TEMP_PREFIX: &str = ".tmp_vault_";

/// Non-secret metadata for a stored vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntryMeta {
    /// Secret identifier key.
    pub key: String,
    /// Creation timestamp in nanoseconds since `UNIX_EPOCH`.
    pub created_at_ns: u64,
    /// Last update timestamp in nanoseconds since `UNIX_EPOCH`.
    pub updated_at_ns: u64,
}

/// Summary returned by [`SecretVault::rotate_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotateReport {
    /// Whether `vault.enc` already existed before rotation.
    pub vault_existed: bool,
    /// Number of secret entries re-encrypted under the new key.
    pub reencrypted_entries: usize,
}

/// Errors returned by [`SecretVault`] operations and [`validate_secret_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretVaultError {
    /// Vault `master_key_id` did not match the provided [`LedgerMasterKey`].
    KeyMismatch {
        /// `key_id` recorded in the `vault.enc` header.
        expected_key_id: [u8; 32],
        /// `key_id` of the caller-supplied [`LedgerMasterKey`].
        actual_key_id: [u8; 32],
    },
    /// Mutating or rotating a vault with [`KeySource::Ephemeral`] is forbidden.
    EphemeralKeyForbidden,
    /// AEAD tag verification failed (corrupt header AAD, corrupt ciphertext, or wrong key).
    AuthenticationFailed,
    /// Vault file permissions are overly permissive (`0644`, insecure Windows DACL, etc.).
    InsecurePermissions {
        /// Path to the offending file, if known.
        path: Option<PathBuf>,
        /// Human-readable permission check failure reason.
        reason: String,
    },
    /// Secret key identifier violated [`validate_secret_key`] constraints.
    InvalidKey {
        /// Invalid key string.
        key: String,
        /// Validation failure reason.
        reason: String,
    },
    /// Unsupported magic, format version, KDF/AEAD algorithm, non-zero flags, or truncated envelope.
    UnsupportedFormat {
        /// Format validation failure reason.
        reason: String,
    },
    /// Vault file exceeded [`MAX_VAULT_FILE_BYTES`].
    FileTooLarge {
        /// Observed file size in bytes.
        size: u64,
        /// Maximum permitted size in bytes.
        max: usize,
    },
    /// Failed to acquire or initialize the cross-process vault lock file.
    LockError(String),
    /// Filesystem I/O error.
    Io {
        /// Associated path, if any.
        path: Option<PathBuf>,
        /// Error description.
        message: String,
    },
    /// Payload JSON serialization or deserialization failed.
    Serialization(String),
    /// Cryptographic primitive or CSPRNG failure.
    Crypto(String),
}

impl fmt::Display for SecretVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMismatch {
                expected_key_id,
                actual_key_id,
            } => write!(
                f,
                "vault master key mismatch: expected {}, got {}",
                hex::encode(expected_key_id),
                hex::encode(actual_key_id)
            ),
            Self::EphemeralKeyForbidden => {
                f.write_str("mutating the secret vault with an ephemeral session key is forbidden")
            }
            Self::AuthenticationFailed => {
                f.write_str("vault AEAD authentication failed (corrupt or tampered vault)")
            }
            Self::InsecurePermissions {
                path: Some(path),
                reason,
            } => write!(
                f,
                "insecure permissions on vault file {}: {reason}",
                path.display()
            ),
            Self::InsecurePermissions { path: None, reason } => {
                write!(f, "insecure permissions on vault file: {reason}")
            }
            Self::InvalidKey { key, reason } => {
                write!(f, "invalid secret key '{key}': {reason}")
            }
            Self::UnsupportedFormat { reason } => {
                write!(f, "unsupported vault format: {reason}")
            }
            Self::FileTooLarge { size, max } => {
                write!(
                    f,
                    "vault file size {size} bytes exceeds maximum {max} bytes"
                )
            }
            Self::LockError(msg) => write!(f, "vault lock error: {msg}"),
            Self::Io {
                path: Some(path),
                message,
            } => write!(f, "vault I/O error on {}: {message}", path.display()),
            Self::Io {
                path: None,
                message,
            } => write!(f, "vault I/O error: {message}"),
            Self::Serialization(msg) => write!(f, "vault serialization error: {msg}"),
            Self::Crypto(msg) => write!(f, "vault cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for SecretVaultError {}

impl From<KeyProviderError> for SecretVaultError {
    fn from(err: KeyProviderError) -> Self {
        match err {
            KeyProviderError::InsecureKeyFilePermissions { path, reason } => {
                Self::InsecurePermissions { path, reason }
            }
            KeyProviderError::Io { path, message } => Self::Io { path, message },
            KeyProviderError::RandomGeneration(msg) => Self::Crypto(msg),
            other => Self::Io {
                path: None,
                message: other.to_string(),
            },
        }
    }
}

/// Validates a secret key identifier (`1..=128` ASCII `[A-Za-z0-9._-]`, no leading `.`/`-`, no `..`).
pub fn validate_secret_key(key: &str) -> Result<(), SecretVaultError> {
    if key.is_empty() {
        return Err(SecretVaultError::InvalidKey {
            key: key.to_owned(),
            reason: String::from("key must not be empty"),
        });
    }
    if key.len() > 128 {
        return Err(SecretVaultError::InvalidKey {
            key: key.to_owned(),
            reason: format!("key length {} exceeds maximum 128 bytes", key.len()),
        });
    }
    if key.starts_with('.') || key.starts_with('-') {
        return Err(SecretVaultError::InvalidKey {
            key: key.to_owned(),
            reason: String::from("key must not start with '.' or '-'"),
        });
    }
    if key.contains("..") {
        return Err(SecretVaultError::InvalidKey {
            key: key.to_owned(),
            reason: String::from("key must not contain '..'"),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SecretVaultError::InvalidKey {
            key: key.to_owned(),
            reason: String::from("key must contain only ASCII [A-Za-z0-9._-]"),
        });
    }
    Ok(())
}

#[derive(Clone)]
struct ZeroizingSecret(Zeroizing<String>);

impl Zeroize for ZeroizingSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for ZeroizingSecret {}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl Serialize for ZeroizingSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ZeroizingSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretVisitor;

        impl serde::de::Visitor<'_> for SecretVisitor {
            type Value = ZeroizingSecret;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a UTF-8 secret string")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ZeroizingSecret(Zeroizing::new(value.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(ZeroizingSecret(Zeroizing::new(value)))
            }
        }

        deserializer.deserialize_string(SecretVisitor)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct VaultSecretEntry {
    value: ZeroizingSecret,
    created_at_ns: u64,
    updated_at_ns: u64,
}

impl Zeroize for VaultSecretEntry {
    fn zeroize(&mut self) {
        self.value.zeroize();
        self.created_at_ns.zeroize();
        self.updated_at_ns.zeroize();
    }
}

impl Drop for VaultSecretEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultSecretEntry {}

impl fmt::Debug for VaultSecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSecretEntry")
            .field("value", &self.value)
            .field("created_at_ns", &self.created_at_ns)
            .field("updated_at_ns", &self.updated_at_ns)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct VaultPayload {
    schema_version: u32,
    entries: BTreeMap<String, VaultSecretEntry>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("schema_version", &self.schema_version)
            .field("entries", &self.entries)
            .finish()
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.schema_version = 0;
        self.entries.clear();
    }
}

struct VaultHeader {
    master_key_id: [u8; 32],
    hkdf_salt: [u8; 32],
    nonce: [u8; 24],
}

fn ensure_restricted_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

struct VaultLockGuard {
    file: File,
}

impl VaultLockGuard {
    fn open_lock_file(lock_path: &Path) -> Result<File, SecretVaultError> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_restricted_dir(parent).map_err(|err| {
                SecretVaultError::LockError(format!(
                    "failed to create lock directory {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(lock_path).map_err(|err| {
            SecretVaultError::LockError(format!(
                "failed to open lock file {}: {err}",
                lock_path.display()
            ))
        })
    }

    fn acquire_shared(lock_path: &Path) -> Result<Self, SecretVaultError> {
        let file = Self::open_lock_file(lock_path)?;
        FileExt::lock_shared(&file).map_err(|err| {
            SecretVaultError::LockError(format!(
                "failed to acquire shared lock on {}: {err}",
                lock_path.display()
            ))
        })?;
        Ok(Self { file })
    }

    fn acquire_exclusive(lock_path: &Path) -> Result<Self, SecretVaultError> {
        let file = Self::open_lock_file(lock_path)?;
        FileExt::lock_exclusive(&file).map_err(|err| {
            SecretVaultError::LockError(format!(
                "failed to acquire exclusive lock on {}: {err}",
                lock_path.display()
            ))
        })?;
        Ok(Self { file })
    }
}

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Encrypted workspace secret vault backed by `secrets/vault.enc` and a cross-process `.vault.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretVault {
    vault_path: PathBuf,
    lock_path: PathBuf,
}

impl SecretVault {
    /// Creates a [`SecretVault`] handle targeting `vault_path` and `lock_path`.
    #[must_use]
    pub fn new(vault_path: impl Into<PathBuf>, lock_path: impl Into<PathBuf>) -> Self {
        Self {
            vault_path: vault_path.into(),
            lock_path: lock_path.into(),
        }
    }

    /// Returns the path to `vault.enc`.
    #[must_use]
    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    /// Returns the path to `.vault.lock`.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Retrieves the decrypted secret value for `key`, or `Ok(None)` if absent or uninitialized.
    pub fn get(
        &self,
        master_key: &LedgerMasterKey,
        key: &str,
    ) -> Result<Option<Zeroizing<String>>, SecretVaultError> {
        validate_secret_key(key)?;
        let _guard = VaultLockGuard::acquire_shared(&self.lock_path)?;
        let Some(payload) = self.read_payload_unlocked(master_key)? else {
            return Ok(None);
        };
        Ok(payload.entries.get(key).map(|entry| entry.value.0.clone()))
    }

    /// Returns `true` if `key` is stored in the vault (`Ok(false)` when `vault.enc` does not exist).
    pub fn contains(
        &self,
        master_key: &LedgerMasterKey,
        key: &str,
    ) -> Result<bool, SecretVaultError> {
        validate_secret_key(key)?;
        let _guard = VaultLockGuard::acquire_shared(&self.lock_path)?;
        let Some(payload) = self.read_payload_unlocked(master_key)? else {
            return Ok(false);
        };
        Ok(payload.entries.contains_key(key))
    }

    /// Lists metadata for all entries in the vault without returning secret values.
    pub fn list_entries(
        &self,
        master_key: &LedgerMasterKey,
    ) -> Result<Vec<SecretEntryMeta>, SecretVaultError> {
        let _guard = VaultLockGuard::acquire_shared(&self.lock_path)?;
        let Some(payload) = self.read_payload_unlocked(master_key)? else {
            return Ok(Vec::new());
        };
        Ok(payload
            .entries
            .iter()
            .map(|(key, entry)| SecretEntryMeta {
                key: key.clone(),
                created_at_ns: entry.created_at_ns,
                updated_at_ns: entry.updated_at_ns,
            })
            .collect())
    }

    /// Inserts or updates `key` with `value`, atomically rewriting `vault.enc`.
    pub fn set(
        &self,
        master_key: &LedgerMasterKey,
        key_source: KeySource,
        key: &str,
        value: &str,
    ) -> Result<SecretEntryMeta, SecretVaultError> {
        if key_source == KeySource::Ephemeral {
            return Err(SecretVaultError::EphemeralKeyForbidden);
        }
        validate_secret_key(key)?;

        let _guard = VaultLockGuard::acquire_exclusive(&self.lock_path)?;
        let mut payload = self
            .read_payload_unlocked(master_key)?
            .unwrap_or_else(|| VaultPayload {
                schema_version: VAULT_PAYLOAD_SCHEMA_VERSION,
                entries: BTreeMap::new(),
            });

        let now_ns = current_unix_time_ns();
        let created_at_ns = payload
            .entries
            .get(key)
            .map_or(now_ns, |existing| existing.created_at_ns);
        let entry = VaultSecretEntry {
            value: ZeroizingSecret(Zeroizing::new(value.to_owned())),
            created_at_ns,
            updated_at_ns: now_ns,
        };
        payload.entries.insert(key.to_owned(), entry);

        self.write_payload_unlocked(master_key, &payload)?;

        Ok(SecretEntryMeta {
            key: key.to_owned(),
            created_at_ns,
            updated_at_ns: now_ns,
        })
    }

    /// Deletes `key` from the vault, returning `true` if it existed.
    pub fn delete(
        &self,
        master_key: &LedgerMasterKey,
        key_source: KeySource,
        key: &str,
    ) -> Result<bool, SecretVaultError> {
        if key_source == KeySource::Ephemeral {
            return Err(SecretVaultError::EphemeralKeyForbidden);
        }
        validate_secret_key(key)?;

        let _guard = VaultLockGuard::acquire_exclusive(&self.lock_path)?;
        let Some(mut payload) = self.read_payload_unlocked(master_key)? else {
            return Ok(false);
        };
        if payload.entries.remove(key).is_none() {
            return Ok(false);
        }

        self.write_payload_unlocked(master_key, &payload)?;
        Ok(true)
    }

    /// Re-encrypts `vault.enc` from `old_key` to `new_key` with fresh salt and nonce.
    pub fn rotate_key(
        &self,
        old_key: &LedgerMasterKey,
        new_key: &LedgerMasterKey,
        new_key_source: KeySource,
    ) -> Result<RotateReport, SecretVaultError> {
        if new_key_source == KeySource::Ephemeral {
            return Err(SecretVaultError::EphemeralKeyForbidden);
        }

        let _guard = VaultLockGuard::acquire_exclusive(&self.lock_path)?;
        let Some(payload) = self.read_payload_unlocked(old_key)? else {
            return Ok(RotateReport {
                vault_existed: false,
                reencrypted_entries: 0,
            });
        };

        let count = payload.entries.len();
        self.write_payload_unlocked(new_key, &payload)?;

        Ok(RotateReport {
            vault_existed: true,
            reencrypted_entries: count,
        })
    }

    fn read_payload_unlocked(
        &self,
        master_key: &LedgerMasterKey,
    ) -> Result<Option<VaultPayload>, SecretVaultError> {
        match fs::symlink_metadata(&self.vault_path) {
            Ok(sym_meta) => {
                if sym_meta.file_type().is_symlink() {
                    return Err(SecretVaultError::InsecurePermissions {
                        path: Some(self.vault_path.clone()),
                        reason: String::from("vault file must not be a symbolic link"),
                    });
                }
                if !sym_meta.file_type().is_file() {
                    return Err(SecretVaultError::UnsupportedFormat {
                        reason: String::from("vault path is not a regular file"),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(SecretVaultError::Io {
                    path: Some(self.vault_path.clone()),
                    message: err.to_string(),
                });
            }
        }

        let file = match File::open(&self.vault_path) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(SecretVaultError::Io {
                    path: Some(self.vault_path.clone()),
                    message: err.to_string(),
                });
            }
        };

        let meta = file.metadata().map_err(|err| SecretVaultError::Io {
            path: Some(self.vault_path.clone()),
            message: err.to_string(),
        })?;
        if !meta.is_file() {
            return Err(SecretVaultError::UnsupportedFormat {
                reason: String::from("vault path is not a regular file"),
            });
        }

        let file_len = meta.len();
        if file_len > MAX_VAULT_FILE_BYTES as u64 {
            return Err(SecretVaultError::FileTooLarge {
                size: file_len,
                max: MAX_VAULT_FILE_BYTES,
            });
        }

        check_key_file_permissions(&self.vault_path, &meta)?;

        let min_bytes = (VAULT_HEADER_LEN + VAULT_AEAD_TAG_LEN) as u64;
        if file_len < min_bytes {
            return Err(SecretVaultError::UnsupportedFormat {
                reason: format!("vault file too short: {file_len} bytes (minimum {min_bytes})"),
            });
        }

        let cap = usize::try_from(file_len).unwrap_or(MAX_VAULT_FILE_BYTES);
        let mut raw = Vec::with_capacity(cap);
        file.take((MAX_VAULT_FILE_BYTES as u64) + 1)
            .read_to_end(&mut raw)
            .map_err(|err| SecretVaultError::Io {
                path: Some(self.vault_path.clone()),
                message: err.to_string(),
            })?;

        if raw.len() > MAX_VAULT_FILE_BYTES {
            return Err(SecretVaultError::FileTooLarge {
                size: raw.len() as u64,
                max: MAX_VAULT_FILE_BYTES,
            });
        }
        if raw.len() < VAULT_HEADER_LEN + VAULT_AEAD_TAG_LEN {
            return Err(SecretVaultError::UnsupportedFormat {
                reason: format!(
                    "vault file too short: {} bytes (minimum {})",
                    raw.len(),
                    VAULT_HEADER_LEN + VAULT_AEAD_TAG_LEN
                ),
            });
        }

        open_payload(&raw, master_key).map(Some)
    }

    fn write_payload_unlocked(
        &self,
        master_key: &LedgerMasterKey,
        payload: &VaultPayload,
    ) -> Result<(), SecretVaultError> {
        let encoded = seal_payload(master_key, payload)?;
        write_atomic_restricted_file_replace(&self.vault_path, VAULT_TEMP_PREFIX, &encoded).map_err(
            |err| SecretVaultError::Io {
                path: Some(self.vault_path.clone()),
                message: err.to_string(),
            },
        )
    }
}

fn parse_vault_header(header_bytes: &[u8]) -> Result<VaultHeader, SecretVaultError> {
    if header_bytes.len() < VAULT_HEADER_LEN {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!(
                "header truncated: expected {VAULT_HEADER_LEN} bytes, got {}",
                header_bytes.len()
            ),
        });
    }
    if header_bytes[0..8] != VAULT_MAGIC {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: String::from("invalid vault magic header"),
        });
    }
    let format_version = u16::from_le_bytes([header_bytes[8], header_bytes[9]]);
    if format_version != VAULT_FORMAT_VERSION {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!("unsupported vault format version {format_version}"),
        });
    }
    let kdf_alg = header_bytes[10];
    if kdf_alg != VAULT_KDF_HKDF_SHA256 {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!("unsupported vault KDF algorithm {kdf_alg}"),
        });
    }
    let aead_alg = header_bytes[11];
    if aead_alg != VAULT_AEAD_XCHACHA20_POLY1305 {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!("unsupported vault AEAD algorithm {aead_alg}"),
        });
    }
    let flags = u32::from_le_bytes([
        header_bytes[12],
        header_bytes[13],
        header_bytes[14],
        header_bytes[15],
    ]);
    if flags != 0 {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!("unsupported non-zero vault header flags {flags:#010x}"),
        });
    }

    let mut master_key_id = [0u8; 32];
    master_key_id.copy_from_slice(&header_bytes[16..48]);
    let mut hkdf_salt = [0u8; 32];
    hkdf_salt.copy_from_slice(&header_bytes[48..80]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&header_bytes[80..104]);

    Ok(VaultHeader {
        master_key_id,
        hkdf_salt,
        nonce,
    })
}

fn derive_vault_kek(
    master_key: &LedgerMasterKey,
    hkdf_salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, SecretVaultError> {
    let hk = Hkdf::<Sha256>::new(Some(hkdf_salt), master_key.as_bytes());
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(VAULT_KEK_INFO, &mut *kek)
        .map_err(|err| SecretVaultError::Crypto(format!("HKDF-SHA256 expand failed: {err}")))?;
    Ok(kek)
}

fn seal_payload(
    master_key: &LedgerMasterKey,
    payload: &VaultPayload,
) -> Result<Vec<u8>, SecretVaultError> {
    let mut hkdf_salt = [0u8; 32];
    getrandom::fill(&mut hkdf_salt)
        .map_err(|err| SecretVaultError::Crypto(format!("CSPRNG salt failure: {err}")))?;
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce)
        .map_err(|err| SecretVaultError::Crypto(format!("CSPRNG nonce failure: {err}")))?;

    let mut header = [0u8; VAULT_HEADER_LEN];
    header[0..8].copy_from_slice(&VAULT_MAGIC);
    header[8..10].copy_from_slice(&VAULT_FORMAT_VERSION.to_le_bytes());
    header[10] = VAULT_KDF_HKDF_SHA256;
    header[11] = VAULT_AEAD_XCHACHA20_POLY1305;
    header[12..16].copy_from_slice(&0u32.to_le_bytes());
    header[16..48].copy_from_slice(master_key.key_id());
    header[48..80].copy_from_slice(&hkdf_salt);
    header[80..104].copy_from_slice(&nonce);

    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|err| SecretVaultError::Serialization(err.to_string()))?,
    );
    let total_len = VAULT_HEADER_LEN
        .saturating_add(plaintext.len())
        .saturating_add(VAULT_AEAD_TAG_LEN);
    if total_len > MAX_VAULT_FILE_BYTES {
        return Err(SecretVaultError::FileTooLarge {
            size: total_len as u64,
            max: MAX_VAULT_FILE_BYTES,
        });
    }
    let kek = derive_vault_kek(master_key, &hkdf_salt)?;
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|err| SecretVaultError::Crypto(format!("AEAD encryption failed: {err}")))?;

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    if out.len() > MAX_VAULT_FILE_BYTES {
        return Err(SecretVaultError::FileTooLarge {
            size: out.len() as u64,
            max: MAX_VAULT_FILE_BYTES,
        });
    }
    Ok(out)
}

fn open_payload(
    raw: &[u8],
    master_key: &LedgerMasterKey,
) -> Result<VaultPayload, SecretVaultError> {
    let Some((header_bytes, ciphertext)) = raw.split_at_checked(VAULT_HEADER_LEN) else {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!(
                "header truncated: expected {VAULT_HEADER_LEN} bytes, got {}",
                raw.len()
            ),
        });
    };
    if ciphertext.len() < VAULT_AEAD_TAG_LEN {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!(
                "vault file too short: {} bytes (minimum {})",
                raw.len(),
                VAULT_HEADER_LEN + VAULT_AEAD_TAG_LEN
            ),
        });
    }
    let header = parse_vault_header(header_bytes)?;

    if !bool::from(header.master_key_id.ct_eq(master_key.key_id())) {
        return Err(SecretVaultError::KeyMismatch {
            expected_key_id: header.master_key_id,
            actual_key_id: *master_key.key_id(),
        });
    }

    let kek = derive_vault_kek(master_key, &header.hkdf_salt)?;
    let cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&header.nonce),
                Payload {
                    msg: ciphertext,
                    aad: header_bytes,
                },
            )
            .map_err(|_| SecretVaultError::AuthenticationFailed)?,
    );

    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|err| SecretVaultError::Serialization(err.to_string()))?;
    if payload.schema_version != VAULT_PAYLOAD_SCHEMA_VERSION {
        return Err(SecretVaultError::UnsupportedFormat {
            reason: format!(
                "unsupported vault payload schema version {}",
                payload.schema_version
            ),
        });
    }
    Ok(payload)
}

fn current_unix_time_ns() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn test_vault(dir: &Path) -> SecretVault {
        let secrets_dir = dir.join("secrets");
        SecretVault::new(
            secrets_dir.join("vault.enc"),
            secrets_dir.join(".vault.lock"),
        )
    }

    #[test]
    fn validate_secret_key_accepts_valid_and_rejects_invalid_keys() {
        for valid in ["a", "pg_prod", "db.host-01", &"k".repeat(128)] {
            assert!(validate_secret_key(valid).is_ok(), "should accept {valid}");
        }

        for invalid in [
            "",
            &"k".repeat(129),
            ".hidden",
            "-flag",
            "foo..bar",
            "a/b",
            "a b",
            "sec$ret",
            "ключ",
        ] {
            assert!(
                matches!(
                    validate_secret_key(invalid),
                    Err(SecretVaultError::InvalidKey { .. })
                ),
                "should reject {invalid:?}"
            );
        }
    }

    #[test]
    fn missing_vault_returns_empty_results_and_checks_ephemeral_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let key = LedgerMasterKey::from_bytes([0x11; 32]);

        assert_eq!(vault.get(&key, "pg_prod").expect("get missing"), None);
        assert!(!vault.contains(&key, "pg_prod").expect("contains missing"));
        assert_eq!(vault.list_entries(&key).expect("list missing"), Vec::new());
        assert!(!vault.vault_path().exists());

        assert_eq!(
            vault.delete(&key, KeySource::Ephemeral, "pg_prod"),
            Err(SecretVaultError::EphemeralKeyForbidden)
        );
        assert!(
            !vault
                .delete(&key, KeySource::LocalKeyFile, "pg_prod")
                .expect("delete missing")
        );

        assert_eq!(
            vault.rotate_key(&key, &key, KeySource::Ephemeral),
            Err(SecretVaultError::EphemeralKeyForbidden)
        );
        assert_eq!(
            vault
                .rotate_key(&key, &key, KeySource::ExplicitKeyFile)
                .expect("rotate missing"),
            RotateReport {
                vault_existed: false,
                reencrypted_entries: 0,
            }
        );
        assert!(!vault.vault_path().exists());
    }

    #[test]
    fn crud_round_trip_preserves_created_at_and_forbids_ephemeral_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let key = LedgerMasterKey::from_bytes([0x22; 32]);

        assert_eq!(
            vault.set(&key, KeySource::Ephemeral, "db_pass", "s3cr3t"),
            Err(SecretVaultError::EphemeralKeyForbidden)
        );
        assert!(!vault.vault_path().exists());

        let meta1 = vault
            .set(&key, KeySource::LocalKeyFile, "db_pass", "s3cr3t_v1")
            .expect("set v1");
        assert_eq!(meta1.key, "db_pass");
        assert!(meta1.created_at_ns > 0);
        assert_eq!(meta1.updated_at_ns, meta1.created_at_ns);

        assert!(vault.contains(&key, "db_pass").expect("contains"));
        assert_eq!(
            vault
                .get(&key, "db_pass")
                .expect("get v1")
                .as_deref()
                .map(String::as_str),
            Some("s3cr3t_v1")
        );

        let meta2 = vault
            .set(&key, KeySource::LocalKeyFile, "db_pass", "s3cr3t_v2")
            .expect("set v2");
        assert_eq!(meta2.created_at_ns, meta1.created_at_ns);
        assert!(meta2.updated_at_ns >= meta1.updated_at_ns);
        assert_eq!(
            vault
                .get(&key, "db_pass")
                .expect("get v2")
                .as_deref()
                .map(String::as_str),
            Some("s3cr3t_v2")
        );

        let meta_api = vault
            .set(&key, KeySource::OsKeystore, "api_token", "tok_999")
            .expect("set second key");
        let entries = vault.list_entries(&key).expect("list_entries");
        assert_eq!(entries, vec![meta_api, meta2]);

        assert!(
            vault
                .delete(&key, KeySource::ExplicitPassphrase, "db_pass")
                .expect("delete existing")
        );
        assert!(
            !vault
                .delete(&key, KeySource::ExplicitPassphrase, "db_pass")
                .expect("delete already removed")
        );
        assert_eq!(vault.get(&key, "db_pass").expect("get after delete"), None);
        assert_eq!(
            vault
                .get(&key, "api_token")
                .expect("get remaining")
                .as_deref()
                .map(String::as_str),
            Some("tok_999")
        );
    }

    #[test]
    fn envelope_uses_fresh_salt_and_nonce_and_detects_key_mismatch_and_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let key1 = LedgerMasterKey::from_bytes([0x33; 32]);
        let key2 = LedgerMasterKey::from_bytes([0x44; 32]);

        vault
            .set(&key1, KeySource::LocalKeyFile, "k1", "v1")
            .expect("set 1");
        let bytes1 = fs::read(vault.vault_path()).expect("read vault 1");
        assert!(bytes1.len() >= VAULT_HEADER_LEN + 16);
        assert_eq!(&bytes1[0..8], &VAULT_MAGIC);
        assert_eq!(
            u16::from_le_bytes([bytes1[8], bytes1[9]]),
            VAULT_FORMAT_VERSION
        );
        assert_eq!(bytes1[10], VAULT_KDF_HKDF_SHA256);
        assert_eq!(bytes1[11], VAULT_AEAD_XCHACHA20_POLY1305);
        assert_eq!(&bytes1[12..16], &[0, 0, 0, 0]);
        assert_eq!(&bytes1[16..48], key1.key_id());

        vault
            .set(&key1, KeySource::LocalKeyFile, "k1", "v1")
            .expect("set 2");
        let bytes2 = fs::read(vault.vault_path()).expect("read vault 2");
        assert_ne!(&bytes1[48..80], &bytes2[48..80], "hkdf_salt must be fresh");
        assert_ne!(&bytes1[80..104], &bytes2[80..104], "nonce must be fresh");

        // Wrong master key -> KeyMismatch
        assert_eq!(
            vault.get(&key2, "k1"),
            Err(SecretVaultError::KeyMismatch {
                expected_key_id: *key1.key_id(),
                actual_key_id: *key2.key_id(),
            })
        );
        // Mutating with wrong key must NOT overwrite existing vault
        assert!(matches!(
            vault.set(&key2, KeySource::LocalKeyFile, "k2", "v2"),
            Err(SecretVaultError::KeyMismatch { .. })
        ));
        assert_eq!(
            vault
                .get(&key1, "k1")
                .expect("original intact")
                .as_deref()
                .map(String::as_str),
            Some("v1")
        );

        // Non-zero flags -> UnsupportedFormat
        let mut bad_flags = bytes2.clone();
        bad_flags[12] = 1;
        fs::write(vault.vault_path(), &bad_flags).expect("write bad flags");
        assert!(matches!(
            vault.get(&key1, "k1"),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));

        // Tampered salt in header AAD -> AuthenticationFailed
        let mut bad_aad = bytes2.clone();
        bad_aad[48] ^= 0x01;
        fs::write(vault.vault_path(), &bad_aad).expect("write bad aad");
        assert_eq!(
            vault.get(&key1, "k1"),
            Err(SecretVaultError::AuthenticationFailed)
        );

        // Tampered ciphertext -> AuthenticationFailed
        let mut bad_ct = bytes2.clone();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0x80;
        fs::write(vault.vault_path(), &bad_ct).expect("write bad ct");
        assert_eq!(
            vault.get(&key1, "k1"),
            Err(SecretVaultError::AuthenticationFailed)
        );

        // Truncated -> UnsupportedFormat
        fs::write(vault.vault_path(), &bytes2[..110]).expect("write truncated");
        assert!(matches!(
            vault.get(&key1, "k1"),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));
    }

    #[test]
    fn oversize_vault_returns_file_too_large() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let key = LedgerMasterKey::from_bytes([0x55; 32]);

        fs::create_dir_all(vault.vault_path().parent().expect("parent")).expect("mkdir");
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(vault.vault_path())
            .expect("create");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }
        file.set_len((MAX_VAULT_FILE_BYTES as u64) + 1)
            .expect("set_len");

        assert_eq!(
            vault.get(&key, "k"),
            Err(SecretVaultError::FileTooLarge {
                size: (MAX_VAULT_FILE_BYTES as u64) + 1,
                max: MAX_VAULT_FILE_BYTES,
            })
        );
    }

    #[cfg(unix)]
    #[test]
    fn insecure_unix_permissions_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let key = LedgerMasterKey::from_bytes([0x66; 32]);

        vault
            .set(&key, KeySource::LocalKeyFile, "k1", "v1")
            .expect("set");
        fs::set_permissions(vault.vault_path(), fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");

        assert!(matches!(
            vault.get(&key, "k1"),
            Err(SecretVaultError::InsecurePermissions { .. })
        ));
    }

    #[test]
    fn rotate_key_reencrypts_entries_and_invalidates_old_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let key1 = LedgerMasterKey::from_bytes([0x77; 32]);
        let key2 = LedgerMasterKey::from_bytes([0x88; 32]);

        vault
            .set(&key1, KeySource::LocalKeyFile, "pg", "pg_secret")
            .expect("set pg");
        vault
            .set(&key1, KeySource::LocalKeyFile, "s3", "s3_secret")
            .expect("set s3");

        let report = vault
            .rotate_key(&key1, &key2, KeySource::ExplicitKeyFile)
            .expect("rotate_key");
        assert_eq!(
            report,
            RotateReport {
                vault_existed: true,
                reencrypted_entries: 2,
            }
        );

        assert!(matches!(
            vault.get(&key1, "pg"),
            Err(SecretVaultError::KeyMismatch { .. })
        ));
        assert_eq!(
            vault
                .get(&key2, "pg")
                .expect("get pg")
                .as_deref()
                .map(String::as_str),
            Some("pg_secret")
        );
        assert_eq!(
            vault
                .get(&key2, "s3")
                .expect("get s3")
                .as_deref()
                .map(String::as_str),
            Some("s3_secret")
        );

        // Same-key rotation refreshes salt and nonce
        let before = fs::read(vault.vault_path()).expect("before");
        let same_report = vault
            .rotate_key(&key2, &key2, KeySource::ExplicitKeyFile)
            .expect("rotate same key");
        assert_eq!(same_report, report);
        let after = fs::read(vault.vault_path()).expect("after");
        assert_ne!(&before[48..80], &after[48..80]);
        assert_ne!(&before[80..104], &after[80..104]);
    }

    #[test]
    fn debug_never_leaks_secret_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = test_vault(dir.path());
        let entry = VaultSecretEntry {
            value: ZeroizingSecret(Zeroizing::new(String::from("TOP_SECRET_VALUE"))),
            created_at_ns: 10,
            updated_at_ns: 20,
        };
        let value_debug = format!("{:?}", entry.value);
        assert!(value_debug.contains("[REDACTED]"));
        assert!(!value_debug.contains("TOP_SECRET_VALUE"));

        let mut entries = BTreeMap::new();
        entries.insert(String::from("my_key"), entry);
        let payload = VaultPayload {
            schema_version: VAULT_PAYLOAD_SCHEMA_VERSION,
            entries,
        };

        let mut buf = Vec::new();
        writeln!(&mut buf, "{vault:?} {payload:?}").expect("format debug");
        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains("[REDACTED]"));
        assert!(!text.contains("TOP_SECRET_VALUE"));
    }

    #[test]
    fn derive_vault_kek_is_domain_isolated_from_master_key_and_value_hmac() {
        let key_a = LedgerMasterKey::from_bytes([0xA1; 32]);
        let key_b = LedgerMasterKey::from_bytes([0xB2; 32]);
        let salt1 = [0x11u8; 32];
        let salt2 = [0x22u8; 32];

        let kek1 = derive_vault_kek(&key_a, &salt1).expect("derive kek1");
        let kek1_repeat = derive_vault_kek(&key_a, &salt1).expect("derive kek1 repeat");
        let kek2 = derive_vault_kek(&key_a, &salt2).expect("derive kek2");
        let derived_b = derive_vault_kek(&key_b, &salt1).expect("derive derived_b");

        assert_eq!(*kek1, *kek1_repeat);
        assert_ne!(*kek1, *kek2);
        assert_ne!(*kek1, *derived_b);
        assert_ne!(kek1.as_ref(), key_a.as_bytes());

        let hmac_info = key_a.compute_value_hmac("ads.v1.secret_vault.kek", 1, &salt1);
        let hmac_empty = key_a.compute_value_hmac("", 0, &salt1);
        assert_ne!(kek1.as_ref(), hmac_info.as_bytes());
        assert_ne!(kek1.as_ref(), hmac_empty.as_bytes());

        let mut expected = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&salt1), key_a.as_bytes())
            .expand(VAULT_KEK_INFO, &mut expected)
            .expect("hkdf expand");
        assert_eq!(*kek1, expected);
    }

    #[test]
    fn seal_payload_rejects_oversize_plaintext_before_encryption() {
        let key = LedgerMasterKey::from_bytes([0xC3; 32]);
        let oversized = "x".repeat(MAX_VAULT_FILE_BYTES);
        let mut entries = BTreeMap::new();
        entries.insert(
            String::from("huge"),
            VaultSecretEntry {
                value: ZeroizingSecret(Zeroizing::new(oversized)),
                created_at_ns: 1,
                updated_at_ns: 1,
            },
        );
        let payload = VaultPayload {
            schema_version: VAULT_PAYLOAD_SCHEMA_VERSION,
            entries,
        };

        let err = seal_payload(&key, &payload).expect_err("oversized payload must fail");
        assert!(matches!(
            err,
            SecretVaultError::FileTooLarge {
                size,
                max: MAX_VAULT_FILE_BYTES
            } if size > MAX_VAULT_FILE_BYTES as u64
        ));
    }

    #[test]
    fn open_payload_rejects_short_inputs_header_variants_and_bad_schema_version() {
        let key = LedgerMasterKey::from_bytes([0xD4; 32]);
        for len in [0usize, 1, 103, 104, 119] {
            let short = vec![0u8; len];
            assert!(
                matches!(
                    open_payload(&short, &key),
                    Err(SecretVaultError::UnsupportedFormat { .. })
                ),
                "expected UnsupportedFormat for len {len}"
            );
        }

        let mut entries = BTreeMap::new();
        entries.insert(
            String::from("k"),
            VaultSecretEntry {
                value: ZeroizingSecret(Zeroizing::new(String::from("v"))),
                created_at_ns: 1,
                updated_at_ns: 1,
            },
        );
        let valid_raw = seal_payload(
            &key,
            &VaultPayload {
                schema_version: VAULT_PAYLOAD_SCHEMA_VERSION,
                entries: entries.clone(),
            },
        )
        .expect("seal valid");

        // Bad magic, format version, KDF alg, AEAD alg, flags
        let mut bad_magic = valid_raw.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            open_payload(&bad_magic, &key),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));

        let mut bad_ver = valid_raw.clone();
        bad_ver[8..10].copy_from_slice(&2u16.to_le_bytes());
        assert!(matches!(
            open_payload(&bad_ver, &key),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));

        let mut bad_kdf = valid_raw.clone();
        bad_kdf[10] = 99;
        assert!(matches!(
            open_payload(&bad_kdf, &key),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));

        let mut bad_aead = valid_raw.clone();
        bad_aead[11] = 99;
        assert!(matches!(
            open_payload(&bad_aead, &key),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));

        let mut bad_flags = valid_raw.clone();
        bad_flags[15] = 1;
        assert!(matches!(
            open_payload(&bad_flags, &key),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));

        // Wrong payload schema_version encrypted with valid AEAD tag
        let bad_schema_raw = seal_payload(
            &key,
            &VaultPayload {
                schema_version: VAULT_PAYLOAD_SCHEMA_VERSION + 1,
                entries,
            },
        )
        .expect("seal bad schema");
        assert!(matches!(
            open_payload(&bad_schema_raw, &key),
            Err(SecretVaultError::UnsupportedFormat { .. })
        ));
    }
}

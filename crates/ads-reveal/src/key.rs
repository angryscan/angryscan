//! Workspace HMAC master key provider, OS keystore trait, and permission checks.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ads_types::{Hmac256, compute_key_id, compute_value_hmac};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tempfile::Builder as TempFileBuilder;
use zeroize::{Zeroize, Zeroizing};

/// `Argon2id` memory cost in KiB (`64 MiB`).
pub const ARGON2ID_M_COST_KIB: u32 = 65_536;
/// `Argon2id` iteration count.
pub const ARGON2ID_T_COST: u32 = 3;
/// `Argon2id` parallelism.
pub const ARGON2ID_P_COST: u32 = 1;
/// Random salt length in bytes for `ExplicitPassphrase`.
pub const ARGON2_SALT_LEN: usize = 16;

/// Well-known Windows SID for `NT AUTHORITY\SYSTEM` (`LocalSystem`).
pub const WINDOWS_SID_LOCAL_SYSTEM: &str = "S-1-5-18";
/// Well-known Windows SID for `BUILTIN\Administrators`.
pub const WINDOWS_SID_BUILTIN_ADMINS: &str = "S-1-5-32-544";
/// Default service name used by [`SystemKeystoreBackend`] in OS credential stores.
pub const DEFAULT_KEYSTORE_SERVICE: &str = "org.angryscan.ads";

/// Workspace HMAC master key (`Zeroizing<[u8; 32]>`) with derived `key_id`.
#[derive(Clone)]
pub struct LedgerMasterKey {
    key: Zeroizing<[u8; 32]>,
    key_id: [u8; 32],
}

impl fmt::Debug for LedgerMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerMasterKey")
            .field("key_id", &hex::encode(self.key_id))
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl PartialEq for LedgerMasterKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.key_id.ct_eq(&other.key_id) & self.key.ct_eq(&*other.key))
    }
}

impl Eq for LedgerMasterKey {}

impl LedgerMasterKey {
    /// Wraps a raw 32-byte master key in [`Zeroizing`] and derives `key_id = HMAC-SHA256(key, b"ads.v1.key_id")`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::from_zeroizing(Zeroizing::new(bytes))
    }

    /// Constructs a [`LedgerMasterKey`] from an already-zeroizing 32-byte key buffer.
    #[must_use]
    pub fn from_zeroizing(key: Zeroizing<[u8; 32]>) -> Self {
        let key_id = compute_key_id(&key);
        Self { key, key_id }
    }

    /// Generates a fresh cryptographically random 32-byte workspace master key.
    pub fn generate() -> Result<Self, KeyProviderError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key)
            .map_err(|e| KeyProviderError::RandomGeneration(e.to_string()))?;
        Ok(Self::from_zeroizing(key))
    }

    /// Initializes or loads a workspace master key according to `config`.
    pub fn initialize(
        config: &KeyProviderConfig,
        keystore: Option<&dyn OsKeystoreBackend>,
    ) -> Result<KeyProviderResult, KeyProviderError> {
        match config {
            KeyProviderConfig::ExplicitPassphrase {
                passphrase,
                meta_path,
            } => init_explicit_passphrase(passphrase, meta_path),
            KeyProviderConfig::ExplicitKeyFile { path } => init_explicit_key_file(path),
            KeyProviderConfig::Auto {
                allow_disk_key_fallback,
                disk_key_path,
                workspace_id,
            } => init_auto(
                *allow_disk_key_fallback,
                disk_key_path,
                workspace_id,
                keystore,
            ),
        }
    }

    /// Initializes or loads a workspace master key using the production [`SystemKeystoreBackend`].
    pub fn initialize_with_system_keystore(
        config: &KeyProviderConfig,
    ) -> Result<KeyProviderResult, KeyProviderError> {
        let backend = SystemKeystoreBackend::new();
        Self::initialize(config, Some(&backend))
    }

    /// Returns the 32-byte derived `key_id`.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// Returns the raw 32-byte key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Computes the injective `value_hmac` for a normalized finding value.
    #[must_use]
    pub fn compute_value_hmac(
        &self,
        detector_key: &str,
        normalizer_version: u16,
        normalized_bytes: &[u8],
    ) -> Hmac256 {
        compute_value_hmac(
            &self.key,
            &self.key_id,
            detector_key,
            normalizer_version,
            normalized_bytes,
        )
    }
}

/// Abstract OS keystore backend for storing and retrieving 32-byte workspace master keys.
pub trait OsKeystoreBackend {
    /// Loads a 32-byte master key for `workspace_id`, returning `Ok(None)` if not yet stored.
    fn load_key(&self, workspace_id: &str)
    -> Result<Option<Zeroizing<[u8; 32]>>, KeyProviderError>;

    /// Persists a 32-byte master key under `workspace_id`.
    fn store_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeyProviderError>;
}

/// Production cross-platform [`OsKeystoreBackend`] backed by `keyring` v3.
///
/// Uses Windows Credential Manager on Windows, Keychain on macOS/iOS, and the
/// pure-Rust `zbus` Secret Service client (`async-secret-service` + `async-io` +
/// `crypto-rust`) on Linux/BSD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemKeystoreBackend {
    service: String,
}

impl Default for SystemKeystoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemKeystoreBackend {
    /// Creates a [`SystemKeystoreBackend`] using [`DEFAULT_KEYSTORE_SERVICE`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            service: String::from(DEFAULT_KEYSTORE_SERVICE),
        }
    }

    /// Creates a [`SystemKeystoreBackend`] scoped to a custom service name.
    #[must_use]
    pub fn with_service(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Returns the configured OS keystore service name.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Deletes a stored workspace key if present (`NoEntry` is treated as `Ok(())`).
    pub fn delete_key(&self, workspace_id: &str) -> Result<(), KeyProviderError> {
        let entry = self.entry_for(workspace_id)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn entry_for(&self, workspace_id: &str) -> Result<keyring::Entry, KeyProviderError> {
        if self.service.trim().is_empty() {
            return Err(KeyProviderError::KeystoreFailure(String::from(
                "keystore service name must not be empty",
            )));
        }
        if workspace_id.trim().is_empty() {
            return Err(KeyProviderError::KeystoreFailure(String::from(
                "workspace_id must not be empty",
            )));
        }
        keyring::Entry::new(&self.service, workspace_id).map_err(map_keyring_error)
    }
}

fn encode_key_hex(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(key))
}

fn decode_key_hex(raw: &str) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(KeyProviderError::KeystoreFailure(format!(
            "invalid keystore key length: expected 64 hex characters, got {}",
            trimmed.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed, &mut *out).map_err(|e| {
        KeyProviderError::KeystoreFailure(format!("invalid keystore key hex encoding: {e}"))
    })?;
    Ok(out)
}

fn map_keyring_error(err: keyring::Error) -> KeyProviderError {
    match err {
        keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_) => {
            KeyProviderError::KeystoreUnavailable(err.to_string())
        }
        keyring::Error::BadEncoding(mut bytes) => {
            bytes.zeroize();
            KeyProviderError::KeystoreFailure(String::from(
                "stored keystore secret is not valid UTF-8",
            ))
        }
        other => KeyProviderError::KeystoreFailure(other.to_string()),
    }
}

impl OsKeystoreBackend for SystemKeystoreBackend {
    fn load_key(
        &self,
        workspace_id: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, KeyProviderError> {
        let entry = self.entry_for(workspace_id)?;
        match entry.get_password() {
            Ok(secret) => {
                let secret = Zeroizing::new(secret);
                decode_key_hex(&secret).map(Some)
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn store_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeyProviderError> {
        let entry = self.entry_for(workspace_id)?;
        let hex_key = encode_key_hex(key);
        entry.set_password(&hex_key).map_err(map_keyring_error)
    }
}

#[derive(Default)]
struct InMemoryKeystoreState {
    available: bool,
    entries: BTreeMap<String, Zeroizing<[u8; 32]>>,
}

/// Deterministic in-memory test double for [`OsKeystoreBackend`].
///
/// Supports simulating an unavailable OS keyring via [`InMemoryKeystoreBackend::unavailable`]
/// or [`InMemoryKeystoreBackend::set_available`].
pub struct InMemoryKeystoreBackend {
    state: Mutex<InMemoryKeystoreState>,
}

impl Default for InMemoryKeystoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for InMemoryKeystoreBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keys: Vec<&str> = guard.entries.keys().map(String::as_str).collect();
        f.debug_struct("InMemoryKeystoreBackend")
            .field("available", &guard.available)
            .field("workspaces", &keys)
            .finish()
    }
}

impl InMemoryKeystoreBackend {
    /// Creates an available, empty in-memory keystore.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(InMemoryKeystoreState {
                available: true,
                entries: BTreeMap::new(),
            }),
        }
    }

    /// Creates an in-memory keystore that simulates an unavailable OS keyring.
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            state: Mutex::new(InMemoryKeystoreState {
                available: false,
                entries: BTreeMap::new(),
            }),
        }
    }

    /// Toggles simulated OS keyring availability.
    pub fn set_available(&self, available: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.available = available;
    }

    /// Returns whether the simulated OS keyring is currently available.
    #[must_use]
    pub fn is_available(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.available
    }

    /// Inserts or replaces a raw key for `workspace_id`.
    pub fn insert_key(&self, workspace_id: impl Into<String>, key: [u8; 32]) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .insert(workspace_id.into(), Zeroizing::new(key));
    }

    /// Removes and returns the stored key for `workspace_id`, if any.
    #[must_use]
    pub fn remove_key(&self, workspace_id: &str) -> Option<Zeroizing<[u8; 32]>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.remove(workspace_id)
    }

    /// Reads the stored key for `workspace_id`, ignoring availability.
    #[must_use]
    pub fn get_key(&self, workspace_id: &str) -> Option<Zeroizing<[u8; 32]>> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.get(workspace_id).cloned()
    }
}

impl OsKeystoreBackend for InMemoryKeystoreBackend {
    fn load_key(
        &self,
        workspace_id: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, KeyProviderError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.available {
            return Err(KeyProviderError::KeystoreUnavailable(String::from(
                "simulated OS keystore unavailable",
            )));
        }
        Ok(guard.entries.get(workspace_id).cloned())
    }

    fn store_key(&self, workspace_id: &str, key: &[u8; 32]) -> Result<(), KeyProviderError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.available {
            return Err(KeyProviderError::KeystoreUnavailable(String::from(
                "simulated OS keystore unavailable",
            )));
        }
        guard
            .entries
            .insert(String::from(workspace_id), Zeroizing::new(*key));
        Ok(())
    }
}

/// Initialization mode for [`LedgerMasterKey::initialize`].
#[derive(Clone)]
pub enum KeyProviderConfig {
    /// Derives the key with `Argon2id` (`m=64 MiB, t=3, p=1`) and verifies against `key_meta.json`.
    ExplicitPassphrase {
        /// Passphrase material (redacted in `Debug`, zeroized on drop).
        passphrase: Zeroizing<String>,
        /// Path to `key_meta.json` storing the 16-byte salt and reference `key_id`.
        meta_path: PathBuf,
    },
    /// Loads a 64-char hex UTF-8 key file with strict `0600`/DACL checks and no fallback.
    ExplicitKeyFile {
        /// Path to the explicit 32-byte hex key file.
        path: PathBuf,
    },
    /// Runtime chain: `OsKeystoreBackend -> local 0600/DACL key (if allowed) -> ephemeral key`.
    Auto {
        /// Whether creating/loading a local disk key file is permitted when keystore is unavailable.
        allow_disk_key_fallback: bool,
        /// Path to the fallback local disk key file.
        disk_key_path: PathBuf,
        /// Workspace identifier used to scope the key inside [`OsKeystoreBackend`].
        workspace_id: String,
    },
}

impl KeyProviderConfig {
    /// Creates an [`KeyProviderConfig::Auto`] configuration with `allow_disk_key_fallback = true`.
    #[must_use]
    pub fn auto(workspace_id: impl Into<String>, disk_key_path: impl Into<PathBuf>) -> Self {
        Self::Auto {
            allow_disk_key_fallback: true,
            disk_key_path: disk_key_path.into(),
            workspace_id: workspace_id.into(),
        }
    }
}

impl fmt::Debug for KeyProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitPassphrase {
                passphrase: _,
                meta_path,
            } => f
                .debug_struct("ExplicitPassphrase")
                .field("passphrase", &"[REDACTED]")
                .field("meta_path", meta_path)
                .finish(),
            Self::ExplicitKeyFile { path } => f
                .debug_struct("ExplicitKeyFile")
                .field("path", path)
                .finish(),
            Self::Auto {
                allow_disk_key_fallback,
                disk_key_path,
                workspace_id,
            } => f
                .debug_struct("Auto")
                .field("allow_disk_key_fallback", allow_disk_key_fallback)
                .field("disk_key_path", disk_key_path)
                .field("workspace_id", workspace_id)
                .finish(),
        }
    }
}

/// Source from which the workspace master key was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeySource {
    /// Derived from an explicit passphrase via `Argon2id`.
    ExplicitPassphrase,
    /// Loaded from an explicit key file.
    ExplicitKeyFile,
    /// Loaded or stored via [`OsKeystoreBackend`].
    OsKeystore,
    /// Loaded or created as a restricted `0600`/DACL local file in `Auto` mode.
    LocalKeyFile,
    /// Generated in memory for the current session only.
    Ephemeral,
}

/// Non-fatal warning emitted during [`LedgerMasterKey::initialize`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyProviderWarning {
    /// No persistent keystore or disk key could be used; an ephemeral session key was generated.
    EphemeralSessionKey,
}

/// Result of initializing a workspace master key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyProviderResult {
    /// Loaded or derived workspace master key.
    pub master_key: LedgerMasterKey,
    /// Source that provided the key.
    pub source: KeySource,
    /// Optional warning (set when falling back to an ephemeral session key).
    pub warning: Option<KeyProviderWarning>,
}

/// Errors returned by [`LedgerMasterKey::initialize`] and permission checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyProviderError {
    /// Derived `key_id` did not match the stored `key_meta.json` reference `key_id`.
    WrongPassphrase,
    /// Explicit key file does not exist (never falls back).
    ExplicitKeyUnavailable {
        /// Missing key file path.
        path: PathBuf,
    },
    /// Key file exists but has invalid format, encoding, or key length.
    InvalidKeyFile {
        /// Invalid key file path.
        path: PathBuf,
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// Key file permissions are overly permissive (`mode & 0o077 != 0` on Unix or insecure Windows DACL).
    InsecureKeyFilePermissions {
        /// Key file path, if applicable.
        path: Option<PathBuf>,
        /// Reason describing the insecure permission state.
        reason: String,
    },
    /// Stored `key_meta.json` is malformed or has invalid `Argon2id` metadata.
    InvalidKeyMeta {
        /// Metadata file path.
        path: PathBuf,
        /// Reason describing the metadata validation error.
        reason: String,
    },
    /// OS keystore backend reported unavailability.
    KeystoreUnavailable(String),
    /// OS keystore backend failed with an unexpected error.
    KeystoreFailure(String),
    /// `Argon2id` key derivation failed.
    Argon2(String),
    /// OS CSPRNG failed.
    RandomGeneration(String),
    /// Filesystem I/O error.
    Io {
        /// Associated path, if any.
        path: Option<PathBuf>,
        /// Error message.
        message: String,
    },
}

impl fmt::Display for KeyProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassphrase => f.write_str("passphrase does not match stored key_id"),
            Self::ExplicitKeyUnavailable { path } => {
                write!(f, "explicit key file does not exist: {}", path.display())
            }
            Self::InvalidKeyFile { path, reason } => {
                write!(f, "invalid key file {}: {reason}", path.display())
            }
            Self::InsecureKeyFilePermissions {
                path: Some(path),
                reason,
            } => write!(
                f,
                "insecure permissions on key file {}: {reason}",
                path.display()
            ),
            Self::InsecureKeyFilePermissions { path: None, reason } => {
                write!(f, "insecure permissions on key file: {reason}")
            }
            Self::InvalidKeyMeta { path, reason } => {
                write!(f, "invalid key metadata {}: {reason}", path.display())
            }
            Self::KeystoreUnavailable(msg) => write!(f, "OS keystore unavailable: {msg}"),
            Self::KeystoreFailure(msg) => write!(f, "OS keystore failure: {msg}"),
            Self::Argon2(msg) => write!(f, "Argon2id derivation error: {msg}"),
            Self::RandomGeneration(msg) => write!(f, "random number generation failed: {msg}"),
            Self::Io {
                path: Some(path),
                message,
            } => write!(f, "I/O error on {}: {message}", path.display()),
            Self::Io {
                path: None,
                message,
            } => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for KeyProviderError {}

/// Lookup interface resolving a finding's `key_id` to its [`LedgerMasterKey`].
pub trait KeyLookup {
    /// Looks up the master key matching `key_id`.
    fn lookup_key(&self, key_id: &[u8; 32]) -> Option<LedgerMasterKey>;
}

impl KeyLookup for LedgerMasterKey {
    fn lookup_key(&self, key_id: &[u8; 32]) -> Option<LedgerMasterKey> {
        if bool::from(self.key_id.ct_eq(key_id)) {
            Some(self.clone())
        } else {
            None
        }
    }
}

/// In-memory key registry mapping `key_id` -> [`LedgerMasterKey`].
#[derive(Clone, Default)]
pub struct KeyStore {
    keys: BTreeMap<[u8; 32], LedgerMasterKey>,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<String> = self.keys.keys().map(hex::encode).collect();
        f.debug_struct("KeyStore")
            .field("key_ids", &key_ids)
            .finish()
    }
}

impl KeyStore {
    /// Creates an empty [`KeyStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Inserts or replaces a [`LedgerMasterKey`] under its derived `key_id`.
    pub fn insert(&mut self, key: LedgerMasterKey) {
        self.keys.insert(*key.key_id(), key);
    }

    /// Removes and returns the key for `key_id` (e.g., when discarding an ephemeral session key).
    pub fn remove(&mut self, key_id: &[u8; 32]) -> Option<LedgerMasterKey> {
        self.keys.remove(key_id)
    }

    /// Returns a reference to the key matching `key_id`, if present.
    #[must_use]
    pub fn get(&self, key_id: &[u8; 32]) -> Option<&LedgerMasterKey> {
        self.keys.get(key_id)
    }

    /// Returns `true` if `key_id` is present in the store.
    #[must_use]
    pub fn contains(&self, key_id: &[u8; 32]) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Removes all stored keys from the registry.
    pub fn clear(&mut self) {
        self.keys.clear();
    }

    /// Returns the number of stored keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` if no keys are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl KeyLookup for KeyStore {
    fn lookup_key(&self, key_id: &[u8; 32]) -> Option<LedgerMasterKey> {
        self.keys.get(key_id).cloned()
    }
}

/// Kind of Windows Access Control Entry (ACE) in a file's DACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsAceKind {
    /// `ACCESS_ALLOWED_ACE_TYPE` (`ALLOW`).
    Allow,
    /// `ACCESS_DENIED_ACE_TYPE` (`DENY`).
    Deny,
    /// Any other ACE type (audit/alarm/etc.).
    Other,
}

/// Platform-independent representation of a single Windows DACL ACE.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WindowsAceDescriptor {
    /// ACE kind (`Allow`, `Deny`, `Other`).
    pub kind: WindowsAceKind,
    /// Trustee SID string (e.g. `"S-1-5-21-..."`, `"S-1-5-18"`, `"S-1-1-0"`).
    pub sid: String,
}

/// Platform-independent representation of a Windows file's owner and DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsDaclDescriptor {
    /// File owner SID string.
    pub owner_sid: String,
    /// Ordered DACL ACE entries.
    pub aces: Vec<WindowsAceDescriptor>,
}

/// Evaluates whether a Windows file DACL safely restricts access to a key file.
///
/// Rejects:
/// - `None` (`NULL DACL`, which grants unrestricted access to everyone);
/// - Files not owned by `current_user_sid`;
/// - Any `ALLOW` ACE whose SID is not `current_user_sid`, `LocalSystem` (`S-1-5-18`),
///   or `BUILTIN\Administrators` (`S-1-5-32-544`).
pub fn evaluate_windows_dacl(
    dacl: Option<&WindowsDaclDescriptor>,
    current_user_sid: &str,
) -> Result<(), KeyProviderError> {
    let Some(desc) = dacl else {
        return Err(KeyProviderError::InsecureKeyFilePermissions {
            path: None,
            reason: String::from("NULL DACL grants unrestricted access"),
        });
    };

    if current_user_sid.is_empty() || !desc.owner_sid.eq_ignore_ascii_case(current_user_sid) {
        return Err(KeyProviderError::InsecureKeyFilePermissions {
            path: None,
            reason: format!(
                "key file owner SID '{}' does not match current user SID '{current_user_sid}'",
                desc.owner_sid
            ),
        });
    }

    for ace in &desc.aces {
        match ace.kind {
            WindowsAceKind::Allow => {
                let allowed = ace.sid.eq_ignore_ascii_case(current_user_sid)
                    || ace.sid.eq_ignore_ascii_case(WINDOWS_SID_LOCAL_SYSTEM)
                    || ace.sid.eq_ignore_ascii_case(WINDOWS_SID_BUILTIN_ADMINS);
                if !allowed {
                    return Err(KeyProviderError::InsecureKeyFilePermissions {
                        path: None,
                        reason: format!("unexpected ALLOW ACE for SID '{}'", ace.sid),
                    });
                }
            }
            WindowsAceKind::Deny => {}
            WindowsAceKind::Other => {
                return Err(KeyProviderError::InsecureKeyFilePermissions {
                    path: None,
                    reason: String::from("unsupported or non-standard ACE in key file DACL"),
                });
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyMetaFile {
    version: u32,
    algorithm: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt_hex: String,
    key_id_hex: String,
}

fn derive_argon2id_key(
    passphrase: &str,
    salt: &[u8; ARGON2_SALT_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<LedgerMasterKey, KeyProviderError> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| KeyProviderError::Argon2(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *out)
        .map_err(|e| KeyProviderError::Argon2(e.to_string()))?;
    Ok(LedgerMasterKey::from_zeroizing(out))
}

fn init_explicit_passphrase(
    passphrase: &str,
    meta_path: &Path,
) -> Result<KeyProviderResult, KeyProviderError> {
    match fs::read_to_string(meta_path) {
        Ok(raw_json) => verify_existing_passphrase_meta(passphrase, meta_path, &raw_json),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            create_passphrase_meta(passphrase, meta_path)
        }
        Err(err) => Err(KeyProviderError::Io {
            path: Some(meta_path.to_path_buf()),
            message: err.to_string(),
        }),
    }
}

fn verify_existing_passphrase_meta(
    passphrase: &str,
    meta_path: &Path,
    raw_json: &str,
) -> Result<KeyProviderResult, KeyProviderError> {
    let meta: KeyMetaFile =
        serde_json::from_str(raw_json).map_err(|e| KeyProviderError::InvalidKeyMeta {
            path: meta_path.to_path_buf(),
            reason: e.to_string(),
        })?;

    if meta.version != 1 {
        return Err(KeyProviderError::InvalidKeyMeta {
            path: meta_path.to_path_buf(),
            reason: format!("unsupported metadata version {}", meta.version),
        });
    }
    if meta.algorithm != "argon2id" {
        return Err(KeyProviderError::InvalidKeyMeta {
            path: meta_path.to_path_buf(),
            reason: format!("unsupported algorithm '{}'", meta.algorithm),
        });
    }
    if meta.m_cost_kib != ARGON2ID_M_COST_KIB
        || meta.t_cost != ARGON2ID_T_COST
        || meta.p_cost != ARGON2ID_P_COST
    {
        return Err(KeyProviderError::InvalidKeyMeta {
            path: meta_path.to_path_buf(),
            reason: format!(
                "unexpected Argon2id parameters m={}, t={}, p={}",
                meta.m_cost_kib, meta.t_cost, meta.p_cost
            ),
        });
    }

    let mut salt = [0u8; ARGON2_SALT_LEN];
    hex::decode_to_slice(&meta.salt_hex, &mut salt).map_err(|e| {
        KeyProviderError::InvalidKeyMeta {
            path: meta_path.to_path_buf(),
            reason: format!("invalid salt_hex: {e}"),
        }
    })?;

    let mut expected_key_id = [0u8; 32];
    hex::decode_to_slice(&meta.key_id_hex, &mut expected_key_id).map_err(|e| {
        KeyProviderError::InvalidKeyMeta {
            path: meta_path.to_path_buf(),
            reason: format!("invalid key_id_hex: {e}"),
        }
    })?;

    let derived =
        derive_argon2id_key(passphrase, &salt, meta.m_cost_kib, meta.t_cost, meta.p_cost)?;

    if !bool::from(derived.key_id().ct_eq(&expected_key_id)) {
        return Err(KeyProviderError::WrongPassphrase);
    }

    Ok(KeyProviderResult {
        master_key: derived,
        source: KeySource::ExplicitPassphrase,
        warning: None,
    })
}

fn create_passphrase_meta(
    passphrase: &str,
    meta_path: &Path,
) -> Result<KeyProviderResult, KeyProviderError> {
    let mut salt = [0u8; ARGON2_SALT_LEN];
    getrandom::fill(&mut salt).map_err(|e| KeyProviderError::RandomGeneration(e.to_string()))?;

    let derived = derive_argon2id_key(
        passphrase,
        &salt,
        ARGON2ID_M_COST_KIB,
        ARGON2ID_T_COST,
        ARGON2ID_P_COST,
    )?;

    let meta = KeyMetaFile {
        version: 1,
        algorithm: String::from("argon2id"),
        m_cost_kib: ARGON2ID_M_COST_KIB,
        t_cost: ARGON2ID_T_COST,
        p_cost: ARGON2ID_P_COST,
        salt_hex: hex::encode(salt),
        key_id_hex: hex::encode(derived.key_id()),
    };
    let json = serde_json::to_string_pretty(&meta).map_err(|e| KeyProviderError::Io {
        path: Some(meta_path.to_path_buf()),
        message: e.to_string(),
    })?;

    match write_atomic_restricted_file(meta_path, json.as_bytes()) {
        Ok(()) => Ok(KeyProviderResult {
            master_key: derived,
            source: KeySource::ExplicitPassphrase,
            warning: None,
        }),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let raw_json = fs::read_to_string(meta_path).map_err(|e| KeyProviderError::Io {
                path: Some(meta_path.to_path_buf()),
                message: e.to_string(),
            })?;
            verify_existing_passphrase_meta(passphrase, meta_path, &raw_json)
        }
        Err(err) => Err(KeyProviderError::Io {
            path: Some(meta_path.to_path_buf()),
            message: err.to_string(),
        }),
    }
}

fn init_explicit_key_file(path: &Path) -> Result<KeyProviderResult, KeyProviderError> {
    match load_and_verify_key_file(path) {
        Ok(key) => Ok(KeyProviderResult {
            master_key: key,
            source: KeySource::ExplicitKeyFile,
            warning: None,
        }),
        Err(KeyProviderError::Io { .. }) if !path.exists() => {
            Err(KeyProviderError::ExplicitKeyUnavailable {
                path: path.to_path_buf(),
            })
        }
        Err(err) => Err(err),
    }
}

fn init_auto(
    allow_disk_key_fallback: bool,
    disk_key_path: &Path,
    workspace_id: &str,
    keystore: Option<&dyn OsKeystoreBackend>,
) -> Result<KeyProviderResult, KeyProviderError> {
    if let Some(backend) = keystore {
        match backend.load_key(workspace_id) {
            Ok(Some(raw)) => {
                return Ok(KeyProviderResult {
                    master_key: LedgerMasterKey::from_zeroizing(raw),
                    source: KeySource::OsKeystore,
                    warning: None,
                });
            }
            Ok(None) => {
                let generated = LedgerMasterKey::generate()?;
                match backend.store_key(workspace_id, generated.as_bytes()) {
                    Ok(()) => {
                        return Ok(KeyProviderResult {
                            master_key: generated,
                            source: KeySource::OsKeystore,
                            warning: None,
                        });
                    }
                    Err(KeyProviderError::KeystoreUnavailable(_)) => {}
                    Err(err) => return Err(err),
                }
            }
            Err(KeyProviderError::KeystoreUnavailable(_)) => {}
            Err(err) => return Err(err),
        }
    }

    if allow_disk_key_fallback {
        match load_and_verify_key_file(disk_key_path) {
            Ok(key) => {
                return Ok(KeyProviderResult {
                    master_key: key,
                    source: KeySource::LocalKeyFile,
                    warning: None,
                });
            }
            Err(KeyProviderError::ExplicitKeyUnavailable { .. }) => {
                let generated = LedgerMasterKey::generate()?;
                let mut hex_payload = Zeroizing::new([0u8; 65]);
                hex::encode_to_slice(generated.as_bytes(), &mut hex_payload[..64])
                    .expect("32-byte key always encodes into 64 hex bytes");
                hex_payload[64] = b'\n';
                match write_atomic_restricted_file(disk_key_path, &*hex_payload) {
                    Ok(()) => {
                        return Ok(KeyProviderResult {
                            master_key: generated,
                            source: KeySource::LocalKeyFile,
                            warning: None,
                        });
                    }
                    Err(write_err) if write_err.kind() == io::ErrorKind::AlreadyExists => {
                        let key = load_and_verify_key_file(disk_key_path)?;
                        return Ok(KeyProviderResult {
                            master_key: key,
                            source: KeySource::LocalKeyFile,
                            warning: None,
                        });
                    }
                    Err(_) => {
                        // Disk fallback cannot be persisted (e.g. read-only directory);
                        // degrade to ephemeral key with warning.
                        return Ok(KeyProviderResult {
                            master_key: generated,
                            source: KeySource::Ephemeral,
                            warning: Some(KeyProviderWarning::EphemeralSessionKey),
                        });
                    }
                }
            }
            Err(
                err @ (KeyProviderError::InsecureKeyFilePermissions { .. }
                | KeyProviderError::InvalidKeyFile { .. }),
            ) => {
                return Err(err);
            }
            Err(KeyProviderError::Io { .. }) => {
                // Disk path cannot be inspected/opened (e.g. unreadable parent directory);
                // fall back to ephemeral session key.
            }
            Err(err) => return Err(err),
        }
    }

    let ephemeral = LedgerMasterKey::generate()?;
    Ok(KeyProviderResult {
        master_key: ephemeral,
        source: KeySource::Ephemeral,
        warning: Some(KeyProviderWarning::EphemeralSessionKey),
    })
}

pub fn load_and_verify_key_file(path: &Path) -> Result<LedgerMasterKey, KeyProviderError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(KeyProviderError::ExplicitKeyUnavailable {
                path: path.to_path_buf(),
            });
        }
        Err(err) => {
            if let Ok(meta) = fs::metadata(path)
                && !meta.is_file()
            {
                return Err(KeyProviderError::InvalidKeyFile {
                    path: path.to_path_buf(),
                    reason: String::from("key path is not a regular file"),
                });
            }
            return Err(KeyProviderError::Io {
                path: Some(path.to_path_buf()),
                message: err.to_string(),
            });
        }
    };

    let meta = file.metadata().map_err(|e| KeyProviderError::Io {
        path: Some(path.to_path_buf()),
        message: e.to_string(),
    })?;

    if !meta.is_file() {
        return Err(KeyProviderError::InvalidKeyFile {
            path: path.to_path_buf(),
            reason: String::from("key path is not a regular file"),
        });
    }

    check_key_file_permissions(path, &meta)?;

    let mut raw_bytes = Zeroizing::new(Vec::with_capacity(68));
    file.take(256)
        .read_to_end(&mut raw_bytes)
        .map_err(|e| KeyProviderError::Io {
            path: Some(path.to_path_buf()),
            message: e.to_string(),
        })?;

    if raw_bytes.len() > 66 {
        return Err(KeyProviderError::InvalidKeyFile {
            path: path.to_path_buf(),
            reason: String::from("key file exceeds expected 64-char hex length"),
        });
    }

    let raw_str =
        std::str::from_utf8(&raw_bytes).map_err(|_| KeyProviderError::InvalidKeyFile {
            path: path.to_path_buf(),
            reason: String::from("key file is not valid UTF-8"),
        })?;

    parse_hex_key_str(raw_str, path)
}

fn parse_hex_key_str(raw: &str, path: &Path) -> Result<LedgerMasterKey, KeyProviderError> {
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);

    if trimmed.len() != 64 {
        return Err(KeyProviderError::InvalidKeyFile {
            path: path.to_path_buf(),
            reason: format!("expected 64 hex characters, got {}", trimmed.len()),
        });
    }

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed, &mut *key_bytes).map_err(|e| {
        KeyProviderError::InvalidKeyFile {
            path: path.to_path_buf(),
            reason: format!("invalid hex encoding: {e}"),
        }
    })?;

    Ok(LedgerMasterKey::from_zeroizing(key_bytes))
}

#[cfg(unix)]
pub(crate) fn check_key_file_permissions(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<(), KeyProviderError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyProviderError::InsecureKeyFilePermissions {
            path: Some(path.to_path_buf()),
            reason: format!("Unix mode {mode:04o} permits group or other access (expected 0600)"),
        });
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn check_key_file_permissions(
    path: &Path,
    _meta: &fs::Metadata,
) -> Result<(), KeyProviderError> {
    let current_sid = crate::windows_acl::current_user_sid()?;
    let dacl = crate::windows_acl::inspect_file_dacl(path)?;
    evaluate_windows_dacl(dacl.as_ref(), &current_sid).map_err(|err| match err {
        KeyProviderError::InsecureKeyFilePermissions { reason, .. } => {
            KeyProviderError::InsecureKeyFilePermissions {
                path: Some(path.to_path_buf()),
                reason,
            }
        }
        other => other,
    })
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn check_key_file_permissions(
    _path: &Path,
    _meta: &fs::Metadata,
) -> Result<(), KeyProviderError> {
    Ok(())
}

fn write_atomic_restricted_file(target: &Path, contents: &[u8]) -> io::Result<()> {
    write_atomic_restricted_file_with_mode(target, ".ads_key_", contents, false)
}

pub(crate) fn write_atomic_restricted_file_replace(
    target: &Path,
    prefix: &str,
    contents: &[u8],
) -> io::Result<()> {
    write_atomic_restricted_file_with_mode(target, prefix, contents, true)
}

fn write_atomic_restricted_file_with_mode(
    target: &Path,
    prefix: &str,
    contents: &[u8],
    replace: bool,
) -> io::Result<()> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }

    let mut temp = TempFileBuilder::new().prefix(prefix).tempfile_in(parent)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(windows)]
    {
        crate::windows_acl::set_restricted_file_dacl(temp.path())
            .map_err(|e| io::Error::other(e.to_string()))?;
    }

    temp.as_file_mut().write_all(contents)?;
    temp.as_file().sync_all()?;

    let persist_result = if replace {
        temp.persist(target)
    } else {
        temp.persist_noclobber(target)
    };
    persist_result.map_err(|e| e.error)?;

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_keystore_hex_codec_round_trip_and_validation() {
        let raw = [0xA7u8; 32];
        let encoded = encode_key_hex(&raw);
        assert_eq!(encoded.len(), 64);

        let decoded = decode_key_hex(&encoded).expect("valid 64-char hex");
        assert_eq!(*decoded, raw);

        let padded = Zeroizing::new(format!("  {}\r\n", encoded.to_uppercase()));
        let decoded_trimmed = decode_key_hex(&padded).expect("trimmed uppercase hex");
        assert_eq!(*decoded_trimmed, raw);

        assert!(matches!(
            decode_key_hex("deadbeef"),
            Err(KeyProviderError::KeystoreFailure(_))
        ));
        let too_long = "aa".repeat(33);
        assert!(matches!(
            decode_key_hex(&too_long),
            Err(KeyProviderError::KeystoreFailure(_))
        ));
        let non_hex = "zz".repeat(32);
        assert!(matches!(
            decode_key_hex(&non_hex),
            Err(KeyProviderError::KeystoreFailure(_))
        ));
    }

    #[test]
    fn map_keyring_error_classifies_variants_and_redacts_bad_encoding() {
        let platform_err = map_keyring_error(keyring::Error::PlatformFailure(Box::new(
            io::Error::other("dbus socket missing"),
        )));
        assert!(matches!(
            platform_err,
            KeyProviderError::KeystoreUnavailable(ref msg) if msg.contains("dbus socket missing")
        ));

        let access_err = map_keyring_error(keyring::Error::NoStorageAccess(Box::new(
            io::Error::other("keyring locked"),
        )));
        assert!(matches!(
            access_err,
            KeyProviderError::KeystoreUnavailable(ref msg) if msg.contains("keyring locked")
        ));

        let bad_encoding_err = map_keyring_error(keyring::Error::BadEncoding(
            b"SECRET_KEY_BYTES\xff".to_vec(),
        ));
        match &bad_encoding_err {
            KeyProviderError::KeystoreFailure(msg) => {
                assert!(!msg.contains("SECRET_KEY_BYTES"));
                assert!(!bad_encoding_err.to_string().contains("SECRET_KEY_BYTES"));
            }
            other => panic!("expected KeystoreFailure, got {other:?}"),
        }

        let invalid_err = map_keyring_error(keyring::Error::Invalid(
            String::from("user"),
            String::from("empty"),
        ));
        assert!(matches!(invalid_err, KeyProviderError::KeystoreFailure(_)));

        let too_long_err = map_keyring_error(keyring::Error::TooLong(String::from("password"), 64));
        assert!(matches!(too_long_err, KeyProviderError::KeystoreFailure(_)));
    }

    struct MockFailingKeystore {
        load_err: Option<KeyProviderError>,
        store_err: Option<KeyProviderError>,
    }

    impl OsKeystoreBackend for MockFailingKeystore {
        fn load_key(
            &self,
            _workspace_id: &str,
        ) -> Result<Option<Zeroizing<[u8; 32]>>, KeyProviderError> {
            match &self.load_err {
                Some(KeyProviderError::KeystoreFailure(m)) => {
                    Err(KeyProviderError::KeystoreFailure(m.clone()))
                }
                Some(KeyProviderError::KeystoreUnavailable(m)) => {
                    Err(KeyProviderError::KeystoreUnavailable(m.clone()))
                }
                Some(other) => Err(KeyProviderError::KeystoreFailure(other.to_string())),
                None => Ok(None),
            }
        }

        fn store_key(&self, _workspace_id: &str, _key: &[u8; 32]) -> Result<(), KeyProviderError> {
            match &self.store_err {
                Some(KeyProviderError::KeystoreFailure(m)) => {
                    Err(KeyProviderError::KeystoreFailure(m.clone()))
                }
                Some(KeyProviderError::KeystoreUnavailable(m)) => {
                    Err(KeyProviderError::KeystoreUnavailable(m.clone()))
                }
                Some(other) => Err(KeyProviderError::KeystoreFailure(other.to_string())),
                None => Ok(()),
            }
        }
    }

    #[test]
    fn init_auto_hard_fails_on_keystore_failure_and_falls_back_only_on_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let disk_key_path = dir.path().join("auto_fallback.key");
        let cfg = KeyProviderConfig::Auto {
            allow_disk_key_fallback: true,
            disk_key_path: disk_key_path.clone(),
            workspace_id: String::from("ws-f1"),
        };

        // 1. KeystoreFailure on load_key must hard-fail without creating local disk key.
        let load_fail = MockFailingKeystore {
            load_err: Some(KeyProviderError::KeystoreFailure(String::from(
                "corrupt hex entry",
            ))),
            store_err: None,
        };
        let err = LedgerMasterKey::initialize(&cfg, Some(&load_fail))
            .expect_err("KeystoreFailure on load_key must hard-fail");
        assert!(matches!(err, KeyProviderError::KeystoreFailure(_)));
        assert!(!disk_key_path.exists());

        // 2. KeystoreFailure on store_key must hard-fail without creating local disk key.
        let store_fail = MockFailingKeystore {
            load_err: None,
            store_err: Some(KeyProviderError::KeystoreFailure(String::from(
                "invalid attribute",
            ))),
        };
        let err = LedgerMasterKey::initialize(&cfg, Some(&store_fail))
            .expect_err("KeystoreFailure on store_key must hard-fail");
        assert!(matches!(err, KeyProviderError::KeystoreFailure(_)));
        assert!(!disk_key_path.exists());

        // 3. KeystoreUnavailable on load_key falls back to LocalKeyFile.
        let unavail = MockFailingKeystore {
            load_err: Some(KeyProviderError::KeystoreUnavailable(String::from(
                "no secret service",
            ))),
            store_err: None,
        };
        let ok = LedgerMasterKey::initialize(&cfg, Some(&unavail))
            .expect("KeystoreUnavailable must fall back to LocalKeyFile");
        assert_eq!(ok.source, KeySource::LocalKeyFile);
        assert!(disk_key_path.exists());
    }

    #[test]
    fn write_atomic_restricted_file_replace_creates_and_replaces_with_0600_and_no_leftover_temps() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested_dir = dir.path().join("nested").join("secrets");
        let target = nested_dir.join("vault.enc");
        let prefix = ".tmp_vault_";

        write_atomic_restricted_file_replace(&target, prefix, b"first-payload")
            .expect("create new restricted file");
        assert_eq!(fs::read(&target).expect("read created"), b"first-payload");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        }

        write_atomic_restricted_file_replace(&target, prefix, b"second-replaced-payload")
            .expect("replace existing restricted file");
        assert_eq!(
            fs::read(&target).expect("read replaced"),
            b"second-replaced-payload"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let noclobber_err = write_atomic_restricted_file(&target, b"should-not-clobber")
            .expect_err("write_atomic_restricted_file must fail with AlreadyExists");
        assert_eq!(noclobber_err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(&target).expect("read after noclobber"),
            b"second-replaced-payload"
        );

        let entries: Vec<String> = fs::read_dir(&nested_dir)
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(entries, vec![String::from("vault.enc")]);
    }
}

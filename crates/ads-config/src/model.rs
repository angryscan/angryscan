//! Strict `TOML` configuration models (`schema_version = 1`, `#[serde(deny_unknown_fields)]`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use ads_detect::{ScanProfile, UserSigBoundary, UserSignature};
use ads_mem::MemoryProfile;
use ads_pack::{MaskConfig, TrustStore, parse_pubkey_hex};
use ads_reveal::KeyProviderConfig;
use ads_types::{ReadPlan, Severity};
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::paths::{WorkspacePaths, validate_safe_id};

/// Current schema version for `config.toml`, `packs/trust.toml`, `profiles/<id>.toml`, and `jobs/<id>.toml`.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default scan profile identifier referenced by [`WorkspaceConfig`].
pub const DEFAULT_SCAN_PROFILE_ID: &str = "default";

const fn default_true() -> bool {
    true
}

fn default_locale() -> String {
    String::from("auto")
}

fn default_scan_profile_id() -> String {
    String::from(DEFAULT_SCAN_PROFILE_ID)
}

fn default_mask_config() -> MaskConfig {
    MaskConfig::redact('*')
}

/// Workspace memory profile selector persisted in `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryProfileSetting {
    /// Low-footprint background mode (`MemoryProfile::Quiet`).
    Quiet,
    /// Default desktop/workstation mode (`MemoryProfile::Balanced`).
    #[default]
    Balanced,
    /// High-throughput server mode (`MemoryProfile::MaxServer`, alias `high_throughput`).
    #[serde(alias = "high_throughput")]
    MaxServer,
}

impl MemoryProfileSetting {
    /// Converts to [`ads_mem::MemoryProfile`].
    #[must_use]
    pub const fn to_memory_profile(self) -> MemoryProfile {
        match self {
            Self::Quiet => MemoryProfile::Quiet,
            Self::Balanced => MemoryProfile::Balanced,
            Self::MaxServer => MemoryProfile::MaxServer,
        }
    }
}

impl From<MemoryProfileSetting> for MemoryProfile {
    fn from(value: MemoryProfileSetting) -> Self {
        value.to_memory_profile()
    }
}

/// Key provider configuration stored in `config.toml` (never stores plaintext passphrases).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyProviderSetting {
    /// Runtime chain: OS keystore -> local 0600/DACL disk key (if allowed) -> ephemeral session key.
    Auto {
        /// Whether creating/loading a local restricted disk key file is permitted on keystore fallback.
        #[serde(default = "default_true")]
        allow_disk_key_fallback: bool,
        /// Optional override path for the local fallback key file (defaults to `<workspace>/keys/master.key`).
        #[serde(default)]
        disk_key_path: Option<PathBuf>,
        /// Optional override workspace identifier for OS keystore scoping.
        #[serde(default)]
        workspace_id: Option<String>,
    },
    /// Explicit 64-hex key file path (`KeyProviderConfig::ExplicitKeyFile`).
    KeyFile {
        /// Path to the explicit 32-byte hex key file.
        path: PathBuf,
    },
    /// Passphrase-derived `Argon2id` master key (`KeyProviderConfig::ExplicitPassphrase`).
    ///
    /// Passphrase material is supplied only at runtime and is never persisted in `config.toml`.
    Passphrase {
        /// Optional override path for `key_meta.json` (defaults to `<workspace>/keys/key_meta.json`).
        #[serde(default)]
        meta_path: Option<PathBuf>,
    },
}

impl Default for KeyProviderSetting {
    fn default() -> Self {
        Self::Auto {
            allow_disk_key_fallback: true,
            disk_key_path: None,
            workspace_id: None,
        }
    }
}

impl KeyProviderSetting {
    /// Resolves this setting into an [`ads_reveal::KeyProviderConfig`] for `paths`.
    pub fn to_key_provider_config(
        &self,
        paths: &WorkspacePaths,
        passphrase: Option<&str>,
    ) -> Result<KeyProviderConfig, ConfigError> {
        match self {
            Self::Auto {
                allow_disk_key_fallback,
                disk_key_path,
                workspace_id,
            } => Ok(KeyProviderConfig::Auto {
                allow_disk_key_fallback: *allow_disk_key_fallback,
                disk_key_path: disk_key_path
                    .clone()
                    .unwrap_or_else(|| paths.keys_dir().join("master.key")),
                workspace_id: workspace_id.clone().unwrap_or_else(|| paths.workspace_id()),
            }),
            Self::KeyFile { path } => Ok(KeyProviderConfig::ExplicitKeyFile { path: path.clone() }),
            Self::Passphrase { meta_path } => {
                let passphrase = passphrase.ok_or(ConfigError::MissingPassphrase)?;
                Ok(KeyProviderConfig::ExplicitPassphrase {
                    passphrase: passphrase.to_owned().into(),
                    meta_path: meta_path
                        .clone()
                        .unwrap_or_else(|| paths.keys_dir().join("key_meta.json")),
                })
            }
        }
    }
}

/// Top-level workspace configuration persisted in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Resource allocation profile converted to [`ads_mem::MemoryProfile`].
    #[serde(default)]
    pub memory_profile: MemoryProfileSetting,
    /// Locale preference (`"auto"`, `"ru"`, `"en"`, or any valid BCP-47 tag).
    #[serde(default = "default_locale")]
    pub locale: String,
    /// Workspace master key provider configuration (never stores plaintext passphrases).
    #[serde(default)]
    pub key_provider: KeyProviderSetting,
    /// Default scan profile identifier (e.g. `"default"`).
    #[serde(default = "default_scan_profile_id")]
    pub default_scan_profile: String,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            memory_profile: MemoryProfileSetting::default(),
            locale: default_locale(),
            key_provider: KeyProviderSetting::default(),
            default_scan_profile: default_scan_profile_id(),
        }
    }
}

/// Trust configuration persisted in `packs/trust.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Whether compile-time built-in Ed25519 trust anchors (`TrustStore::builtin()`) are enabled.
    #[serde(default = "default_true")]
    pub use_builtin_keys: bool,
    /// Additional 64-character hex Ed25519 public keys trusted by this workspace.
    #[serde(default)]
    pub trusted_pubkeys: Vec<String>,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            use_builtin_keys: true,
            trusted_pubkeys: Vec::new(),
        }
    }
}

impl TrustConfig {
    /// Builds an [`ads_pack::TrustStore`] from built-in keys (if enabled) and `trusted_pubkeys`.
    pub fn to_trust_store(&self) -> Result<TrustStore, ConfigError> {
        validate_trust_config(self)?;
        let mut pubkeys = Vec::with_capacity(self.trusted_pubkeys.len());
        for hex_key in &self.trusted_pubkeys {
            let pk = parse_pubkey_hex(hex_key).map_err(|err| ConfigError::InvalidConfig {
                reason: format!("invalid trusted_pubkeys entry: {err}"),
            })?;
            pubkeys.push(pk);
        }
        TrustStore::new(self.use_builtin_keys, &pubkeys).map_err(|err| ConfigError::InvalidConfig {
            reason: format!("failed to build TrustStore: {err}"),
        })
    }
}

/// Detection threshold profile persisted in `profiles/<id>.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanProfileSetting {
    /// Standard precision/recall balance (`ScanProfile::Balanced`).
    #[default]
    Balanced,
    /// Higher recall profile (`ScanProfile::HighRecall`).
    HighRecall,
}

impl From<ScanProfileSetting> for ScanProfile {
    fn from(value: ScanProfileSetting) -> Self {
        match value {
            ScanProfileSetting::Balanced => Self::Balanced,
            ScanProfileSetting::HighRecall => Self::HighRecall,
        }
    }
}

impl From<ScanProfile> for ScanProfileSetting {
    fn from(value: ScanProfile) -> Self {
        match value {
            ScanProfile::Balanced => Self::Balanced,
            ScanProfile::HighRecall => Self::HighRecall,
        }
    }
}

/// Object read strategy persisted in `profiles/<id>.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadPlanSetting {
    /// Full object read (`ReadPlan::Full`).
    #[default]
    Full,
    /// Deterministic stratified sampling (`ReadPlan::FastScan`).
    FastScan,
}

impl ReadPlanSetting {
    /// Converts to [`ads_types::ReadPlan`] using the provided `FastScan` parameters when `FastScan` is active.
    #[must_use]
    pub const fn to_read_plan(self, seed: u64, num_windows: usize, window_size: u64) -> ReadPlan {
        match self {
            Self::Full => ReadPlan::Full,
            Self::FastScan => ReadPlan::FastScan {
                seed,
                num_windows,
                window_size,
            },
        }
    }
}

/// Boundary mode persisted for user-defined literal signatures in `profiles/<id>.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserSigBoundarySetting {
    /// Matches anywhere as a substring (`UserSigBoundary::Substring`).
    #[default]
    Substring,
    /// Requires left `WordUnicode` boundary (`UserSigBoundary::WordPrefix`).
    WordPrefix,
    /// Requires both left and right `WordUnicode` boundaries (`UserSigBoundary::WholeWord`).
    WholeWord,
}

impl From<UserSigBoundarySetting> for UserSigBoundary {
    fn from(value: UserSigBoundarySetting) -> Self {
        match value {
            UserSigBoundarySetting::Substring => Self::Substring,
            UserSigBoundarySetting::WordPrefix => Self::WordPrefix,
            UserSigBoundarySetting::WholeWord => Self::WholeWord,
        }
    }
}

/// User-defined literal signature persisted inside [`ScanProfileConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSignatureConfig {
    /// Unique canonical key (must be non-empty and not collide with pack or other user keys).
    pub key: String,
    /// Non-empty UTF-8 literal to match.
    pub literal: String,
    /// Finding severity level.
    pub severity: Severity,
    /// Word/substring boundary requirement around matched spans.
    #[serde(default)]
    pub boundary_mode: UserSigBoundarySetting,
    /// Enables ASCII + Cyrillic case-folding during matching.
    #[serde(default)]
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this signature.
    #[serde(default = "default_mask_config")]
    pub mask_default: MaskConfig,
}

impl UserSignatureConfig {
    /// Converts to [`ads_detect::UserSignature`].
    #[must_use]
    pub fn to_user_signature(&self) -> UserSignature {
        UserSignature {
            key: self.key.clone(),
            literal: self.literal.clone(),
            severity: self.severity,
            boundary_mode: self.boundary_mode.into(),
            case_insensitive: self.case_insensitive,
            mask_default: self.mask_default,
        }
    }
}

/// Scan profile configuration persisted in `profiles/<id>.toml` or an external `.toml` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanProfileConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Profile identifier.
    pub id: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Detection scoring threshold profile (`balanced` | `high_recall`).
    #[serde(default)]
    pub scan_profile: ScanProfileSetting,
    /// Read plan strategy (`full` | `fast_scan`).
    #[serde(default)]
    pub read_plan: ReadPlanSetting,
    /// Detector keys explicitly enabled (empty = all pack detectors unless excluded).
    #[serde(default)]
    pub enabled_detectors: Vec<String>,
    /// Detector keys explicitly excluded.
    #[serde(default)]
    pub disabled_detectors: Vec<String>,
    /// Detector categories explicitly enabled (empty = all categories unless disabled).
    #[serde(default)]
    pub enabled_categories: Vec<String>,
    /// Detector categories explicitly excluded.
    #[serde(default)]
    pub disabled_categories: Vec<String>,
    /// Jurisdictions explicitly enabled (empty = all jurisdictions).
    #[serde(default)]
    pub enabled_jurisdictions: Vec<String>,
    /// Minimum reported finding severity.
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Whether raw matched values should be stored when permitted.
    #[serde(default)]
    pub include_raw_values: bool,
    /// Optional opt-in radius in characters for sanitized context persistence (`--store-context`).
    #[serde(default)]
    pub store_context_radius: Option<usize>,
    /// Optional per-object sample budget in bytes for `FastScan`.
    #[serde(default)]
    pub fast_scan_sample_bytes: Option<u64>,
    /// Optional stall watchdog timeout in seconds.
    #[serde(default)]
    pub stall_timeout_secs: Option<u64>,
    /// Dynamic user-defined literal signatures included with this profile.
    #[serde(default)]
    pub user_signatures: Vec<UserSignatureConfig>,
}

impl Default for ScanProfileConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: default_scan_profile_id(),
            description: None,
            scan_profile: ScanProfileSetting::default(),
            read_plan: ReadPlanSetting::default(),
            enabled_detectors: Vec::new(),
            disabled_detectors: Vec::new(),
            enabled_categories: Vec::new(),
            disabled_categories: Vec::new(),
            enabled_jurisdictions: Vec::new(),
            min_severity: None,
            include_raw_values: false,
            store_context_radius: None,
            fast_scan_sample_bytes: None,
            stall_timeout_secs: None,
            user_signatures: Vec::new(),
        }
    }
}

/// Reusable scan job template persisted in `jobs/<id>.toml` or an external `.toml` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Job identifier.
    pub id: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Filesystem/URI targets to scan.
    #[serde(default)]
    pub targets: Vec<PathBuf>,
    /// Optional scan profile identifier or path to a profile `.toml` file.
    #[serde(default)]
    pub profile: Option<String>,
    /// Optional glob patterns included during traversal.
    #[serde(default)]
    pub include_globs: Vec<String>,
    /// Optional glob patterns excluded during traversal.
    #[serde(default)]
    pub exclude_globs: Vec<String>,
    /// Optional maximum file size in bytes.
    #[serde(default)]
    pub max_file_size_bytes: Option<u64>,
    /// Whether filesystem traversal follows symbolic links.
    #[serde(default)]
    pub follow_symlinks: bool,
    /// Whether incremental baseline skipping is enabled.
    #[serde(default)]
    pub incremental: bool,
    /// Optional CI threshold severity causing exit code `2` when reached.
    #[serde(default)]
    pub fail_on: Option<Severity>,
    /// Whether object errors trigger strict CI exit code `3`.
    #[serde(default)]
    pub strict_errors: bool,
    /// Optional default post-scan export format (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    #[serde(default)]
    pub export_format: Option<String>,
    /// Optional default export output path.
    #[serde(default)]
    pub export_out: Option<PathBuf>,
}

impl Default for JobConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("default"),
            description: None,
            targets: Vec::new(),
            profile: None,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            max_file_size_bytes: None,
            follow_symlinks: false,
            incremental: false,
            fail_on: None,
            strict_errors: false,
            export_format: None,
            export_out: None,
        }
    }
}

/// Validates a [`WorkspaceConfig`] document (`schema_version == 1`, locale tag, profile id, key provider).
pub fn validate_config(config: &WorkspaceConfig) -> Result<(), ConfigError> {
    if config.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: config.schema_version,
        });
    }
    if !is_valid_locale_setting(&config.locale) {
        return Err(ConfigError::InvalidConfig {
            reason: format!("invalid locale setting '{}'", config.locale),
        });
    }
    validate_safe_id(&config.default_scan_profile)?;
    match &config.key_provider {
        KeyProviderSetting::Auto {
            disk_key_path,
            workspace_id,
            ..
        } => {
            if let Some(path) = disk_key_path
                && path.as_os_str().is_empty()
            {
                return Err(ConfigError::InvalidConfig {
                    reason: String::from("key_provider.disk_key_path must not be empty"),
                });
            }
            if let Some(ws_id) = workspace_id
                && ws_id.trim().is_empty()
            {
                return Err(ConfigError::InvalidConfig {
                    reason: String::from("key_provider.workspace_id must not be empty"),
                });
            }
        }
        KeyProviderSetting::KeyFile { path } => {
            if path.as_os_str().is_empty() {
                return Err(ConfigError::InvalidConfig {
                    reason: String::from("key_provider.path must not be empty"),
                });
            }
        }
        KeyProviderSetting::Passphrase { meta_path } => {
            if let Some(path) = meta_path
                && path.as_os_str().is_empty()
            {
                return Err(ConfigError::InvalidConfig {
                    reason: String::from("key_provider.meta_path must not be empty"),
                });
            }
        }
    }
    Ok(())
}

/// Validates a [`TrustConfig`] document (`schema_version == 1` and Ed25519 hex public keys).
pub fn validate_trust_config(trust: &TrustConfig) -> Result<(), ConfigError> {
    if trust.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: trust.schema_version,
        });
    }
    for hex_key in &trust.trusted_pubkeys {
        parse_pubkey_hex(hex_key).map_err(|err| ConfigError::InvalidConfig {
            reason: format!("invalid trusted_pubkeys entry: {err}"),
        })?;
    }
    Ok(())
}

pub(crate) fn validate_profile_config(
    profile: &ScanProfileConfig,
    strict_id: bool,
) -> Result<(), ConfigError> {
    if profile.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: profile.schema_version,
        });
    }
    if strict_id {
        validate_safe_id(&profile.id)?;
    } else if profile.id.trim().is_empty() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("profile.id must not be empty"),
        });
    }
    let mut seen_keys = BTreeSet::new();
    for sig in &profile.user_signatures {
        if sig.key.trim().is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: String::from("user_signatures.key must not be empty"),
            });
        }
        if sig.literal.is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: format!("user signature '{}' literal must not be empty", sig.key),
            });
        }
        if !seen_keys.insert(sig.key.as_str()) {
            return Err(ConfigError::InvalidConfig {
                reason: format!("duplicate user signature key '{}'", sig.key),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_job_config(job: &JobConfig, strict_id: bool) -> Result<(), ConfigError> {
    if job.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: job.schema_version,
        });
    }
    if strict_id {
        validate_safe_id(&job.id)?;
    } else if job.id.trim().is_empty() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("job.id must not be empty"),
        });
    }
    if let Some(fmt) = &job.export_format
        && fmt.trim().is_empty()
    {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("job.export_format must not be empty when specified"),
        });
    }
    Ok(())
}

fn is_valid_locale_setting(raw: &str) -> bool {
    if raw.eq_ignore_ascii_case("auto") {
        return true;
    }
    if raw.is_empty() || raw.len() > 64 {
        return false;
    }
    raw.split(['-', '_'])
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric()))
}

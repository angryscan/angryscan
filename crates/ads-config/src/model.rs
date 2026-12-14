//! Strict `TOML` configuration models (`schema_version = 1`, `#[serde(deny_unknown_fields)]`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ads_detect::{ScanProfile, UserRegexRule, UserSigBoundary, UserSignature};
use ads_mem::MemoryProfile;
use ads_pack::{MaskConfig, TrustStore, parse_pubkey_hex};
use ads_pattern::LinearPattern;
use ads_reveal::KeyProviderConfig;
use ads_types::{ReadPlan, Severity, dsn_has_embedded_credentials};
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::paths::{WorkspacePaths, is_explicit_path, validate_safe_id};
use crate::secret_ref::SecretRef;

/// Current schema version for `config.toml`, `packs/trust.toml`, `profiles/<id>.toml`, `jobs/<id>.toml`, and `connections/<id>.toml`.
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

/// User-defined linear regex matcher persisted inside [`ScanProfileConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRegexConfig {
    /// Unique canonical key (must be non-empty and not collide with pack or other user keys).
    pub key: String,
    /// Non-empty linear `Pattern IR` source string to match.
    pub pattern: String,
    /// Finding severity level.
    pub severity: Severity,
    /// Word/substring boundary requirement around matched spans.
    #[serde(default)]
    pub boundary_mode: UserSigBoundarySetting,
    /// Enables ASCII case-folding (`(?i:...)` + `Normalizer::AsciiLower`) during matching.
    #[serde(default)]
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this rule.
    #[serde(default = "default_mask_config")]
    pub mask_default: MaskConfig,
}

impl UserRegexConfig {
    /// Converts to [`ads_detect::UserRegexRule`].
    #[must_use]
    pub fn to_user_regex_rule(&self) -> UserRegexRule {
        UserRegexRule {
            key: self.key.clone(),
            pattern: self.pattern.clone(),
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
    /// Dynamic user-defined linear regex matchers included with this profile.
    #[serde(default)]
    pub user_regexes: Vec<UserRegexConfig>,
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
            user_regexes: Vec::new(),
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
    /// Filesystem/URI targets to scan (mutually exclusive with `connection_id`).
    #[serde(default)]
    pub targets: Vec<PathBuf>,
    /// Optional connector connection identifier or path to a connection `.toml` file (mutually exclusive with `targets`).
    #[serde(default)]
    pub connection_id: Option<String>,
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
            connection_id: None,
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
    for rule in &profile.user_regexes {
        if rule.key.trim().is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: String::from("user_regexes.key must not be empty"),
            });
        }
        if rule.pattern.is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: format!("user regex '{}' pattern must not be empty", rule.key),
            });
        }
        if !seen_keys.insert(rule.key.as_str()) {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "duplicate or colliding user regex key '{}'",
                    rule.key
                ),
            });
        }
        if rule.mask_default.mask_char == '\0' || rule.mask_default.mask_char.is_control() {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "user regex '{}' mask_default.mask_char must not be NUL or control character",
                    rule.key
                ),
            });
        }
        LinearPattern::parse(&rule.pattern).map_err(|source| ConfigError::InvalidPattern {
            key: rule.key.clone(),
            source,
        })?;
        if rule.case_insensitive {
            let wrapped = format!("(?i:{})", rule.pattern);
            LinearPattern::parse(&wrapped).map_err(|source| ConfigError::InvalidPattern {
                key: rule.key.clone(),
                source,
            })?;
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
    if !job.targets.is_empty() && job.connection_id.is_some() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("job.targets and job.connection_id are mutually exclusive"),
        });
    }
    if let Some(ref conn_sel) = job.connection_id {
        if conn_sel.is_empty() || conn_sel.trim().is_empty() || conn_sel.contains('\0') {
            return Err(ConfigError::InvalidId {
                id: conn_sel.clone(),
                reason: String::from("job.connection_id must not be empty or contain NUL bytes"),
            });
        }
        if !is_explicit_path(conn_sel) {
            validate_safe_id(conn_sel)?;
        }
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

/// Connector profile configuration persisted in `connections/<id>.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Connection identifier.
    pub id: String,
    /// Target connector plugin identifier (`^[A-Za-z0-9._-]+$`).
    pub plugin_id: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Non-secret connector configuration parameters.
    #[serde(default)]
    pub config: BTreeMap<String, toml::Value>,
    /// Secret field dot-paths mapped to typed [`SecretRef`] entries.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRef>,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("default"),
            plugin_id: String::new(),
            description: None,
            config: BTreeMap::new(),
            secrets: BTreeMap::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConnectionConfig {
    schema_version: u32,
    id: String,
    plugin_id: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    config: BTreeMap<String, toml::Value>,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

pub(crate) fn parse_connection_toml(
    content: &str,
    path: Option<&Path>,
) -> Result<ConnectionConfig, ConfigError> {
    let raw: RawConnectionConfig =
        toml::from_str(content).map_err(|err| ConfigError::TomlParse {
            path: path.map(Path::to_path_buf),
            message: err.to_string(),
        })?;

    let mut secrets = BTreeMap::new();
    for (field, raw_ref) in raw.secrets {
        let parsed = SecretRef::parse(&raw_ref).map_err(|err| match err {
            ConfigError::PlaintextSecretRejected { reason, .. } => {
                ConfigError::PlaintextSecretRejected {
                    field: format!("secrets.{field}"),
                    reason,
                }
            }
            other => other,
        })?;
        secrets.insert(field, parsed);
    }

    Ok(ConnectionConfig {
        schema_version: raw.schema_version,
        id: raw.id,
        plugin_id: raw.plugin_id,
        description: raw.description,
        config: raw.config,
        secrets,
    })
}

/// Validates a [`ConnectionConfig`] document (`schema_version`, strict `id`, `plugin_id`, `secrets`, overlap & credential checks).
pub fn validate_connection_config(conn: &ConnectionConfig) -> Result<(), ConfigError> {
    validate_connection_config_inner(conn, true)
}

pub(crate) fn validate_connection_config_inner(
    conn: &ConnectionConfig,
    strict_id: bool,
) -> Result<(), ConfigError> {
    if conn.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: conn.schema_version,
        });
    }
    if strict_id {
        validate_safe_id(&conn.id)?;
    } else if conn.id.trim().is_empty() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("connection.id must not be empty"),
        });
    }
    if !is_valid_plugin_id(&conn.plugin_id) {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "connection.plugin_id '{}' must be non-empty ASCII [A-Za-z0-9._-]+",
                conn.plugin_id
            ),
        });
    }

    for (dot_path, secret_ref) in &conn.secrets {
        if !is_valid_secret_dot_path(dot_path) {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "invalid secret field path '{dot_path}': must match ^[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)*$"
                ),
            });
        }
        for (idx, _) in dot_path.match_indices('.') {
            let prefix = &dot_path[..idx];
            if conn.secrets.contains_key(prefix) {
                return Err(ConfigError::InvalidConfig {
                    reason: format!("conflicting secret field paths '{prefix}' and '{dot_path}'"),
                });
            }
        }
        let _ = SecretRef::parse(&secret_ref.to_string())?;
        check_secret_config_overlap(dot_path, &conn.config)?;
    }

    for (key, value) in &conn.config {
        check_toml_value_for_credentials(key, value)?;
    }

    Ok(())
}

fn is_valid_plugin_id(plugin_id: &str) -> bool {
    !plugin_id.is_empty()
        && plugin_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_secret_dot_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

fn check_secret_config_overlap(
    secret_path: &str,
    config: &BTreeMap<String, toml::Value>,
) -> Result<(), ConfigError> {
    let mut segments = secret_path.split('.');
    let Some(first) = segments.next() else {
        return Ok(());
    };
    let Some(mut current) = config.get(first) else {
        return Ok(());
    };

    for seg in segments {
        match current {
            toml::Value::Table(table) => {
                let Some(next) = table.get(seg) else {
                    return Ok(());
                };
                current = next;
            }
            _ => {
                return Err(ConfigError::InvalidConfig {
                    reason: format!(
                        "config/secrets structural conflict at '{secret_path}': intermediate key in config is not a table"
                    ),
                });
            }
        }
    }

    if matches!(current, toml::Value::Table(_)) {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "config/secrets structural conflict at '{secret_path}': config defines a table at secret path"
            ),
        });
    }

    Err(ConfigError::PlaintextSecretRejected {
        field: format!("config.{secret_path}"),
        reason: String::from("secret field must not also be specified in plaintext config"),
    })
}

fn check_toml_value_for_credentials(field: &str, value: &toml::Value) -> Result<(), ConfigError> {
    match value {
        toml::Value::String(s) => {
            if dsn_has_embedded_credentials(s) {
                return Err(ConfigError::PlaintextSecretRejected {
                    field: format!("config.{field}"),
                    reason: String::from(
                        "embedded credentials in URI or DSN are not allowed in config",
                    ),
                });
            }
        }
        toml::Value::Table(table) => {
            for (key, child) in table {
                let child_field = format!("{field}.{key}");
                check_toml_value_for_credentials(&child_field, child)?;
            }
        }
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let item_field = format!("{field}[{idx}]");
                check_toml_value_for_credentials(&item_field, item)?;
            }
        }
        toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_conn() -> ConnectionConfig {
        let mut config = BTreeMap::new();
        config.insert(
            String::from("url"),
            toml::Value::String(String::from("postgres://db.internal:5432/app")),
        );
        let mut secrets = BTreeMap::new();
        secrets.insert(
            String::from("password"),
            SecretRef::Vault {
                key: String::from("pg_prod"),
            },
        );
        ConnectionConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("pg-prod"),
            plugin_id: String::from("org.angryscan.postgres"),
            description: Some(String::from("Production Postgres")),
            config,
            secrets,
        }
    }

    #[test]
    fn connection_config_validates_happy_path_and_roundtrips_toml() {
        let conn = valid_conn();
        validate_connection_config(&conn).expect("valid connection");
        let toml_str = toml::to_string_pretty(&conn).expect("serialize");
        let parsed = parse_connection_toml(&toml_str, None).expect("parse_connection_toml");
        assert_eq!(parsed, conn);
        validate_connection_config(&parsed).expect("validated parsed");
    }

    #[test]
    fn parse_connection_toml_maps_raw_password_and_bad_vault_key_directly() {
        let raw_pass_toml = r#"
schema_version = 1
id = "raw"
plugin_id = "org.angryscan.postgres"

[config]
url = "postgres://db:5432/app"

[secrets]
password = "raw-pass-do-not-leak"
"#;
        let err = parse_connection_toml(raw_pass_toml, None).expect_err("must reject raw pass");
        assert!(
            matches!(err, ConfigError::PlaintextSecretRejected { .. }),
            "expected PlaintextSecretRejected, got {err:?}"
        );
        assert!(
            !err.to_string().contains("raw-pass-do-not-leak"),
            "error must not leak secret: {err}"
        );

        let bad_vault_toml = r#"
schema_version = 1
id = "bad-vault"
plugin_id = "org.angryscan.postgres"

[secrets]
password = "vault:bad..key"
"#;
        let err =
            parse_connection_toml(bad_vault_toml, None).expect_err("must reject bad vault key");
        assert!(
            matches!(err, ConfigError::InvalidSecretRef { .. }),
            "expected InvalidSecretRef, got {err:?}"
        );

        let unknown_field_toml = r#"
schema_version = 1
id = "x"
plugin_id = "org.angryscan.postgres"
extra_field = 123
"#;
        let path = Path::new("/tmp/x.toml");
        let err = parse_connection_toml(unknown_field_toml, Some(path))
            .expect_err("must reject unknown field");
        assert!(
            matches!(err, ConfigError::TomlParse { path: Some(ref p), .. } if p == path),
            "expected TomlParse with path, got {err:?}"
        );
    }

    #[test]
    fn validate_connection_config_checks_schema_id_plugin_id_and_secret_keys() {
        let mut bad_ver = valid_conn();
        bad_ver.schema_version = 2;
        assert!(matches!(
            validate_connection_config(&bad_ver),
            Err(ConfigError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 2,
                ..
            })
        ));

        let mut bad_id = valid_conn();
        bad_id.id = String::from("../evil");
        assert!(matches!(
            validate_connection_config(&bad_id),
            Err(ConfigError::InvalidId { .. })
        ));
        assert!(validate_connection_config_inner(&bad_id, false).is_ok());

        let mut empty_id = valid_conn();
        empty_id.id = String::from("   ");
        assert!(matches!(
            validate_connection_config_inner(&empty_id, false),
            Err(ConfigError::InvalidConfig { .. })
        ));

        for bad_plugin in ["", "bad plugin", "org/angryscan", "org:pg"] {
            let mut conn = valid_conn();
            conn.plugin_id = String::from(bad_plugin);
            assert!(
                matches!(
                    validate_connection_config(&conn),
                    Err(ConfigError::InvalidConfig { .. })
                ),
                "expected InvalidConfig for plugin_id={bad_plugin:?}"
            );
        }

        for bad_secret_key in ["", ".auth", "auth.", "auth..key", "auth.key name", "a/b"] {
            let mut conn = valid_conn();
            conn.secrets.clear();
            conn.secrets
                .insert(String::from(bad_secret_key), SecretRef::Prompt);
            assert!(
                matches!(
                    validate_connection_config(&conn),
                    Err(ConfigError::InvalidConfig { .. })
                ),
                "expected InvalidConfig for secret key={bad_secret_key:?}"
            );
        }

        let mut invalid_ref = valid_conn();
        invalid_ref.secrets.insert(
            String::from("password"),
            SecretRef::Vault {
                key: String::from("bad..key"),
            },
        );
        assert!(matches!(
            validate_connection_config(&invalid_ref),
            Err(ConfigError::InvalidSecretRef { .. })
        ));
    }

    #[test]
    fn validate_connection_config_detects_nested_overlap_and_structural_conflicts() {
        // Nested leaf overlap: [config.auth] api_key = "x" and secrets."auth.api_key"
        let overlap_toml = r#"
schema_version = 1
id = "overlap"
plugin_id = "org.angryscan.http"

[config.auth]
api_key = "leak"

[secrets]
"auth.api_key" = "vault:k"
"#;
        let conn = parse_connection_toml(overlap_toml, None).expect("toml parses");
        assert!(matches!(
            validate_connection_config(&conn),
            Err(ConfigError::PlaintextSecretRejected { .. })
        ));

        // Top-level overlap: config.password = 123 and secrets.password
        let top_overlap_toml = r#"
schema_version = 1
id = "top-overlap"
plugin_id = "org.angryscan.http"

[config]
password = 123

[secrets]
password = "prompt"
"#;
        let conn = parse_connection_toml(top_overlap_toml, None).expect("toml parses");
        assert!(matches!(
            validate_connection_config(&conn),
            Err(ConfigError::PlaintextSecretRejected { .. })
        ));

        // Structural conflict: config.auth = "scalar" and secrets."auth.api_key"
        let scalar_conflict_toml = r#"
schema_version = 1
id = "scalar-conflict"
plugin_id = "org.angryscan.http"

[config]
auth = "scalar"

[secrets]
"auth.api_key" = "vault:k"
"#;
        let conn = parse_connection_toml(scalar_conflict_toml, None).expect("toml parses");
        assert!(matches!(
            validate_connection_config(&conn),
            Err(ConfigError::InvalidConfig { .. })
        ));

        // Structural conflict: [config.auth.token] foo = 1 and secrets."auth.token"
        let table_conflict_toml = r#"
schema_version = 1
id = "table-conflict"
plugin_id = "org.angryscan.http"

[config.auth.token]
foo = 1

[secrets]
"auth.token" = "prompt"
"#;
        let conn = parse_connection_toml(table_conflict_toml, None).expect("toml parses");
        assert!(matches!(
            validate_connection_config(&conn),
            Err(ConfigError::InvalidConfig { .. })
        ));

        // Disjoint sibling keys under [config.auth] are allowed
        let disjoint_toml = r#"
schema_version = 1
id = "disjoint"
plugin_id = "org.angryscan.http"

[config.auth]
mode = "bearer"

[secrets]
"auth.token" = "env:API_TOKEN"
"#;
        let conn = parse_connection_toml(disjoint_toml, None).expect("toml parses");
        validate_connection_config(&conn).expect("disjoint sibling keys must pass");
    }

    #[test]
    fn validate_connection_config_rejects_prefix_conflicts_inside_secrets() {
        let mut conn = valid_conn();
        conn.secrets.clear();
        conn.secrets.insert(
            String::from("auth"),
            SecretRef::Vault {
                key: String::from("k1"),
            },
        );
        // "auth-1" sorts between "auth" and "auth.token" in BTreeMap ('-' = 45 < '.' = 46).
        conn.secrets.insert(
            String::from("auth-1"),
            SecretRef::Vault {
                key: String::from("k_sibling"),
            },
        );
        conn.secrets.insert(
            String::from("auth.token"),
            SecretRef::Vault {
                key: String::from("k2"),
            },
        );
        assert!(matches!(
            validate_connection_config(&conn),
            Err(ConfigError::InvalidConfig { .. })
        ));

        let mut deep_conn = valid_conn();
        deep_conn.secrets.clear();
        deep_conn.secrets.insert(
            String::from("a.b"),
            SecretRef::Vault {
                key: String::from("k1"),
            },
        );
        deep_conn.secrets.insert(
            String::from("a.b.c"),
            SecretRef::Vault {
                key: String::from("k2"),
            },
        );
        assert!(matches!(
            validate_connection_config(&deep_conn),
            Err(ConfigError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn validate_connection_config_rejects_embedded_uri_and_dsn_credentials_recursively() {
        for bad_toml in [
            r#"
schema_version = 1
id = "uri-creds"
plugin_id = "org.angryscan.postgres"

[config]
dsn = "postgres://alice:s3cr3t@db:5432/app"
"#,
            r#"
schema_version = 1
id = "nested-dsn-creds"
plugin_id = "org.angryscan.postgres"

[config.nested]
endpoints = ["https://ok.example/v1", "host=db user=app password='p@ s'"]
"#,
        ] {
            let conn = parse_connection_toml(bad_toml, None).expect("toml parses");
            assert!(matches!(
                validate_connection_config(&conn),
                Err(ConfigError::PlaintextSecretRejected { .. })
            ));
        }

        // file:// URI with ?password=1 must be preserved/allowed
        let file_uri_toml = r#"
schema_version = 1
id = "file-uri"
plugin_id = "org.angryscan.local"

[config]
path = "file:///tmp/report?password=1#token=2"
"#;
        let conn = parse_connection_toml(file_uri_toml, None).expect("toml parses");
        validate_connection_config(&conn).expect("file:// URI should be allowed");
    }

    #[test]
    fn job_config_connection_id_is_backward_compatible_and_mutually_exclusive_with_targets() {
        let legacy_toml = r#"
schema_version = 1
id = "legacy"
targets = ["/srv/data"]
"#;
        let legacy: JobConfig = toml::from_str(legacy_toml).expect("legacy job parses");
        assert_eq!(legacy.connection_id, None);
        validate_job_config(&legacy, true).expect("legacy job validates");

        let conn_toml = r#"
schema_version = 1
id = "conn-job"
connection_id = "pg-prod"
"#;
        let conn_job: JobConfig = toml::from_str(conn_toml).expect("connection job parses");
        assert_eq!(conn_job.connection_id.as_deref(), Some("pg-prod"));
        assert_eq!(conn_job.targets, Vec::<PathBuf>::new());
        validate_job_config(&conn_job, true).expect("connection job validates");

        let explicit_path_job = JobConfig {
            id: String::from("ext-conn-job"),
            connection_id: Some(String::from("./custom/pg.toml")),
            ..Default::default()
        };
        validate_job_config(&explicit_path_job, true).expect("explicit path connection_id ok");

        let both = JobConfig {
            id: String::from("both"),
            targets: vec![PathBuf::from("/srv/data")],
            connection_id: Some(String::from("pg-prod")),
            ..Default::default()
        };
        assert!(matches!(
            validate_job_config(&both, true),
            Err(ConfigError::InvalidConfig { .. })
        ));

        for bad_conn_id in ["", "   ", "bad\0id", "foo..bar", "a:b", " leading"] {
            let bad = JobConfig {
                id: String::from("bad-conn"),
                connection_id: Some(String::from(bad_conn_id)),
                ..Default::default()
            };
            assert!(
                matches!(
                    validate_job_config(&bad, true),
                    Err(ConfigError::InvalidId { .. } | ConfigError::InvalidConfig { .. })
                ),
                "expected InvalidId/InvalidConfig for connection_id={bad_conn_id:?}"
            );
        }
    }
}

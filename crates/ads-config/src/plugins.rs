//! Strict `TOML` configuration models for workspace plugin trust and state
//! (`plugins/trust.toml`, `plugins/state.toml`) without depending on `ads-plugin` or `jsonschema`.

use std::collections::BTreeMap;
use std::path::{Component, Path};

use ads_pack::parse_pubkey_hex;
use ads_types::dsn_has_embedded_credentials;
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::model::CONFIG_SCHEMA_VERSION;
use crate::paths::validate_safe_id;

const fn default_true() -> bool {
    true
}

const fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

/// Runtime isolation override persisted in `plugins/state.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationOverride {
    /// Follow manifest isolation preference and trust provenance.
    #[default]
    Auto,
    /// Force out-of-process execution via `ads-plugin-host`.
    OutOfProcess,
    /// Request in-process execution (strictly rejected for `Untrusted` modules by runtime policy).
    InProcess,
}

impl IsolationOverride {
    /// Canonical kebab-case string representation (`"auto" | "out-of-process" | "in-process"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::OutOfProcess => "out-of-process",
            Self::InProcess => "in-process",
        }
    }
}

/// Extractor routing tier override persisted in `plugins/state.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractorTierSetting {
    /// Fast built-in pure-Rust extractor tier (`"builtin_fast"`).
    BuiltinFast,
    /// Standard built-in pure-Rust extractor tier (`"builtin_standard"`).
    BuiltinStandard,
    /// Sandboxed WASM plugin extractor tier (`"plugin_wasm"`).
    PluginWasm,
    /// Native plugin extractor tier (`"plugin_native"`).
    PluginNative,
}

impl ExtractorTierSetting {
    /// Canonical `snake_case` string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuiltinFast => "builtin_fast",
            Self::BuiltinStandard => "builtin_standard",
            Self::PluginWasm => "plugin_wasm",
            Self::PluginNative => "plugin_native",
        }
    }
}

/// Plugin bundle trust configuration persisted in `plugins/trust.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginTrustConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Whether compile-time built-in official ADS Ed25519 release keys are trusted.
    #[serde(default = "default_true")]
    pub use_builtin_keys: bool,
    /// Additional 64-character hex Ed25519 public keys trusted by this workspace.
    #[serde(default)]
    pub trusted_pubkeys: Vec<String>,
}

impl Default for PluginTrustConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            use_builtin_keys: true,
            trusted_pubkeys: Vec::new(),
        }
    }
}

/// Plugin activation, isolation, and extractor routing overrides persisted in `plugins/state.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginStateConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Enabled plugin module identifiers.
    #[serde(default)]
    pub enabled: Vec<String>,
    /// Per-module isolation overrides (`"auto" | "out-of-process" | "in-process"`).
    #[serde(default)]
    pub isolation_overrides: BTreeMap<String, IsolationOverride>,
    /// Disabled extractor identifiers (e.g. `"builtin.pdf.fast"` for `PDFium-first`).
    #[serde(default)]
    pub disabled_extractors: Vec<String>,
    /// Per-extractor tier overrides (`"builtin_fast" | "builtin_standard" | "plugin_wasm" | "plugin_native"`).
    #[serde(default)]
    pub extractor_tier_overrides: BTreeMap<String, ExtractorTierSetting>,
}

impl Default for PluginStateConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            enabled: Vec::new(),
            isolation_overrides: BTreeMap::new(),
            disabled_extractors: Vec::new(),
            extractor_tier_overrides: BTreeMap::new(),
        }
    }
}

/// Plugin registry and mirror configuration persisted in `plugins/registry.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRegistryConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional primary plugin registry base URL (`https://`, `file:///...`, or `http://` if permitted).
    #[serde(default)]
    pub default_url: Option<String>,
    /// Ordered fallback mirror URLs.
    #[serde(default)]
    pub mirrors: Vec<String>,
    /// Explicitly permits plain `http://` registry/mirror URLs (`false` by default).
    #[serde(default)]
    pub allow_insecure_http: bool,
}

impl Default for PluginRegistryConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            default_url: None,
            mirrors: Vec::new(),
            allow_insecure_http: false,
        }
    }
}

/// Validates a [`PluginRegistryConfig`] (`schema_version == 1` and allowed URL schemes).
pub fn validate_plugin_registry_config(cfg: &PluginRegistryConfig) -> Result<(), ConfigError> {
    if cfg.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: cfg.schema_version,
        });
    }
    if let Some(url) = &cfg.default_url {
        validate_registry_url(url, "default_url", cfg.allow_insecure_http)?;
    }
    for (idx, url) in cfg.mirrors.iter().enumerate() {
        validate_registry_url(url, &format!("mirrors[{idx}]"), cfg.allow_insecure_http)?;
    }
    Ok(())
}

fn validate_registry_url(
    raw: &str,
    field: &str,
    allow_insecure_http: bool,
) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(ConfigError::InvalidConfig {
            reason: format!("plugins/registry.toml {field} must not be empty"),
        });
    }
    if raw != raw.trim() {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "plugins/registry.toml {field} must not have leading or trailing whitespace"
            ),
        });
    }
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "plugins/registry.toml {field} must not contain NUL or control characters"
            ),
        });
    }

    if let Some(rest) = raw.strip_prefix("https://") {
        if dsn_has_embedded_credentials(raw) {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "plugins/registry.toml {field} must not contain embedded credentials"
                ),
            });
        }
        return validate_registry_http_url(rest, field);
    }

    if let Some(rest) = raw.strip_prefix("http://") {
        if !allow_insecure_http {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "plugins/registry.toml {field} uses insecure http:// while allow_insecure_http = false"
                ),
            });
        }
        if dsn_has_embedded_credentials(raw) {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "plugins/registry.toml {field} must not contain embedded credentials"
                ),
            });
        }
        return validate_registry_http_url(rest, field);
    }

    if let Some(rest) = raw.strip_prefix("file://") {
        return validate_registry_file_url(rest, field);
    }

    Err(ConfigError::InvalidConfig {
        reason: format!(
            "plugins/registry.toml {field} has unsupported URL scheme (expected https://, file:///..., or http:// with allow_insecure_http = true)"
        ),
    })
}

fn is_valid_tcp_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(1..=65535))
}

/// Validates an HTTP(S) URL authority (`host` or `host:port` or `[ipv6]:port`) after the scheme,
/// rejecting whitespace, embedded `userinfo@` credentials, malformed IPv6 brackets, extra colons
/// in non-IPv6 hosts, empty hosts, and ports outside `1..=65535`.
pub fn validate_http_authority(rest: &str) -> Result<(), String> {
    if rest.chars().any(char::is_whitespace) {
        return Err(String::from("must not contain whitespace"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(String::from("must not contain embedded credentials"));
    }
    let host = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(String::from("has malformed IPv6 host"));
        };
        if !after_close.is_empty() {
            let Some(port) = after_close.strip_prefix(':') else {
                return Err(String::from("has malformed host authority"));
            };
            if !is_valid_tcp_port(port) {
                return Err(String::from("has invalid TCP port (expected 1..=65535)"));
            }
        }
        ipv6_host
    } else if let Some((h, port)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(String::from(
                "has malformed host authority (unexpected ':')",
            ));
        }
        if !is_valid_tcp_port(port) {
            return Err(String::from("has invalid TCP port (expected 1..=65535)"));
        }
        h
    } else {
        authority
    };
    if host.is_empty() {
        return Err(String::from("must include a non-empty host"));
    }
    Ok(())
}

fn validate_registry_http_url(rest: &str, field: &str) -> Result<(), ConfigError> {
    if rest.contains(['?', '#']) {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "plugins/registry.toml {field} must not contain query '?' or fragment '#' components"
            ),
        });
    }
    validate_http_authority(rest).map_err(|reason| ConfigError::InvalidConfig {
        reason: format!("plugins/registry.toml {field} {reason}"),
    })
}

/// Validates and converts a strict `file://` registry URL to a local filesystem path string.
///
/// Requires an absolute path (`file:///abs/path` or Windows `file:///C:/...`) and rejects
/// relative paths, `?` query / `#` fragment components, `..` traversal segments, NUL/control
/// characters, and percent-encoded traversal or separator sequences.
pub fn parse_registry_file_url_for(url: &str, windows_style: bool) -> Result<String, String> {
    if url.is_empty() || url.trim().is_empty() || url != url.trim() {
        return Err(String::from(
            "file:// URL must be non-empty without surrounding whitespace",
        ));
    }
    if url.contains('\0') || url.chars().any(char::is_control) {
        return Err(String::from(
            "file:// URL must not contain NUL or control characters",
        ));
    }
    let Some(rest) = url.strip_prefix("file://") else {
        return Err(String::from("URL must start with 'file://'"));
    };
    // Require absolute path: Unix `file:///abs/path` or Windows `file:///C:/...`.
    if !rest.starts_with('/') {
        return Err(String::from(
            "file:// URL must use an absolute path (file:///...)",
        ));
    }
    if rest.contains(['?', '#']) {
        return Err(String::from(
            "file:// URL must not contain query '?' or fragment '#' components",
        ));
    }
    let lower = rest.to_ascii_lowercase();
    for forbidden in ["%2e%2e", "%2e.", ".%2e", "%2f", "%5c", "%00"] {
        if lower.contains(forbidden) {
            return Err(String::from(
                "file:// URL must not contain percent-encoded traversal, separator, or NUL sequences",
            ));
        }
    }
    let is_windows_drive =
        rest.len() >= 3 && rest.as_bytes()[1].is_ascii_alphabetic() && rest.as_bytes()[2] == b':';
    let path_part = if is_windows_drive {
        if rest.len() < 4 || !matches!(rest.as_bytes()[3], b'/' | b'\\') {
            return Err(String::from(
                "Windows file:// URL must include a path separator after the drive letter (e.g. file:///C:/...)",
            ));
        }
        &rest[1..]
    } else {
        rest
    };
    for seg in path_part.split(['/', '\\']) {
        if seg == ".." {
            return Err(String::from("file:// URL must not contain '..' segments"));
        }
    }
    if Path::new(path_part)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(String::from(
            "file:// URL must not contain parent directory segments",
        ));
    }
    if is_windows_drive && windows_style {
        Ok(path_part.replace('/', r"\"))
    } else {
        Ok(path_part.to_owned())
    }
}

fn validate_registry_file_url(rest: &str, field: &str) -> Result<(), ConfigError> {
    let full = format!("file://{rest}");
    parse_registry_file_url_for(&full, false)
        .map(|_| ())
        .map_err(|reason| ConfigError::InvalidConfig {
            reason: format!("plugins/registry.toml {field} {reason}"),
        })
}

/// Validates a [`PluginTrustConfig`] (`schema_version == 1` and strict 64-hex Ed25519 public keys).
pub fn validate_plugin_trust_config(trust: &PluginTrustConfig) -> Result<(), ConfigError> {
    if trust.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: trust.schema_version,
        });
    }
    for hex_key in &trust.trusted_pubkeys {
        parse_pubkey_hex(hex_key).map_err(|err| ConfigError::InvalidConfig {
            reason: format!("invalid plugins/trust.toml trusted_pubkeys entry: {err}"),
        })?;
    }
    Ok(())
}

/// Validates a [`PluginStateConfig`] (`schema_version == 1` and non-empty safe identifiers).
pub fn validate_plugin_state_config(state: &PluginStateConfig) -> Result<(), ConfigError> {
    if state.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: None,
            expected: CONFIG_SCHEMA_VERSION,
            actual: state.schema_version,
        });
    }
    for id in &state.enabled {
        validate_safe_id(id)?;
    }
    for id in state.isolation_overrides.keys() {
        validate_safe_id(id)?;
    }
    for extractor_id in &state.disabled_extractors {
        if extractor_id.trim().is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: String::from(
                    "plugins/state.toml disabled_extractors entry must not be empty",
                ),
            });
        }
    }
    for extractor_id in state.extractor_tier_overrides.keys() {
        if extractor_id.trim().is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: String::from(
                    "plugins/state.toml extractor_tier_overrides key must not be empty",
                ),
            });
        }
    }
    Ok(())
}

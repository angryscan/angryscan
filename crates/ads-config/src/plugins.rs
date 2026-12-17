//! Strict `TOML` configuration models for workspace plugin trust and state
//! (`plugins/trust.toml`, `plugins/state.toml`) without depending on `ads-plugin` or `jsonschema`.

use std::collections::BTreeMap;

use ads_pack::parse_pubkey_hex;
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::model::CONFIG_SCHEMA_VERSION;
use crate::paths::validate_safe_id;

const fn default_true() -> bool {
    true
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

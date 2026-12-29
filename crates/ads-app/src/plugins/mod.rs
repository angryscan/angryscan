//! Keyless plugin lifecycle management (`PluginService`) and runtime cryptographic
//! autoloading into `Workspace` registries (`ExtractorRegistry`, `FormatLocatorResolver`,
//! `ExporterRegistry`, `SharedSupervisorAttemptObserver`).

mod autoload;
mod connectors;
mod registry_store;
mod service;
mod tuf_transport;

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use ads_config::{
    ConfigError, IsolationOverride, PluginTrustConfig, SecretRef, WorkspaceStore, expand_tilde,
};
use ads_pack::{builtin_pubkeys, parse_pubkey_hex, parse_pubkeys_text};
use ads_plugin::{
    BundleError, ConfigSchema, ExecutionMode, IsolationPolicy, NativeTrustOrigin, PluginError,
    PluginManifest, RegistryModuleEntry, RegistryTrustStore,
};
use ads_plugin_runtime::{
    LazyVerifiedInstalledModule, VerifiedInstalledModule, current_native_target_triple,
    verify_installed_module_dir, verify_installed_module_dir_lazy,
    verify_installed_module_dir_lazy_unsigned_for_test,
};
use semver::Version;
use serde::Serialize;
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::error::AppError;

pub(crate) use autoload::{AutoloadOptions, autoload_workspace_plugins};
pub use autoload::{
    CompositeCustomValidator, LoadedWorkspaceConnectors, LoadedWorkspaceEngines,
    autoload_workspace_connectors_keyless, autoload_workspace_engines_keyless,
    load_verified_engine_from_lazy,
};
pub use connectors::{ConnectorFactory, ConnectorRegistry, OpenedConnection};
pub use registry_store::TufMetadataStore;
pub use service::{PluginDependentsReport, PluginService, PluginUiFormSpec};
#[cfg(feature = "online-registry")]
pub use tuf_transport::{
    DEFAULT_HTTP_CONNECT_TIMEOUT, DEFAULT_HTTP_MAX_REDIRECTS, DEFAULT_HTTP_READ_TIMEOUT,
    HttpTufTransport,
};
pub use tuf_transport::{
    open_tuf_transport, parse_registry_file_url, resolve_registry_candidates,
    try_registry_candidates,
};

pub(crate) const WASM_TARGET_TRIPLE: &str = "wasm32-wasip2";
pub(crate) const MAX_PLUGIN_META_BYTES: usize = 1024 * 1024;

/// Non-fatal diagnostic emitted when `Workspace::open` encounters unknown or removed IDs
/// in `plugins/state.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PluginLoadWarning {
    /// `plugins/state.toml` enables a plugin ID not present in `plugins/modules/`.
    UnknownEnabledPlugin {
        /// Missing plugin module ID.
        plugin_id: String,
    },
    /// `plugins/state.toml` sets an isolation override for a plugin ID not present in `plugins/modules/`.
    UnknownIsolationOverride {
        /// Missing plugin module ID.
        plugin_id: String,
    },
    /// `plugins/state.toml` disables an extractor ID not registered in `ExtractorRegistry`.
    UnknownDisabledExtractor {
        /// Unknown extractor ID.
        extractor_id: String,
    },
    /// `plugins/state.toml` sets a tier override for an extractor ID not registered in `ExtractorRegistry`.
    UnknownExtractorTierOverride {
        /// Unknown extractor ID.
        extractor_id: String,
    },
    /// An enabled plugin kind is not yet auto-wired into `Workspace::open`.
    UnsupportedPluginKindSkipped {
        /// Plugin module ID.
        plugin_id: String,
        /// Plugin kind string.
        plugin_kind: String,
    },
    /// An enabled `Analyzer` plugin was skipped because its estimated RSS exceeds the
    /// `MemoryGovernor` analyzer budget (`total_budget_mib / 2`).
    AnalyzerSkippedMemoryBudget {
        /// Plugin module ID.
        plugin_id: String,
        /// Estimated RSS footprint in MiB from `[analyzer].estimated_rss_mib` (default `256`).
        estimated_rss_mib: u32,
        /// Effective analyzer budget ceiling in MiB (`(total_budget_bytes / 1 MiB) / 2`).
        budget_mib: u64,
    },
    /// An enabled `Engine` plugin was skipped because it cannot run in trusted `NativeInProcess` mode
    /// (e.g., `Untrusted` or `isolation = "out-of-process"`).
    UnsupportedEngineIsolation {
        /// Plugin module ID.
        plugin_id: String,
    },
    /// An enabled `Connector` plugin was blocked because it cannot run in trusted `NativeInProcess` mode
    /// (e.g., `Untrusted` with auto-policy or explicit `isolation = "out-of-process"`).
    UnsupportedConnectorIsolation {
        /// Plugin module ID.
        plugin_id: String,
    },
    /// An enabled `Engine` plugin was skipped because its C-ABI ops table is older than v1.3
    /// (or does not support required `get_program_info`).
    EngineAbiTooOld {
        /// Plugin module ID.
        plugin_id: String,
    },
    /// An enabled `Engine` plugin was skipped because its estimated or compiled database footprint
    /// exceeds the `MemoryGovernor` engine budget (`total_budget_bytes / 8`).
    EngineSkippedMemoryBudget {
        /// Plugin module ID.
        plugin_id: String,
        /// Estimated or compiled database size in MiB (rounded up for post-compile sizes).
        estimated_db_mib: u64,
        /// Effective engine budget ceiling in MiB (`(total_budget_bytes / 1 MiB) / 8`).
        budget_mib: u64,
    },
    /// An enabled `Engine` plugin was skipped because `probe_platform()` reported `ADS_ERR_UNSUPPORTED`.
    EnginePlatformUnsupported {
        /// Plugin module ID.
        plugin_id: String,
        /// Diagnostic reason from `probe_platform()`.
        reason: String,
    },
    /// An autoloaded `Validator` plugin was shadowed by an explicit `WorkspaceOpenOptions::custom_validator`.
    ValidatorShadowedByExplicit {
        /// Plugin module ID shadowed by the explicit host validator.
        plugin_id: String,
    },
    /// Test-only opt-in bypassed Ed25519 signature verification for an unsigned `Validator` plugin
    /// (enforcing strict `OutOfProcessPool` isolation).
    UnsignedPluginSignatureCheckBypassedForTest {
        /// Plugin module ID loaded without signature verification.
        plugin_id: String,
    },
}

impl fmt::Display for PluginLoadWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEnabledPlugin { plugin_id } => {
                write!(
                    f,
                    "plugins/state.toml references unknown enabled plugin '{plugin_id}'"
                )
            }
            Self::UnknownIsolationOverride { plugin_id } => {
                write!(
                    f,
                    "plugins/state.toml references unknown plugin '{plugin_id}' in isolation_overrides"
                )
            }
            Self::UnknownDisabledExtractor { extractor_id } => {
                write!(
                    f,
                    "plugins/state.toml references unknown extractor '{extractor_id}' in disabled_extractors"
                )
            }
            Self::UnknownExtractorTierOverride { extractor_id } => {
                write!(
                    f,
                    "plugins/state.toml references unknown extractor '{extractor_id}' in extractor_tier_overrides"
                )
            }
            Self::UnsupportedPluginKindSkipped {
                plugin_id,
                plugin_kind,
            } => {
                write!(
                    f,
                    "enabled plugin '{plugin_id}' (kind '{plugin_kind}') is not auto-wired in this runtime"
                )
            }
            Self::AnalyzerSkippedMemoryBudget {
                plugin_id,
                estimated_rss_mib,
                budget_mib,
            } => {
                write!(
                    f,
                    "skipped analyzer plugin '{plugin_id}': estimated RSS {estimated_rss_mib} MiB exceeds analyzer memory budget {budget_mib} MiB"
                )
            }
            Self::UnsupportedEngineIsolation { plugin_id } => {
                write!(
                    f,
                    "skipped engine plugin '{plugin_id}': engine plugins require trusted native in-process execution"
                )
            }
            Self::UnsupportedConnectorIsolation { plugin_id } => {
                write!(
                    f,
                    "blocked connector plugin '{plugin_id}': connector plugins require trusted native in-process execution"
                )
            }
            Self::EngineAbiTooOld { plugin_id } => {
                write!(
                    f,
                    "skipped engine plugin '{plugin_id}': engine plugin ABI is older than required v1.3"
                )
            }
            Self::EngineSkippedMemoryBudget {
                plugin_id,
                estimated_db_mib,
                budget_mib,
            } => {
                write!(
                    f,
                    "skipped engine plugin '{plugin_id}': database {estimated_db_mib} MiB exceeds engine memory budget {budget_mib} MiB"
                )
            }
            Self::EnginePlatformUnsupported { plugin_id, reason } => {
                write!(
                    f,
                    "skipped engine plugin '{plugin_id}': platform unsupported ({reason})"
                )
            }
            Self::ValidatorShadowedByExplicit { plugin_id } => {
                write!(
                    f,
                    "autoloaded validator plugin '{plugin_id}' is shadowed by an explicit host custom_validator"
                )
            }
            Self::UnsignedPluginSignatureCheckBypassedForTest { plugin_id } => {
                write!(
                    f,
                    "test opt-in bypassed Ed25519 signature verification for unsigned validator plugin '{plugin_id}' (enforcing out-of-process isolation)"
                )
            }
        }
    }
}

/// Maps a compile-time [`ads_detect::CandidateCompileWarning`] to a [`PluginLoadWarning`].
#[must_use]
pub fn map_compile_warning(warning: &ads_detect::CandidateCompileWarning) -> PluginLoadWarning {
    const MIB: u64 = 1024 * 1024;
    match warning {
        ads_detect::CandidateCompileWarning::EngineProgramInfoUnsupported { plugin_id, .. } => {
            PluginLoadWarning::EngineAbiTooOld {
                plugin_id: plugin_id.clone(),
            }
        }
        ads_detect::CandidateCompileWarning::EngineSkippedMemoryBudget {
            plugin_id,
            database_bytes,
            budget_bytes,
            ..
        } => PluginLoadWarning::EngineSkippedMemoryBudget {
            plugin_id: plugin_id.clone(),
            estimated_db_mib: database_bytes.div_ceil(MIB),
            budget_mib: budget_bytes / MIB,
        },
    }
}

/// Summary of configured plugin trust anchors (`plugins/trust.toml` + compile-time keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PluginTrustSummary {
    /// Whether built-in official Ed25519 keys are enabled.
    pub use_builtin_keys: bool,
    /// Built-in official Ed25519 public keys (64-char lowercase hex).
    pub builtin_pubkeys: Vec<String>,
    /// Workspace-configured trusted Ed25519 public keys (64-char lowercase hex).
    pub trusted_pubkeys: Vec<String>,
}

/// Summary of a single module entry inside a verified or installed `.adsbundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleModuleSummary {
    /// Module identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Plugin kind (`extractor`, `exporter`, etc.).
    pub kind: String,
    /// Plugin ABI (`native-c-abi` or `wasm-wit`).
    pub abi: String,
    /// Target triple (or `wasm32-wasip2`).
    pub target_triple: String,
    /// Main artifact filename.
    pub filename: String,
    /// Companion relative install paths.
    pub companions: Vec<String>,
}

/// Result of [`PluginService::verify_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleVerificationReport {
    /// Registry index schema version.
    pub schema_version: u32,
    /// Registry index RFC 3339 generation timestamp.
    pub generated_at: String,
    /// Cryptographic trust provenance (`"official_release"` or `"admin_key"`).
    pub trust_origin: String,
    /// Verified modules in the bundle.
    pub modules: Vec<BundleModuleSummary>,
    /// Newly persisted trusted public keys when `trust_extra = true`.
    pub trusted_keys_added: Vec<String>,
}

/// Result of [`PluginService::install_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleInstallReport {
    /// Registry index schema version.
    pub schema_version: u32,
    /// Registry index RFC 3339 generation timestamp.
    pub generated_at: String,
    /// Cryptographic trust provenance (`"official_release"` or `"admin_key"`).
    pub trust_origin: String,
    /// Installed modules written into `plugins/modules/<id>/`.
    pub installed_modules: Vec<BundleModuleSummary>,
    /// Newly persisted trusted public keys when `trust_extra = true`.
    pub trusted_keys_added: Vec<String>,
}

/// Result of [`PluginService::registry_init`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistryInitReport {
    /// Bootstrapped TUF `root.json` version.
    pub root_version: u64,
    /// Whether the TUF repository uses consistent snapshots.
    pub consistent_snapshot: bool,
    /// Effective `default_url` persisted in `plugins/registry.toml`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Whether `pubkey` was newly persisted into `plugins/trust.toml` (`trust_bundle_key = true`).
    pub trusted_bundle_key_added: bool,
    /// Non-fatal security/operational warnings (e.g. when `trust_root_unverified = true`).
    pub warnings: Vec<String>,
}

/// Result of [`PluginService::registry_update`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistryUpdateReport {
    /// Registry mirror URL that succeeded.
    pub source_url: String,
    /// Verified TUF `root.json` version.
    pub root_version: u64,
    /// Verified TUF `timestamp.json` version.
    pub timestamp_version: u64,
    /// Verified TUF `snapshot.json` version.
    pub snapshot_version: u64,
    /// Verified TUF `targets.json` version.
    pub targets_version: u64,
    /// Number of target `.adsbundle` entries in `targets.json`.
    pub target_count: usize,
    /// Total number of module descriptors across all targets in `targets.json`.
    pub module_count: usize,
}

/// Single module entry from the locally cached TUF `targets.json` catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistryCatalogModule {
    /// Plugin module identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Plugin kind (`extractor`, `exporter`, `validator`, etc.).
    pub kind: String,
    /// Plugin ABI (`native-c-abi` or `wasm-wit`).
    pub abi: String,
    /// Target triple (or `"wasm32-wasip2"`).
    pub target_triple: String,
    /// Core version compatibility requirement string.
    pub requires_core: String,
    /// Target `.adsbundle` filename in `targets.json`.
    pub target_filename: String,
    /// Target `.adsbundle` archive size in bytes.
    pub size_bytes: u64,
    /// Whether `requires_core` matches the current host core version.
    pub compatible_with_core: bool,
}

/// Result of [`PluginService::registry_install`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistryInstallReport {
    /// Requested plugin module identifier.
    pub plugin_id: String,
    /// Installed module semantic version string.
    pub version: String,
    /// Selected target triple.
    pub target_triple: String,
    /// Downloaded target `.adsbundle` filename.
    pub target_filename: String,
    /// Registry mirror URL that served the `.adsbundle`.
    pub source_url: String,
    /// All modules installed from the downloaded `.adsbundle`.
    pub installed_modules: Vec<BundleModuleSummary>,
    /// Whether `plugin_id` was enabled in `plugins/state.toml`.
    pub enabled: bool,
}

/// Detailed metadata for an installed plugin module directory (`plugins/modules/<id>/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct InstalledPluginInfo {
    /// Module identifier.
    pub id: String,
    /// Whether `id` is listed in `plugins/state.toml` `enabled`.
    pub enabled: bool,
    /// Module version (from `manifest.toml` or verified `bundle-index.json`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Plugin kind (`extractor`, `exporter`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Plugin ABI (`native-c-abi`, `wasm-wit`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// Manifest description, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Manifest isolation preference (`"auto"` | `"out-of-process"`).
    pub manifest_isolation: String,
    /// Active isolation override from `plugins/state.toml`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation_override: Option<String>,
    /// Effective isolation mode (`"wasm-sandbox"`, `"in-process"`, `"out-of-process"`, or diagnostic).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_execution_mode: Option<String>,
    /// Installed companion relative paths.
    pub companions: Vec<String>,
    /// Whether `plugins/config/<id>.toml` exists.
    pub has_config: bool,
    /// Whether a `ConfigSchema` is present (`manifest.toml` or `config.schema.json`).
    pub has_config_schema: bool,
    /// Whether runtime signature and digest verification currently passes.
    pub verified: bool,
    /// Non-fatal verification diagnostic when `verified == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// Verifies an installed module directory against `trust_store`, trying the native target triple
/// first and falling back to `wasm32-wasip2`, with lazy companion digest verification.
pub fn verify_installed_module_auto_target_lazy(
    module_dir: &Path,
    module_id: &str,
    trust_store: &RegistryTrustStore,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    let native_target = current_native_target_triple();
    match verify_installed_module_dir_lazy(module_dir, module_id, native_target, trust_store) {
        Ok(v) => Ok(v),
        Err(BundleError::InvalidRegistryIndex(msg))
            if msg.contains("not found in bundle-index.json") =>
        {
            verify_installed_module_dir_lazy(module_dir, module_id, WASM_TARGET_TRIPLE, trust_store)
        }
        Err(err) => Err(err),
    }
}

/// Test-only helper counterpart of [`verify_installed_module_auto_target_lazy`] that validates
/// `bundle-index.json` schema and artifact/companion SHA-256 digests without verifying
/// `bundle-index.sig`, returning [`NativeTrustOrigin::Untrusted`].
pub(crate) fn verify_installed_module_auto_target_lazy_unsigned_for_test(
    module_dir: &Path,
    module_id: &str,
) -> Result<LazyVerifiedInstalledModule, BundleError> {
    let native_target = current_native_target_triple();
    match verify_installed_module_dir_lazy_unsigned_for_test(module_dir, module_id, native_target) {
        Ok(v) => Ok(v),
        Err(BundleError::InvalidRegistryIndex(msg))
            if msg.contains("not found in bundle-index.json") =>
        {
            verify_installed_module_dir_lazy_unsigned_for_test(
                module_dir,
                module_id,
                WASM_TARGET_TRIPLE,
            )
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn verify_installed_module_auto_target(
    module_dir: &Path,
    module_id: &str,
    trust_store: &RegistryTrustStore,
) -> Result<VerifiedInstalledModule, BundleError> {
    let native_target = current_native_target_triple();
    match verify_installed_module_dir(module_dir, module_id, native_target, trust_store) {
        Ok(v) => Ok(v),
        Err(BundleError::InvalidRegistryIndex(msg))
            if msg.contains("not found in bundle-index.json") =>
        {
            verify_installed_module_dir(module_dir, module_id, WASM_TARGET_TRIPLE, trust_store)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn build_registry_trust_store_from_config(
    trust: &PluginTrustConfig,
    extra_pubkeys: &[String],
) -> Result<RegistryTrustStore, AppError> {
    let mut store = RegistryTrustStore::empty();
    if trust.use_builtin_keys {
        for pk in builtin_pubkeys() {
            store.add_official_pubkey(&pk)?;
        }
    }
    for hex_key in &trust.trusted_pubkeys {
        let pk = parse_pubkey_hex(hex_key).map_err(|err| {
            AppError::Config(ConfigError::InvalidConfig {
                reason: format!("invalid plugins/trust.toml trusted_pubkeys entry: {err}"),
            })
        })?;
        store.add_admin_pubkey(&pk)?;
    }
    for extra in extra_pubkeys {
        for pk in parse_pubkey_arg(extra)? {
            store.add_admin_pubkey(&pk)?;
        }
    }
    Ok(store)
}

pub(crate) fn parse_pubkey_arg(raw: &str) -> Result<Vec<[u8; 32]>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Config(ConfigError::InvalidConfig {
            reason: String::from("public key argument must not be empty"),
        }));
    }
    match parse_pubkey_hex(trimmed) {
        Ok(pk) => Ok(vec![pk]),
        Err(hex_err) => {
            let candidate = expand_tilde(trimmed);
            if candidate.is_file() || looks_like_file_path(trimmed) {
                let text = fs::read_to_string(&candidate)?;
                let keys = parse_pubkeys_text(&text).map_err(|err| {
                    AppError::Config(ConfigError::InvalidConfig {
                        reason: format!("invalid pubkey file {}: {err}", candidate.display()),
                    })
                })?;
                if keys.is_empty() {
                    return Err(AppError::Config(ConfigError::InvalidConfig {
                        reason: format!("pubkey file {} contains no keys", candidate.display()),
                    }));
                }
                Ok(keys)
            } else {
                Err(AppError::Config(ConfigError::InvalidConfig {
                    reason: format!("invalid public key '{trimmed}': {hex_err}"),
                }))
            }
        }
    }
}

fn looks_like_file_path(raw: &str) -> bool {
    raw.contains('/')
        || raw.contains('\\')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || Path::new(raw).extension().is_some()
}

pub(crate) fn read_bounded_regular_text(path: &Path, max_bytes: usize) -> Result<String, AppError> {
    let lmeta = fs::symlink_metadata(path)?;
    read_bounded_regular_text_with_meta(path, &lmeta, max_bytes)
}

pub(crate) fn read_optional_bounded_regular_text(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AppError::Io(err)),
    };
    match read_bounded_regular_text_with_meta(path, &lmeta, max_bytes) {
        Ok(text) => Ok(Some(text)),
        Err(AppError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn read_bounded_regular_text_with_meta(
    path: &Path,
    lmeta: &fs::Metadata,
    max_bytes: usize,
) -> Result<String, AppError> {
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(AppError::Bundle(BundleError::UnsafeBundlePath(format!(
            "refusing to read symlink or non-regular file '{}'",
            path.display()
        ))));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if lmeta.len() > max_u64 {
        return Err(AppError::InvalidInput(format!(
            "file '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    let file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(AppError::Bundle(BundleError::UnsafeBundlePath(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        ))));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(AppError::Bundle(BundleError::UnsafeBundlePath(format!(
                "file '{}' changed identity between lstat and open",
                path.display()
            ))));
        }
    }
    if fmeta.len() > max_u64 {
        return Err(AppError::InvalidInput(format!(
            "file '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(max_u64.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(AppError::InvalidInput(format!(
            "file '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        AppError::InvalidInput(format!(
            "file '{}' is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Returns the parsed host core semantic version (`CARGO_PKG_VERSION`).
pub fn host_core_version() -> Result<Version, AppError> {
    Version::parse(env!("CARGO_PKG_VERSION"))
        .map_err(|err| AppError::InvalidInput(format!("invalid host core semver: {err}")))
}

pub(crate) fn load_manifest_from_path(path: &Path) -> Result<PluginManifest, AppError> {
    let content = read_bounded_regular_text(path, MAX_PLUGIN_META_BYTES)?;
    let core_version = host_core_version()?;
    Ok(PluginManifest::from_toml_str(&content, &core_version)?)
}

/// Loads and validates `manifest.toml` strictly from cryptographically verified `companion_paths`.
pub fn load_verified_manifest_from_parts(
    module: &RegistryModuleEntry,
    companion_paths: &std::collections::BTreeMap<String, std::path::PathBuf>,
) -> Result<Option<PluginManifest>, AppError> {
    let Some(manifest_path) = companion_paths.get("manifest.toml") else {
        return Ok(None);
    };
    let manifest = load_manifest_from_path(manifest_path)?;
    if manifest.id != module.id {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "manifest id '{}' does not match signed bundle module id '{}'",
            manifest.id, module.id
        ))));
    }
    if manifest.kind != module.kind {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "manifest kind '{}' does not match signed bundle module kind '{}'",
            manifest.kind.as_str(),
            module.kind.as_str()
        ))));
    }
    if manifest.abi != module.abi {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "manifest abi '{}' does not match signed bundle module abi '{}'",
            manifest.abi.as_str(),
            module.abi.as_str()
        ))));
    }
    Ok(Some(manifest))
}

pub(crate) fn load_verified_manifest(
    verified: &VerifiedInstalledModule,
) -> Result<Option<PluginManifest>, AppError> {
    load_verified_manifest_from_parts(&verified.module, &verified.companion_paths)
}

/// Loads and compiles `config.schema.json` (or inline manifest schema) strictly from verified companions.
pub fn load_verified_config_schema_from_companions(
    companion_paths: &std::collections::BTreeMap<String, std::path::PathBuf>,
    manifest: Option<&PluginManifest>,
) -> Result<Option<ConfigSchema>, AppError> {
    if let Some(m) = manifest
        && let Some(schema_val) = &m.config_schema
    {
        return Ok(Some(ConfigSchema::from_value(schema_val.clone())?));
    }
    let Some(schema_path) = companion_paths.get("config.schema.json") else {
        return Ok(None);
    };
    let content = read_bounded_regular_text(schema_path, MAX_PLUGIN_META_BYTES)?;
    Ok(Some(ConfigSchema::from_json_str(&content)?))
}

pub(crate) fn load_verified_config_schema(
    verified: &VerifiedInstalledModule,
    manifest: Option<&PluginManifest>,
) -> Result<Option<ConfigSchema>, AppError> {
    load_verified_config_schema_from_companions(&verified.companion_paths, manifest)
}

pub(crate) fn load_optional_manifest_in_dir(
    module_dir: &Path,
) -> Result<Option<PluginManifest>, AppError> {
    let manifest_path = module_dir.join("manifest.toml");
    match fs::symlink_metadata(&manifest_path) {
        Ok(_) => Ok(Some(load_manifest_from_path(&manifest_path)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AppError::Io(err)),
    }
}

pub(crate) fn load_optional_config_schema_in_dir(
    module_dir: &Path,
    manifest: Option<&PluginManifest>,
) -> Result<Option<ConfigSchema>, AppError> {
    if let Some(m) = manifest
        && let Some(schema_val) = &m.config_schema
    {
        return Ok(Some(ConfigSchema::from_value(schema_val.clone())?));
    }
    let schema_path = module_dir.join("config.schema.json");
    match fs::symlink_metadata(&schema_path) {
        Ok(_) => {
            let content = read_bounded_regular_text(&schema_path, MAX_PLUGIN_META_BYTES)?;
            Ok(Some(ConfigSchema::from_json_str(&content)?))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AppError::Io(err)),
    }
}

pub(crate) fn load_module_config_value(
    store: &WorkspaceStore,
    id: &str,
) -> Result<Value, AppError> {
    let config_path = store.paths().plugin_config_path(id)?;
    let Some(raw_toml) = read_optional_bounded_regular_text(&config_path, MAX_PLUGIN_META_BYTES)?
    else {
        return Ok(Value::Object(Map::new()));
    };
    let table: toml::Table = toml::from_str(&raw_toml).map_err(|err| {
        AppError::Config(ConfigError::InvalidConfig {
            reason: format!("invalid TOML in plugins/config/{id}.toml: {err}"),
        })
    })?;
    serde_json::to_value(table).map_err(|err| {
        AppError::InvalidInput(format!(
            "failed to convert plugins/config/{id}.toml to JSON: {err}"
        ))
    })
}

/// Validates a plugin configuration JSON object against `schema`, enforcing typed [`SecretRef`]
/// values for all schema-marked secret fields (`x-ads-widget = "secret" | "password"`) and
/// sanitizing any `ConfigValidationFailed` diagnostics so raw secrets never leak.
pub fn validate_plugin_config_against_schema(
    config: &Value,
    schema: &ConfigSchema,
) -> Result<(), AppError> {
    let secret_paths = schema.secret_field_paths()?;
    for dot_path in &secret_paths {
        if let Some(val) = lookup_json_dot_path(config, dot_path) {
            let Some(raw_str) = val.as_str() else {
                return Err(AppError::PlaintextSecretRejected {
                    field: dot_path.clone(),
                    reason: String::from(
                        "schema-marked secret field must be a typed SecretRef string (vault:, env:, file:, or prompt)",
                    ),
                });
            };
            SecretRef::parse(raw_str).map_err(|err| match err {
                ConfigError::PlaintextSecretRejected { reason, .. } => {
                    AppError::PlaintextSecretRejected {
                        field: dot_path.clone(),
                        reason,
                    }
                }
                other => AppError::Config(other),
            })?;
        }
    }

    if let Err(err) = schema.validate_value(config) {
        return Err(match err {
            PluginError::ConfigValidationFailed(errors) => {
                AppError::Plugin(PluginError::ConfigValidationFailed(
                    sanitize_plugin_validation_errors(errors, &secret_paths, config),
                ))
            }
            other => AppError::Plugin(other),
        });
    }
    Ok(())
}

fn sanitize_plugin_validation_errors(
    mut errors: Vec<String>,
    secret_paths: &std::collections::BTreeSet<String>,
    config: &Value,
) -> Vec<String> {
    let secret_pointers: Vec<String> = secret_paths
        .iter()
        .map(|dot_path| format!("/{}", dot_path.replace('.', "/")))
        .collect();

    let mut secret_literals: Vec<Zeroizing<String>> = Vec::new();
    for dot_path in secret_paths {
        if let Some(Value::String(val)) = lookup_json_dot_path(config, dot_path)
            && !val.is_empty()
            && let Ok(encoded) = serde_json::to_string(val)
        {
            secret_literals.push(Zeroizing::new(encoded));
        }
    }

    for err_msg in &mut errors {
        if let Some(pointer) = secret_pointers.iter().find(|ptr| {
            err_msg.starts_with(&format!("{ptr}: ")) || err_msg.starts_with(&format!("{ptr}/"))
        }) {
            err_msg.zeroize();
            *err_msg = format!("{pointer}: secret field failed schema validation");
            continue;
        }
        let mut scrubbed = Zeroizing::new(std::mem::take(err_msg));
        for lit in &secret_literals {
            if scrubbed.contains(lit.as_str()) {
                scrubbed = Zeroizing::new(scrubbed.replace(lit.as_str(), "\"[REDACTED]\""));
            }
        }
        *err_msg = std::mem::take(&mut *scrubbed);
    }

    errors
}

pub(crate) fn lookup_json_dot_path<'a>(root: &'a Value, dot_path: &str) -> Option<&'a Value> {
    let mut segments = dot_path.split('.');
    let first = segments.next()?;
    let mut current = root.as_object()?.get(first)?;
    for seg in segments {
        current = current.as_object()?.get(seg)?;
    }
    Some(current)
}

pub(crate) fn summarize_registry_module(m: &RegistryModuleEntry) -> BundleModuleSummary {
    BundleModuleSummary {
        id: m.id.clone(),
        version: m.version.to_string(),
        kind: m.kind.as_str().to_owned(),
        abi: m.abi.as_str().to_owned(),
        target_triple: m.target_triple.clone(),
        filename: m.filename.clone(),
        companions: m
            .companions
            .iter()
            .map(|c| c.effective_install_relpath().to_owned())
            .collect(),
    }
}

pub(crate) const fn trust_origin_label(origin: NativeTrustOrigin) -> &'static str {
    match origin {
        NativeTrustOrigin::OfficialRelease => "official_release",
        NativeTrustOrigin::AdminKey => "admin_key",
        NativeTrustOrigin::Untrusted => "untrusted",
    }
}

pub(crate) const fn execution_mode_label(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::WasmSandbox => "wasm-sandbox",
        ExecutionMode::NativeInProcess => "in-process",
        ExecutionMode::NativeOutOfProcess => "out-of-process",
    }
}

pub(crate) const fn map_isolation_override(ov: IsolationOverride) -> IsolationPolicy {
    match ov {
        IsolationOverride::Auto => IsolationPolicy::Auto,
        IsolationOverride::OutOfProcess => IsolationPolicy::OutOfProcess,
        IsolationOverride::InProcess => IsolationPolicy::InProcess,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn read_bounded_regular_text_enforces_size_and_regular_file() {
        let tmp = TempDir::new().expect("tempdir");
        let regular = tmp.path().join("ok.txt");
        fs::write(&regular, "hello").expect("write regular");
        assert_eq!(
            read_bounded_regular_text(&regular, 16).expect("read regular"),
            "hello"
        );

        let oversized = read_bounded_regular_text(&regular, 4);
        assert!(matches!(oversized, Err(AppError::InvalidInput(_))));

        let subdir = tmp.path().join("dir");
        fs::create_dir(&subdir).expect("mkdir");
        let dir_err = read_bounded_regular_text(&subdir, 16);
        assert!(matches!(
            dir_err,
            Err(AppError::Bundle(BundleError::UnsafeBundlePath(_)))
        ));

        #[cfg(unix)]
        {
            let link = tmp.path().join("link.txt");
            std::os::unix::fs::symlink(&regular, &link).expect("symlink");
            let sym_err = read_bounded_regular_text(&link, 16);
            assert!(matches!(
                sym_err,
                Err(AppError::Bundle(BundleError::UnsafeBundlePath(_)))
            ));
        }
    }

    #[test]
    fn load_module_config_value_handles_missing_and_rejects_symlink() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path());
        store.init_dirs().expect("init dirs");

        let empty = load_module_config_value(&store, "demo-plugin").expect("missing config");
        assert_eq!(empty, Value::Object(Map::new()));

        let cfg_path = store
            .paths()
            .plugin_config_path("demo-plugin")
            .expect("config path");
        fs::create_dir_all(cfg_path.parent().expect("parent")).expect("mkdir");

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.toml");
            fs::write(&outside, "secret = \"leak\"\n").expect("write outside");
            std::os::unix::fs::symlink(&outside, &cfg_path).expect("symlink config");
            let err = load_module_config_value(&store, "demo-plugin");
            assert!(matches!(
                err,
                Err(AppError::Bundle(BundleError::UnsafeBundlePath(_)))
            ));
        }
    }
}

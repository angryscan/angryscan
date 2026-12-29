//! Database-free atomic workspace configuration (`Portable` / `Installed`),
//! `profile`/`job` loading, and `fs4`-locked `scans/index.json` registry.

#![forbid(unsafe_code)]

pub mod allowlist;
mod atomic;
pub mod error;
pub mod index;
pub mod l10n;
pub mod model;
pub mod packs;
pub mod paths;
pub mod plugins;
pub mod scan_spec;
pub mod secret_ref;
pub mod workspace;

pub use ads_pack::{MaskConfig, MaskStrategy};
pub use ads_sink::ScanTrigger;

pub use allowlist::{
    ALLOWLIST_FILE_NAME, AllowlistConfig, AllowlistValueEntry, MAX_ALLOWLIST_DETECTOR_KEY_BYTES,
    MAX_ALLOWLIST_FILE_BYTES, MAX_ALLOWLIST_NOTE_BYTES, MAX_ALLOWLIST_PATH_BYTES,
    MAX_ALLOWLIST_PATHS, MAX_ALLOWLIST_VALUES, canonicalize_hex_32, decode_hex_32, encode_hex_32,
    validate_allowlist_glob,
};
pub use error::ConfigError;
pub use index::{
    CleanupReport, SCAN_INDEX_SCHEMA_VERSION, SCAN_META_SCHEMA_VERSION, ScanIndex, ScanIndexEntry,
};
pub use l10n::{EN_FTL, FluentArgs, Localizer, RU_FTL, resolve_locale};
pub use model::{
    CONFIG_SCHEMA_VERSION, ConnectionConfig, CustomRuleGroupConfig, DEFAULT_SCAN_PROFILE_ID,
    JobConfig, KeyProviderSetting, MAX_RULE_GROUPS, MAX_RULES_PER_GROUP,
    MAX_USER_DICTIONARY_FILE_BYTES, MemoryProfileSetting, ReadPlanSetting, ScanLoadProfile,
    ScanProfileConfig, ScanProfileSetting, TrustConfig, UserDictionaryConfig, UserRegexConfig,
    UserSigBoundarySetting, UserSignatureConfig, WorkspaceConfig, load_user_dictionary_entries,
    resolve_user_dictionary_rule, validate_config, validate_connection_config,
    validate_trust_config,
};
pub use packs::{
    LoadedPacks, PackDiscoveryOptions, PackDiscoveryOrigin, PackLoadWarning, build_trust_store,
    discover_and_load_packs,
};
pub use paths::{
    APP_DIR_NAME, DEFAULT_PORTABLE_DIR, TargetPlatform, WorkspaceMode, WorkspacePaths,
    expand_tilde, expand_tilde_with, validate_safe_id,
};
pub use plugins::{
    ExtractorTierSetting, IsolationOverride, PluginRegistryConfig, PluginStateConfig,
    PluginTrustConfig, validate_plugin_registry_config, validate_plugin_state_config,
    validate_plugin_trust_config,
};
pub use scan_spec::{
    ConnectorScopeOverride, SCAN_SPEC_FILE_NAME, SCAN_SPEC_SCHEMA_VERSION, ScanPackSnapshot,
    ScanSpec, ScanSpecSource,
};
pub use secret_ref::SecretRef;
pub use workspace::WorkspaceStore;

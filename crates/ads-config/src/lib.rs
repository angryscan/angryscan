//! Database-free atomic workspace configuration (`Portable` / `Installed`),
//! `profile`/`job` loading, and `fs4`-locked `scans/index.json` registry.

#![forbid(unsafe_code)]

mod atomic;
pub mod error;
pub mod index;
pub mod model;
pub mod paths;
pub mod workspace;

pub use ads_pack::{MaskConfig, MaskStrategy};

pub use error::ConfigError;
pub use index::{
    CleanupReport, SCAN_INDEX_SCHEMA_VERSION, SCAN_META_SCHEMA_VERSION, ScanIndex, ScanIndexEntry,
};
pub use model::{
    CONFIG_SCHEMA_VERSION, DEFAULT_SCAN_PROFILE_ID, JobConfig, KeyProviderSetting,
    MemoryProfileSetting, ReadPlanSetting, ScanProfileConfig, ScanProfileSetting, TrustConfig,
    UserSigBoundarySetting, UserSignatureConfig, WorkspaceConfig, validate_config,
    validate_trust_config,
};
pub use paths::{
    APP_DIR_NAME, DEFAULT_PORTABLE_DIR, TargetPlatform, WorkspaceMode, WorkspacePaths,
    expand_tilde, expand_tilde_with, validate_safe_id,
};
pub use workspace::WorkspaceStore;

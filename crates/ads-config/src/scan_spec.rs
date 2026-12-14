//! Immutable per-scan specification (`scans/<ulid>/scan_spec.json`) for resume fidelity.

use std::borrow::Cow;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ads_sink::ScanTrigger;
use ads_types::{ReadPlan, sanitize_uri};
use serde::{Deserialize, Serialize};

use crate::atomic::write_json_atomic;
use crate::error::ConfigError;
use crate::model::ScanProfileConfig;

/// Current schema version for `scans/<ulid>/scan_spec.json`.
pub const SCAN_SPEC_SCHEMA_VERSION: u32 = 1;

/// Canonical filename for the immutable scan specification inside `scans/<ulid>/`.
pub const SCAN_SPEC_FILE_NAME: &str = "scan_spec.json";

/// Immutable snapshot of the input source configuration captured at scan start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanSpecSource {
    /// Local filesystem discovery via `FsDiscoveryConfig`.
    Fs {
        /// Root directories or files to enumerate.
        roots: Vec<PathBuf>,
        /// Glob patterns that files must match to be selected.
        #[serde(default)]
        include_globs: Vec<String>,
        /// Glob patterns excluding files or whole directory subtrees.
        #[serde(default)]
        exclude_globs: Vec<String>,
        /// Optional minimum regular-file byte length (inclusive).
        #[serde(default)]
        min_file_size_bytes: Option<u64>,
        /// Optional maximum regular-file byte length (inclusive).
        #[serde(default)]
        max_file_size_bytes: Option<u64>,
        /// Whether symbolic links are followed.
        #[serde(default)]
        follow_symlinks: bool,
        /// On Unix, whether traversal stays on each root's filesystem device.
        #[serde(default)]
        one_file_system: bool,
    },
    /// Standard input or ephemeral stream reader (non-resumable).
    Stdin,
    /// Caller-supplied custom `DataSource` with recorded target labels.
    Custom {
        /// Target labels recorded at scan start.
        #[serde(default)]
        targets: Vec<String>,
    },
    /// Plugin connector source with redacted credentials/secrets.
    Connector {
        /// Plugin identifier.
        plugin_id: String,
        /// Logical connection identifier.
        connection_id: String,
        /// Redacted connector configuration JSON.
        #[serde(default)]
        config_redacted: serde_json::Value,
    },
}

/// Immutable snapshot of a loaded `.adspack` container active for a scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPackSnapshot {
    /// Effective pack identifier (`pack_id`, or file name fallback).
    pub id: String,
    /// Semantic version string of the pack.
    pub version: String,
    /// Lowercase hex SHA-256 digest of the pack container (or canonical fallback).
    #[serde(default)]
    pub digest_sha256: String,
    /// Whether the pack passed Ed25519 trust verification (`!is_untrusted()`).
    pub trusted: bool,
}

/// Immutable per-scan specification persisted atomically in `scans/<ulid>/scan_spec.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSpec {
    /// Specification schema version (`SCAN_SPEC_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Captured input source configuration.
    pub source: ScanSpecSource,
    /// Snapshot of the active [`ScanProfileConfig`] used to compile the scan plan.
    pub profile_snapshot: ScanProfileConfig,
    /// Snapshots of the `.adspack` containers loaded for the scan.
    #[serde(default)]
    pub packs_snapshot: Vec<ScanPackSnapshot>,
    /// Whether untrusted packs were explicitly allowed when launching the scan.
    #[serde(default)]
    pub untrusted_packs_allowed: bool,
    /// Effective object read strategy (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Effective flag controlling raw matched value persistence.
    pub include_raw_values: bool,
    /// Effective opt-in sanitized context radius in characters.
    #[serde(default)]
    pub store_context_radius: Option<usize>,
    /// Effective per-object stall watchdog timeout in seconds.
    #[serde(default)]
    pub object_stall_timeout_secs: Option<u64>,
    /// Effective per-worker distinct-value spill threshold in bytes.
    #[serde(default)]
    pub distinct_spill_threshold_bytes: usize,
    /// Optional job identifier if launched from a configured job.
    #[serde(default)]
    pub job_id: Option<String>,
    /// Origin trigger that initiated this scan run.
    #[serde(default)]
    pub trigger: ScanTrigger,
}

impl ScanSpec {
    /// Validates `schema_version` and atomically writes this specification to `path`.
    pub fn write_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        validate_schema_version(self.schema_version, Some(path))?;
        if let ScanSpecSource::Custom { targets } = &self.source {
            let mut sanitized_targets: Option<Vec<String>> = None;
            for (idx, target) in targets.iter().enumerate() {
                if let Cow::Owned(redacted) = sanitize_uri(target) {
                    let buf = sanitized_targets.get_or_insert_with(|| targets.clone());
                    buf[idx] = redacted;
                }
            }
            if let Some(targets) = sanitized_targets {
                let mut sanitized = self.clone();
                sanitized.source = ScanSpecSource::Custom { targets };
                return write_json_atomic(path, &sanitized);
            }
        }
        write_json_atomic(path, self)
    }

    /// Reads and validates a [`ScanSpec`] from `path`.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        #[derive(Deserialize)]
        struct SchemaVersionProbe {
            schema_version: u32,
        }

        let bytes = fs::read(path).map_err(|err| ConfigError::io(path, err))?;
        let probe: SchemaVersionProbe =
            serde_json::from_slice(&bytes).map_err(|err| ConfigError::JsonParse {
                path: Some(path.to_path_buf()),
                message: err.to_string(),
            })?;
        validate_schema_version(probe.schema_version, Some(path))?;

        serde_json::from_slice(&bytes).map_err(|err| ConfigError::JsonParse {
            path: Some(path.to_path_buf()),
            message: err.to_string(),
        })
    }

    /// Reads and validates a [`ScanSpec`] from `path`, returning `Ok(None)` when absent.
    pub fn try_read(path: &Path) -> Result<Option<Self>, ConfigError> {
        match Self::read(path) {
            Ok(spec) => Ok(Some(spec)),
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}

fn validate_schema_version(actual: u32, path: Option<&Path>) -> Result<(), ConfigError> {
    if actual != SCAN_SPEC_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedSchemaVersion {
            path: path.map(Path::to_path_buf),
            expected: SCAN_SPEC_SCHEMA_VERSION,
            actual,
        });
    }
    Ok(())
}

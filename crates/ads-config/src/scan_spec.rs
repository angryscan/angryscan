//! Immutable per-scan specification (`scans/<ulid>/scan_spec.json`) for resume fidelity.

use std::borrow::Cow;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ads_sink::ScanTrigger;
use ads_types::{ReadPlan, sanitize_connection_string, sanitize_uri};
use serde::{Deserialize, Serialize};

use crate::atomic::write_json_atomic;
use crate::error::ConfigError;
use crate::model::{ScanLoadProfile, ScanProfileConfig};

/// Current schema version for `scans/<ulid>/scan_spec.json`.
pub const SCAN_SPEC_SCHEMA_VERSION: u32 = 1;

/// Canonical filename for the immutable scan specification inside `scans/<ulid>/`.
pub const SCAN_SPEC_FILE_NAME: &str = "scan_spec.json";

/// Narrowing scope override for connector-backed scans.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorScopeOverride {
    /// Explicit subset of connector root identifiers to scan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_roots: Vec<String>,
}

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
        /// Optional narrowing scope override for connector roots.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope_override: Option<ConnectorScopeOverride>,
        /// Glob patterns excluding objects during connector discovery (e.g. merged `allowlist.ignored_paths`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_globs: Vec<String>,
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
    /// Pack identifiers explicitly disabled for this scan run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_packs: Vec<String>,
    /// Optional explicit OCR toggle captured for this scan run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocr_enabled: Option<bool>,
    /// Optional resource/load profile captured for this scan run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_profile: Option<ScanLoadProfile>,
}

impl ScanSpec {
    /// Validates `schema_version` and atomically writes this specification to `path`.
    pub fn write_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        validate_schema_version(self.schema_version, Some(path))?;
        match &self.source {
            ScanSpecSource::Custom { targets } => {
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
            ScanSpecSource::Connector {
                plugin_id,
                connection_id,
                config_redacted,
                scope_override,
                exclude_globs,
            } => {
                if let Cow::Owned(sanitized_config) = sanitize_json_value_uris(config_redacted) {
                    let mut sanitized = self.clone();
                    sanitized.source = ScanSpecSource::Connector {
                        plugin_id: plugin_id.clone(),
                        connection_id: connection_id.clone(),
                        config_redacted: sanitized_config,
                        scope_override: scope_override.clone(),
                        exclude_globs: exclude_globs.clone(),
                    };
                    return write_json_atomic(path, &sanitized);
                }
            }
            ScanSpecSource::Fs { .. } | ScanSpecSource::Stdin => {}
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

fn sanitize_json_value_uris(val: &serde_json::Value) -> Cow<'_, serde_json::Value> {
    match val {
        serde_json::Value::String(s) => match sanitize_connection_string(s) {
            Cow::Owned(redacted) => Cow::Owned(serde_json::Value::String(redacted)),
            Cow::Borrowed(_) => Cow::Borrowed(val),
        },
        serde_json::Value::Array(items) => {
            let mut owned: Option<Vec<serde_json::Value>> = None;
            for (idx, item) in items.iter().enumerate() {
                if let Cow::Owned(updated) = sanitize_json_value_uris(item) {
                    let buf = owned.get_or_insert_with(|| items.clone());
                    buf[idx] = updated;
                }
            }
            match owned {
                Some(items) => Cow::Owned(serde_json::Value::Array(items)),
                None => Cow::Borrowed(val),
            }
        }
        serde_json::Value::Object(map) => {
            let mut owned: Option<serde_json::Map<String, serde_json::Value>> = None;
            for (key, child) in map {
                if let Cow::Owned(updated) = sanitize_json_value_uris(child) {
                    let buf = owned.get_or_insert_with(|| map.clone());
                    buf.insert(key.clone(), updated);
                }
            }
            match owned {
                Some(map) => Cow::Owned(serde_json::Value::Object(map)),
                None => Cow::Borrowed(val),
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Cow::Borrowed(val)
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

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;

    fn connector_spec(config_redacted: serde_json::Value) -> ScanSpec {
        ScanSpec {
            schema_version: SCAN_SPEC_SCHEMA_VERSION,
            source: ScanSpecSource::Connector {
                plugin_id: String::from("org.angryscan.postgres"),
                connection_id: String::from("pg-prod"),
                config_redacted,
                scope_override: None,
                exclude_globs: Vec::new(),
            },
            profile_snapshot: ScanProfileConfig::default(),
            packs_snapshot: Vec::new(),
            untrusted_packs_allowed: false,
            read_plan: ReadPlan::Full,
            include_raw_values: false,
            store_context_radius: None,
            object_stall_timeout_secs: None,
            distinct_spill_threshold_bytes: 1_048_576,
            job_id: None,
            trigger: ScanTrigger::Manual,
            disabled_packs: Vec::new(),
            ocr_enabled: None,
            load_profile: None,
        }
    }

    #[test]
    fn scan_spec_write_atomic_recursively_sanitizes_connector_config_redacted() {
        let temp = TempDir::new().expect("temp dir");
        let spec_path = temp.path().join(SCAN_SPEC_FILE_NAME);

        let original_config = json!({
            "dsn": "postgres://user:pass@host/db",
            "nested": {
                "endpoint": "https://host/file?sig=secret",
                "replicas": [
                    "postgres://rep_user:rep_pass@replica.internal:5432/app",
                    {
                        "backup_url": "https://backup.example/dump.tar?sig=topsecret&mode=full"
                    },
                    42,
                    true,
                    null
                ]
            },
            "safe": "plain-value"
        });
        let spec = connector_spec(original_config.clone());

        spec.write_atomic(&spec_path).expect("write_atomic");

        // Must not mutate `&self`.
        assert_eq!(
            spec.source,
            ScanSpecSource::Connector {
                plugin_id: String::from("org.angryscan.postgres"),
                connection_id: String::from("pg-prod"),
                config_redacted: original_config,
                scope_override: None,
                exclude_globs: Vec::new(),
            }
        );

        let raw_json = fs::read_to_string(&spec_path).expect("read scan_spec.json");
        for leaked in [
            "user:pass",
            "rep_user",
            "rep_pass",
            "sig=secret",
            "topsecret",
        ] {
            assert!(
                !raw_json.contains(leaked),
                "scan_spec.json leaked secret '{leaked}': {raw_json}"
            );
        }

        let loaded = ScanSpec::read(&spec_path).expect("ScanSpec::read");
        assert_eq!(
            loaded.source,
            ScanSpecSource::Connector {
                plugin_id: String::from("org.angryscan.postgres"),
                connection_id: String::from("pg-prod"),
                config_redacted: json!({
                    "dsn": "postgres://host/db",
                    "nested": {
                        "endpoint": "https://host/file?sig=[REDACTED]",
                        "replicas": [
                            "postgres://replica.internal:5432/app",
                            {
                                "backup_url": "https://backup.example/dump.tar?sig=[REDACTED]&mode=full"
                            },
                            42,
                            true,
                            null
                        ]
                    },
                    "safe": "plain-value"
                }),
                scope_override: None,
                exclude_globs: Vec::new(),
            }
        );
    }

    #[test]
    fn scan_spec_write_atomic_preserves_clean_connector_config_without_changes() {
        let temp = TempDir::new().expect("temp dir");
        let spec_path = temp.path().join(SCAN_SPEC_FILE_NAME);

        let clean_config = json!({
            "host": "db.internal",
            "port": 5432,
            "tags": ["prod", "eu-central"],
            "nested": { "ssl": true }
        });
        let spec = connector_spec(clean_config.clone());

        spec.write_atomic(&spec_path).expect("write_atomic");
        let loaded = ScanSpec::read(&spec_path).expect("ScanSpec::read");
        assert_eq!(
            loaded.source,
            ScanSpecSource::Connector {
                plugin_id: String::from("org.angryscan.postgres"),
                connection_id: String::from("pg-prod"),
                config_redacted: clean_config,
                scope_override: None,
                exclude_globs: Vec::new(),
            }
        );
    }

    #[test]
    fn scan_spec_write_atomic_sanitizes_key_value_dsn_strings_in_connector_config() {
        let temp = TempDir::new().expect("temp dir");
        let spec_path = temp.path().join(SCAN_SPEC_FILE_NAME);

        let original_config = json!({
            "odbc_dsn": "Server=db.corp;Database=app;Uid=svc;Password=SuperSecretDsnPass!;Encrypt=yes",
            "nested": {
                "azure_blob": "DefaultEndpointsProtocol=https;AccountName=prod;AccountKey=base64SecretKey==;EndpointSuffix=core.windows.net",
                "pg_kv": "host=db.internal port=5432 user=svc password=pg_kv_secret sslmode=require"
            },
            "uri_dsn": "postgres://alice:uri_secret@db.internal:5432/app?token=tok_secret"
        });
        let spec = connector_spec(original_config);
        spec.write_atomic(&spec_path).expect("write_atomic");

        let raw_json = fs::read_to_string(&spec_path).expect("read scan_spec.json");
        for leaked in [
            "SuperSecretDsnPass!",
            "base64SecretKey==",
            "pg_kv_secret",
            "uri_secret",
            "tok_secret",
        ] {
            assert!(
                !raw_json.contains(leaked),
                "scan_spec.json leaked DSN secret '{leaked}': {raw_json}"
            );
        }

        let loaded = ScanSpec::read(&spec_path).expect("ScanSpec::read");
        match loaded.source {
            ScanSpecSource::Connector {
                config_redacted, ..
            } => {
                assert!(
                    config_redacted["odbc_dsn"]
                        .as_str()
                        .unwrap()
                        .contains("[REDACTED]")
                );
                assert!(
                    config_redacted["nested"]["azure_blob"]
                        .as_str()
                        .unwrap()
                        .contains("[REDACTED]")
                );
                assert!(
                    config_redacted["nested"]["pg_kv"]
                        .as_str()
                        .unwrap()
                        .contains("[REDACTED]")
                );
                assert_eq!(
                    config_redacted["uri_dsn"],
                    "postgres://db.internal:5432/app?token=[REDACTED]"
                );
            }
            other => panic!("expected Connector, got {other:?}"),
        }
    }
}

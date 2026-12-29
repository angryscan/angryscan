//! Error types for the `ads-app` L2 application facade.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Stable machine-readable error code for every [`AppError`] variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppErrorCode {
    /// Configuration, workspace layout, pack discovery, or scan index error.
    Config,
    /// Passphrase key provider is configured but no runtime passphrase was supplied.
    PassphraseRequired,
    /// Supplied passphrase did not match the workspace master key metadata.
    WrongPassphrase,
    /// Scan store or result sink error.
    Sink,
    /// Target scan is already active in another session or process.
    ScanAlreadyActive,
    /// Detection plan compilation or execution error.
    Detect,
    /// Streaming pipeline execution error.
    Pipeline,
    /// Data source discovery or open error.
    DataSource,
    /// Master key provider or OS keystore error.
    Key,
    /// Encrypted workspace secret vault error.
    Vault,
    /// Plugin manifest, configuration schema, ABI, or invocation error.
    Plugin,
    /// Plugin bundle verification, signature, or digest error.
    Bundle,
    /// TUF v1.0.x repository metadata verification or transport error.
    Tuf,
    /// Requested registry transport scheme is unsupported or disabled.
    UnsupportedTransport,
    /// Post-scan or streaming export error.
    Export,
    /// Filesystem I/O error.
    Io,
    /// Credential could not be resolved because a runtime secret or prompt is required.
    CredentialRequired,
    /// Plaintext secret or embedded URI/DSN credentials were rejected.
    PlaintextSecretRejected,
    /// Requested connection profile does not exist.
    ConnectionNotFound,
    /// Requested plugin module is not installed.
    PluginNotFound,
    /// Requested secret key does not exist in the encrypted vault.
    SecretNotFound,
    /// Referenced connector plugin is not installed or registered.
    ConnectorNotInstalled,
    /// Invalid or non-`file://` URI supplied where a local path was expected.
    InvalidFileUri,
    /// Requested scan ULID does not exist.
    ScanNotFound,
    /// Requested object ID does not exist in the scan store.
    ObjectNotFound,
    /// Invalid caller input or unsupported operation state.
    InvalidInput,
    /// Batch masking destination paths collide case-insensitively.
    MaskOutputCollision,
    /// Relative masking output path attempted to escape target directory.
    MaskPathTraversal,
    /// Background scan coordinator thread panicked.
    CoordinatorPanicked,
}

/// Sanitized, IPC/UI-safe error payload derived from [`AppError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeAppError {
    /// Stable `snake_case` error code.
    pub code: AppErrorCode,
    /// Sanitized human-readable message with secrets and credentials redacted.
    pub message: String,
    /// Whether retrying the operation may succeed without changing configuration.
    pub retryable: bool,
    /// Strictly allowlisted structured metadata fields (no raw filesystem paths, credentials, or
    /// secrets; `reference` stores a safe identifier/scheme with URI sanitization and `file:` path
    /// redaction).
    pub details: BTreeMap<String, String>,
}

/// Unified error type returned by `ads-app` facade services.
#[derive(Debug, Error)]
pub enum AppError {
    /// Configuration, workspace layout, pack discovery, or scan index error.
    #[error(transparent)]
    Config(#[from] ads_config::ConfigError),

    /// Scan store or result sink error.
    #[error(transparent)]
    Sink(#[from] ads_sink::SinkError),

    /// Detection plan compilation or execution error.
    #[error(transparent)]
    Detect(#[from] ads_detect::DetectError),

    /// Streaming pipeline execution error.
    #[error(transparent)]
    Pipeline(#[from] ads_flow::PipelineError),

    /// Data source discovery or open error.
    #[error(transparent)]
    DataSource(#[from] ads_flow::DataSourceError),

    /// Master key provider or OS keystore error.
    #[error(transparent)]
    Key(#[from] ads_reveal::KeyProviderError),

    /// Encrypted workspace secret vault error.
    #[error(transparent)]
    Vault(#[from] ads_reveal::SecretVaultError),

    /// Plugin manifest, configuration schema, ABI, or invocation error.
    #[error(transparent)]
    Plugin(#[from] ads_plugin::PluginError),

    /// Plugin bundle verification, signature, or digest error.
    #[error(transparent)]
    Bundle(#[from] ads_plugin::BundleError),

    /// TUF v1.0.x repository metadata verification or transport error.
    #[error(transparent)]
    Tuf(#[from] ads_plugin::tuf::TufError),

    /// Requested registry transport scheme is unsupported or disabled at compile time.
    #[error("unsupported registry transport: {0}")]
    UnsupportedTransport(String),

    /// Post-scan or streaming export error.
    #[error(transparent)]
    Export(#[from] ads_export::ExportError),

    /// Filesystem I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Credential could not be resolved because a runtime secret or interactive prompt is required.
    #[error("credential required for '{reference}': {reason}")]
    CredentialRequired {
        /// Typed secret reference or key identifier that lacked a value.
        reference: String,
        /// Reason the credential could not be resolved.
        reason: String,
    },

    /// Plaintext secret or embedded URI/DSN credentials were found where only a typed reference is allowed.
    #[error("plaintext secret rejected in '{field}': {reason}")]
    PlaintextSecretRejected {
        /// Configuration field or dot-path where the plaintext secret appeared.
        field: String,
        /// Safe diagnostic explanation without echoing the secret value.
        reason: String,
    },

    /// Requested connection profile does not exist in the workspace.
    #[error("connection '{id}' not found")]
    ConnectionNotFound {
        /// Requested connection identifier.
        id: String,
    },

    /// Requested plugin module is not installed in the workspace.
    #[error("plugin '{id}' is not installed")]
    PluginNotFound {
        /// Requested plugin identifier.
        id: String,
    },

    /// Requested secret key does not exist in the encrypted vault.
    #[error("secret '{key}' not found in vault")]
    SecretNotFound {
        /// Requested secret key identifier.
        key: String,
    },

    /// Referenced connector plugin is not installed or registered in the current runtime.
    #[error("connector plugin '{plugin_id}' for connection '{connection_id}' is not installed")]
    ConnectorNotInstalled {
        /// Connection profile identifier.
        connection_id: String,
        /// Required connector plugin identifier.
        plugin_id: String,
    },

    /// Invalid or non-`file://` URI supplied where a local filesystem path was expected.
    #[error("invalid file URI '{uri}': {reason}")]
    InvalidFileUri {
        /// Original URI string.
        uri: String,
        /// Reason URI could not be converted to a local filesystem path.
        reason: String,
    },

    /// Requested scan ULID does not exist in the workspace.
    #[error("scan '{scan_ulid}' not found")]
    ScanNotFound {
        /// Requested scan ULID.
        scan_ulid: String,
    },

    /// Requested object ID does not exist in the scan store.
    #[error("object {object_id} not found in scan '{scan_ulid}'")]
    ObjectNotFound {
        /// Scan ULID.
        scan_ulid: String,
        /// Runtime object ID.
        object_id: u64,
    },

    /// Invalid caller input or unsupported operation state.
    #[error("{0}")]
    InvalidInput(String),

    /// Two or more planned `--out` masking destination paths collide case-insensitively.
    #[error(
        "batch masking output collision ('{normalized_key}'): '{}' conflicts with '{}'",
        first.display(),
        second.display()
    )]
    MaskOutputCollision {
        /// First planned output path.
        first: PathBuf,
        /// Conflicting second planned output path.
        second: PathBuf,
        /// Case-folded relative key that collided.
        normalized_key: String,
    },

    /// Relative masking output path attempted to escape the `--out` target directory.
    #[error("masking output path '{}' rejected: {reason}", path.display())]
    MaskPathTraversal {
        /// Offending path.
        path: PathBuf,
        /// Reason path was rejected.
        reason: String,
    },

    /// Background scan coordinator thread panicked.
    #[error("scan coordinator thread panicked")]
    CoordinatorPanicked,
}

impl AppError {
    /// Returns the stable machine-readable [`AppErrorCode`] for this error.
    #[must_use]
    pub const fn code(&self) -> AppErrorCode {
        match self {
            Self::Config(ads_config::ConfigError::MissingPassphrase) => {
                AppErrorCode::PassphraseRequired
            }
            Self::Config(ads_config::ConfigError::PlaintextSecretRejected { .. }) => {
                AppErrorCode::PlaintextSecretRejected
            }
            Self::Config(_) => AppErrorCode::Config,
            Self::Sink(ads_sink::SinkError::ScanAlreadyActive { .. })
            | Self::Pipeline(ads_flow::PipelineError::Sink(
                ads_sink::SinkError::ScanAlreadyActive { .. },
            ))
            | Self::Export(ads_export::ExportError::Sink(
                ads_sink::SinkError::ScanAlreadyActive { .. },
            )) => AppErrorCode::ScanAlreadyActive,
            Self::Sink(_) => AppErrorCode::Sink,
            Self::Detect(_) => AppErrorCode::Detect,
            Self::Pipeline(_) => AppErrorCode::Pipeline,
            Self::DataSource(_) => AppErrorCode::DataSource,
            Self::Key(ads_reveal::KeyProviderError::WrongPassphrase) => {
                AppErrorCode::WrongPassphrase
            }
            Self::Key(_) => AppErrorCode::Key,
            Self::Vault(_) => AppErrorCode::Vault,
            Self::Plugin(_) => AppErrorCode::Plugin,
            Self::Bundle(_) => AppErrorCode::Bundle,
            Self::Tuf(_) => AppErrorCode::Tuf,
            Self::UnsupportedTransport(_) => AppErrorCode::UnsupportedTransport,
            Self::Export(_) => AppErrorCode::Export,
            Self::Io(_) => AppErrorCode::Io,
            Self::CredentialRequired { .. } => AppErrorCode::CredentialRequired,
            Self::PlaintextSecretRejected { .. } => AppErrorCode::PlaintextSecretRejected,
            Self::ConnectionNotFound { .. } => AppErrorCode::ConnectionNotFound,
            Self::PluginNotFound { .. } => AppErrorCode::PluginNotFound,
            Self::SecretNotFound { .. } => AppErrorCode::SecretNotFound,
            Self::ConnectorNotInstalled { .. } => AppErrorCode::ConnectorNotInstalled,
            Self::InvalidFileUri { .. } => AppErrorCode::InvalidFileUri,
            Self::ScanNotFound { .. } => AppErrorCode::ScanNotFound,
            Self::ObjectNotFound { .. } => AppErrorCode::ObjectNotFound,
            Self::InvalidInput(_) => AppErrorCode::InvalidInput,
            Self::MaskOutputCollision { .. } => AppErrorCode::MaskOutputCollision,
            Self::MaskPathTraversal { .. } => AppErrorCode::MaskPathTraversal,
            Self::CoordinatorPanicked => AppErrorCode::CoordinatorPanicked,
        }
    }

    /// Returns `true` when this error represents a transient I/O, lock, backpressure,
    /// or transport condition that may succeed on retry.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Io(err)
            | Self::Config(
                ads_config::ConfigError::Io { source: err, .. }
                | ads_config::ConfigError::Pack {
                    source: ads_pack::PackError::Io(err),
                    ..
                },
            )
            | Self::Bundle(ads_plugin::BundleError::Io(err))
            | Self::Tuf(
                ads_plugin::tuf::TufError::Io(err)
                | ads_plugin::tuf::TufError::Bundle(ads_plugin::BundleError::Io(err)),
            )
            | Self::Export(ads_export::ExportError::Io(err))
            | Self::Plugin(
                ads_plugin::PluginError::Io(err)
                | ads_plugin::PluginError::Bundle(ads_plugin::BundleError::Io(err)),
            ) => is_retryable_io_error(err),
            Self::Sink(err)
            | Self::Pipeline(ads_flow::PipelineError::Sink(err))
            | Self::Export(ads_export::ExportError::Sink(err)) => is_retryable_sink_error(err),
            Self::Config(_)
            | Self::Detect(_)
            | Self::Pipeline(_)
            | Self::DataSource(_)
            | Self::Key(_)
            | Self::Vault(_)
            | Self::Plugin(_)
            | Self::Bundle(_)
            | Self::Tuf(_)
            | Self::UnsupportedTransport(_)
            | Self::Export(_)
            | Self::CredentialRequired { .. }
            | Self::PlaintextSecretRejected { .. }
            | Self::ConnectionNotFound { .. }
            | Self::PluginNotFound { .. }
            | Self::SecretNotFound { .. }
            | Self::ConnectorNotInstalled { .. }
            | Self::InvalidFileUri { .. }
            | Self::ScanNotFound { .. }
            | Self::ObjectNotFound { .. }
            | Self::InvalidInput(_)
            | Self::MaskOutputCollision { .. }
            | Self::MaskPathTraversal { .. }
            | Self::CoordinatorPanicked => false,
        }
    }

    /// Converts this error into a sanitized, allowlisted [`SafeAppError`] suitable for UI/IPC.
    #[must_use]
    pub fn to_safe_error(&self) -> SafeAppError {
        let mut details = BTreeMap::new();
        match self {
            Self::ScanNotFound { scan_ulid }
            | Self::Sink(ads_sink::SinkError::ScanAlreadyActive { scan_ulid })
            | Self::Pipeline(ads_flow::PipelineError::Sink(
                ads_sink::SinkError::ScanAlreadyActive { scan_ulid },
            ))
            | Self::Export(ads_export::ExportError::Sink(
                ads_sink::SinkError::ScanAlreadyActive { scan_ulid },
            )) => {
                details.insert(String::from("scan_ulid"), scan_ulid.clone());
            }
            Self::ObjectNotFound {
                scan_ulid,
                object_id,
            } => {
                details.insert(String::from("scan_ulid"), scan_ulid.clone());
                details.insert(String::from("object_id"), object_id.to_string());
            }
            Self::PluginNotFound { id } => {
                details.insert(String::from("plugin_id"), id.clone());
            }
            Self::ConnectionNotFound { id } => {
                details.insert(String::from("connection_id"), id.clone());
            }
            Self::ConnectorNotInstalled {
                connection_id,
                plugin_id,
            } => {
                details.insert(String::from("connection_id"), connection_id.clone());
                details.insert(String::from("plugin_id"), plugin_id.clone());
            }
            Self::PlaintextSecretRejected { field, .. }
            | Self::Config(ads_config::ConfigError::PlaintextSecretRejected { field, .. }) => {
                details.insert(String::from("field"), field.clone());
            }
            Self::SecretNotFound { key } => {
                details.insert(String::from("secret_key"), key.clone());
            }
            Self::CredentialRequired { reference, .. } => {
                let safe_reference = if reference
                    .as_bytes()
                    .get(..5)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"file:"))
                {
                    String::from("file:[REDACTED_PATH]")
                } else {
                    crate::sanitize::sanitize_error_or_detail_text(reference)
                };
                details.insert(String::from("reference"), safe_reference);
            }
            _ => {}
        }

        let message = match self {
            Self::CredentialRequired { reason, .. } => {
                let safe_ref = details.get("reference").map_or("", String::as_str);
                let safe_reason = crate::sanitize::sanitize_error_or_detail_text(reason);
                format!("credential required for '{safe_ref}': {safe_reason}")
            }
            _ => crate::sanitize::sanitize_error_or_detail_text(&self.to_string()),
        };

        SafeAppError {
            code: self.code(),
            message,
            retryable: self.is_retryable(),
            details,
        }
    }
}

fn is_retryable_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

fn is_retryable_sink_error(err: &ads_sink::SinkError) -> bool {
    matches!(
        err,
        ads_sink::SinkError::ScanAlreadyActive { .. }
            | ads_sink::SinkError::BackpressureFull { .. }
    )
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::path::PathBuf;

    use ads_plugin::PluginError;
    use ads_reveal::SecretVaultError;

    use super::{AppError, AppErrorCode, SafeAppError};

    #[test]
    fn display_formats_connection_and_secret_variants_without_leaking_secrets() {
        let cred = AppError::CredentialRequired {
            reference: String::from("vault:db_password"),
            reason: String::from("prompt provider is non-interactive"),
        };
        assert_eq!(
            cred.to_string(),
            "credential required for 'vault:db_password': prompt provider is non-interactive"
        );

        let plaintext = AppError::PlaintextSecretRejected {
            field: String::from("secrets.api_token"),
            reason: String::from("value must use a typed SecretRef"),
        };
        let plaintext_msg = plaintext.to_string();
        assert_eq!(
            plaintext_msg,
            "plaintext secret rejected in 'secrets.api_token': value must use a typed SecretRef"
        );

        let conn_not_found = AppError::ConnectionNotFound {
            id: String::from("prod-postgres"),
        };
        assert_eq!(
            conn_not_found.to_string(),
            "connection 'prod-postgres' not found"
        );

        let secret_not_found = AppError::SecretNotFound {
            key: String::from("db_password"),
        };
        assert_eq!(
            secret_not_found.to_string(),
            "secret 'db_password' not found in vault"
        );

        let connector_missing = AppError::ConnectorNotInstalled {
            connection_id: String::from("prod-postgres"),
            plugin_id: String::from("postgres-connector"),
        };
        assert_eq!(
            connector_missing.to_string(),
            "connector plugin 'postgres-connector' for connection 'prod-postgres' is not installed"
        );
    }

    #[test]
    fn from_secret_vault_error_and_plugin_error_delegate_display_and_source() {
        let vault_err = SecretVaultError::AuthenticationFailed;
        let expected_vault_msg = vault_err.to_string();
        let app_vault = AppError::from(vault_err);
        assert!(matches!(
            app_vault,
            AppError::Vault(SecretVaultError::AuthenticationFailed)
        ));
        assert_eq!(app_vault.to_string(), expected_vault_msg);

        let plugin_manifest_err = PluginError::InvalidManifest(String::from("missing id"));
        let expected_plugin_msg = plugin_manifest_err.to_string();
        let app_plugin = AppError::from(plugin_manifest_err);
        assert!(matches!(
            app_plugin,
            AppError::Plugin(PluginError::InvalidManifest(_))
        ));
        assert_eq!(app_plugin.to_string(), expected_plugin_msg);

        let plugin_io_err = PluginError::Io(std::io::Error::other("disk full"));
        let app_plugin_io = AppError::from(plugin_io_err);
        assert!(matches!(
            app_plugin_io,
            AppError::Plugin(PluginError::Io(_))
        ));
        assert!(app_plugin_io.source().is_some());
    }

    fn app_error_code_cases_part1() -> Vec<(AppError, AppErrorCode, &'static str)> {
        vec![
            (
                AppError::Config(ads_config::ConfigError::InvalidConfig {
                    reason: String::from("bad config"),
                }),
                AppErrorCode::Config,
                "config",
            ),
            (
                AppError::Config(ads_config::ConfigError::MissingPassphrase),
                AppErrorCode::PassphraseRequired,
                "passphrase_required",
            ),
            (
                AppError::Sink(ads_sink::SinkError::Closed),
                AppErrorCode::Sink,
                "sink",
            ),
            (
                AppError::Sink(ads_sink::SinkError::ScanAlreadyActive {
                    scan_ulid: String::from("01JTESTSCAN000000000000009"),
                }),
                AppErrorCode::ScanAlreadyActive,
                "scan_already_active",
            ),
            (
                AppError::Detect(ads_detect::DetectError::PlanMismatch {
                    expected_plan_id: 1,
                    actual_plan_id: 2,
                }),
                AppErrorCode::Detect,
                "detect",
            ),
            (
                AppError::Pipeline(ads_flow::PipelineError::Cancelled),
                AppErrorCode::Pipeline,
                "pipeline",
            ),
            (
                AppError::DataSource(ads_flow::DataSourceError::Cancelled),
                AppErrorCode::DataSource,
                "data_source",
            ),
            (
                AppError::Key(ads_reveal::KeyProviderError::ExplicitKeyUnavailable {
                    path: PathBuf::from("/tmp/missing.key"),
                }),
                AppErrorCode::Key,
                "key",
            ),
            (
                AppError::Key(ads_reveal::KeyProviderError::WrongPassphrase),
                AppErrorCode::WrongPassphrase,
                "wrong_passphrase",
            ),
            (
                AppError::Vault(SecretVaultError::AuthenticationFailed),
                AppErrorCode::Vault,
                "vault",
            ),
            (
                AppError::Plugin(PluginError::InvalidManifest(String::from("bad"))),
                AppErrorCode::Plugin,
                "plugin",
            ),
            (
                AppError::Bundle(ads_plugin::BundleError::InvalidRegistrySignature),
                AppErrorCode::Bundle,
                "bundle",
            ),
            (
                AppError::Tuf(ads_plugin::tuf::TufError::NotFound(String::from(
                    "root.json",
                ))),
                AppErrorCode::Tuf,
                "tuf",
            ),
            (
                AppError::UnsupportedTransport(String::from("ftp")),
                AppErrorCode::UnsupportedTransport,
                "unsupported_transport",
            ),
            (
                AppError::Export(ads_export::ExportError::InvalidFormat(String::from("xml"))),
                AppErrorCode::Export,
                "export",
            ),
            (
                AppError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout")),
                AppErrorCode::Io,
                "io",
            ),
        ]
    }

    fn app_error_code_cases_part2() -> Vec<(AppError, AppErrorCode, &'static str)> {
        vec![
            (
                AppError::CredentialRequired {
                    reference: String::from("vault:db_password"),
                    reason: String::from("missing"),
                },
                AppErrorCode::CredentialRequired,
                "credential_required",
            ),
            (
                AppError::PlaintextSecretRejected {
                    field: String::from("password"),
                    reason: String::from("must use SecretRef"),
                },
                AppErrorCode::PlaintextSecretRejected,
                "plaintext_secret_rejected",
            ),
            (
                AppError::ConnectionNotFound {
                    id: String::from("prod-pg"),
                },
                AppErrorCode::ConnectionNotFound,
                "connection_not_found",
            ),
            (
                AppError::PluginNotFound {
                    id: String::from("pg-conn"),
                },
                AppErrorCode::PluginNotFound,
                "plugin_not_found",
            ),
            (
                AppError::SecretNotFound {
                    key: String::from("api_token"),
                },
                AppErrorCode::SecretNotFound,
                "secret_not_found",
            ),
            (
                AppError::ConnectorNotInstalled {
                    connection_id: String::from("prod-pg"),
                    plugin_id: String::from("pg-conn"),
                },
                AppErrorCode::ConnectorNotInstalled,
                "connector_not_installed",
            ),
            (
                AppError::InvalidFileUri {
                    uri: String::from("postgres://alice:secret@db/prod"),
                    reason: String::from("not a file URI"),
                },
                AppErrorCode::InvalidFileUri,
                "invalid_file_uri",
            ),
            (
                AppError::ScanNotFound {
                    scan_ulid: String::from("01JTESTSCAN000000000000001"),
                },
                AppErrorCode::ScanNotFound,
                "scan_not_found",
            ),
            (
                AppError::ObjectNotFound {
                    scan_ulid: String::from("01JTESTSCAN000000000000001"),
                    object_id: 42,
                },
                AppErrorCode::ObjectNotFound,
                "object_not_found",
            ),
            (
                AppError::InvalidInput(String::from("bad arg")),
                AppErrorCode::InvalidInput,
                "invalid_input",
            ),
            (
                AppError::MaskOutputCollision {
                    first: PathBuf::from("/tmp/a/Secret.txt"),
                    second: PathBuf::from("/tmp/a/secret.txt"),
                    normalized_key: String::from("secret.txt"),
                },
                AppErrorCode::MaskOutputCollision,
                "mask_output_collision",
            ),
            (
                AppError::MaskPathTraversal {
                    path: PathBuf::from("/etc/passwd"),
                    reason: String::from("escapes root"),
                },
                AppErrorCode::MaskPathTraversal,
                "mask_path_traversal",
            ),
            (
                AppError::CoordinatorPanicked,
                AppErrorCode::CoordinatorPanicked,
                "coordinator_panicked",
            ),
        ]
    }

    #[test]
    fn app_error_code_covers_all_29_variants_and_serializes_snake_case() {
        let mut cases = app_error_code_cases_part1();
        cases.extend(app_error_code_cases_part2());

        assert_eq!(cases.len(), 29);
        for (err, expected_code, expected_json) in cases {
            assert_eq!(err.code(), expected_code);
            let serialized = serde_json::to_string(&expected_code).expect("serialize code");
            assert_eq!(serialized, format!("\"{expected_json}\""));
            let parsed: AppErrorCode = serde_json::from_str(&serialized).expect("deserialize code");
            assert_eq!(parsed, expected_code);
        }

        // Nested refinements map cleanly to dedicated machine-readable codes.
        let cfg_plaintext = AppError::Config(ads_config::ConfigError::PlaintextSecretRejected {
            field: String::from("auth.password"),
            reason: String::from("must use SecretRef"),
        });
        assert_eq!(cfg_plaintext.code(), AppErrorCode::PlaintextSecretRejected);
        assert_eq!(
            cfg_plaintext
                .to_safe_error()
                .details
                .get("field")
                .map(String::as_str),
            Some("auth.password")
        );

        let pipeline_active = AppError::Pipeline(ads_flow::PipelineError::Sink(
            ads_sink::SinkError::ScanAlreadyActive {
                scan_ulid: String::from("01JTESTSCAN000000000000010"),
            },
        ));
        assert_eq!(pipeline_active.code(), AppErrorCode::ScanAlreadyActive);

        let export_active = AppError::Export(ads_export::ExportError::Sink(
            ads_sink::SinkError::ScanAlreadyActive {
                scan_ulid: String::from("01JTESTSCAN000000000000011"),
            },
        ));
        assert_eq!(export_active.code(), AppErrorCode::ScanAlreadyActive);
    }

    #[test]
    fn to_safe_error_enforces_allowlist_sanitizes_message_and_classifies_retryable() {
        let uri_err = AppError::InvalidFileUri {
            uri: String::from("postgres://alice:s3cr3t@db.corp:5432/prod?token=tok_123"),
            reason: String::from("expected file:// URI"),
        };
        let safe_uri = uri_err.to_safe_error();
        assert_eq!(safe_uri.code, AppErrorCode::InvalidFileUri);
        assert!(!safe_uri.retryable);
        assert!(safe_uri.details.is_empty());
        assert!(!safe_uri.message.contains("s3cr3t"));
        assert!(!safe_uri.message.contains("tok_123"));
        assert!(safe_uri.message.contains("token=[REDACTED]"));

        let collision = AppError::MaskOutputCollision {
            first: PathBuf::from("/secret/path/A.txt"),
            second: PathBuf::from("/secret/path/a.txt"),
            normalized_key: String::from("a.txt"),
        };
        assert!(collision.to_safe_error().details.is_empty());

        let traversal = AppError::MaskPathTraversal {
            path: PathBuf::from("/etc/shadow"),
            reason: String::from("escapes output directory"),
        };
        assert!(traversal.to_safe_error().details.is_empty());

        let obj_err = AppError::ObjectNotFound {
            scan_ulid: String::from("01JTESTSCAN000000000000001"),
            object_id: 7,
        };
        let safe_obj = obj_err.to_safe_error();
        assert_eq!(
            safe_obj.details.get("scan_ulid").map(String::as_str),
            Some("01JTESTSCAN000000000000001")
        );
        assert_eq!(
            safe_obj.details.get("object_id").map(String::as_str),
            Some("7")
        );
        assert_eq!(safe_obj.details.len(), 2);

        let active_err = AppError::Sink(ads_sink::SinkError::ScanAlreadyActive {
            scan_ulid: String::from("01JTESTSCAN000000000000002"),
        });
        let safe_active = active_err.to_safe_error();
        assert!(safe_active.retryable);
        assert_eq!(
            safe_active.details.get("scan_ulid").map(String::as_str),
            Some("01JTESTSCAN000000000000002")
        );

        let cred_err = AppError::CredentialRequired {
            reference: String::from("https://user:pass@vault.local/k?token=abc"),
            reason: String::from("Authorization: Bearer eyJ123"),
        };
        let safe_cred = cred_err.to_safe_error();
        assert!(!safe_cred.retryable);
        assert_eq!(
            safe_cred.details.get("reference").map(String::as_str),
            Some("https://vault.local/k?token=[REDACTED]")
        );
        assert!(!safe_cred.message.contains("eyJ123"));

        let timeout_io = AppError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ));
        assert!(timeout_io.is_retryable());
        let not_found_io =
            AppError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"));
        assert!(!not_found_io.is_retryable());

        let round_trip: SafeAppError =
            serde_json::from_str(&serde_json::to_string(&safe_obj).expect("serialize"))
                .expect("deserialize");
        assert_eq!(round_trip, safe_obj);
    }

    #[test]
    fn string_io_and_transport_errors_are_not_retryable_and_export_active_includes_scan_ulid() {
        assert!(
            !AppError::Tuf(ads_plugin::tuf::TufError::Transport(String::from(
                "refusing symlink"
            )))
            .is_retryable()
        );
        assert!(
            !AppError::Sink(ads_sink::SinkError::Io(String::from("invalid magic"))).is_retryable()
        );
        assert!(
            !AppError::DataSource(ads_flow::DataSourceError::Io(String::from(
                "stdin already opened"
            )))
            .is_retryable()
        );
        assert!(
            AppError::Sink(ads_sink::SinkError::BackpressureFull {
                batch_bytes: 16,
                available_bytes: 0,
            })
            .is_retryable()
        );

        let export_active = AppError::Export(ads_export::ExportError::Sink(
            ads_sink::SinkError::ScanAlreadyActive {
                scan_ulid: String::from("01JTESTSCAN000000000000003"),
            },
        ));
        let safe_export_active = export_active.to_safe_error();
        assert!(safe_export_active.retryable);
        assert_eq!(
            safe_export_active
                .details
                .get("scan_ulid")
                .map(String::as_str),
            Some("01JTESTSCAN000000000000003")
        );

        assert!(
            AppError::Bundle(ads_plugin::BundleError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "bundle read timed out"
            )))
            .is_retryable()
        );
        assert!(
            !AppError::Bundle(ads_plugin::BundleError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing bundle"
            )))
            .is_retryable()
        );
        assert!(
            AppError::Plugin(PluginError::Bundle(ads_plugin::BundleError::Io(
                std::io::Error::new(std::io::ErrorKind::Interrupted, "interrupted")
            )))
            .is_retryable()
        );
        assert!(
            AppError::Tuf(ads_plugin::tuf::TufError::Bundle(
                ads_plugin::BundleError::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "would block"
                ))
            ))
            .is_retryable()
        );
    }

    #[test]
    fn to_safe_error_redacts_file_scheme_reference_path() {
        for raw_ref in ["file:/etc/ads/db.pwd", "FILE:/etc/ads/db.pwd"] {
            let err = AppError::CredentialRequired {
                reference: String::from(raw_ref),
                reason: String::from("file not readable"),
            };
            let safe = err.to_safe_error();
            assert_eq!(
                safe.details.get("reference").map(String::as_str),
                Some("file:[REDACTED_PATH]")
            );
            assert!(
                !safe
                    .details
                    .get("reference")
                    .is_some_and(|v| v.contains("/etc/ads/db.pwd"))
            );
            assert!(!safe.message.contains("/etc/ads/db.pwd"));
            assert!(safe.message.contains("file:[REDACTED_PATH]"));
        }
    }

    #[test]
    fn config_pack_io_error_retryability_matches_io_kind() {
        let retryable = AppError::Config(ads_config::ConfigError::Pack {
            path: Some(PathBuf::from("/tmp/example.adspack")),
            source: ads_pack::PackError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pack read timed out",
            )),
        });
        assert!(retryable.is_retryable());

        let non_retryable = AppError::Config(ads_config::ConfigError::Pack {
            path: Some(PathBuf::from("/tmp/example.adspack")),
            source: ads_pack::PackError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "pack missing",
            )),
        });
        assert!(!non_retryable.is_retryable());
    }
}

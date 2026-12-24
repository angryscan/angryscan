//! Error types for the `ads-app` L2 application facade.

use std::path::PathBuf;

use thiserror::Error;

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

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use ads_plugin::PluginError;
    use ads_reveal::SecretVaultError;

    use super::AppError;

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
}

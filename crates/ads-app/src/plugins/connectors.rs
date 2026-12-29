//! Lazy `ConnectorRegistry`, `ConnectorFactory`, and runtime SHA-256 verification before `dlopen`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use ads_config::ConnectionConfig;
use ads_mem::MemoryGovernor;
use ads_plugin::{
    BundleError, ConfigSchema, ConnectorManifestMetadata, PluginError, PluginKind,
    RegistryModuleEntry, RegistryTrustStore,
};
use ads_plugin_runtime::{
    NativeConnectorInstance, PluginConnectorAdapter, VerifiedInstalledModule,
    verify_installed_module_dir,
};
use serde_json::Value;

use crate::connections::ConnectionService;
use crate::error::AppError;
use crate::secrets::SecretResolver;

/// Factory trait for injecting mock or programmatic connector adapters (primarily in tests
/// via [`crate::WorkspaceOpenOptions::connector_factories`]).
pub trait ConnectorFactory: Send + Sync {
    /// Opens a live [`PluginConnectorAdapter`] for `(plugin_id, connection_id)` using ephemeral
    /// resolved JSON configuration bytes.
    ///
    /// Implementations MUST return a freshly allocated (uniquely owned) [`Arc<PluginConnectorAdapter>`]
    /// rather than cloning a cached `Arc`, because per-scan `ConnectorScopeOverride` narrowing
    /// attaches `ConnectorDiscoverContext` via `Arc::try_unwrap`.
    fn open(
        &self,
        plugin_id: &str,
        connection_id: &str,
        runtime_config_json: &[u8],
    ) -> Result<Arc<PluginConnectorAdapter>, AppError>;

    /// Optional manifest metadata (`category`, `uri_schemes`, `supports_write_back`, etc.).
    fn metadata(&self) -> Option<ConnectorManifestMetadata> {
        None
    }

    /// Optional compiled JSON Schema used to validate and redact connection configs.
    fn config_schema(&self) -> Option<Arc<ConfigSchema>> {
        None
    }
}

/// Live opened connector session with redacted configuration and metadata.
pub struct OpenedConnection {
    /// Connector plugin identifier.
    pub plugin_id: String,
    /// Logical connection profile identifier.
    pub connection_id: String,
    /// Redacted connection configuration JSON safe for `scan_spec.json` and logs.
    pub config_redacted: Value,
    /// Optional `[connector]` metadata from the plugin manifest or factory.
    pub connector_meta: Option<ConnectorManifestMetadata>,
    /// Live connector adapter implementing `DataSource`, `SourceLocatorProvider`, and write-back.
    pub adapter: Arc<PluginConnectorAdapter>,
}

impl fmt::Debug for OpenedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedConnection")
            .field("plugin_id", &self.plugin_id)
            .field("connection_id", &self.connection_id)
            .field("config_redacted", &self.config_redacted)
            .field("connector_meta", &self.connector_meta)
            .field("adapter", &self.adapter)
            .finish()
    }
}

/// Verified, lazy metadata for an installed `NativeInProcess` connector plugin (no `dlopen` yet).
#[derive(Clone)]
pub(crate) struct ReadyConnectorEntry {
    pub(crate) plugin_id: String,
    pub(crate) target_triple: String,
    pub(crate) module_dir: PathBuf,
    pub(crate) library_path: PathBuf,
    pub(crate) expected_artifact_sha256: String,
    pub(crate) expected_companion_sha256: BTreeMap<String, String>,
    pub(crate) trust_store: Arc<RegistryTrustStore>,
    pub(crate) connector_meta: Option<ConnectorManifestMetadata>,
    pub(crate) config_schema: Option<Arc<ConfigSchema>>,
}

enum ConnectorEntry {
    Ready(ReadyConnectorEntry),
    Factory(Arc<dyn ConnectorFactory>),
    BlockedIsolation { reason: String },
}

/// Lazy registry of enabled connector plugins and injected [`ConnectorFactory`] overrides.
///
/// Installed native connectors are recorded as metadata only during `Workspace::open` (zero
/// `dlopen` calls) and re-verified (`O_NOFOLLOW` + full `SHA-256` across all module files)
/// immediately before loading on [`Self::open_connection`].
pub struct ConnectorRegistry {
    governor: Arc<MemoryGovernor>,
    entries: BTreeMap<String, ConnectorEntry>,
}

impl fmt::Debug for ConnectorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        f.debug_struct("ConnectorRegistry")
            .field("plugins", &ids)
            .finish_non_exhaustive()
    }
}

impl ConnectorRegistry {
    /// Creates an empty [`ConnectorRegistry`] bound to `governor`.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>) -> Self {
        Self {
            governor,
            entries: BTreeMap::new(),
        }
    }

    /// Registers an injected [`ConnectorFactory`] under `plugin_id`.
    pub fn register_factory(
        &mut self,
        plugin_id: impl Into<String>,
        factory: Arc<dyn ConnectorFactory>,
    ) {
        self.entries
            .insert(plugin_id.into(), ConnectorEntry::Factory(factory));
    }

    pub(crate) fn register_ready(&mut self, entry: ReadyConnectorEntry) {
        self.entries
            .insert(entry.plugin_id.clone(), ConnectorEntry::Ready(entry));
    }

    pub(crate) fn register_blocked_isolation(
        &mut self,
        plugin_id: impl Into<String>,
        reason: impl Into<String>,
    ) {
        self.entries.insert(
            plugin_id.into(),
            ConnectorEntry::BlockedIsolation {
                reason: reason.into(),
            },
        );
    }

    /// Returns sorted IDs of all registered connector plugins (ready, factory, and blocked).
    #[must_use]
    pub fn list_ids(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Returns `[connector]` metadata for `plugin_id`, if registered and available.
    #[must_use]
    pub fn get_metadata(&self, plugin_id: &str) -> Option<ConnectorManifestMetadata> {
        match self.entries.get(plugin_id)? {
            ConnectorEntry::Ready(ready) => ready.connector_meta.clone(),
            ConnectorEntry::Factory(factory) => factory.metadata(),
            ConnectorEntry::BlockedIsolation { .. } => None,
        }
    }

    /// Returns `true` if `plugin_id` is registered in `BlockedIsolation` state.
    #[must_use]
    pub fn is_blocked(&self, plugin_id: &str) -> bool {
        matches!(
            self.entries.get(plugin_id),
            Some(ConnectorEntry::BlockedIsolation { .. })
        )
    }

    /// Returns `true` if `plugin_id` is registered in any state (`Ready`, `Factory`, or `BlockedIsolation`).
    #[must_use]
    pub fn has_plugin(&self, plugin_id: &str) -> bool {
        self.entries.contains_key(plugin_id)
    }

    /// Loads the connection profile `id_or_path`, re-verifies any installed native module on disk
    /// (`O_NOFOLLOW` + full `SHA-256`), resolves ephemeral runtime secrets, opens the connector
    /// adapter, and immediately drops/zeroizes the resolved secret JSON.
    pub fn open_connection(
        &self,
        connections: &ConnectionService<'_>,
        id_or_path: &str,
        secret_resolver: &SecretResolver<'_>,
    ) -> Result<OpenedConnection, AppError> {
        let conn = connections.get(id_or_path)?;
        self.open_loaded_connection(connections, conn, secret_resolver)
    }

    /// Opens an already-loaded [`ConnectionConfig`] without re-reading the profile from disk.
    pub fn open_loaded_connection(
        &self,
        connections: &ConnectionService<'_>,
        conn: ConnectionConfig,
        secret_resolver: &SecretResolver<'_>,
    ) -> Result<OpenedConnection, AppError> {
        let Some(entry) = self.entries.get(&conn.plugin_id) else {
            return Err(AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            });
        };

        match entry {
            ConnectorEntry::BlockedIsolation { reason, .. } => Err(AppError::Plugin(
                PluginError::IsolationPolicyViolation(reason.clone()),
            )),
            ConnectorEntry::Ready(ready) => {
                // Runtime O_NOFOLLOW + full streaming SHA-256 re-verification of artifact AND all
                // module companions (including <= 4 MiB files not covered by `deferred_files`).
                let verified = verify_ready_connector(ready)?;

                let mut resolved = connections.resolve_runtime_config(
                    &conn,
                    ready.config_schema.as_deref(),
                    secret_resolver,
                )?;
                let open_res = NativeConnectorInstance::load_verified(
                    &verified,
                    resolved.runtime_config_json.as_bytes(),
                    Arc::clone(&self.governor),
                );
                let config_redacted = std::mem::take(&mut resolved.config_redacted);
                // Immediately drop & zeroize resolved runtime JSON before propagating any result.
                drop(resolved);

                let instance = Arc::new(open_res?);
                let adapter = Arc::new(PluginConnectorAdapter::new(
                    format!("{}:{}", conn.plugin_id, conn.id),
                    instance,
                ));
                Ok(OpenedConnection {
                    plugin_id: conn.plugin_id,
                    connection_id: conn.id,
                    config_redacted,
                    connector_meta: ready.connector_meta.clone(),
                    adapter,
                })
            }
            ConnectorEntry::Factory(factory) => {
                let config_schema = factory.config_schema();
                let mut resolved = connections.resolve_runtime_config(
                    &conn,
                    config_schema.as_deref(),
                    secret_resolver,
                )?;
                let open_res = factory.open(
                    &conn.plugin_id,
                    &conn.id,
                    resolved.runtime_config_json.as_bytes(),
                );
                let config_redacted = std::mem::take(&mut resolved.config_redacted);
                // Immediately drop & zeroize resolved runtime JSON before propagating any result.
                drop(resolved);

                let adapter = open_res?;
                Ok(OpenedConnection {
                    plugin_id: conn.plugin_id,
                    connection_id: conn.id,
                    config_redacted,
                    connector_meta: factory.metadata(),
                    adapter,
                })
            }
        }
    }
}

pub(crate) fn companion_sha256_map(module: &RegistryModuleEntry) -> BTreeMap<String, String> {
    module
        .companions
        .iter()
        .map(|c| {
            (
                c.effective_install_relpath().to_owned(),
                c.sha256_hex.clone(),
            )
        })
        .collect()
}

fn verify_ready_connector(
    ready: &ReadyConnectorEntry,
) -> Result<VerifiedInstalledModule, AppError> {
    let verified = verify_installed_module_dir(
        &ready.module_dir,
        &ready.plugin_id,
        &ready.target_triple,
        &ready.trust_store,
    )?;
    if verified.module.kind != PluginKind::Connector {
        return Err(AppError::Plugin(PluginError::InvalidManifest(format!(
            "plugin '{}' changed kind on disk: expected 'connector', got '{}'",
            ready.plugin_id,
            verified.module.kind.as_str()
        ))));
    }
    if !verified
        .module
        .sha256_hex
        .eq_ignore_ascii_case(&ready.expected_artifact_sha256)
    {
        return Err(AppError::Bundle(BundleError::ArtifactDigestMismatch {
            filename: verified.module.filename,
            expected: ready.expected_artifact_sha256.clone(),
            actual: verified.module.sha256_hex,
        }));
    }
    if verified.artifact_path != ready.library_path {
        return Err(AppError::Bundle(BundleError::UnsafeBundlePath(format!(
            "connector artifact path changed on disk: expected '{}', got '{}'",
            ready.library_path.display(),
            verified.artifact_path.display()
        ))));
    }
    let actual_companions = companion_sha256_map(&verified.module);
    for (relpath, expected_sha) in &ready.expected_companion_sha256 {
        match actual_companions.get(relpath) {
            Some(actual_sha) if actual_sha.eq_ignore_ascii_case(expected_sha) => {}
            Some(actual_sha) => {
                return Err(AppError::Bundle(BundleError::ArtifactDigestMismatch {
                    filename: relpath.clone(),
                    expected: expected_sha.clone(),
                    actual: actual_sha.clone(),
                }));
            }
            None => {
                return Err(AppError::Bundle(BundleError::ArtifactDigestMismatch {
                    filename: relpath.clone(),
                    expected: expected_sha.clone(),
                    actual: String::from("<missing>"),
                }));
            }
        }
    }
    for (relpath, actual_sha) in &actual_companions {
        if !ready.expected_companion_sha256.contains_key(relpath) {
            return Err(AppError::Bundle(BundleError::ArtifactDigestMismatch {
                filename: relpath.clone(),
                expected: String::from("<absent>"),
                actual: actual_sha.clone(),
            }));
        }
    }
    Ok(verified)
}

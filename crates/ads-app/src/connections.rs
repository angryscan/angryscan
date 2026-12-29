//! Connection profile CRUD, schema-driven secret validation, redaction, and ephemeral runtime resolution.

use std::borrow::Cow;
use std::fmt;
use std::io::ErrorKind;
use std::time::Instant;

use ads_config::{
    ConfigError, ConnectionConfig, SecretRef, WorkspaceStore, validate_connection_config,
};
use ads_flow::DataSourceError;
use ads_plugin::{ConfigSchema, PluginError};
use ads_plugin_runtime::{
    ConnectorListPage, ConnectorListRequest, ConnectorOpError, validate_and_normalize_list_request,
};
use ads_reveal::OsKeystoreBackend;
use ads_types::sanitize_connection_string;
use serde::Serialize;
use serde_json::{Map, Value};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::connector_scope::validate_parent_key_within_connection;
use crate::error::AppError;
use crate::plugins::{ConnectorRegistry, PluginLoadWarning, autoload_workspace_connectors_keyless};
use crate::sanitize::sanitize_error_or_detail_text;
use crate::secrets::{SecretResolver, SecretVaultService, open_workspace_key};

const REDACTED_MARKER: &str = "[REDACTED]";

/// Ephemeral resolved connector configuration with redacted `Debug` and zeroizing JSON payload.
pub struct ResolvedPluginConfig {
    /// Target connector plugin identifier.
    pub plugin_id: String,
    /// Connection profile identifier.
    pub connection_id: String,
    /// Ephemeral runtime JSON configuration containing resolved secret values.
    pub runtime_config_json: Zeroizing<String>,
    /// Sanitized JSON representation with all secret fields replaced by `"[REDACTED]"`.
    pub config_redacted: Value,
}

impl fmt::Debug for ResolvedPluginConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedPluginConfig")
            .field("plugin_id", &self.plugin_id)
            .field("connection_id", &self.connection_id)
            .field("runtime_config_json", &REDACTED_MARKER)
            .field("config_redacted", &self.config_redacted)
            .finish()
    }
}

impl Drop for ResolvedPluginConfig {
    fn drop(&mut self) {
        self.runtime_config_json.zeroize();
    }
}

impl ZeroizeOnDrop for ResolvedPluginConfig {}

/// Recursively zeroizes all string values inside a [`serde_json::Value`] tree in place.
pub fn zeroize_json_value(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                zeroize_json_value(child);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

struct ZeroizingJsonGuard(Value);

impl Drop for ZeroizingJsonGuard {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

/// Result of testing a configured connection profile against its connector plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectionTestReport {
    /// Connection profile identifier.
    pub connection_id: String,
    /// Target connector plugin identifier.
    pub plugin_id: String,
    /// Whether the connector's `test_connection` check succeeded.
    pub ok: bool,
    /// Elapsed latency of the `test_connection` call in milliseconds.
    pub latency_ms: u64,
    /// Sanitized detail message returned on success.
    pub detail: Option<String>,
    /// Sanitized error message returned on failure.
    pub error: Option<String>,
    /// Non-fatal plugin autoload warnings collected while resolving connectors.
    pub warnings: Vec<PluginLoadWarning>,
}

/// Service for managing `connections/<id>.toml` profiles and resolving runtime plugin configurations.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionService<'a> {
    store: &'a WorkspaceStore,
}

impl<'a> ConnectionService<'a> {
    /// Creates a [`ConnectionService`] bound to `store`.
    #[must_use]
    pub const fn new(store: &'a WorkspaceStore) -> Self {
        Self { store }
    }

    /// Returns the underlying [`WorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &'a WorkspaceStore {
        self.store
    }

    /// Lists all valid connections in `connections/*.toml`, sorted by `id`.
    pub fn list(&self) -> Result<Vec<ConnectionConfig>, AppError> {
        self.store.list_connections().map_err(map_config_err)
    }

    /// Loads a connection profile by safe `<id>` or explicit file path.
    pub fn get(&self, id_or_path: &str) -> Result<ConnectionConfig, AppError> {
        match self.store.load_connection(id_or_path) {
            Ok(conn) => Ok(conn),
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Err(AppError::ConnectionNotFound {
                    id: id_or_path.to_owned(),
                })
            }
            Err(err) => Err(map_config_err(err)),
        }
    }

    /// Validates and creates a new `connections/<conn.id>.toml` profile (fails if it already exists).
    pub fn create(&self, conn: &ConnectionConfig) -> Result<(), AppError> {
        validate_connection_config(conn).map_err(map_config_err)?;
        let path = self
            .store
            .paths()
            .connections_dir()
            .join(format!("{}.toml", conn.id));
        if path.exists() {
            return Err(AppError::InvalidInput(format!(
                "connection '{}' already exists",
                conn.id
            )));
        }
        self.store.save_connection(conn).map_err(map_config_err)
    }

    /// Validates and atomically persists `connections/<conn.id>.toml` (creating or updating it).
    pub fn save(&self, conn: &ConnectionConfig) -> Result<(), AppError> {
        self.store.save_connection(conn).map_err(map_config_err)
    }

    /// Deletes `connections/<id>.toml`, returning `Ok(true)` if removed or `Ok(false)` if absent.
    pub fn delete(&self, id: &str) -> Result<bool, AppError> {
        self.store.delete_connection(id).map_err(map_config_err)
    }

    /// Validates `conn` and rejects any schema-declared secret field present in `conn.config`.
    pub fn validate_against_schema(
        &self,
        conn: &ConnectionConfig,
        schema: &ConfigSchema,
    ) -> Result<(), AppError> {
        validate_connection_config(conn).map_err(map_config_err)?;
        let secret_paths = schema.secret_field_paths()?;
        for secret_path in secret_paths {
            if config_has_dot_path(conn, &secret_path) {
                return Err(AppError::PlaintextSecretRejected {
                    field: format!("config.{secret_path}"),
                    reason: String::from(
                        "schema-marked secret field must not be provided in plaintext config; use secrets.<field> with a SecretRef",
                    ),
                });
            }
        }
        Ok(())
    }

    /// Builds a sanitized, redacted JSON representation of `conn.config` suitable for `scan_spec.json`.
    pub fn build_redacted_config(
        conn: &ConnectionConfig,
        schema: Option<&ConfigSchema>,
    ) -> Result<Value, AppError> {
        let mut redacted = config_table_to_json(conn)?;
        sanitize_json_strings(&mut redacted);

        for dot_path in conn.secrets.keys() {
            let slot = prepare_json_dot_path_slot(&mut redacted, dot_path)?;
            if matches!(slot, Value::Object(_)) {
                return Err(AppError::InvalidInput(format!(
                    "structural conflict at '{dot_path}': redacted config contains an object at secret path"
                )));
            }
            *slot = Value::String(String::from(REDACTED_MARKER));
        }

        if let Some(schema) = schema {
            for dot_path in schema.secret_field_paths()? {
                if conn.secrets.contains_key(&dot_path) {
                    continue;
                }
                if let Some(slot) = lookup_json_dot_path_mut(&mut redacted, &dot_path) {
                    if matches!(slot, Value::Object(_)) {
                        return Err(AppError::InvalidInput(format!(
                            "structural conflict at '{dot_path}': redacted config contains an object at secret path"
                        )));
                    }
                    *slot = Value::String(String::from(REDACTED_MARKER));
                }
            }
        }

        Ok(redacted)
    }

    /// Validates `conn`, resolves all [`SecretRef`] entries into an ephemeral [`ResolvedPluginConfig`],
    /// validates the merged JSON against `schema` (when provided), and zeroizes intermediate JSON state.
    pub fn resolve_runtime_config(
        &self,
        conn: &ConnectionConfig,
        schema: Option<&ConfigSchema>,
        resolver: &SecretResolver<'_>,
    ) -> Result<ResolvedPluginConfig, AppError> {
        if let Some(schema) = schema {
            self.validate_against_schema(conn, schema)?;
        } else {
            validate_connection_config(conn).map_err(map_config_err)?;
        }

        let config_redacted = Self::build_redacted_config(conn, schema)?;
        let mut runtime_guard = ZeroizingJsonGuard(config_table_to_json(conn)?);

        for (dot_path, secret_ref) in &conn.secrets {
            let mut secret = resolver.resolve(&conn.id, dot_path, secret_ref)?;
            let slot = prepare_json_dot_path_slot(&mut runtime_guard.0, dot_path)?;
            if matches!(slot, Value::Object(_)) {
                return Err(AppError::InvalidInput(format!(
                    "structural conflict at '{dot_path}': config defines an object at secret path"
                )));
            }
            *slot = Value::String(std::mem::take(&mut *secret));
        }

        if let Some(schema) = schema
            && let Err(err) = schema.validate_value(&runtime_guard.0)
        {
            return Err(match err {
                PluginError::ConfigValidationFailed(errors) => {
                    AppError::Plugin(PluginError::ConfigValidationFailed(
                        sanitize_schema_validation_errors(errors, conn, schema, &runtime_guard.0),
                    ))
                }
                other => AppError::Plugin(other),
            });
        }

        let runtime_config_json =
            Zeroizing::new(serde_json::to_string(&runtime_guard.0).map_err(|err| {
                AppError::InvalidInput(format!("failed to serialize resolved plugin config: {err}"))
            })?);
        drop(runtime_guard);

        Ok(ResolvedPluginConfig {
            plugin_id: conn.plugin_id.clone(),
            connection_id: conn.id.clone(),
            runtime_config_json,
            config_redacted,
        })
    }

    /// Tests connectivity for `id_or_path` against an already-populated [`ConnectorRegistry`]
    /// and [`SecretResolver`], returning sanitized `detail`/`error` text.
    pub fn test_connection_with_registry(
        &self,
        id_or_path: &str,
        registry: &ConnectorRegistry,
        secret_resolver: &SecretResolver<'_>,
    ) -> Result<ConnectionTestReport, AppError> {
        let conn = self.get(id_or_path)?;
        self.test_loaded_connection(conn, registry, secret_resolver, Vec::new())
    }

    /// Tests connectivity for `id_or_path` by keylessly indexing enabled workspace connectors
    /// without loading `.adspack` files and unlocking the workspace vault key only when needed
    /// for an unblocked connector.
    pub fn test_connection_keyless(
        &self,
        id_or_path: &str,
        passphrase: Option<&str>,
        keystore: Option<&dyn OsKeystoreBackend>,
    ) -> Result<ConnectionTestReport, AppError> {
        let conn = self.get(id_or_path)?;
        let loaded = autoload_workspace_connectors_keyless(self.store)?;
        if !loaded.registry.has_plugin(&conn.plugin_id) {
            return Err(AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            });
        }

        let needs_vault = !loaded.registry.is_blocked(&conn.plugin_id)
            && conn
                .secrets
                .values()
                .any(|secret_ref| matches!(secret_ref, SecretRef::Vault { .. }));
        let secret_resolver = if needs_vault {
            let key_handle = open_workspace_key(self.store, passphrase, keystore)?;
            let vault = SecretVaultService::from_key_handle(self.store, &key_handle);
            SecretResolver::new().with_vault(vault)
        } else {
            SecretResolver::new()
        };

        self.test_loaded_connection(conn, &loaded.registry, &secret_resolver, loaded.warnings)
    }

    /// Lists direct children (or top-level roots when `request.parent_key` is `None`) for
    /// `id_or_path` against an already-populated [`ConnectorRegistry`] and [`SecretResolver`].
    pub fn list_children_with_registry(
        &self,
        id_or_path: &str,
        request: &ConnectorListRequest,
        registry: &ConnectorRegistry,
        secret_resolver: &SecretResolver<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, AppError> {
        let conn = self.get(id_or_path)?;
        self.list_loaded_connection(conn, request, registry, secret_resolver, cancel)
    }

    /// Lists direct children for `id_or_path` by keylessly indexing enabled workspace connectors
    /// without loading `.adspack` files.
    ///
    /// Security ordering:
    /// 1. Checks connector installation and `!is_blocked` **before** touching the Vault/passphrase.
    /// 2. Unlocks the workspace key only when the connection uses `SecretRef::Vault(...)` for an
    ///    unblocked connector (returning `AppErrorCode::PassphraseRequired` without network I/O
    ///    when a passphrase is required and absent).
    /// 3. Validates `request` and `parent_key` against the connection's root bounds before opening
    ///    the connector or making any remote request.
    pub fn list_children_keyless(
        &self,
        id_or_path: &str,
        request: &ConnectorListRequest,
        passphrase: Option<&str>,
        keystore: Option<&dyn OsKeystoreBackend>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, AppError> {
        let conn = self.get(id_or_path)?;
        let loaded = autoload_workspace_connectors_keyless(self.store)?;
        if !loaded.registry.has_plugin(&conn.plugin_id) {
            return Err(AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            });
        }
        if loaded.registry.is_blocked(&conn.plugin_id) {
            // Delegate to open_loaded_connection without touching Vault/passphrase so the exact
            // IsolationPolicyViolation reason is returned.
            let empty_resolver = SecretResolver::new();
            let _ = loaded
                .registry
                .open_loaded_connection(self, conn, &empty_resolver)?;
            unreachable!("blocked connector must fail in open_loaded_connection");
        }

        let _ = validate_and_normalize_list_request(request).map_err(|err| {
            AppError::InvalidInput(sanitize_error_or_detail_text(&err.to_string()))
        })?;
        validate_parent_key_within_connection(&conn, request.parent_key.as_deref())?;

        let needs_vault = conn
            .secrets
            .values()
            .any(|secret_ref| matches!(secret_ref, SecretRef::Vault { .. }));
        let secret_resolver = if needs_vault {
            let key_handle = open_workspace_key(self.store, passphrase, keystore)?;
            let vault = SecretVaultService::from_key_handle(self.store, &key_handle);
            SecretResolver::new().with_vault(vault)
        } else {
            SecretResolver::new()
        };

        self.list_validated_connection(conn, request, &loaded.registry, &secret_resolver, cancel)
    }

    fn list_loaded_connection(
        self,
        conn: ConnectionConfig,
        request: &ConnectorListRequest,
        registry: &ConnectorRegistry,
        secret_resolver: &SecretResolver<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, AppError> {
        if !registry.has_plugin(&conn.plugin_id) {
            return Err(AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            });
        }
        if registry.is_blocked(&conn.plugin_id) {
            let _ = registry.open_loaded_connection(&self, conn, secret_resolver)?;
            unreachable!("blocked connector must fail in open_loaded_connection");
        }

        let _ = validate_and_normalize_list_request(request).map_err(|err| {
            AppError::InvalidInput(sanitize_error_or_detail_text(&err.to_string()))
        })?;
        validate_parent_key_within_connection(&conn, request.parent_key.as_deref())?;

        self.list_validated_connection(conn, request, registry, secret_resolver, cancel)
    }

    fn list_validated_connection(
        self,
        conn: ConnectionConfig,
        request: &ConnectorListRequest,
        registry: &ConnectorRegistry,
        secret_resolver: &SecretResolver<'_>,
        cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> Result<ConnectorListPage, AppError> {
        let opened = registry.open_loaded_connection(&self, conn, secret_resolver)?;
        if !opened.adapter.capabilities().supports_list_children() {
            return Err(AppError::InvalidInput(format!(
                "connector plugin '{}' does not support list_children (CAP_LIST_CHILDREN)",
                opened.plugin_id
            )));
        }

        opened
            .adapter
            .list_children(request, cancel)
            .map_err(map_connector_list_error)
    }

    fn test_loaded_connection(
        self,
        conn: ConnectionConfig,
        registry: &ConnectorRegistry,
        secret_resolver: &SecretResolver<'_>,
        warnings: Vec<PluginLoadWarning>,
    ) -> Result<ConnectionTestReport, AppError> {
        if !registry.has_plugin(&conn.plugin_id) {
            return Err(AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            });
        }
        let opened = registry.open_loaded_connection(&self, conn, secret_resolver)?;
        let started = Instant::now();
        let test_res = opened.adapter.test_connection(None);
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match test_res {
            Ok(detail) => Ok(ConnectionTestReport {
                connection_id: opened.connection_id,
                plugin_id: opened.plugin_id,
                ok: true,
                latency_ms,
                detail: Some(sanitize_error_or_detail_text(&detail)),
                error: None,
                warnings,
            }),
            Err(err) => Ok(ConnectionTestReport {
                connection_id: opened.connection_id,
                plugin_id: opened.plugin_id,
                ok: false,
                latency_ms,
                detail: None,
                error: Some(sanitize_error_or_detail_text(&err.to_string())),
                warnings,
            }),
        }
    }
}

fn map_config_err(err: ConfigError) -> AppError {
    match err {
        ConfigError::PlaintextSecretRejected { field, reason } => {
            AppError::PlaintextSecretRejected { field, reason }
        }
        other => AppError::Config(other),
    }
}

fn map_connector_list_error(err: ConnectorOpError) -> AppError {
    match err {
        ConnectorOpError::InvalidArgument(msg) | ConnectorOpError::Unsupported(msg) => {
            AppError::InvalidInput(sanitize_error_or_detail_text(&msg))
        }
        ConnectorOpError::Cancelled => AppError::DataSource(DataSourceError::Cancelled),
        ConnectorOpError::PermissionDenied(msg) | ConnectorOpError::AuthFailed(msg) => {
            AppError::DataSource(DataSourceError::PermissionDenied(
                sanitize_error_or_detail_text(&msg),
            ))
        }
        ConnectorOpError::CursorInvalid(msg) => AppError::DataSource(
            DataSourceError::CursorInvalid(sanitize_error_or_detail_text(&msg)),
        ),
        other => AppError::DataSource(DataSourceError::Io(sanitize_error_or_detail_text(
            &other.to_string(),
        ))),
    }
}

fn sanitize_schema_validation_errors(
    mut errors: Vec<String>,
    conn: &ConnectionConfig,
    schema: &ConfigSchema,
    runtime_val: &Value,
) -> Vec<String> {
    let mut secret_pointers: Vec<String> = conn
        .secrets
        .keys()
        .map(|dot_path| format!("/{}", dot_path.replace('.', "/")))
        .collect();
    if let Ok(schema_paths) = schema.secret_field_paths() {
        for dot_path in schema_paths {
            let pointer = format!("/{}", dot_path.replace('.', "/"));
            if !secret_pointers.contains(&pointer) {
                secret_pointers.push(pointer);
            }
        }
    }

    let mut secret_json_literals: Vec<Zeroizing<String>> = Vec::new();
    for dot_path in conn.secrets.keys() {
        if let Some(Value::String(secret)) = lookup_json_dot_path(runtime_val, dot_path)
            && !secret.is_empty()
            && let Ok(encoded) = serde_json::to_string(secret)
        {
            secret_json_literals.push(Zeroizing::new(encoded));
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
        for secret_json in &secret_json_literals {
            if scrubbed.contains(secret_json.as_str()) {
                scrubbed = Zeroizing::new(scrubbed.replace(secret_json.as_str(), "\"[REDACTED]\""));
            }
        }
        *err_msg = std::mem::take(&mut *scrubbed);
    }

    errors
}

fn config_table_to_json(conn: &ConnectionConfig) -> Result<Value, AppError> {
    let val = serde_json::to_value(&conn.config).map_err(|err| {
        AppError::InvalidInput(format!(
            "failed to convert connection config to JSON: {err}"
        ))
    })?;
    if !val.is_object() {
        return Err(AppError::InvalidInput(String::from(
            "connection config root must serialize to a JSON object",
        )));
    }
    Ok(val)
}

fn sanitize_json_strings(val: &mut Value) {
    match val {
        Value::String(s) => {
            if let Cow::Owned(sanitized) = sanitize_connection_string(s) {
                *s = sanitized;
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_json_strings(item);
            }
        }
        Value::Object(map) => {
            for child in map.values_mut() {
                sanitize_json_strings(child);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn config_has_dot_path(conn: &ConnectionConfig, dot_path: &str) -> bool {
    let mut segments = dot_path.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let Some(mut current) = conn.config.get(first) else {
        return false;
    };
    for seg in segments {
        let Some(table) = current.as_table() else {
            return false;
        };
        let Some(next) = table.get(seg) else {
            return false;
        };
        current = next;
    }
    true
}

fn lookup_json_dot_path<'a>(root: &'a Value, dot_path: &str) -> Option<&'a Value> {
    let mut segments = dot_path.split('.');
    let first = segments.next()?;
    let mut current = root.as_object()?.get(first)?;
    for seg in segments {
        current = current.as_object()?.get(seg)?;
    }
    Some(current)
}

fn lookup_json_dot_path_mut<'a>(root: &'a mut Value, dot_path: &str) -> Option<&'a mut Value> {
    let mut segments = dot_path.split('.');
    let first = segments.next()?;
    let mut current = root.as_object_mut()?.get_mut(first)?;
    for seg in segments {
        current = current.as_object_mut()?.get_mut(seg)?;
    }
    Some(current)
}

fn prepare_json_dot_path_slot<'a>(
    root: &'a mut Value,
    dot_path: &str,
) -> Result<&'a mut Value, AppError> {
    if dot_path.is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "secret dot-path must not be empty",
        )));
    }
    let segments: Vec<&str> = dot_path.split('.').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return Err(AppError::InvalidInput(format!(
            "invalid secret dot-path '{dot_path}': empty segment"
        )));
    }

    let mut current = root;
    let last_idx = segments.len() - 1;
    for seg in &segments[..last_idx] {
        let Value::Object(map) = current else {
            return Err(AppError::InvalidInput(format!(
                "structural conflict at '{dot_path}': intermediate value before '{seg}' is not an object"
            )));
        };
        let entry = map
            .entry((*seg).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            return Err(AppError::InvalidInput(format!(
                "structural conflict at '{dot_path}': intermediate key '{seg}' is not an object"
            )));
        }
        current = entry;
    }

    let Value::Object(map) = current else {
        return Err(AppError::InvalidInput(format!(
            "structural conflict at '{dot_path}': target parent is not an object"
        )));
    };
    let last = segments[last_idx];
    Ok(map.entry(last.to_owned()).or_insert(Value::Null))
}

#[cfg(test)]
mod tests {
    use ads_config::{CONFIG_SCHEMA_VERSION, ConnectionConfig, WorkspaceStore};
    use ads_plugin::ConfigSchema;
    use ads_reveal::InMemoryKeystoreBackend;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{ConnectionService, zeroize_json_value};
    use crate::error::AppError;
    use crate::secrets::{SecretResolver, SecretVaultService, open_workspace_key};

    fn test_schema() -> ConfigSchema {
        ConfigSchema::from_value(json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "auth": {
                    "type": "object",
                    "properties": {
                        "username": { "type": "string" },
                        "api_key": {
                            "type": "string",
                            "x-ads-widget": "secret"
                        }
                    },
                    "required": ["username", "api_key"]
                }
            },
            "required": ["url", "auth"]
        }))
        .expect("valid test schema")
    }

    fn base_connection() -> ConnectionConfig {
        serde_json::from_value(json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "id": "pg-prod",
            "plugin_id": "org.angryscan.postgres",
            "description": "Prod DB",
            "config": {
                "url": "postgres://db.internal:5432/app",
                "auth": {
                    "username": "svc"
                }
            },
            "secrets": {
                "auth.api_key": "vault:pg_api_key"
            }
        }))
        .expect("valid ConnectionConfig JSON")
    }

    #[test]
    fn crud_lifecycle_create_rejects_duplicate_and_get_maps_missing() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        let svc = ConnectionService::new(&store);

        let missing = svc.get("absent").expect_err("missing connection");
        assert!(matches!(missing, AppError::ConnectionNotFound { .. }));
        assert_eq!(svc.list().expect("list empty").len(), 0);

        let conn = base_connection();
        svc.create(&conn).expect("create");
        let dup = svc.create(&conn).expect_err("duplicate create must fail");
        assert!(matches!(dup, AppError::InvalidInput(_)));

        let mut updated = conn.clone();
        updated.description = Some(String::from("Updated"));
        svc.save(&updated).expect("save update");

        let fetched = svc.get("pg-prod").expect("get");
        assert_eq!(fetched.description.as_deref(), Some("Updated"));
        assert_eq!(svc.list().expect("list").len(), 1);
        assert!(svc.delete("pg-prod").expect("delete"));
        assert!(!svc.delete("pg-prod").expect("delete absent"));
    }

    #[test]
    fn schema_validation_rejects_plaintext_secret_in_nested_config() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        let svc = ConnectionService::new(&store);
        let schema = test_schema();

        let conn: ConnectionConfig = serde_json::from_value(json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "id": "pg-prod",
            "plugin_id": "org.angryscan.postgres",
            "config": {
                "url": "postgres://db.internal:5432/app",
                "auth": {
                    "username": "svc",
                    "api_key": "plaintext-leak"
                }
            },
            "secrets": {}
        }))
        .expect("valid ConnectionConfig JSON");

        let err = svc
            .validate_against_schema(&conn, &schema)
            .expect_err("must reject plaintext secret in schema-marked path");
        assert!(matches!(err, AppError::PlaintextSecretRejected { .. }));
        assert!(!err.to_string().contains("plaintext-leak"));
    }

    #[test]
    fn resolve_runtime_config_merges_secrets_redacts_debug_and_validates_schema() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        let keystore = InMemoryKeystoreBackend::new();
        let key_handle = open_workspace_key(&store, None, Some(&keystore)).expect("open key");
        let vault = SecretVaultService::from_key_handle(&store, &key_handle);
        vault
            .set("pg_api_key", "super-secret-api-key")
            .expect("set vault secret");

        let svc = ConnectionService::new(&store);
        let schema = test_schema();
        let conn = base_connection();
        let secret_resolver = SecretResolver::new().with_vault(vault);

        let resolved = svc
            .resolve_runtime_config(&conn, Some(&schema), &secret_resolver)
            .expect("resolve runtime config");

        assert_eq!(resolved.plugin_id, "org.angryscan.postgres");
        assert_eq!(resolved.connection_id, "pg-prod");
        assert!(!format!("{resolved:?}").contains("super-secret-api-key"));
        assert!(format!("{resolved:?}").contains("[REDACTED]"));

        assert_eq!(
            resolved.config_redacted,
            json!({
                "url": "postgres://db.internal:5432/app",
                "auth": {
                    "username": "svc",
                    "api_key": "[REDACTED]"
                }
            })
        );

        let parsed: Value =
            serde_json::from_str(&resolved.runtime_config_json).expect("valid runtime JSON");
        assert_eq!(
            parsed,
            json!({
                "url": "postgres://db.internal:5432/app",
                "auth": {
                    "username": "svc",
                    "api_key": "super-secret-api-key"
                }
            })
        );
    }

    #[test]
    fn zeroize_json_value_clears_all_nested_strings() {
        let mut val = json!({
            "a": "secret1",
            "b": ["secret2", {"c": "secret3"}],
            "n": 42
        });
        zeroize_json_value(&mut val);
        assert_eq!(val["a"], "");
        assert_eq!(val["b"][0], "");
        assert_eq!(val["b"][1]["c"], "");
        assert_eq!(val["n"], 42);
    }

    #[test]
    fn schema_validation_errors_do_not_leak_resolved_secrets() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        let keystore = InMemoryKeystoreBackend::new();
        let key_handle = open_workspace_key(&store, None, Some(&keystore)).expect("open key");
        let vault = SecretVaultService::from_key_handle(&store, &key_handle);
        vault
            .set("pg_api_key", "short-secret-leak")
            .expect("set vault secret");

        let svc = ConnectionService::new(&store);
        let conn = base_connection();
        let secret_resolver = SecretResolver::new().with_vault(vault);

        let field_schema = ConfigSchema::from_value(json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "auth": {
                    "type": "object",
                    "properties": {
                        "username": { "type": "string" },
                        "api_key": {
                            "type": "string",
                            "minLength": 32,
                            "pattern": "^tok_[0-9]+$",
                            "x-ads-widget": "secret"
                        }
                    },
                    "required": ["username", "api_key"]
                }
            },
            "required": ["url", "auth"]
        }))
        .expect("valid field schema");

        let err = svc
            .resolve_runtime_config(&conn, Some(&field_schema), &secret_resolver)
            .expect_err("short/non-matching secret must fail validation");
        let msg = err.to_string();
        assert!(!msg.contains("short-secret-leak"), "secret leaked: {msg}");
        assert!(msg.contains("/auth/api_key: secret field failed schema validation"));

        let root_anyof_schema = ConfigSchema::from_value(json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "auth": {
                    "type": "object",
                    "properties": {
                        "username": { "type": "string" },
                        "api_key": {
                            "type": "string",
                            "x-ads-widget": "secret"
                        }
                    }
                }
            },
            "anyOf": [
                { "required": ["missing_a"] },
                { "required": ["missing_b"] }
            ]
        }))
        .expect("valid anyOf schema");

        let anyof_err = svc
            .resolve_runtime_config(&conn, Some(&root_anyof_schema), &secret_resolver)
            .expect_err("root anyOf failure");
        let anyof_msg = anyof_err.to_string();
        assert!(
            !anyof_msg.contains("short-secret-leak"),
            "secret leaked in anyOf error: {anyof_msg}"
        );
        assert!(anyof_msg.contains("[REDACTED]"));
    }

    #[test]
    fn connection_service_maps_all_plaintext_rejections_uniformly() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        let svc = ConnectionService::new(&store);

        let embedded_uri_conn: ConnectionConfig = serde_json::from_value(json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "id": "pg-uri",
            "plugin_id": "org.angryscan.postgres",
            "config": {
                "url": "postgres://alice:s3cr3t@db.internal:5432/app"
            },
            "secrets": {}
        }))
        .expect("conn");

        assert!(matches!(
            svc.create(&embedded_uri_conn),
            Err(AppError::PlaintextSecretRejected { .. })
        ));
        assert!(matches!(
            svc.save(&embedded_uri_conn),
            Err(AppError::PlaintextSecretRejected { .. })
        ));
        assert!(matches!(
            svc.resolve_runtime_config(&embedded_uri_conn, None, &SecretResolver::new()),
            Err(AppError::PlaintextSecretRejected { .. })
        ));

        let raw_toml = r#"
schema_version = 1
id = "raw"
plugin_id = "org.angryscan.postgres"

[secrets]
password = "raw-secret-value"
"#;
        std::fs::write(store.paths().connections_dir().join("raw.toml"), raw_toml)
            .expect("write raw.toml");
        let get_err = svc.get("raw").expect_err("must reject raw secret");
        assert!(matches!(get_err, AppError::PlaintextSecretRejected { .. }));
        assert!(!get_err.to_string().contains("raw-secret-value"));
    }

    #[test]
    fn build_redacted_config_does_not_materialize_absent_optional_schema_secrets() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        let svc = ConnectionService::new(&store);

        let schema = ConfigSchema::from_value(json!({
            "type": "object",
            "properties": {
                "url": { "type": "string" },
                "proxy": {
                    "oneOf": [
                        { "type": "boolean" },
                        {
                            "type": "object",
                            "properties": {
                                "password": {
                                    "type": "string",
                                    "x-ads-widget": "secret"
                                }
                            }
                        }
                    ],
                    "properties": {
                        "password": {
                            "type": "string",
                            "x-ads-widget": "secret"
                        }
                    }
                }
            },
            "required": ["url"]
        }))
        .expect("valid schema");

        let conn_no_proxy: ConnectionConfig = serde_json::from_value(json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "id": "no-proxy",
            "plugin_id": "org.angryscan.http",
            "config": {
                "url": "https://api.example"
            },
            "secrets": {}
        }))
        .expect("conn");
        let resolved = svc
            .resolve_runtime_config(&conn_no_proxy, Some(&schema), &SecretResolver::new())
            .expect("resolve without optional proxy");
        assert_eq!(
            resolved.config_redacted,
            json!({ "url": "https://api.example" })
        );

        let conn_scalar_proxy: ConnectionConfig = serde_json::from_value(json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "id": "scalar-proxy",
            "plugin_id": "org.angryscan.http",
            "config": {
                "url": "https://api.example",
                "proxy": false
            },
            "secrets": {}
        }))
        .expect("conn");
        let resolved_scalar = svc
            .resolve_runtime_config(&conn_scalar_proxy, Some(&schema), &SecretResolver::new())
            .expect("resolve with scalar proxy=false");
        assert_eq!(
            resolved_scalar.config_redacted,
            json!({ "url": "https://api.example", "proxy": false })
        );

        let conn_present_secret: ConnectionConfig = serde_json::from_value(json!({
            "schema_version": CONFIG_SCHEMA_VERSION,
            "id": "present-secret",
            "plugin_id": "org.angryscan.http",
            "config": {
                "url": "https://api.example",
                "proxy": { "password": "leak" }
            },
            "secrets": {}
        }))
        .expect("conn");
        let redacted =
            ConnectionService::build_redacted_config(&conn_present_secret, Some(&schema))
                .expect("redacted");
        assert_eq!(
            redacted,
            json!({
                "url": "https://api.example",
                "proxy": { "password": "[REDACTED]" }
            })
        );
    }
}

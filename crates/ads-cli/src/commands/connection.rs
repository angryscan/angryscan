//! `angryscan connection <list|show|create|delete|test>` command definitions and handlers.

use std::collections::BTreeMap;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

use ads_app::{
    AppError, ConnectionConfig, ConnectionService, SecretRef, SecretResolver, SecretVaultService,
    autoload_workspace_connectors_keyless, open_workspace_key,
};
use ads_config::{CONFIG_SCHEMA_VERSION, ConfigError};
use ads_types::{sanitize_connection_string, sanitize_uri};
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, localize_and_emit_app_hint, open_workspace_store,
    parse_cli_scalar, passphrase_from_env, print_json, resolve_localizer,
};

/// `angryscan connection` command container.
#[derive(Debug, Args)]
pub struct ConnectionArgs {
    /// Pack and public key overrides (accepted for global flag consistency).
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,

    /// Connection profile operation.
    #[command(subcommand)]
    pub command: ConnectionCommand,
}

/// Subcommands under `angryscan connection`.
#[derive(Debug, Subcommand)]
pub enum ConnectionCommand {
    /// List connection profiles in `<workspace>/connections/*.toml`.
    List,
    /// Show a connection profile by `<ID>` or explicit `.toml` file path (never resolves secrets).
    Show {
        /// Connection ID or path to a `.toml` connection file.
        #[arg(value_name = "ID_OR_PATH")]
        id_or_path: String,
    },
    /// Create and persist `<workspace>/connections/<ID>.toml`.
    Create {
        /// Safe connection profile identifier.
        #[arg(value_name = "ID")]
        id: String,
        /// Target connector plugin identifier (`^[A-Za-z0-9._-]+$`).
        #[arg(long = "plugin", required = true, value_name = "PLUGIN_ID")]
        plugin_id: String,
        /// Optional human-readable description.
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Non-secret connector parameter (`KEY=VAL`, supports dotted keys; repeatable).
        #[arg(long = "param", action = clap::ArgAction::Append, value_name = "KEY=VAL")]
        params: Vec<String>,
        /// Non-secret connector config object as inline JSON or `@path/to/config.json`.
        #[arg(long = "config-json", value_name = "JSON_OR_@FILE")]
        config_json: Option<String>,
        /// Secret field mapping (`FIELD=REF` where `REF` is `vault:<k>`, `env:<V>`, `file:<p>`, or `prompt`; repeatable).
        #[arg(long = "secret", action = clap::ArgAction::Append, value_name = "FIELD=REF")]
        secrets: Vec<String>,
    },
    /// Delete `<workspace>/connections/<ID>.toml`.
    Delete {
        /// Safe connection profile identifier.
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Test connectivity for a connection profile without loading `.adspack` files.
    Test {
        /// Connection ID or path to a `.toml` connection file.
        #[arg(value_name = "ID_OR_PATH")]
        id_or_path: String,
    },
}

#[derive(Debug, Serialize)]
struct ConnectionCreatedJson {
    id: String,
    path: String,
    connection: ConnectionConfig,
}

#[derive(Debug, Serialize)]
struct ConnectionDeletedJson {
    id: String,
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct ConnectionTestJson {
    connection_id: String,
    plugin_id: String,
    ok: bool,
    latency_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Executes `angryscan connection <subcommand>`.
pub fn execute_connection(global: &GlobalArgs, args: ConnectionArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));
    let svc = ConnectionService::new(&store);

    match args.command {
        ConnectionCommand::List => cmd_list(svc, global, &localizer)?,
        ConnectionCommand::Show { id_or_path } => cmd_show(svc, &id_or_path, global, &localizer)?,
        ConnectionCommand::Create {
            id,
            plugin_id,
            description,
            params,
            config_json,
            secrets,
        } => cmd_create(
            svc,
            global,
            &localizer,
            id,
            plugin_id,
            description,
            config_json.as_deref(),
            &params,
            &secrets,
        )?,
        ConnectionCommand::Delete { id } => cmd_delete(svc, &id, global, &localizer)?,
        ConnectionCommand::Test { id_or_path } => {
            return cmd_test(svc, &id_or_path, global, &localizer);
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_list(
    svc: ConnectionService<'_>,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let connections = svc
        .list()
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&connections);
    }
    if connections.is_empty() {
        println!("no connections found");
        return Ok(());
    }
    println!(
        "{:<20} {:<26} {:<24} DESCRIPTION",
        "ID", "PLUGIN", "SECRETS"
    );
    for conn in &connections {
        let secrets = if conn.secrets.is_empty() {
            String::from("-")
        } else {
            conn.secrets
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let desc = conn.description.as_deref().unwrap_or("-");
        println!(
            "{:<20} {:<26} {:<24} {}",
            conn.id, conn.plugin_id, secrets, desc
        );
    }
    Ok(())
}

fn cmd_show(
    svc: ConnectionService<'_>,
    id_or_path: &str,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = svc
        .get(id_or_path)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&conn);
    }
    println!("id: {}", conn.id);
    println!("plugin_id: {}", conn.plugin_id);
    if let Some(desc) = &conn.description {
        println!("description: {desc}");
    }
    println!("config:");
    if conn.config.is_empty() {
        println!("  (none)");
    } else {
        for (k, v) in &conn.config {
            println!("  {k}: {v}");
        }
    }
    println!("secrets:");
    if conn.secrets.is_empty() {
        println!("  (none)");
    } else {
        for (k, v) in &conn.secrets {
            println!("  {k}: {v}");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_create(
    svc: ConnectionService<'_>,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
    id: String,
    plugin_id: String,
    description: Option<String>,
    config_json: Option<&str>,
    params: &[String],
    secrets: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = build_connection_config(
        id.clone(),
        plugin_id,
        description,
        config_json,
        params,
        secrets,
    )
    .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    svc.create(&conn)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

    let path = svc
        .store()
        .paths()
        .connections_dir()
        .join(format!("{id}.toml"));
    if global.json {
        return print_json(&ConnectionCreatedJson {
            id,
            path: path.display().to_string(),
            connection: conn,
        });
    }
    println!("created connection '{id}' at {}", path.display());
    Ok(())
}

fn cmd_delete(
    svc: ConnectionService<'_>,
    id: &str,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let deleted = svc
        .delete(id)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if !deleted {
        return Err(localize_and_emit_app_hint(
            AppError::ConnectionNotFound { id: id.to_owned() },
            localizer,
        ));
    }
    if global.json {
        return print_json(&ConnectionDeletedJson {
            id: id.to_owned(),
            deleted: true,
        });
    }
    println!("deleted connection '{id}'");
    Ok(())
}

fn cmd_test(
    svc: ConnectionService<'_>,
    id_or_path: &str,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> CmdResult {
    let conn = svc
        .get(id_or_path)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

    let loaded = autoload_workspace_connectors_keyless(svc.store())
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if !global.quiet {
        for warning in &loaded.warnings {
            eprintln!("warning: {warning}");
        }
    }

    if !loaded.registry.has_plugin(&conn.plugin_id) {
        return Err(localize_and_emit_app_hint(
            AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            },
            localizer,
        ));
    }

    let needs_vault = !loaded.registry.is_blocked(&conn.plugin_id)
        && conn
            .secrets
            .values()
            .any(|secret_ref| matches!(secret_ref, SecretRef::Vault { .. }));
    let secret_resolver = if needs_vault {
        let passphrase = passphrase_from_env();
        let key_handle =
            open_workspace_key(svc.store(), passphrase.as_deref().map(String::as_str), None)
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        let vault = SecretVaultService::from_key_handle(svc.store(), &key_handle);
        SecretResolver::new().with_vault(vault)
    } else {
        SecretResolver::new()
    };

    let opened = loaded
        .registry
        .open_loaded_connection(&svc, conn, &secret_resolver)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

    let started = Instant::now();
    let test_res = opened.adapter.test_connection(None);
    let latency_ms = started.elapsed().as_millis();

    match test_res {
        Ok(detail) => {
            let sanitized_detail = sanitize_detail_text(&detail);
            if global.json {
                print_json(&ConnectionTestJson {
                    connection_id: opened.connection_id,
                    plugin_id: opened.plugin_id,
                    ok: true,
                    latency_ms,
                    detail: Some(sanitized_detail),
                    error: None,
                })?;
            } else if sanitized_detail.is_empty() {
                println!(
                    "connection '{}' ({}) ok ({latency_ms} ms)",
                    opened.connection_id, opened.plugin_id
                );
            } else {
                println!(
                    "connection '{}' ({}) ok ({latency_ms} ms): {sanitized_detail}",
                    opened.connection_id, opened.plugin_id
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            let sanitized_err = sanitize_detail_text(&err.to_string());
            if global.json {
                print_json(&ConnectionTestJson {
                    connection_id: opened.connection_id,
                    plugin_id: opened.plugin_id,
                    ok: false,
                    latency_ms,
                    detail: None,
                    error: Some(sanitized_err),
                })?;
            } else {
                eprintln!(
                    "connection '{}' ({}) failed ({latency_ms} ms): {sanitized_err}",
                    opened.connection_id, opened.plugin_id
                );
            }
            Ok(ExitCode::from(1))
        }
    }
}

fn leading_uri_end(text: &str) -> Option<usize> {
    let sep_pos = text.find("://")?;
    let scheme = &text[..sep_pos];
    let mut scheme_bytes = scheme.bytes();
    let first = scheme_bytes.next()?;
    if !first.is_ascii_alphabetic()
        || !scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let bytes = text.as_bytes();
    let mut uri_end = sep_pos + 3;
    while uri_end < bytes.len() {
        let b = bytes[uri_end];
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b')' | b']' | b'>' | b',') {
            break;
        }
        uri_end += 1;
    }
    Some(uri_end)
}

fn append_sanitized_embedded_uris(text: &str, out: &mut String) {
    if !text.contains("://") {
        out.push_str(text);
        return;
    }

    let bytes = text.as_bytes();
    let mut cursor = 0usize;
    while let Some(rel_pos) = text[cursor..].find("://") {
        let sep_pos = cursor + rel_pos;
        let mut scheme_start = sep_pos;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let mut uri_end = sep_pos + 3;
        while uri_end < bytes.len() {
            let b = bytes[uri_end];
            if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b')' | b']' | b'>' | b',') {
                break;
            }
            uri_end += 1;
        }
        out.push_str(&text[cursor..scheme_start]);
        if scheme_start < sep_pos {
            let candidate = &text[scheme_start..uri_end];
            out.push_str(sanitize_uri(candidate).as_ref());
        } else {
            out.push_str(&text[scheme_start..uri_end]);
        }
        cursor = uri_end;
    }
    out.push_str(&text[cursor..]);
}

fn sanitize_detail_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(uri_end) = leading_uri_end(rest) {
        out.push_str(sanitize_uri(&rest[..uri_end]).as_ref());
        rest = &rest[uri_end..];
    }
    if !rest.is_empty() {
        let pass1 = sanitize_connection_string(rest);
        append_sanitized_embedded_uris(pass1.as_ref(), &mut out);
    }
    out
}

fn build_connection_config(
    id: String,
    plugin_id: String,
    description: Option<String>,
    config_json: Option<&str>,
    params: &[String],
    secrets: &[String],
) -> Result<ConnectionConfig, AppError> {
    let config_map = build_config_json_map(config_json, params)?;
    let config = serde_json::from_value(Value::Object(config_map)).map_err(|err| {
        AppError::InvalidInput(format!(
            "failed to convert connection config to TOML: {err}"
        ))
    })?;
    let secret_map = parse_secret_mappings(secrets).map_err(|err| match err {
        ConfigError::PlaintextSecretRejected { field, reason } => {
            AppError::PlaintextSecretRejected { field, reason }
        }
        other => AppError::Config(other),
    })?;

    Ok(ConnectionConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        id,
        plugin_id,
        description,
        config,
        secrets: secret_map,
    })
}

fn build_config_json_map(
    config_json: Option<&str>,
    params: &[String],
) -> Result<Map<String, Value>, AppError> {
    let mut root = match config_json {
        Some(raw) => parse_config_json_arg(raw)?,
        None => Map::new(),
    };

    for param in params {
        let Some((key_path, raw_val)) = param.split_once('=') else {
            return Err(AppError::InvalidInput(format!(
                "invalid --param '{param}': expected KEY=VAL"
            )));
        };
        let value = parse_cli_scalar(raw_val);
        insert_json_dot_path(&mut root, key_path, value)?;
    }

    Ok(root)
}

fn parse_config_json_arg(raw: &str) -> Result<Map<String, Value>, AppError> {
    let json_text = if let Some(path) = raw.strip_prefix('@') {
        if path.is_empty() {
            return Err(AppError::InvalidInput(String::from(
                "invalid --config-json '@': missing file path",
            )));
        }
        fs::read_to_string(path).map_err(|err| {
            AppError::InvalidInput(format!("failed to read --config-json file '{path}': {err}"))
        })?
    } else {
        raw.to_owned()
    };

    let value: Value = serde_json::from_str(&json_text)
        .map_err(|err| AppError::InvalidInput(format!("invalid --config-json payload: {err}")))?;
    let Value::Object(map) = value else {
        return Err(AppError::InvalidInput(String::from(
            "--config-json root must be a JSON object",
        )));
    };
    reject_json_nulls_in_map(&map, "")?;
    Ok(map)
}

fn reject_json_nulls(value: &Value, path: &str) -> Result<(), AppError> {
    match value {
        Value::Null => {
            let loc = if path.is_empty() { "<root>" } else { path };
            Err(AppError::InvalidInput(format!(
                "TOML connection config does not support JSON null at '{loc}'"
            )))
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child = if path.is_empty() {
                    format!("[{idx}]")
                } else {
                    format!("{path}[{idx}]")
                };
                reject_json_nulls(item, &child)?;
            }
            Ok(())
        }
        Value::Object(map) => reject_json_nulls_in_map(map, path),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn reject_json_nulls_in_map(map: &Map<String, Value>, path: &str) -> Result<(), AppError> {
    for (key, child) in map {
        let next = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        reject_json_nulls(child, &next)?;
    }
    Ok(())
}

fn insert_json_dot_path(
    root: &mut Map<String, Value>,
    dot_path: &str,
    value: Value,
) -> Result<(), AppError> {
    if dot_path.is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "--param key must not be empty",
        )));
    }
    let segments: Vec<&str> = dot_path.split('.').collect();
    if segments.iter().any(|seg| seg.trim().is_empty()) {
        return Err(AppError::InvalidInput(format!(
            "invalid --param key '{dot_path}': empty path segment"
        )));
    }

    let mut current = root;
    let last_idx = segments.len() - 1;
    for seg in &segments[..last_idx] {
        let entry = current
            .entry((*seg).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(child_map) = entry else {
            return Err(AppError::InvalidInput(format!(
                "structural conflict at --param '{dot_path}': intermediate key '{seg}' is not an object"
            )));
        };
        current = child_map;
    }
    current.insert(segments[last_idx].to_owned(), value);
    Ok(())
}

fn parse_secret_mappings(specs: &[String]) -> Result<BTreeMap<String, SecretRef>, ConfigError> {
    let mut secrets = BTreeMap::new();
    for spec in specs {
        let Some((field, raw_ref)) = spec.split_once('=') else {
            return Err(ConfigError::InvalidConfig {
                reason: String::from("invalid --secret argument: expected FIELD=REF"),
            });
        };
        if field.trim().is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: String::from("invalid --secret argument: field name must not be empty"),
            });
        }
        let parsed = SecretRef::parse(raw_ref).map_err(|err| match err {
            ConfigError::PlaintextSecretRejected { reason, .. } => {
                ConfigError::PlaintextSecretRejected {
                    field: format!("secrets.{field}"),
                    reason,
                }
            }
            other => other,
        })?;
        secrets.insert(field.to_owned(), parsed);
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{build_config_json_map, parse_secret_mappings};
    use crate::commands::common::parse_cli_scalar;
    use ads_app::SecretRef;
    use ads_config::ConfigError;

    #[test]
    fn param_scalar_parses_bool_int_float_and_preserves_strings_and_urls() {
        assert_eq!(parse_cli_scalar("true"), Value::Bool(true));
        assert_eq!(parse_cli_scalar("false"), Value::Bool(false));
        assert_eq!(parse_cli_scalar("0"), json!(0));
        assert_eq!(parse_cli_scalar("5432"), json!(5432));
        assert_eq!(parse_cli_scalar("-42"), json!(-42));
        assert_eq!(parse_cli_scalar("0.75"), json!(0.75));
        assert_eq!(parse_cli_scalar("007"), json!("007"));
        assert_eq!(
            parse_cli_scalar("postgres://db.internal:5432/app"),
            json!("postgres://db.internal:5432/app")
        );
        assert_eq!(parse_cli_scalar("db.internal"), json!("db.internal"));
    }

    #[test]
    fn config_json_and_params_merge_cleanly_and_reject_nulls_or_conflicts() {
        let tmp = TempDir::new().expect("tempdir");
        let json_path = tmp.path().join("cfg.json");
        std::fs::write(
            &json_path,
            r#"{"host":"db.internal","tls":{"enabled":false},"tags":["prod"]}"#,
        )
        .expect("write json");

        let at_arg = format!("@{}", json_path.display());
        let merged = build_config_json_map(
            Some(&at_arg),
            &[
                String::from("port=5432"),
                String::from("tls.enabled=true"),
                String::from("tls.mode=verify-full"),
            ],
        )
        .expect("merge");

        assert_eq!(
            Value::Object(merged),
            json!({
                "host": "db.internal",
                "port": 5432,
                "tags": ["prod"],
                "tls": {
                    "enabled": true,
                    "mode": "verify-full"
                }
            })
        );

        let null_err =
            build_config_json_map(Some(r#"{"a":null}"#), &[]).expect_err("null must be rejected");
        assert!(null_err.to_string().contains("null"));

        let non_obj = build_config_json_map(Some("[1, 2]"), &[])
            .expect_err("non-object root must be rejected");
        assert!(non_obj.to_string().contains("JSON object"));

        let conflict = build_config_json_map(
            Some(r#"{"tls":"disabled"}"#),
            &[String::from("tls.enabled=true")],
        )
        .expect_err("scalar/object conflict must fail");
        assert!(conflict.to_string().contains("not an object"));
    }

    #[test]
    fn parse_secret_mappings_enforces_typed_refs_without_leaking_plaintext() {
        let valid = parse_secret_mappings(&[
            String::from("password=vault:pg_pass"),
            String::from("auth.token=env:PG_TOKEN"),
            String::from("ca=file:/etc/ssl/ca.key"),
            String::from("pin=prompt"),
        ])
        .expect("valid secret mappings");
        assert_eq!(
            valid.get("password"),
            Some(&SecretRef::Vault {
                key: String::from("pg_pass")
            })
        );
        assert_eq!(valid.get("pin"), Some(&SecretRef::Prompt));

        let raw_err = parse_secret_mappings(&[String::from("password=super-secret-raw-123")])
            .expect_err("raw password must be rejected");
        assert!(matches!(
            raw_err,
            ConfigError::PlaintextSecretRejected { .. }
        ));
        assert!(!raw_err.to_string().contains("super-secret-raw-123"));

        let invalid_ref = parse_secret_mappings(&[String::from("password=vault:../bad")])
            .expect_err("invalid vault key must fail");
        assert!(matches!(invalid_ref, ConfigError::InvalidSecretRef { .. }));

        for bad_syntax in ["my-raw-secret", "=my-raw-secret", "   =my-raw-secret"] {
            let err = parse_secret_mappings(&[String::from(bad_syntax)])
                .expect_err("malformed --secret must fail");
            assert!(matches!(err, ConfigError::InvalidConfig { .. }));
            assert!(
                !err.to_string().contains("my-raw-secret"),
                "error message must not echo raw --secret argument: {err}"
            );
        }
    }

    #[test]
    fn build_connection_config_roundtrips_through_connection_service_and_rejects_embedded_uri_creds()
     {
        use ads_app::{ConnectionService, WorkspaceStore};

        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        let svc = ConnectionService::new(&store);

        let conn = super::build_connection_config(
            String::from("pg-prod"),
            String::from("org.angryscan.postgres"),
            Some(String::from("Prod DB")),
            Some(r#"{"ssl":{"verify":true},"tags":["a","b"]}"#),
            &[String::from("host=db.internal"), String::from("port=5432")],
            &[String::from("password=vault:pg_pass")],
        )
        .expect("build ConnectionConfig");
        svc.create(&conn).expect("create connection");

        let loaded = svc.get("pg-prod").expect("get connection");
        assert_eq!(loaded.plugin_id, "org.angryscan.postgres");
        assert_eq!(loaded.secrets.len(), 1);
        assert!(svc.delete("pg-prod").expect("delete"));

        let bad_uri_conn = super::build_connection_config(
            String::from("pg-bad"),
            String::from("org.angryscan.postgres"),
            None,
            None,
            &[String::from(
                "url=postgres://alice:s3cr3t@db.internal:5432/app",
            )],
            &[],
        )
        .expect("build bad uri conn");
        let err = svc
            .create(&bad_uri_conn)
            .expect_err("embedded URI credentials must be rejected before disk write");
        assert!(matches!(
            err,
            ads_app::AppError::PlaintextSecretRejected { .. }
        ));
        assert!(!store.paths().connections_dir().join("pg-bad.toml").exists());
    }

    #[test]
    fn sanitize_detail_text_redacts_dsn_secrets_after_leading_uri_and_embedded_uris() {
        let cases = [
            (
                "postgres://db.internal:5432/app failed: password=my_secret",
                "my_secret",
            ),
            ("postgres://db/app?x=1 password=secret", "secret"),
            (
                "https://api.example/v1 timeout api_key=sk_live_999",
                "sk_live_999",
            ),
            (
                "ok via postgres://svc:vault_secret@db.internal:5432/app password=dsn_secret",
                "vault_secret",
            ),
        ];
        for (input, leaked) in cases {
            let sanitized = super::sanitize_detail_text(input);
            assert!(
                !sanitized.contains(leaked),
                "sanitize_detail_text leaked '{leaked}' in '{sanitized}' (input: '{input}')"
            );
            assert!(
                sanitized.contains("[REDACTED]") || input.contains("svc:vault_secret@"),
                "expected redaction in '{sanitized}'"
            );
        }
        let combo = super::sanitize_detail_text(
            "ok via postgres://svc:vault_secret@db.internal:5432/app password=dsn_secret",
        );
        assert!(!combo.contains("vault_secret"));
        assert!(!combo.contains("dsn_secret"));
        assert!(combo.contains("postgres://db.internal:5432/app"));
        assert!(combo.contains("password=[REDACTED]"));

        // Sensitive DSN key=value whose value itself is a URI must redact the entire URI value.
        assert_eq!(
            super::sanitize_detail_text("token=https://hooks.slack.com/services/T000/B000/XXXX"),
            "token=[REDACTED]"
        );
        assert_eq!(
            super::sanitize_detail_text("password=custom://s3cr3t_t0k3n"),
            "password=[REDACTED]"
        );
        assert_eq!(
            super::sanitize_detail_text("password=file:///tmp/my_secret_path"),
            "password=[REDACTED]"
        );
        assert_eq!(
            super::sanitize_detail_text("password='postgres://u:p@host/db'"),
            "password='[REDACTED]'"
        );
        assert_eq!(
            super::sanitize_detail_text(
                "https://api.example/v1 timeout token=https://hooks.slack.com/services/T000/B000/XXXX"
            ),
            "https://api.example/v1 timeout token=[REDACTED]"
        );
    }
}

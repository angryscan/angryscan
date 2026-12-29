//! Per-scan connector scope narrowing (`ConnectorScopeOverride`) and `list_children` `parent_key`
//! root-bound validation for all 10 connector types.

use ads_config::{ConnectionConfig, ConnectorScopeOverride};
use ads_plugin_runtime::validate_and_normalize_selected_roots;
use serde_json::{Map, Value};

use crate::error::AppError;
use crate::sanitize::sanitize_error_or_detail_text;

const FORBIDDEN_SCOPE_JSON_KEYS: &[&str] = &[
    "endpoint",
    "url",
    "base_url",
    "seed_urls",
    "host",
    "hostname",
    "port",
    "auth",
    "secrets",
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "access_key",
    "secret_key",
    "dsn",
    "connection_string",
    "credentials",
];

/// Validates and normalizes `scope` against `conn`, enforcing path safety, segment-boundary
/// subsumption, anti-override checks, and the 10-connector root-bounds table.
pub(crate) fn validate_scope_override_for_connection(
    conn: &ConnectionConfig,
    scope: &ConnectorScopeOverride,
) -> Result<Vec<String>, AppError> {
    if scope.selected_roots.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = validate_and_normalize_selected_roots(&scope.selected_roots)
        .map_err(|err| AppError::InvalidInput(sanitize_error_or_detail_text(&err.to_string())))?;
    for root in &normalized {
        validate_key_within_connection_root(conn, root, "selected_roots")?;
    }
    Ok(normalized)
}

/// Validates an optional `parent_key` for `list_children` against `conn`'s root bounds.
pub(crate) fn validate_parent_key_within_connection(
    conn: &ConnectionConfig,
    parent_key: Option<&str>,
) -> Result<(), AppError> {
    if conn.plugin_id == "ads-connector-http" {
        return Err(AppError::InvalidInput(String::from(
            "connector plugin 'ads-connector-http' does not support list_children (CAP_LIST_CHILDREN)",
        )));
    }
    let Some(key) = parent_key else {
        return Ok(());
    };
    if key.is_empty() {
        return Ok(());
    }
    validate_key_within_connection_root(conn, key, "parent_key")
}

fn validate_key_within_connection_root(
    conn: &ConnectionConfig,
    key: &str,
    field_name: &str,
) -> Result<(), AppError> {
    if conn.plugin_id == "ads-connector-http" {
        return Err(AppError::InvalidInput(format!(
            "connector plugin 'ads-connector-http' does not support '{field_name}' narrowing"
        )));
    }

    let trimmed = key.trim();
    let parsed_json_obj = if trimmed.starts_with('{') {
        if key != trimmed {
            return Err(AppError::InvalidInput(format!(
                "{field_name} JSON object key must not have leading or trailing whitespace"
            )));
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Object(map)) => {
                reject_forbidden_scope_json_value(&Value::Object(map.clone()), field_name)?;
                Some(map)
            }
            _ => None,
        }
    } else {
        None
    };

    match conn.plugin_id.as_str() {
        "ads-connector-smb" => validate_smb_key(conn, key, parsed_json_obj.as_ref(), field_name),
        "ads-connector-s3" => validate_s3_key(conn, key, parsed_json_obj.as_ref(), field_name),
        "ads-connector-webdav" => {
            validate_webdav_key(conn, key, parsed_json_obj.as_ref(), field_name)
        }
        "ads-connector-postgres" | "ads-connector-mssql" => {
            validate_pg_mssql_key(conn, key, parsed_json_obj.as_ref(), field_name)
        }
        "ads-connector-clickhouse" | "ads-connector-mongodb" => {
            validate_ch_mongo_key(conn, key, parsed_json_obj.as_ref(), field_name)
        }
        "ads-connector-mysql" | "ads-connector-hive" => {
            validate_mysql_hive_key(conn, key, parsed_json_obj.as_ref(), field_name)
        }
        _ => validate_generic_key(conn, key, parsed_json_obj.as_ref(), field_name),
    }
}

fn reject_forbidden_scope_json_value(val: &Value, field_name: &str) -> Result<(), AppError> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_SCOPE_JSON_KEYS.contains(&lower.as_str()) {
                    return Err(AppError::InvalidInput(format!(
                        "{field_name} must not override connection field '{k}'"
                    )));
                }
                reject_forbidden_scope_json_value(v, field_name)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                reject_forbidden_scope_json_value(item, field_name)?;
            }
        }
        Value::String(s) => {
            if s.contains('\0') || s.contains('\r') || s.contains('\n') {
                return Err(AppError::InvalidInput(format!(
                    "{field_name} contains forbidden control character (NUL/CR/LF)"
                )));
            }
            if s.contains("://") {
                return Err(AppError::InvalidInput(format!(
                    "{field_name} must not contain a URI scheme"
                )));
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn decode_percent_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Applies full path-safety validation (including fixed-point percent-decoding, NUL/CRLF, `\`,
/// UNC `//`, drive letters, URI schemes, `..` traversal, and encoded dangerous sequences) to any
/// path/prefix string, including values extracted from JSON objects.
fn validate_path_string_safe(candidate: &str, field_name: &str) -> Result<(), AppError> {
    let check_variant = |s: &str| -> Result<(), AppError> {
        if s.contains('\0') || s.contains('\r') || s.contains('\n') {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden control character (NUL/CR/LF)"
            )));
        }
        if s.contains('\\') {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden backslash"
            )));
        }
        if s.starts_with("//") {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden UNC/scheme-relative prefix"
            )));
        }
        if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden drive prefix"
            )));
        }
        if s.contains("://") {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden URI scheme"
            )));
        }
        if s.split('/').any(|seg| seg == "..") {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden path traversal segment '..'"
            )));
        }
        let lower = s.to_ascii_lowercase();
        for forbidden in ["%2e", "%2f", "%5c", "%00", "%0a", "%0d"] {
            if lower.contains(forbidden) {
                return Err(AppError::InvalidInput(format!(
                    "{field_name} contains forbidden percent-encoded sequence '{forbidden}'"
                )));
            }
        }
        Ok(())
    };

    let mut current = candidate.to_owned();
    loop {
        check_variant(&current)?;
        let next = decode_percent_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    Ok(())
}

/// Extracts an optional string field from a JSON object, failing closed (`InvalidInput`) when the
/// key is present with a non-string value (e.g. array, number, bool, object, or null).
fn json_optional_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    field_name: &str,
) -> Result<Option<&'a str>, AppError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(AppError::InvalidInput(format!(
            "{field_name} field '{key}' must be a string"
        ))),
    }
}

/// Extracts an optional string from a pair of alias keys, rejecting objects that specify both
/// aliases simultaneously (preventing alias confusion attacks).
fn json_optional_alias_str<'a>(
    obj: &'a Map<String, Value>,
    primary: &str,
    alias: &str,
    field_name: &str,
) -> Result<Option<&'a str>, AppError> {
    let first = json_optional_str(obj, primary, field_name)?;
    let second = json_optional_str(obj, alias, field_name)?;
    match (first, second) {
        (Some(_), Some(_)) => Err(AppError::InvalidInput(format!(
            "{field_name} must not specify both '{primary}' and '{alias}'"
        ))),
        (Some(v), None) | (None, Some(v)) => Ok(Some(v)),
        (None, None) => Ok(None),
    }
}

fn config_str<'a>(conn: &'a ConnectionConfig, key: &str) -> Option<&'a str> {
    conn.config
        .get(key)
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn config_string_list(conn: &ConnectionConfig, key: &str) -> Vec<String> {
    conn.config
        .get(key)
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn normalize_posix_path(path: &str) -> Option<String> {
    if path.contains('\\') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg == ".." {
            return None;
        }
        if !seg.is_empty() && seg != "." {
            parts.push(seg);
        }
    }
    Some(parts.join("/"))
}

fn path_within_base(candidate: &str, base: &str, case_insensitive: bool) -> bool {
    let Some(norm_cand) = normalize_posix_path(candidate) else {
        return false;
    };
    let Some(norm_base) = normalize_posix_path(base) else {
        return false;
    };
    if norm_base.is_empty() {
        return true;
    }
    if case_insensitive {
        let b = norm_base.to_ascii_lowercase();
        let c = norm_cand.to_ascii_lowercase();
        c == b || (c.starts_with(&b) && c.as_bytes().get(b.len()) == Some(&b'/'))
    } else {
        norm_cand == norm_base
            || (norm_cand.starts_with(&norm_base)
                && norm_cand.as_bytes().get(norm_base.len()) == Some(&b'/'))
    }
}

fn validate_smb_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let cfg_share = config_str(conn, "share");
    let cfg_base = config_str(conn, "base_path");
    let candidate_path = if let Some(obj) = json_obj {
        if let Some(key_share) = json_optional_str(obj, "share", field_name)?
            && let Some(expected_share) = cfg_share
            && !key_share.eq_ignore_ascii_case(expected_share)
        {
            return Err(AppError::InvalidInput(format!(
                "{field_name} share '{key_share}' escapes configured SMB share '{expected_share}'"
            )));
        }
        json_optional_alias_str(obj, "path", "base_path", field_name)?.unwrap_or("")
    } else {
        key
    };
    validate_path_string_safe(candidate_path, field_name)?;
    if let Some(base) = cfg_base
        && !path_within_base(candidate_path, base, true)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} '{candidate_path}' escapes configured SMB base_path '{base}'"
        )));
    }
    Ok(())
}

fn validate_s3_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let cfg_bucket = config_str(conn, "bucket");
    let cfg_prefix = config_str(conn, "prefix");
    let candidate_prefix = if let Some(obj) = json_obj {
        if let Some(key_bucket) = json_optional_str(obj, "bucket", field_name)?
            && let Some(expected_bucket) = cfg_bucket
            && key_bucket != expected_bucket
        {
            return Err(AppError::InvalidInput(format!(
                "{field_name} bucket '{key_bucket}' escapes configured S3 bucket '{expected_bucket}'"
            )));
        }
        json_optional_alias_str(obj, "prefix", "path", field_name)?.unwrap_or("")
    } else {
        key
    };
    validate_path_string_safe(candidate_prefix, field_name)?;
    if let Some(prefix) = cfg_prefix
        && !path_within_base(candidate_prefix, prefix, false)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} '{candidate_prefix}' escapes configured S3 prefix '{prefix}'"
        )));
    }
    Ok(())
}

fn validate_webdav_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let cfg_root = config_str(conn, "root_path");
    let candidate_path = if let Some(obj) = json_obj {
        json_optional_alias_str(obj, "path", "root_path", field_name)?.unwrap_or("")
    } else {
        key
    };
    validate_path_string_safe(candidate_path, field_name)?;
    if let Some(root_path) = cfg_root
        && !path_within_base(candidate_path, root_path, false)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} '{candidate_path}' escapes configured WebDAV root_path '{root_path}'"
        )));
    }
    Ok(())
}

fn split_two_level_key(key: &str) -> (Option<&str>, Option<&str>) {
    if let Some((a, b)) = key.split_once('.') {
        (Some(a), Some(b))
    } else if let Some((a, b)) = key.split_once('/') {
        (Some(a), Some(b))
    } else {
        (Some(key), None)
    }
}

type PgMssqlKeyParts<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

fn split_pg_mssql_string_key<'a>(
    key: &'a str,
    field_name: &str,
) -> Result<PgMssqlKeyParts<'a>, AppError> {
    let sep = if key.contains('.') {
        '.'
    } else if key.contains('/') {
        '/'
    } else {
        return Ok((None, Some(key), None));
    };
    let parts: Vec<&str> = key.split(sep).collect();
    match parts.as_slice() {
        [schema, table] => Ok((None, Some(*schema), Some(*table))),
        [db, schema, table] => Ok((Some(*db), Some(*schema), Some(*table))),
        _ => Err(AppError::InvalidInput(format!(
            "{field_name} '{key}' has unsupported multi-segment DB key format"
        ))),
    }
}

fn table_matches_allowlist(allowlist: &[String], parent: Option<&str>, table: &str) -> bool {
    allowlist.iter().any(|allowed| {
        allowed == table || parent.is_some_and(|p| allowed == &format!("{p}.{table}"))
    })
}

fn validate_pg_mssql_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let cfg_db = config_str(conn, "database");
    let cfg_schemas = config_string_list(conn, "schemas");
    let cfg_tables = config_string_list(conn, "include_tables");

    let (key_db, key_schema, key_table) = if let Some(obj) = json_obj {
        (
            json_optional_str(obj, "database", field_name)?,
            json_optional_str(obj, "schema", field_name)?,
            json_optional_str(obj, "table", field_name)?,
        )
    } else {
        split_pg_mssql_string_key(key, field_name)?
    };

    if let (Some(expected_db), Some(actual_db)) = (cfg_db, key_db)
        && actual_db != expected_db
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} database '{actual_db}' escapes configured database '{expected_db}'"
        )));
    }
    if !cfg_schemas.is_empty() {
        let Some(schema) = key_schema else {
            return Err(AppError::InvalidInput(format!(
                "{field_name} must specify a schema allowed by connection schemas"
            )));
        };
        if !cfg_schemas.iter().any(|s| s == schema) {
            return Err(AppError::InvalidInput(format!(
                "{field_name} schema '{schema}' is outside configured schemas"
            )));
        }
    }
    if !cfg_tables.is_empty()
        && let Some(table) = key_table
        && !table_matches_allowlist(&cfg_tables, key_schema, table)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} table '{table}' is outside configured include_tables"
        )));
    }
    Ok(())
}

fn validate_ch_mongo_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let cfg_dbs = config_string_list(conn, "databases");
    let cfg_single_db = config_str(conn, "database");
    let cfg_targets = if conn.plugin_id == "ads-connector-mongodb" {
        let cols = config_string_list(conn, "include_collections");
        if cols.is_empty() {
            config_string_list(conn, "include_tables")
        } else {
            cols
        }
    } else {
        config_string_list(conn, "include_tables")
    };

    let (key_db, key_target) = if let Some(obj) = json_obj {
        (
            json_optional_str(obj, "database", field_name)?,
            json_optional_alias_str(obj, "table", "collection", field_name)?,
        )
    } else {
        split_two_level_key(key)
    };

    if !cfg_dbs.is_empty() {
        let Some(db) = key_db else {
            return Err(AppError::InvalidInput(format!(
                "{field_name} must specify a database allowed by connection databases"
            )));
        };
        if !cfg_dbs.iter().any(|d| d == db) {
            return Err(AppError::InvalidInput(format!(
                "{field_name} database '{db}' is outside configured databases"
            )));
        }
    } else if let (Some(expected_db), Some(actual_db)) = (cfg_single_db, key_db)
        && actual_db != expected_db
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} database '{actual_db}' escapes configured database '{expected_db}'"
        )));
    }

    if !cfg_targets.is_empty()
        && let Some(target) = key_target
        && !table_matches_allowlist(&cfg_targets, key_db, target)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} target '{target}' is outside configured include list"
        )));
    }
    Ok(())
}

fn validate_mysql_hive_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let cfg_db = config_str(conn, "database");
    let cfg_tables = config_string_list(conn, "include_tables");

    let (key_db, key_table) = if let Some(obj) = json_obj {
        (
            json_optional_str(obj, "database", field_name)?,
            json_optional_str(obj, "table", field_name)?,
        )
    } else if key.contains('.') || key.contains('/') {
        split_two_level_key(key)
    } else if cfg_db.is_some_and(|d| d == key) {
        (Some(key), None)
    } else {
        (None, Some(key))
    };

    if let (Some(expected_db), Some(actual_db)) = (cfg_db, key_db)
        && actual_db != expected_db
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} database '{actual_db}' escapes configured database '{expected_db}'"
        )));
    }
    if !cfg_tables.is_empty()
        && let Some(table) = key_table
        && !table_matches_allowlist(&cfg_tables, key_db, table)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} table '{table}' is outside configured include_tables"
        )));
    }
    Ok(())
}

fn validate_generic_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    let candidate = if let Some(obj) = json_obj {
        json_optional_alias_str(obj, "path", "prefix", field_name)?.unwrap_or("")
    } else {
        key
    };
    validate_path_string_safe(candidate, field_name)?;
    for base_key in ["base_path", "prefix", "root_path"] {
        if let Some(base) = config_str(conn, base_key)
            && !path_within_base(candidate, base, false)
        {
            return Err(AppError::InvalidInput(format!(
                "{field_name} '{candidate}' escapes configured {base_key} '{base}'"
            )));
        }
    }
    Ok(())
}

//! Per-scan connector scope narrowing (`ConnectorScopeOverride`) and `list_children` `parent_key`
//! root-bound validation for all 10 connector types.

use std::fmt;

use ads_config::{ConnectionConfig, ConnectorScopeOverride};
use ads_plugin_runtime::validate_and_normalize_selected_roots;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::AppError;
use crate::sanitize::sanitize_error_or_detail_text;

const MAX_PERCENT_DECODE_ITERATIONS: usize = 16;
const MAX_GLOB_BRACE_DEPTH: usize = 8;
const MAX_GLOB_NFA_STATES: usize = 4096;

const FORBIDDEN_SCOPE_JSON_KEYS: &[&str] = &[
    "endpoint",
    "endpoints",
    "url",
    "urls",
    "base_url",
    "seed_urls",
    "host",
    "hosts",
    "hostname",
    "server",
    "port",
    "user",
    "username",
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

/// Strict JSON value parser that rejects duplicate object keys at any nesting level.
struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(Number::from(v))))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(Number::from(v))))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(|n| StrictJsonValue(Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    items.push(elem.0);
                }
                Ok(StrictJsonValue(Value::Array(items)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut obj = Map::new();
                while let Some((key, val)) = map.next_entry::<String, StrictJsonValue>()? {
                    if obj.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate JSON key '{key}'")));
                    }
                    obj.insert(key, val.0);
                }
                Ok(StrictJsonValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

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
    if key.trim().is_empty() {
        return Err(AppError::InvalidInput(format!(
            "{field_name} must not be empty or whitespace-only"
        )));
    }
    if key.contains(['\0', '\r', '\n']) {
        return Err(AppError::InvalidInput(format!(
            "{field_name} contains forbidden control character (NUL/CR/LF)"
        )));
    }

    let trimmed = key.trim();
    let parsed_json_obj = if trimmed.starts_with('{')
        && matches!(serde_json::from_str::<Value>(trimmed), Ok(Value::Object(_)))
    {
        if key != trimmed {
            return Err(AppError::InvalidInput(format!(
                "{field_name} JSON object key must not have leading or trailing whitespace"
            )));
        }
        match serde_json::from_str::<StrictJsonValue>(trimmed) {
            Ok(StrictJsonValue(Value::Object(map))) => {
                reject_forbidden_scope_json_value(&Value::Object(map.clone()), field_name)?;
                Some(map)
            }
            Ok(_) => {
                return Err(AppError::InvalidInput(format!(
                    "{field_name} JSON key must be a JSON object"
                )));
            }
            Err(err) => {
                return Err(AppError::InvalidInput(format!(
                    "{field_name} contains invalid JSON object: {err}"
                )));
            }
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
                if k.contains(['\0', '\r', '\n']) {
                    return Err(AppError::InvalidInput(format!(
                        "{field_name} contains forbidden control character (NUL/CR/LF)"
                    )));
                }
                if k.contains("://") {
                    return Err(AppError::InvalidInput(format!(
                        "{field_name} JSON object key must not contain a URI scheme"
                    )));
                }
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

fn decode_percent_once(input: &str, field_name: &str) -> Result<String, AppError> {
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
    String::from_utf8(out).map_err(|_| {
        AppError::InvalidInput(format!(
            "{field_name} contains invalid UTF-8 bytes after percent-decoding"
        ))
    })
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Applies full path-safety validation (including bounded fixed-point percent-decoding, NUL/CRLF,
/// `\`, UNC/double-slash `//`, drive letters, URI schemes, `..` traversal, and encoded dangerous
/// sequences) to any path/prefix string, including values extracted from JSON objects.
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
        if s.contains("//") {
            return Err(AppError::InvalidInput(format!(
                "{field_name} contains forbidden UNC/double-slash sequence '//'"
            )));
        }
        let drive_candidate = s.trim_start_matches(|c: char| c == '/' || c.is_whitespace());
        if drive_candidate.len() >= 2
            && drive_candidate.as_bytes()[0].is_ascii_alphabetic()
            && drive_candidate.as_bytes()[1] == b':'
        {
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
    let mut iterations = 0usize;
    loop {
        check_variant(&current)?;
        let decoded_trimmed = current.trim();
        if decoded_trimmed.starts_with('{')
            && matches!(
                serde_json::from_str::<Value>(decoded_trimmed),
                Ok(Value::Object(_))
            )
        {
            return Err(AppError::InvalidInput(format!(
                "{field_name} path key must not be a JSON object"
            )));
        }
        let next = decode_percent_once(&current, field_name)?;
        if next == current {
            break;
        }
        if iterations >= MAX_PERCENT_DECODE_ITERATIONS {
            return Err(AppError::InvalidInput(format!(
                "{field_name} exceeds maximum percent-decoding depth ({MAX_PERCENT_DECODE_ITERATIONS})"
            )));
        }
        iterations += 1;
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
        let b = norm_base.to_lowercase();
        let c = norm_cand.to_lowercase();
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
    if json_obj.is_some() {
        return Err(AppError::InvalidInput(format!(
            "{field_name} path key must not be a JSON object"
        )));
    }
    validate_path_string_safe(key, field_name)?;
    if let Some(base) = config_str(conn, "base_path") {
        // Normalize Windows backslashes ONLY on the trusted configured `base_path`,
        // never on the untrusted `key`.
        let normalized_base = base.replace('\\', "/");
        if !path_within_base(key, &normalized_base, true) {
            return Err(AppError::InvalidInput(format!(
                "{field_name} '{key}' escapes configured SMB base_path '{base}'"
            )));
        }
    }
    Ok(())
}

fn validate_s3_key(
    conn: &ConnectionConfig,
    key: &str,
    json_obj: Option<&Map<String, Value>>,
    field_name: &str,
) -> Result<(), AppError> {
    if json_obj.is_some() {
        return Err(AppError::InvalidInput(format!(
            "{field_name} path key must not be a JSON object"
        )));
    }
    validate_path_string_safe(key, field_name)?;
    if let Some(prefix) = config_str(conn, "prefix")
        && !path_within_base(key, prefix, false)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} '{key}' escapes configured S3 prefix '{prefix}'"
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
    if json_obj.is_some() {
        return Err(AppError::InvalidInput(format!(
            "{field_name} path key must not be a JSON object"
        )));
    }
    validate_path_string_safe(key, field_name)?;
    if let Some(root_path) = config_str(conn, "root_path")
        && !path_within_base(key, root_path, false)
    {
        return Err(AppError::InvalidInput(format!(
            "{field_name} '{key}' escapes configured WebDAV root_path '{root_path}'"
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

#[derive(Debug, Clone)]
enum GlobToken {
    Literal(char),
    AnyChar,
    AnySeq,
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
    Alternation(Vec<Vec<GlobToken>>),
}

fn compile_glob_pattern(pattern: &str) -> Result<Vec<GlobToken>, AppError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut pos = 0usize;
    let tokens = parse_glob_tokens(&chars, &mut pos, 0, false)?;
    if pos != chars.len() {
        return Err(AppError::InvalidInput(format!(
            "invalid table allowlist glob '{pattern}': unexpected trailing characters"
        )));
    }
    Ok(tokens)
}

fn parse_glob_tokens(
    chars: &[char],
    pos: &mut usize,
    brace_depth: usize,
    in_brace: bool,
) -> Result<Vec<GlobToken>, AppError> {
    let mut tokens = Vec::new();
    while *pos < chars.len() {
        let ch = chars[*pos];
        if in_brace && (ch == ',' || ch == '}') {
            break;
        }
        match ch {
            '*' => {
                *pos += 1;
                if !matches!(tokens.last(), Some(GlobToken::AnySeq)) {
                    tokens.push(GlobToken::AnySeq);
                }
            }
            '?' => {
                *pos += 1;
                tokens.push(GlobToken::AnyChar);
            }
            '\\' => {
                *pos += 1;
                let Some(&escaped) = chars.get(*pos) else {
                    return Err(AppError::InvalidInput(String::from(
                        "invalid table allowlist glob: trailing escape '\\'",
                    )));
                };
                *pos += 1;
                tokens.push(GlobToken::Literal(escaped));
            }
            '[' => {
                *pos += 1;
                tokens.push(parse_glob_char_class(chars, pos)?);
            }
            '{' => {
                if brace_depth >= MAX_GLOB_BRACE_DEPTH {
                    return Err(AppError::InvalidInput(format!(
                        "invalid table allowlist glob: brace nesting exceeds max depth {MAX_GLOB_BRACE_DEPTH}"
                    )));
                }
                *pos += 1;
                let mut alts = Vec::new();
                loop {
                    let alt = parse_glob_tokens(chars, pos, brace_depth + 1, true)?;
                    alts.push(alt);
                    match chars.get(*pos) {
                        Some(',') => {
                            *pos += 1;
                        }
                        Some('}') => {
                            *pos += 1;
                            break;
                        }
                        _ => {
                            return Err(AppError::InvalidInput(String::from(
                                "invalid table allowlist glob: unclosed '{'",
                            )));
                        }
                    }
                }
                tokens.push(GlobToken::Alternation(alts));
            }
            '}' => {
                return Err(AppError::InvalidInput(String::from(
                    "invalid table allowlist glob: unmatched '}'",
                )));
            }
            lit => {
                *pos += 1;
                tokens.push(GlobToken::Literal(lit));
            }
        }
    }
    Ok(tokens)
}

fn parse_glob_char_class(chars: &[char], pos: &mut usize) -> Result<GlobToken, AppError> {
    let negated = match chars.get(*pos) {
        Some('!' | '^') => {
            *pos += 1;
            true
        }
        _ => false,
    };
    let mut ranges = Vec::new();
    let mut first = true;
    while let Some(&ch) = chars.get(*pos) {
        if ch == ']' && !first {
            *pos += 1;
            return Ok(GlobToken::CharClass { negated, ranges });
        }
        first = false;
        *pos += 1;
        if chars.get(*pos) == Some(&'-')
            && let Some(&end) = chars.get(*pos + 1)
            && end != ']'
        {
            if ch > end {
                return Err(AppError::InvalidInput(format!(
                    "invalid table allowlist glob: reversed character range '{ch}-{end}'"
                )));
            }
            *pos += 2;
            ranges.push((ch, end));
        } else {
            ranges.push((ch, ch));
        }
    }
    Err(AppError::InvalidInput(String::from(
        "invalid table allowlist glob: unclosed character class '['",
    )))
}

#[derive(Debug, Clone)]
enum GlobNfaState {
    Literal {
        expected: char,
        next: usize,
    },
    AnyChar {
        next: usize,
    },
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
        next: usize,
    },
    Split {
        a: usize,
        b: usize,
    },
    Accept,
}

struct CompiledGlob {
    states: Vec<GlobNfaState>,
    start: usize,
}

fn push_nfa_state(states: &mut Vec<GlobNfaState>, state: GlobNfaState) -> Result<usize, AppError> {
    if states.len() >= MAX_GLOB_NFA_STATES {
        return Err(AppError::InvalidInput(format!(
            "invalid table allowlist glob: compiled state count exceeds max {MAX_GLOB_NFA_STATES}"
        )));
    }
    let id = states.len();
    states.push(state);
    Ok(id)
}

fn emit_tokens_to_nfa(
    tokens: &[GlobToken],
    end_state: usize,
    states: &mut Vec<GlobNfaState>,
) -> Result<usize, AppError> {
    let mut next = end_state;
    for token in tokens.iter().rev() {
        next = match token {
            GlobToken::Literal(expected) => push_nfa_state(
                states,
                GlobNfaState::Literal {
                    expected: *expected,
                    next,
                },
            )?,
            GlobToken::AnyChar => push_nfa_state(states, GlobNfaState::AnyChar { next })?,
            GlobToken::CharClass { negated, ranges } => push_nfa_state(
                states,
                GlobNfaState::CharClass {
                    negated: *negated,
                    ranges: ranges.clone(),
                    next,
                },
            )?,
            GlobToken::AnySeq => {
                let split_id = states.len();
                let _ = push_nfa_state(
                    states,
                    GlobNfaState::Split {
                        a: split_id + 1,
                        b: next,
                    },
                )?;
                let _ = push_nfa_state(states, GlobNfaState::AnyChar { next: split_id })?;
                split_id
            }
            GlobToken::Alternation(alts) => {
                if alts.is_empty() {
                    next
                } else {
                    let mut alt_starts = Vec::with_capacity(alts.len());
                    for alt in alts {
                        alt_starts.push(emit_tokens_to_nfa(alt, next, states)?);
                    }
                    let mut cur = alt_starts.pop().expect("non-empty alts");
                    while let Some(prev) = alt_starts.pop() {
                        cur = push_nfa_state(states, GlobNfaState::Split { a: prev, b: cur })?;
                    }
                    cur
                }
            }
        };
    }
    Ok(next)
}

fn compile_glob_nfa(pattern: &str) -> Result<CompiledGlob, AppError> {
    let tokens = compile_glob_pattern(pattern)?;
    let mut states = Vec::with_capacity(tokens.len().saturating_add(2));
    let accept = push_nfa_state(&mut states, GlobNfaState::Accept)?;
    let start = emit_tokens_to_nfa(&tokens, accept, &mut states)?;
    Ok(CompiledGlob { states, start })
}

fn epsilon_closure(
    states: &[GlobNfaState],
    start: usize,
    visited: &mut [bool],
    stack: &mut Vec<usize>,
) {
    if visited[start] {
        return;
    }
    visited[start] = true;
    stack.push(start);
    while let Some(s) = stack.pop() {
        if let GlobNfaState::Split { a, b } = states[s] {
            if !visited[a] {
                visited[a] = true;
                stack.push(a);
            }
            if !visited[b] {
                visited[b] = true;
                stack.push(b);
            }
        }
    }
}

impl CompiledGlob {
    fn matches(&self, text: &str) -> bool {
        let n = self.states.len();
        let mut current = vec![false; n];
        let mut next = vec![false; n];
        let mut stack = Vec::new();
        epsilon_closure(&self.states, self.start, &mut current, &mut stack);

        for ch in text.chars() {
            next.fill(false);
            let mut any_active = false;
            for (idx, &active) in current.iter().enumerate() {
                if !active {
                    continue;
                }
                match &self.states[idx] {
                    GlobNfaState::Literal { expected, next: t } if *expected == ch => {
                        epsilon_closure(&self.states, *t, &mut next, &mut stack);
                        any_active = true;
                    }
                    GlobNfaState::AnyChar { next: t } => {
                        epsilon_closure(&self.states, *t, &mut next, &mut stack);
                        any_active = true;
                    }
                    GlobNfaState::CharClass {
                        negated,
                        ranges,
                        next: t,
                    } => {
                        let in_range = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                        if in_range != *negated {
                            epsilon_closure(&self.states, *t, &mut next, &mut stack);
                            any_active = true;
                        }
                    }
                    _ => {}
                }
            }
            if !any_active {
                return false;
            }
            std::mem::swap(&mut current, &mut next);
        }
        current[0]
    }
}

fn table_matches_allowlist(
    allowlist: &[String],
    parent: Option<&str>,
    table: &str,
) -> Result<bool, AppError> {
    let mut compiled = Vec::with_capacity(allowlist.len());
    for pattern in allowlist {
        compiled.push(compile_glob_nfa(pattern)?);
    }
    let qualified = parent.map(|p| format!("{p}.{table}"));
    Ok(compiled
        .iter()
        .any(|nfa| nfa.matches(table) || qualified.as_deref().is_some_and(|q| nfa.matches(q))))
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
        && !table_matches_allowlist(&cfg_tables, key_schema, table)?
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
        && !table_matches_allowlist(&cfg_targets, key_db.or(cfg_single_db), target)?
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
    } else if let Some(expected_db) = cfg_db {
        if key == expected_db {
            (Some(key), None)
        } else {
            return Err(AppError::InvalidInput(format!(
                "{field_name} '{key}' escapes configured database '{expected_db}'; specify '{expected_db}.<table>' or a JSON object"
            )));
        }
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
        && !table_matches_allowlist(&cfg_tables, key_db.or(cfg_db), table)?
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn(plugin_id: &str, cfg_toml: &str) -> ConnectionConfig {
        let config: std::collections::BTreeMap<String, toml::Value> =
            toml::from_str::<toml::Table>(cfg_toml)
                .expect("valid test config toml")
                .into_iter()
                .collect();
        ConnectionConfig {
            schema_version: ads_config::CONFIG_SCHEMA_VERSION,
            id: String::from("test-conn"),
            name: None,
            description: None,
            plugin_id: plugin_id.to_owned(),
            config,
            secrets: std::collections::BTreeMap::new(),
        }
    }

    fn scope(roots: &[&str]) -> ConnectorScopeOverride {
        ConnectorScopeOverride {
            selected_roots: roots.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn table_matches_allowlist_supports_globs_and_fails_closed_on_invalid_syntax() {
        let allow = vec![
            String::from("dw.ord_*"),
            String::from("emp_[0-9]?"),
            String::from("hr.{users,admins}"),
        ];
        assert!(table_matches_allowlist(&allow, Some("dw"), "ord_2026").unwrap());
        assert!(!table_matches_allowlist(&allow, Some("dw"), "inv_2026").unwrap());
        assert!(table_matches_allowlist(&allow, None, "emp_1a").unwrap());
        assert!(!table_matches_allowlist(&allow, None, "emp_1ab").unwrap());
        assert!(table_matches_allowlist(&allow, Some("hr"), "admins").unwrap());
        assert!(!table_matches_allowlist(&allow, Some("hr"), "guests").unwrap());

        for bad in [
            "[unclosed",
            "[z-a]",
            "{unclosed",
            "unmatched}",
            "trailing\\",
        ] {
            let err = table_matches_allowlist(&[String::from(bad)], Some("dw"), "orders")
                .expect_err(&format!("expected invalid glob error for {bad}"));
            assert!(matches!(err, AppError::InvalidInput(_)));
        }

        // Long input against wildcard pattern must not overflow the stack.
        let long_table = "a".repeat(60_000);
        assert!(table_matches_allowlist(&[String::from("dw.*")], Some("dw"), &long_table).unwrap());

        // Sequential brace alternations must run in linear time without exponential backtracking.
        let seq_braces = "{a,a}".repeat(30);
        let mismatch_input = format!("{}b", "a".repeat(30));
        assert!(!table_matches_allowlist(&[seq_braces], None, &mismatch_input).unwrap());

        // Excessively large glob pattern fails closed on state limit.
        let huge_pattern = "a".repeat(MAX_GLOB_NFA_STATES + 10);
        assert!(matches!(
            table_matches_allowlist(&[huge_pattern], None, "a"),
            Err(AppError::InvalidInput(_))
        ));
    }

    #[test]
    fn mysql_hive_uses_cfg_db_for_table_allowlist_and_blocks_bare_other_db() {
        let hive = test_conn(
            "ads-connector-hive",
            r#"
database = "dw"
include_tables = ["dw.orders", "dw.ord_*"]
"#,
        );
        assert!(
            validate_scope_override_for_connection(&hive, &scope(&[r#"{"table":"orders"}"#]))
                .is_ok()
        );
        assert!(
            validate_scope_override_for_connection(&hive, &scope(&[r#"{"table":"ord_2026"}"#]))
                .is_ok()
        );
        assert!(
            validate_scope_override_for_connection(&hive, &scope(&[r#"{"table":"secrets"}"#]))
                .is_err()
        );
        assert!(validate_parent_key_within_connection(&hive, Some("dw")).is_ok());

        // Bare string not matching cfg_db must be rejected even when include_tables is empty.
        let mysql_no_tables = test_conn("ads-connector-mysql", r#"database = "shop""#);
        assert!(validate_parent_key_within_connection(&mysql_no_tables, Some("shop")).is_ok());
        assert!(
            validate_parent_key_within_connection(&mysql_no_tables, Some("shop.orders")).is_ok()
        );
        let err = validate_parent_key_within_connection(&mysql_no_tables, Some("other_db"))
            .expect_err("bare other_db must not bypass cfg_db");
        assert!(matches!(err, AppError::InvalidInput(_)));
    }

    #[test]
    fn smb_normalizes_configured_base_backslashes_and_folds_unicode_case() {
        let smb_win = test_conn(
            "ads-connector-smb",
            r#"
share = "corp"
base_path = 'corp\hr'
"#,
        );
        assert!(validate_parent_key_within_connection(&smb_win, Some("corp/hr/2026")).is_ok());
        assert!(
            validate_scope_override_for_connection(&smb_win, &scope(&["/CORP/HR/payroll"])).is_ok()
        );
        // Untrusted candidate with backslash is still rejected.
        assert!(validate_parent_key_within_connection(&smb_win, Some(r"corp\hr\2026")).is_err());
        assert!(validate_parent_key_within_connection(&smb_win, Some("corp/finance")).is_err());

        let smb_cyr = test_conn(
            "ads-connector-smb",
            r#"
share = "docs"
base_path = "Отдел/Кадры"
"#,
        );
        assert!(validate_parent_key_within_connection(&smb_cyr, Some("ОТДЕЛ/КАДРЫ/2026")).is_ok());
        assert!(validate_parent_key_within_connection(&smb_cyr, Some("ОТДЕЛ/КАДРЫ2")).is_err());
    }

    #[test]
    fn path_safety_rejects_deep_percent_encoding_invalid_utf8_double_slash_and_drive_prefixes() {
        // Exactly 16 layers of percent-encoding ('%' -> "%25") around 'a' ("%61") reaches fixed point and is accepted.
        let mut exact_16 = String::from("%61");
        for _ in 0..15 {
            exact_16 = exact_16.replace('%', "%25");
        }
        assert!(validate_path_string_safe(&exact_16, "selected_roots").is_ok());

        // 17 layers exceeds MAX_PERCENT_DECODE_ITERATIONS (16) and is rejected.
        let over_16 = exact_16.replace('%', "%25");
        assert!(validate_path_string_safe(&over_16, "selected_roots").is_err());

        // Invalid UTF-8 byte sequence (%FF).
        assert!(validate_path_string_safe("corp/%FF/file", "selected_roots").is_err());

        // Embedded double slash (not just leading //).
        assert!(validate_path_string_safe("corp//hr", "selected_roots").is_err());

        // Leading '/' or whitespace before Windows drive letter.
        assert!(validate_path_string_safe("/C:/Windows", "selected_roots").is_err());
        assert!(validate_path_string_safe(" C:/Windows", "selected_roots").is_err());
        assert!(validate_path_string_safe("  /D:/secret", "selected_roots").is_err());
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_expanded_forbidden_keys() {
        let pg = test_conn(
            "ads-connector-postgres",
            r#"
database = "prod"
schemas = ["public"]
"#,
        );
        let dup_top = r#"{"schema":"secret","schema":"public"}"#;
        assert!(validate_parent_key_within_connection(&pg, Some(dup_top)).is_err());

        let dup_nested = r#"{"schema":"public","meta":{"a":1,"a":2}}"#;
        assert!(validate_parent_key_within_connection(&pg, Some(dup_nested)).is_err());

        for key in ["endpoints", "hosts", "urls", "server", "user", "username"] {
            let payload = format!(r#"{{"schema":"public","{key}":"evil"}}"#);
            let err = validate_parent_key_within_connection(&pg, Some(&payload))
                .expect_err(&format!("expected forbidden key '{key}' to be rejected"));
            assert!(matches!(err, AppError::InvalidInput(_)));
        }
    }

    #[test]
    fn three_way_parity_allows_non_json_brace_paths_and_rejects_bad_keys() {
        // Non-JSON directory/file names starting with '{' must pass as path keys.
        let smb = test_conn("ads-connector-smb", r#"share = "corp""#);
        let s3 = test_conn("ads-connector-s3", r#"bucket = "corp-bucket""#);
        let webdav = test_conn("ads-connector-webdav", "");

        for conn in [&smb, &s3, &webdav] {
            assert!(
                validate_parent_key_within_connection(conn, Some("{GUID}")).is_ok(),
                "{{GUID}} must be accepted for {}",
                conn.plugin_id
            );
            assert!(
                validate_parent_key_within_connection(conn, Some("{1234-5678}/file.txt")).is_ok(),
                "{{1234-5678}}/file.txt must be accepted for {}",
                conn.plugin_id
            );
            assert!(
                validate_scope_override_for_connection(
                    conn,
                    &scope(&["{GUID}", "{1234-5678}/file.txt"]),
                )
                .is_ok(),
                "scope override with brace path names must be accepted for {}",
                conn.plugin_id
            );
        }

        // Valid JSON with leading whitespace and duplicate keys must be rejected.
        let pg_empty = test_conn("ads-connector-postgres", "");
        assert!(matches!(
            validate_parent_key_within_connection(&pg_empty, Some(r#" {"schema":"hr"}"#)),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_parent_key_within_connection(
                &pg_empty,
                Some(r#"{"schema":"a","schema":"b"}"#),
            ),
            Err(AppError::InvalidInput(_))
        ));

        // Whitespace-only parent_key and DB key with newline must be rejected even with empty allowlists.
        assert!(matches!(
            validate_parent_key_within_connection(&pg_empty, Some("   ")),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_parent_key_within_connection(&pg_empty, Some("public\n")),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_parent_key_within_connection(&smb, Some("   ")),
            Err(AppError::InvalidInput(_))
        ));

        // JSON object key containing URI scheme "://" or control chars must be rejected.
        assert!(matches!(
            validate_parent_key_within_connection(&pg_empty, Some(r#"{"http://evil":"x"}"#)),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_parent_key_within_connection(&pg_empty, Some(r#"{"bad\nkey":"x"}"#)),
            Err(AppError::InvalidInput(_))
        ));

        // Percent-encoded JSON object must be rejected by validate_path_string_safe.
        assert!(matches!(
            validate_parent_key_within_connection(&smb, Some("%7B%22host%22%3A%22evil%22%7D")),
            Err(AppError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_path_string_safe("%7B%22host%22%3A%22evil%22%7D", "selected_roots"),
            Err(AppError::InvalidInput(_))
        ));
    }

    #[test]
    fn path_connectors_and_path_safety_reject_raw_json_objects_and_allow_brace_paths() {
        let json_payloads = [
            r#"{"host":"evil"}"#,
            r#"{"schema":"a","schema":"b"}"#,
            r#"{"schema":"hr"}"#,
            r#"{"path":"/corp/hr"}"#,
        ];

        // Directly in validate_path_string_safe: every JSON object (iteration 0) is rejected.
        for payload in json_payloads {
            let err = validate_path_string_safe(payload, "selected_roots")
                .expect_err(&format!("expected JSON object '{payload}' to be rejected"));
            assert!(
                matches!(err, AppError::InvalidInput(ref msg) if msg == "selected_roots path key must not be a JSON object"),
                "unexpected error for '{payload}': {err:?}"
            );
        }
        // Non-JSON brace strings continue to pass validate_path_string_safe.
        assert!(validate_path_string_safe("{GUID}", "selected_roots").is_ok());
        assert!(validate_path_string_safe("{1234-5678}/file.txt", "selected_roots").is_ok());

        // Path-only connectors (both with and without configured base_path/prefix/root_path)
        // must reject JSON object keys via parent_key and scope_override.
        let path_conns = [
            test_conn("ads-connector-smb", r#"share = "corp""#),
            test_conn(
                "ads-connector-smb",
                r#"
share = "corp"
base_path = "/corp/hr"
"#,
            ),
            test_conn("ads-connector-s3", r#"bucket = "corp-bucket""#),
            test_conn(
                "ads-connector-s3",
                r#"
bucket = "corp-bucket"
prefix = "corp/hr"
"#,
            ),
            test_conn("ads-connector-webdav", ""),
            test_conn("ads-connector-webdav", r#"root_path = "/corp/hr""#),
        ];

        for conn in &path_conns {
            for payload in json_payloads {
                assert!(
                    matches!(
                        validate_parent_key_within_connection(conn, Some(payload)),
                        Err(AppError::InvalidInput(_))
                    ),
                    "expected parent_key '{payload}' to be rejected for {} ({:?})",
                    conn.plugin_id,
                    conn.config
                );
                assert!(
                    matches!(
                        validate_scope_override_for_connection(conn, &scope(&[payload])),
                        Err(AppError::InvalidInput(_))
                    ),
                    "expected selected_roots '{payload}' to be rejected for {} ({:?})",
                    conn.plugin_id,
                    conn.config
                );
            }
        }

        // Unscoped SMB/S3/WebDAV connections still accept non-JSON brace paths.
        for conn in [&path_conns[0], &path_conns[2], &path_conns[4]] {
            for valid_brace in ["{GUID}", "{1234-5678}/file.txt"] {
                assert!(
                    validate_parent_key_within_connection(conn, Some(valid_brace)).is_ok(),
                    "expected parent_key '{valid_brace}' to pass for {}",
                    conn.plugin_id
                );
                assert!(
                    validate_scope_override_for_connection(conn, &scope(&[valid_brace])).is_ok(),
                    "expected selected_roots '{valid_brace}' to pass for {}",
                    conn.plugin_id
                );
            }
        }
    }
}

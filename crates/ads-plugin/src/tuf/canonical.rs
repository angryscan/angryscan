//! Strict OLPC Canonical JSON serializer for TUF v1.0.x signature verification and signing.

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

use crate::tuf::types::TufError;

/// Serializes a `serde_json::Value` into strict OLPC Canonical JSON bytes:
/// - Object keys sorted lexicographically by UTF-8 bytes / Unicode code points;
/// - No insignificant whitespace;
/// - Integers only (all floating-point numbers are rejected);
/// - Control characters `U+0000..=U+001F` are strictly rejected in both keys and string values;
/// - Minimal string escaping: only `\"` and `\\`, all other UTF-8 characters emitted verbatim.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, TufError> {
    let mut out = Vec::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

/// Serializes any `Serialize` value into strict OLPC Canonical JSON bytes.
pub fn to_canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, TufError> {
    let json_val =
        serde_json::to_value(value).map_err(|e| TufError::CanonicalJson(e.to_string()))?;
    canonical_json_bytes(&json_val)
}

fn write_canonical_value(value: &Value, out: &mut Vec<u8>) -> Result<(), TufError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if num.is_f64() {
                return Err(TufError::CanonicalJson(format!(
                    "floating-point number '{num}' is forbidden in OLPC Canonical JSON"
                )));
            }
            if let Some(u) = num.as_u64() {
                let mut s = String::new();
                let _ = write!(&mut s, "{u}");
                out.extend_from_slice(s.as_bytes());
            } else if let Some(i) = num.as_i64() {
                let mut s = String::new();
                let _ = write!(&mut s, "{i}");
                out.extend_from_slice(s.as_bytes());
            } else {
                return Err(TufError::CanonicalJson(format!(
                    "non-integer number '{num}' is forbidden in OLPC Canonical JSON"
                )));
            }
        }
        Value::String(s) => write_canonical_string(s, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));

            out.push(b'{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_string(k, out)?;
                out.push(b':');
                write_canonical_value(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut Vec<u8>) -> Result<(), TufError> {
    out.push(b'"');
    for &b in s.as_bytes() {
        if b <= 0x1F {
            return Err(TufError::CanonicalJson(format!(
                "control character U+{b:04X} is forbidden in OLPC Canonical JSON"
            )));
        }
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            other => out.push(other),
        }
    }
    out.push(b'"');
    Ok(())
}

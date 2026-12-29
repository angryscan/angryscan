//! Workspace-level zero-PII allowlist configuration (`allowlist.toml`) with `key_id` isolation.

use std::collections::BTreeSet;

use ads_types::Hmac256;
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::model::CONFIG_SCHEMA_VERSION;

/// Canonical filename for the workspace allowlist stored in `config_dir()`.
pub const ALLOWLIST_FILE_NAME: &str = "allowlist.toml";

/// Maximum permitted byte size when reading `allowlist.toml` (`16 MiB`).
pub const MAX_ALLOWLIST_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted byte length for an [`AllowlistValueEntry::note`] (`512` bytes).
pub const MAX_ALLOWLIST_NOTE_BYTES: usize = 512;

/// Maximum permitted byte length for an [`AllowlistValueEntry::detector_key`] (`256` bytes).
pub const MAX_ALLOWLIST_DETECTOR_KEY_BYTES: usize = 256;

/// Maximum permitted byte length for a single `ignored_paths` glob pattern (`1024` bytes).
pub const MAX_ALLOWLIST_PATH_BYTES: usize = 1024;

/// Maximum number of `ignored_paths` glob patterns in an [`AllowlistConfig`].
pub const MAX_ALLOWLIST_PATHS: usize = 4_096;

/// Maximum number of `ignored_values` entries in an [`AllowlistConfig`].
pub const MAX_ALLOWLIST_VALUES: usize = 65_536;

pub(crate) const ALLOWLIST_TEMP_PREFIX: &str = ".tmp_allowlist_";

const fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

/// Workspace-level zero-PII allowlist persisted in `<config_dir>/allowlist.toml` (`0600`/DACL).
///
/// Stores only path glob patterns and keyed HMAC-SHA256 value digests scoped by `key_id`;
/// raw PII values are structurally forbidden (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistConfig {
    /// Configuration schema version (`CONFIG_SCHEMA_VERSION = 1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Glob patterns for paths excluded from findings (e.g. `"**/fixtures/**"`).
    #[serde(default)]
    pub ignored_paths: Vec<String>,
    /// Keyed value HMAC allowlist entries isolated by `key_id`.
    #[serde(default)]
    pub ignored_values: Vec<AllowlistValueEntry>,
}

impl Default for AllowlistConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            ignored_paths: Vec::new(),
            ignored_values: Vec::new(),
        }
    }
}

/// Zero-PII value allowlist entry scoped to a specific workspace master key (`key_id_hex`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistValueEntry {
    /// Lowercase 64-character ASCII hex encoding of the 32-byte `value_hmac`.
    pub value_hmac_hex: String,
    /// Lowercase 64-character ASCII hex encoding of the 32-byte workspace master `key_id`.
    pub key_id_hex: String,
    /// Optional detector key filter (`None` matches any detector under the same `key_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detector_key: Option<String>,
    /// Optional non-PII operator note (max `512` bytes, no NUL or control characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Creation timestamp in nanoseconds since Unix epoch.
    #[serde(default)]
    pub created_at_ns: u64,
}

impl AllowlistValueEntry {
    /// Validates all fields and canonicalizes `value_hmac_hex` and `key_id_hex` to lowercase 64-hex.
    pub fn validate_and_normalize(&mut self) -> Result<(), ConfigError> {
        self.value_hmac_hex = canonicalize_hex_32(&self.value_hmac_hex).map_err(|err| {
            ConfigError::InvalidConfig {
                reason: format!("invalid allowlist value_hmac_hex: {err}"),
            }
        })?;
        self.key_id_hex =
            canonicalize_hex_32(&self.key_id_hex).map_err(|err| ConfigError::InvalidConfig {
                reason: format!("invalid allowlist key_id_hex: {err}"),
            })?;
        if let Some(ref detector_key) = self.detector_key {
            validate_detector_key(detector_key)?;
        }
        if let Some(ref note) = self.note {
            validate_note(note)?;
        }
        Ok(())
    }

    pub(crate) fn identity_key(&self) -> (&str, &str, Option<&str>) {
        (
            self.value_hmac_hex.as_str(),
            self.key_id_hex.as_str(),
            self.detector_key.as_deref(),
        )
    }
}

impl AllowlistConfig {
    /// Validates schema version, limits, path globs, and entries without mutating `self`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut cloned = self.clone();
        cloned.validate_and_normalize()
    }

    /// Validates all fields, canonicalizes 64-hex digests to lowercase, and deduplicates
    /// `ignored_paths` and `ignored_values` (by `(value_hmac_hex, key_id_hex, detector_key)`)
    /// while preserving deterministic first-seen order.
    pub fn validate_and_normalize(&mut self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchemaVersion {
                path: None,
                expected: CONFIG_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.ignored_paths.len() > MAX_ALLOWLIST_PATHS {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "allowlist.ignored_paths has {} entries (max {MAX_ALLOWLIST_PATHS})",
                    self.ignored_paths.len()
                ),
            });
        }
        if self.ignored_values.len() > MAX_ALLOWLIST_VALUES {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "allowlist.ignored_values has {} entries (max {MAX_ALLOWLIST_VALUES})",
                    self.ignored_values.len()
                ),
            });
        }

        let mut seen_paths = BTreeSet::new();
        let mut deduped_paths = Vec::with_capacity(self.ignored_paths.len());
        for glob in &self.ignored_paths {
            validate_allowlist_glob(glob)?;
            if seen_paths.insert(glob.clone()) {
                deduped_paths.push(glob.clone());
            }
        }
        self.ignored_paths = deduped_paths;

        let mut seen_values: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();
        let mut deduped_values = Vec::with_capacity(self.ignored_values.len());
        for mut entry in std::mem::take(&mut self.ignored_values) {
            entry.validate_and_normalize()?;
            let key = (
                entry.value_hmac_hex.clone(),
                entry.key_id_hex.clone(),
                entry.detector_key.clone(),
            );
            if seen_values.insert(key) {
                deduped_values.push(entry);
            }
        }
        self.ignored_values = deduped_values;

        Ok(())
    }

    /// Returns `true` if `ignored_values` contains an entry matching `value_hmac`, `key_id`,
    /// and either wildcard `detector_key == None` or exact `detector_key` equality.
    #[must_use]
    pub fn matches_value(
        &self,
        value_hmac: &Hmac256,
        key_id: &[u8; 32],
        detector_key: Option<&str>,
    ) -> bool {
        let hmac_hex = encode_hex_32(value_hmac.as_bytes());
        let key_id_hex = encode_hex_32(key_id);
        self.ignored_values.iter().any(|entry| {
            entry.value_hmac_hex.len() == 64
                && entry.key_id_hex.len() == 64
                && entry.value_hmac_hex.eq_ignore_ascii_case(&hmac_hex)
                && entry.key_id_hex.eq_ignore_ascii_case(&key_id_hex)
                && (entry.detector_key.is_none() || entry.detector_key.as_deref() == detector_key)
        })
    }
}

/// Encodes a 32-byte digest as a lowercase 64-character ASCII hex string.
#[must_use]
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a strict 64-character ASCII hex string (case-insensitive) into 32 bytes.
pub fn decode_hex_32(raw: &str) -> Result<[u8; 32], ConfigError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "expected 64 ASCII hex characters, got {} bytes",
                bytes.len()
            ),
        });
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = decode_hex_nibble(chunk[0]).ok_or_else(|| ConfigError::InvalidConfig {
            reason: String::from("value contains non-hexadecimal characters"),
        })?;
        let lo = decode_hex_nibble(chunk[1]).ok_or_else(|| ConfigError::InvalidConfig {
            reason: String::from("value contains non-hexadecimal characters"),
        })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Validates a 64-character ASCII hex string and returns its canonical lowercase representation.
pub fn canonicalize_hex_32(raw: &str) -> Result<String, ConfigError> {
    let decoded = decode_hex_32(raw)?;
    Ok(encode_hex_32(&decoded))
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Validates an allowlist path glob pattern (non-empty, bounded length, no NUL/control chars,
/// balanced `[...]` character classes and `{...}` brace alternations).
///
/// # Backslash (`\`) contract (synchronized with `ads_flow::FsDataSource`)
/// - `/` is the canonical cross-platform path separator — always use `/` before wildcards
///   (`dir/sub/*.tmp`, `dir/sub/**`) and for UNC paths (`//server/share/**`).
/// - `\` followed by a glob metacharacter (`[`, `]`, `{`, `}`, `*`, `?`, `\`), `\,` inside
///   `{...}` brace alternations, or any `\c` inside a `[...]` character class (e.g., `\]`,
///   `\-`, `\\`) is preserved as a POSIX glob escape rather than rewritten to `/`.
/// - `\` followed by any other character (e.g., `dir\sub\file.txt`) is normalized to `/` as a
///   path separator during glob compilation.
/// - A dangling trailing `\` is rejected.
pub fn validate_allowlist_glob(glob: &str) -> Result<(), ConfigError> {
    if glob.is_empty() || glob.trim().is_empty() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("allowlist path glob must not be empty"),
        });
    }
    if glob.len() > MAX_ALLOWLIST_PATH_BYTES {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "allowlist path glob length {} exceeds max {MAX_ALLOWLIST_PATH_BYTES} bytes",
                glob.len()
            ),
        });
    }
    if glob.contains('\0') || glob.chars().any(char::is_control) {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("allowlist path glob must not contain NUL or control characters"),
        });
    }

    let mut chars = glob.chars().peekable();
    let mut brace_depth: usize = 0;

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                // Skip the escaped character so literal `\[`, `\{`, `\}`, `\\` do not trigger
                // unclosed bracket/brace errors; reject a dangling trailing backslash.
                if chars.next().is_none() {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!(
                            "invalid allowlist glob '{glob}': trailing escape character '\\'"
                        ),
                    });
                }
            }
            '[' => {
                validate_allowlist_char_class(glob, &mut chars)?;
            }
            '{' => {
                brace_depth = brace_depth.saturating_add(1);
            }
            '}' => {
                if brace_depth == 0 {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!("invalid allowlist glob '{glob}': unmatched '}}'"),
                    });
                }
                brace_depth -= 1;
            }
            _ => {}
        }
    }

    if brace_depth != 0 {
        return Err(ConfigError::InvalidConfig {
            reason: format!("invalid allowlist glob '{glob}': unclosed '{{'"),
        });
    }

    Ok(())
}

fn validate_allowlist_char_class(
    glob: &str,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<(), ConfigError> {
    // Character class: optional '!' or '^' negation, then at least one member char before ']'.
    if matches!(chars.peek(), Some('!' | '^')) {
        let _ = chars.next();
    }
    let mut closed = false;
    let mut prev_char: Option<char> = None;
    let mut member_count: usize = 0;
    while let Some(c) = chars.next() {
        if c == '\\' {
            let Some(escaped) = chars.next() else {
                return Err(ConfigError::InvalidConfig {
                    reason: format!(
                        "invalid allowlist glob '{glob}': trailing escape character '\\'"
                    ),
                });
            };
            prev_char = Some(escaped);
            member_count += 1;
            continue;
        }
        if c == ']' {
            if member_count == 0 {
                return Err(ConfigError::InvalidConfig {
                    reason: format!("invalid allowlist glob '{glob}': empty character class '[]'"),
                });
            }
            closed = true;
            break;
        }
        if c == '-'
            && let Some(start) = prev_char
            && let Some(&next_c) = chars.peek()
            && next_c != ']'
        {
            let _ = chars.next();
            let end = if next_c == '\\' {
                let Some(escaped) = chars.next() else {
                    break;
                };
                escaped
            } else {
                next_c
            };
            if start > end {
                return Err(ConfigError::InvalidConfig {
                    reason: format!(
                        "invalid allowlist glob '{glob}': reversed character range '{start}-{end}'"
                    ),
                });
            }
            prev_char = None;
            member_count += 2;
            continue;
        }
        prev_char = Some(c);
        member_count += 1;
    }
    if !closed {
        return Err(ConfigError::InvalidConfig {
            reason: format!("invalid allowlist glob '{glob}': unclosed character class '['"),
        });
    }
    Ok(())
}

fn validate_detector_key(key: &str) -> Result<(), ConfigError> {
    if key.is_empty() || key.trim().is_empty() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("allowlist detector_key must not be empty when specified"),
        });
    }
    if key != key.trim() {
        return Err(ConfigError::InvalidConfig {
            reason: String::from(
                "allowlist detector_key must not have leading or trailing whitespace",
            ),
        });
    }
    if key.len() > MAX_ALLOWLIST_DETECTOR_KEY_BYTES {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "allowlist detector_key length {} exceeds max {MAX_ALLOWLIST_DETECTOR_KEY_BYTES} bytes",
                key.len()
            ),
        });
    }
    if key.contains('\0') || key.chars().any(char::is_control) {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("allowlist detector_key must not contain NUL or control chars"),
        });
    }
    Ok(())
}

fn validate_note(note: &str) -> Result<(), ConfigError> {
    if note.len() > MAX_ALLOWLIST_NOTE_BYTES {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "allowlist note length {} exceeds max {MAX_ALLOWLIST_NOTE_BYTES} bytes",
                note.len()
            ),
        });
    }
    if note.contains('\0') || note.chars().any(char::is_control) {
        return Err(ConfigError::InvalidConfig {
            reason: String::from("allowlist note must not contain NUL or control characters"),
        });
    }
    Ok(())
}

//! Ed25519 trust anchors, `key_id` derivation, and 64-hex key parsing.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::error::KeyError;
use crate::format::PACK_KEY_ID_DOMAIN_V1;

/// Computes `key_id = SHA-256(b"ads.v1.pack_key_id" || ed25519_pubkey_32)`.
#[must_use]
pub fn compute_pack_key_id(pubkey: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PACK_KEY_ID_DOMAIN_V1);
    hasher.update(pubkey);
    hasher.finalize().into()
}

/// Strips a single optional trailing `\r\n` or `\n` and decodes a 64-character hex string into 32 bytes.
pub fn parse_hex_32(input: &str) -> Result<[u8; 32], KeyError> {
    let stripped = input
        .strip_suffix("\r\n")
        .or_else(|| input.strip_suffix('\n'))
        .unwrap_or(input);
    if stripped.len() != 64 {
        return Err(KeyError::InvalidLength(stripped.len()));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(stripped, &mut out).map_err(|_| KeyError::InvalidHex)?;
    Ok(out)
}

/// Parses a 64-character hex UTF-8 Ed25519 public key (allowing an optional trailing `\r?\n`)
/// and validates that it represents a valid Ed25519 curve point.
pub fn parse_pubkey_hex(input: &str) -> Result<[u8; 32], KeyError> {
    let bytes = parse_hex_32(input)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| KeyError::InvalidEd25519Key)?;
    Ok(bytes)
}

/// Parses a 64-character hex UTF-8 Ed25519 32-byte signing seed (allowing an optional trailing `\r?\n`).
pub fn parse_seed_hex(input: &str) -> Result<[u8; 32], KeyError> {
    parse_hex_32(input)
}

fn is_key_delimiter(ch: char) -> bool {
    ch.is_whitespace() || ch == ',' || ch == ';'
}

fn push_unique_key(keys: &mut Vec<[u8; 32]>, seen_ids: &mut BTreeSet<[u8; 32]>, pk: [u8; 32]) {
    let key_id = compute_pack_key_id(&pk);
    if seen_ids.insert(key_id) {
        keys.push(pk);
    }
}

/// Parses one or more 64-character hex Ed25519 public keys from text.
///
/// Keys may be separated by newlines, spaces, tabs, `,`, or `;`. Empty lines and
/// `#` comments (full-line or trailing inline) are skipped, and duplicate keys are
/// deduplicated by `key_id` preserving first-appearance order.
pub fn parse_pubkeys_text(input: &str) -> Result<Vec<[u8; 32]>, KeyError> {
    let mut keys = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for line in input.lines() {
        let content = line.split('#').next().unwrap_or("");
        for token in content.split(is_key_delimiter) {
            if token.is_empty() {
                continue;
            }
            let pk = parse_pubkey_hex(token)?;
            push_unique_key(&mut keys, &mut seen_ids, pk);
        }
    }

    if keys.is_empty() {
        return Err(KeyError::EmptyKeyList);
    }
    Ok(keys)
}

fn parse_builtin_pubkeys_env(raw: &str) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for token in raw.split(is_key_delimiter) {
        if token.is_empty() {
            continue;
        }
        if let Ok(pk) = parse_pubkey_hex(token) {
            push_unique_key(&mut keys, &mut seen_ids, pk);
        }
    }

    keys
}

/// Returns all compile-time built-in Ed25519 public keys configured via `ADS_BUILTIN_PUBKEY_HEX`.
#[must_use]
pub fn builtin_pubkeys() -> Vec<[u8; 32]> {
    option_env!("ADS_BUILTIN_PUBKEY_HEX")
        .map(parse_builtin_pubkeys_env)
        .unwrap_or_default()
}

/// Returns the first compile-time built-in Ed25519 public key configured via `ADS_BUILTIN_PUBKEY_HEX`, if any.
#[must_use]
pub fn builtin_pubkey() -> Option<[u8; 32]> {
    builtin_pubkeys().into_iter().next()
}

/// Set of trusted Ed25519 verifying keys indexed by their `key_id`.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    keys: BTreeMap<[u8; 32], VerifyingKey>,
}

impl TrustStore {
    /// Creates an empty [`TrustStore`] containing no trusted keys.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Creates a [`TrustStore`] containing all compile-time built-in keys (if configured).
    #[must_use]
    pub fn builtin() -> Self {
        let mut store = Self::empty();
        for pk in builtin_pubkeys() {
            let _ = store.add_pubkey(&pk);
        }
        store
    }

    /// Constructs a [`TrustStore`] with optional built-in key and caller-provided public keys.
    pub fn new(include_builtin: bool, custom_pubkeys: &[[u8; 32]]) -> Result<Self, KeyError> {
        let mut store = if include_builtin {
            Self::builtin()
        } else {
            Self::empty()
        };
        for pk in custom_pubkeys {
            store.add_pubkey(pk)?;
        }
        Ok(store)
    }

    /// Validates and inserts an Ed25519 public key into the store, returning its `key_id`.
    pub fn add_pubkey(&mut self, pubkey: &[u8; 32]) -> Result<[u8; 32], KeyError> {
        let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| KeyError::InvalidEd25519Key)?;
        let key_id = compute_pack_key_id(pubkey);
        self.keys.insert(key_id, vk);
        Ok(key_id)
    }

    /// Returns `true` if `key_id` is registered in this trust store.
    #[must_use]
    pub fn contains_key_id(&self, key_id: &[u8; 32]) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Returns the verifying key associated with `key_id`, if trusted.
    #[must_use]
    pub fn get(&self, key_id: &[u8; 32]) -> Option<&VerifyingKey> {
        self.keys.get(key_id)
    }

    /// Returns the number of trusted keys in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when the store contains no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    #[test]
    fn parse_builtin_pubkeys_env_parses_multiple_delimiters_and_deduplicates() {
        let pk1 = *SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .as_bytes();
        let pk2 = *SigningKey::from_bytes(&[2u8; 32])
            .verifying_key()
            .as_bytes();
        let pk3 = *SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .as_bytes();

        let h1 = hex::encode(pk1);
        let h2 = hex::encode(pk2);
        let h3 = hex::encode(pk3);

        assert_eq!(parse_builtin_pubkeys_env(""), Vec::<[u8; 32]>::new());
        assert_eq!(
            parse_builtin_pubkeys_env("  , ; \n\t "),
            Vec::<[u8; 32]>::new()
        );
        assert_eq!(parse_builtin_pubkeys_env(&h1), vec![pk1]);

        let raw = format!("{h1},{h2}; {h1}\n{h3}\t{h2}");
        assert_eq!(parse_builtin_pubkeys_env(&raw), vec![pk1, pk2, pk3]);
    }

    #[test]
    fn builtin_pubkeys_matches_compile_time_env() {
        let keys = builtin_pubkeys();
        let store = TrustStore::builtin();
        assert_eq!(store.len(), keys.len());
        assert_eq!(builtin_pubkey(), keys.first().copied());
        if let Some(raw) = option_env!("ADS_BUILTIN_PUBKEY_HEX") {
            let expected = parse_builtin_pubkeys_env(raw);
            assert_eq!(keys, expected);
            for pk in &keys {
                assert!(store.contains_key_id(&compute_pack_key_id(pk)));
            }
        }
    }
}

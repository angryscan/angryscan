//! Ed25519 trust anchors, `key_id` derivation, and 64-hex key parsing.

use std::collections::BTreeMap;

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

/// Returns the compile-time built-in Ed25519 public key configured via `ADS_BUILTIN_PUBKEY_HEX`, if any.
#[must_use]
pub fn builtin_pubkey() -> Option<[u8; 32]> {
    let raw = option_env!("ADS_BUILTIN_PUBKEY_HEX")?;
    if raw.trim().is_empty() {
        return None;
    }
    parse_pubkey_hex(raw).ok()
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

    /// Creates a [`TrustStore`] containing only the compile-time built-in key (if configured).
    #[must_use]
    pub fn builtin() -> Self {
        let mut store = Self::empty();
        if let Some(pk) = builtin_pubkey() {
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

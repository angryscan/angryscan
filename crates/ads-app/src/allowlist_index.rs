//! Pre-indexed O(1) zero-allocation allowlist matcher scoped to a single scan `key_id`.

use std::collections::{HashMap, HashSet};

use ads_config::{AllowlistConfig, decode_hex_32};
use ads_types::Hmac256;

/// Pre-indexed allowlist for a single scan `key_id`, enabling O(1) zero-allocation
/// suppression checks per finding or distinct value.
#[derive(Debug, Default)]
pub(crate) struct CompiledAllowlist {
    wildcard_hmacs: HashSet<[u8; 32]>,
    scoped_hmacs: HashMap<[u8; 32], HashSet<String>>,
}

impl CompiledAllowlist {
    /// Compiles `config.ignored_values` entries matching `key_id` into an O(1) lookup index.
    #[must_use]
    pub(crate) fn for_key_id(config: &AllowlistConfig, key_id: &[u8; 32]) -> Self {
        let mut wildcard_hmacs = HashSet::new();
        let mut scoped_hmacs: HashMap<[u8; 32], HashSet<String>> = HashMap::new();
        for entry in &config.ignored_values {
            let Ok(entry_key_id) = decode_hex_32(&entry.key_id_hex) else {
                continue;
            };
            if &entry_key_id != key_id {
                continue;
            }
            let Ok(entry_hmac) = decode_hex_32(&entry.value_hmac_hex) else {
                continue;
            };
            match &entry.detector_key {
                None => {
                    wildcard_hmacs.insert(entry_hmac);
                }
                Some(det_key) => {
                    scoped_hmacs
                        .entry(entry_hmac)
                        .or_default()
                        .insert(det_key.clone());
                }
            }
        }
        Self {
            wildcard_hmacs,
            scoped_hmacs,
        }
    }

    /// Returns `true` when no entries matched the scan's `key_id`.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.wildcard_hmacs.is_empty() && self.scoped_hmacs.is_empty()
    }

    /// Returns `true` if `(value_hmac, detector_key)` is suppressed under this scan's `key_id`.
    #[must_use]
    pub(crate) fn matches(&self, value_hmac: &Hmac256, detector_key: Option<&str>) -> bool {
        let bytes = value_hmac.as_bytes();
        if self.wildcard_hmacs.contains(bytes) {
            return true;
        }
        if let Some(det_key) = detector_key
            && let Some(detectors) = self.scoped_hmacs.get(bytes)
        {
            return detectors.contains(det_key);
        }
        false
    }
}

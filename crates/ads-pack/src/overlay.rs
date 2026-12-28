//! Capability-aware `SemVer` overlay resolution across builtin and external `.adspack` sources.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ads_types::{DetectorId, MAX_DETECTORS};
use ads_validate::DictionaryProvider;
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::error::PackError;
use crate::model::Detector;
use crate::pack::Pack;

/// Origin class of a loaded `.adspack` source.
///
/// Ordering encodes tie-breaking precedence for equal `SemVer`: `External > Builtin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackSourceKind {
    /// Built-in baked pack shipped inside the binary.
    Builtin = 0,
    /// Externally loaded `.adspack` file or buffer.
    External = 1,
}

/// Diagnostic emitted during overlay resolution when a detector version is skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayDiagnostic {
    /// A detector version required capabilities absent from the host capability set.
    DetectorSkippedUnsupportedCapabilities {
        /// Canonical detector key.
        detector_key: String,
        /// Semantic version of the skipped detector definition.
        version: Version,
        /// Required capabilities missing on the host.
        missing_capabilities: Vec<String>,
        /// Origin of the pack containing the skipped detector.
        source: PackSourceKind,
    },
}

/// Active detector entry inside a [`ResolvedCatalog`], bound to its owning [`Pack`].
#[derive(Debug, Clone)]
pub struct ResolvedDetector {
    /// Remapped dense 16-bit identifier in the resolved catalog (`0..M-1`).
    pub id: DetectorId,
    /// Active detector definition with `detector.id` equal to `self.id`.
    pub detector: Detector,
    /// Origin kind of the pack providing this active version.
    pub source: PackSourceKind,
    /// Reference to the exact [`Pack`] that owns this detector and its dictionaries.
    pub source_pack: Arc<Pack>,
}

impl ResolvedDetector {
    /// Returns the dictionary provider belonging to the winning [`Pack`].
    #[must_use]
    pub fn dictionaries(&self) -> &dyn DictionaryProvider {
        self.source_pack.dictionaries()
    }
}

/// Deterministic capability-aware active detector catalog produced by [`OverlayResolver`].
#[derive(Debug, Clone)]
pub struct ResolvedCatalog {
    detectors: Vec<ResolvedDetector>,
    diagnostics: Vec<OverlayDiagnostic>,
}

impl ResolvedCatalog {
    /// Returns the number of active detectors in this resolved catalog.
    #[must_use]
    pub fn detector_count(&self) -> usize {
        self.detectors.len()
    }

    /// Returns all active detectors sorted lexicographically by `detector.key`.
    #[must_use]
    pub fn detectors(&self) -> &[ResolvedDetector] {
        &self.detectors
    }

    /// Looks up an active detector by its remapped [`DetectorId`].
    #[must_use]
    pub fn detector(&self, id: DetectorId) -> Option<&ResolvedDetector> {
        self.detectors.get(id.as_usize())
    }

    /// Looks up the remapped [`DetectorId`] for a canonical detector `key`.
    #[must_use]
    pub fn find_detector(&self, key: &str) -> Option<DetectorId> {
        self.detectors
            .binary_search_by(|d| d.detector.key.as_str().cmp(key))
            .ok()
            .map(|idx| self.detectors[idx].id)
    }

    /// Returns diagnostics recorded for skipped incompatible detector versions.
    #[must_use]
    pub fn diagnostics(&self) -> &[OverlayDiagnostic] {
        &self.diagnostics
    }
}

struct Candidate<'a> {
    load_order: usize,
    source: PackSourceKind,
    pack: &'a Arc<Pack>,
    detector: &'a Detector,
    missing_capabilities: Vec<String>,
}

impl Candidate<'_> {
    fn cmp_rank(&self, other: &Self) -> Ordering {
        self.detector
            .version
            .cmp_precedence(&other.detector.version)
            .then_with(|| self.source.cmp(&other.source))
            .then_with(|| self.load_order.cmp(&other.load_order))
    }
}

/// Resolves active detector versions across multiple packs using `SemVer` and host capabilities.
#[derive(Debug, Default)]
pub struct OverlayResolver;

impl OverlayResolver {
    /// Resolves `sources` (in load order) against `host_capabilities`.
    ///
    /// For each unique `detector_key`:
    /// - Selects the highest compatible version by `(version, source_kind, load_order)`, where
    ///   `PackSourceKind::External > PackSourceKind::Builtin` and later packs override earlier ones.
    /// - Emits [`OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities`] for any incompatible
    ///   candidate that outranks the active winner (or all candidates if none are compatible).
    /// - Enforces `MAX_DETECTORS` (`65_535`) and assigns dense [`DetectorId`] `0..M-1` in
    ///   lexicographical `detector_key` order.
    pub fn resolve<I>(
        sources: I,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<ResolvedCatalog, PackError>
    where
        I: IntoIterator<Item = (PackSourceKind, Arc<Pack>)>,
    {
        let owned_sources: Vec<(PackSourceKind, Arc<Pack>)> = sources.into_iter().collect();
        let mut by_key: BTreeMap<String, Vec<Candidate<'_>>> = BTreeMap::new();

        for (load_order, (source, pack)) in owned_sources.iter().enumerate() {
            for detector in pack.detectors() {
                let missing_capabilities: Vec<String> = detector
                    .capabilities_required
                    .iter()
                    .filter(|cap| !host_capabilities.contains(*cap))
                    .cloned()
                    .collect();
                by_key
                    .entry(detector.key.clone())
                    .or_default()
                    .push(Candidate {
                        load_order,
                        source: *source,
                        pack,
                        detector,
                        missing_capabilities,
                    });
            }
        }

        let mut resolved = Vec::with_capacity(by_key.len());
        let mut diagnostics = Vec::new();

        for (_key, candidates) in by_key {
            let winner = candidates
                .iter()
                .filter(|c| c.missing_capabilities.is_empty())
                .max_by(|a, b| a.cmp_rank(b));

            for cand in &candidates {
                if cand.missing_capabilities.is_empty() {
                    continue;
                }
                let should_report = match winner {
                    Some(w) => cand.cmp_rank(w) == Ordering::Greater,
                    None => true,
                };
                if should_report {
                    diagnostics.push(OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities {
                        detector_key: cand.detector.key.clone(),
                        version: cand.detector.version.clone(),
                        missing_capabilities: cand.missing_capabilities.clone(),
                        source: cand.source,
                    });
                }
            }

            if let Some(w) = winner {
                let idx = resolved.len();
                if idx >= MAX_DETECTORS {
                    return Err(PackError::TooManyDetectors {
                        count: idx + 1,
                        max: MAX_DETECTORS,
                    });
                }
                let raw_id = u16::try_from(idx).map_err(|_| PackError::TooManyDetectors {
                    count: idx + 1,
                    max: MAX_DETECTORS,
                })?;
                let id = DetectorId::new(raw_id).ok_or(PackError::TooManyDetectors {
                    count: idx + 1,
                    max: MAX_DETECTORS,
                })?;
                let mut det = w.detector.clone();
                det.id = id;
                resolved.push(ResolvedDetector {
                    id,
                    detector: det,
                    source: w.source,
                    source_pack: Arc::clone(w.pack),
                });
            }
        }

        Ok(ResolvedCatalog {
            detectors: resolved,
            diagnostics,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_source_kind_serde_uses_snake_case() {
        let builtin_cbor =
            ciborium::Value::serialized(&PackSourceKind::Builtin).expect("serialize builtin");
        assert_eq!(builtin_cbor, ciborium::Value::Text(String::from("builtin")));
        let decoded_builtin: PackSourceKind =
            builtin_cbor.deserialized().expect("deserialize builtin");
        assert_eq!(decoded_builtin, PackSourceKind::Builtin);

        let external_cbor =
            ciborium::Value::serialized(&PackSourceKind::External).expect("serialize external");
        assert_eq!(
            external_cbor,
            ciborium::Value::Text(String::from("external"))
        );
        let decoded_external: PackSourceKind =
            external_cbor.deserialized().expect("deserialize external");
        assert_eq!(decoded_external, PackSourceKind::External);

        #[cfg(feature = "compiler")]
        {
            assert_eq!(
                serde_json::to_string(&PackSourceKind::Builtin).expect("json builtin"),
                "\"builtin\""
            );
            assert_eq!(
                serde_json::to_string(&PackSourceKind::External).expect("json external"),
                "\"external\""
            );
            assert_eq!(
                serde_json::from_str::<PackSourceKind>("\"builtin\"").expect("parse builtin"),
                PackSourceKind::Builtin
            );
            assert_eq!(
                serde_json::from_str::<PackSourceKind>("\"external\"").expect("parse external"),
                PackSourceKind::External
            );
        }
    }
}

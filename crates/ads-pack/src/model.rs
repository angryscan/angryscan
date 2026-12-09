//! Runtime detector definitions and CBOR payload wire schema for `.adspack`.

use std::collections::BTreeMap;

use ads_mask::MaskConfig;
use ads_pattern::{BoundaryRule, PatternSpec};
use ads_types::{DetectorId, Normalizer, Severity};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use semver::Version;
use serde::{Deserialize, Serialize};

/// LLR evidence scoring configuration for a detector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringConfig {
    /// Log-odds prior before evidence weights.
    pub prior: f64,
    /// Reporting probability threshold in `0.0..=1.0`.
    pub report_threshold: f64,
    /// LLR contribution of a pattern match itself.
    pub pattern_llr: f64,
    /// ASCII case-insensitive exact field/column name weights.
    #[serde(default)]
    pub field_weights: BTreeMap<String, f64>,
    /// ASCII case-insensitive context keyword weights within `[start - left_ctx, end + right_ctx)`.
    #[serde(default)]
    pub context_weights: BTreeMap<String, f64>,
    /// Left context window size in bytes.
    pub left_ctx: usize,
    /// Right context window size in bytes.
    pub right_ctx: usize,
}

/// Compiled, validated runtime detector loaded from an `.adspack` container.
#[derive(Debug, Clone, PartialEq)]
pub struct Detector {
    /// Dense 16-bit identifier assigned deterministically inside the owning `Pack` or `ResolvedCatalog`.
    pub id: DetectorId,
    /// Canonical detector key (e.g. `"ru.inn.12"`).
    pub key: String,
    /// Semantic version of this detector definition.
    pub version: Version,
    /// Finding severity level.
    pub severity: Severity,
    /// Logical detector category (e.g. `"pii"`, `"secret"`).
    pub category: String,
    /// Parsed pattern specification (`Linear` or capability-gated `Pcre2`).
    pub pattern: PatternSpec,
    /// Host capabilities required to activate this detector version (e.g. `["pcre2"]`).
    pub capabilities_required: Vec<String>,
    /// Forbidden left/right adjacent character classes.
    pub boundary: BoundaryRule,
    /// Canonical value normalizer applied before hashing and validation.
    pub normalizer: Normalizer,
    /// Normalizer version (`NORMALIZER_VERSION_V1 = 1`).
    pub normalizer_version: u16,
    /// Validation chain nodes evaluated in declaration order.
    pub validators: Vec<ValidatorSpec>,
    /// Calibrated LLR scoring configuration.
    pub scoring: ScoringConfig,
    /// Default masking configuration for previews and redaction.
    pub mask_default: MaskConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DetectorWire {
    pub key: String,
    pub version: Version,
    pub severity: Severity,
    pub category: String,
    pub pattern: String,
    #[serde(default)]
    pub capabilities_required: Vec<String>,
    #[serde(default)]
    pub max_match_bytes: Option<usize>,
    pub boundary: BoundaryRule,
    pub normalizer: Normalizer,
    pub normalizer_version: u16,
    #[serde(default)]
    pub validators: Vec<ValidatorSpec>,
    pub scoring: ScoringConfig,
    pub mask_default: MaskConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackPayloadWire {
    pub pack_version: Version,
    pub detectors: Vec<DetectorWire>,
    pub dictionaries: InMemoryDictionaryProvider,
    #[serde(default)]
    pub locales: BTreeMap<String, String>,
}

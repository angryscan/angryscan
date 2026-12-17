//! Runtime detector definitions and CBOR payload wire schema for `.adspack`.

use std::collections::BTreeMap;

use ads_mask::MaskConfig;
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
use ads_types::{DetectorId, Normalizer, Severity};
use ads_validate::{
    InMemoryDictionaryProvider, MAX_ANY_OF_DEPTH, ValidatorSpec, ValidatorStrength,
};
use semver::Version;
use serde::{Deserialize, Serialize};

/// Current engine ABI version supported by this `ads-pack` loader (`2`).
pub const CURRENT_ENGINE_ABI: u16 = 2;

pub(crate) const fn default_legacy_engine_abi() -> u16 {
    1
}

pub(crate) fn default_jurisdiction() -> String {
    String::from("global")
}

const fn default_true() -> bool {
    true
}

const fn default_kv_gap() -> u8 {
    16
}

const fn default_max_hyphen_parts() -> u8 {
    3
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_max_hyphen_parts(v: &u8) -> bool {
    *v == 3
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Positional token-rule template for [`RecognizerSpec::TokenSequence`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSequenceTemplate {
    /// Indices into `token_rules` for each token position (`1..=24` tokens).
    pub rules: Vec<u16>,
    /// Bitmask of positions `i < 32` where single-letter initials (`А.`, `J.`) are allowed.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub allow_initials_mask: u32,
    /// Optional 0-based token index after which a comma `','` is permitted (e.g. `Last, First`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comma_after_index: Option<u8>,
}

/// Token alphabet class for [`RecognizerSpec::TokenSequence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenAlphabet {
    /// Lowercase ASCII tokens (`a-z`, e.g. BIP-39 words).
    AsciiLower,
    /// Title-cased Latin tokens (e.g. English full names).
    LatinTitle,
    /// Title-cased Cyrillic tokens (e.g. Russian full names).
    CyrillicTitle,
}

/// Per-token positional validation rule inside [`RecognizerSpec::TokenSequence`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TokenRule {
    /// Token must belong to the compiled `FstSet` dictionary `dict_ref`.
    Dict {
        /// Dictionary identifier inside the pack.
        dict_ref: String,
    },
    /// Token must end with one of the specified suffixes (e.g. patronymic endings).
    SuffixAny {
        /// Non-empty list of non-empty suffix strings.
        suffixes: Vec<String>,
    },
    /// Any word matching `alphabet` and length bounds is accepted at this position.
    AnyWord,
}

/// Disjunctive literal anchor group for [`RecognizerSpec::AnchoredWindow`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorGroup {
    /// Alternative anchor literals belonging to this group.
    pub literals: Vec<String>,
    /// Enables ASCII + Cyrillic case-folding when matching group literals.
    #[serde(default)]
    pub case_insensitive: bool,
}

/// Declarative candidate recognition strategy preserving the L0 `Pattern IR` value-span invariant.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecognizerSpec {
    /// Standard pattern matching over `det.pattern`.
    #[default]
    Regex,
    /// Prefix-triggered match evaluated from literal prefix offsets.
    PrefixAnchored {
        /// Non-empty list of non-empty trigger prefixes.
        prefixes: Vec<String>,
        /// Enables ASCII + Cyrillic case-folding when matching trigger prefixes.
        #[serde(default)]
        case_insensitive: bool,
    },
    /// Phrase dictionary matcher backed by a compiled `BinTable` and Aho-Corasick.
    LiteralSet {
        /// Dictionary identifier inside the pack.
        dict_ref: String,
        /// Enables case-insensitive normalization at compile time.
        #[serde(default)]
        case_insensitive: bool,
        /// Expands Russian adjective/noun endings into `BinTable` at compile time.
        #[serde(default)]
        word_stem_ru: bool,
    },
    /// Streaming lexical token-sequence matcher without DFA explosion (e.g. BIP-39, FIO).
    TokenSequence {
        /// Alphabet classification for words in the sequence.
        alphabet: TokenAlphabet,
        /// Allowed token counts (`1..=24`).
        word_counts: Vec<u8>,
        /// Minimum character length per word (`>= 1`).
        min_word_len: u8,
        /// Maximum character length per word (`>= min_word_len`).
        max_word_len: u8,
        /// Cyclic positional rules indexed by `word_idx % token_rules.len()`.
        token_rules: Vec<TokenRule>,
        /// Optional `FstSet` stop-word dictionary rejecting sequences containing stop tokens.
        #[serde(default)]
        stop_dict_ref: Option<String>,
        /// Allows ALL-CAPS words matching `alphabet`.
        #[serde(default)]
        allow_all_caps: bool,
        /// Allows single-letter initials with trailing dot (e.g. `А.` / `J.`).
        #[serde(default)]
        allow_initials: bool,
        /// Allows hyphen-joined compound words (e.g. `Орлов-Денисов`, `Smith-Jones`).
        #[serde(default, skip_serializing_if = "is_false")]
        allow_hyphenated: bool,
        /// Maximum number of hyphen-separated parts in a compound word (`>= 1`, default `3`).
        #[serde(
            default = "default_max_hyphen_parts",
            skip_serializing_if = "is_default_max_hyphen_parts"
        )]
        max_hyphen_parts: u8,
        /// Optional explicit positional templates overriding cyclic `token_rules` matching.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sequences: Vec<TokenSequenceTemplate>,
    },
    /// Key-operator-value assignment matcher emitting strictly the value span `[val_start, val_end)`.
    KeyValueAssign {
        /// Key names matched with left `WordUnicode` boundary (or opening quote in JSON).
        keys: Vec<String>,
        /// Assignment operators (e.g. `":"`, `"="`).
        operators: Vec<String>,
        /// Permits matching quotes around keys and/or values.
        #[serde(default = "default_true")]
        allow_quoted: bool,
        /// Maximum horizontal whitespace gap in characters (`' ' | '\t' | '\u{00A0}' | '\u{202F}'`)
        /// before and after the operator (`<= 128`, default `16`). Field name kept as `max_gap_bytes` for ABI v1 compatibility.
        #[serde(default = "default_kv_gap")]
        max_gap_bytes: u8,
        /// Also evaluates `det.pattern` directly on cells during `scan_record`.
        #[serde(default)]
        also_cell_only: bool,
    },
    /// Delimited left-right pair (e.g. `email:password`) emitting strictly the right value span.
    DelimitedPair {
        /// Linear `Pattern IR` for the left token (`max_match_bytes <= 256`).
        left_pattern: String,
        /// Left adjacent boundary specification for `left_pattern`.
        left_boundary: BoundarySpec,
        /// Non-empty list of delimiter strings between left and right spans.
        delimiters: Vec<String>,
        /// Maximum horizontal whitespace gap in characters (`' ' | '\t' | '\u{00A0}' | '\u{202F}'`)
        /// before and after the delimiter (`<= 32`, default `0`). Field name kept as `max_gap_bytes` for ABI v1 compatibility.
        #[serde(default)]
        max_gap_bytes: u8,
    },
    /// Structured cell-only detector active in `scan_record` and skipped in `scan_text`.
    CellValueOnly,
    /// Anchor-gated pattern requiring hits from `min_distinct_groups` in a bounded UTF-8 window.
    AnchoredWindow {
        /// Anchor literal groups.
        anchor_groups: Vec<AnchorGroup>,
        /// Minimum distinct groups required in `[val_start - max_left_bytes, val_end + max_right_bytes)`.
        min_distinct_groups: u8,
        /// Left window reach in bytes (`<= 512`).
        max_left_bytes: u16,
        /// Right window reach in bytes (`<= 512`).
        max_right_bytes: u16,
    },
}

impl RecognizerSpec {
    /// Static upper bound in bytes that candidate recognition needs to inspect left of `val_start`
    /// (including `+4` bytes for a UTF-8 left word-boundary code point where applicable).
    #[must_use]
    pub fn max_left_lookback_bytes(&self) -> usize {
        match self {
            Self::KeyValueAssign {
                keys,
                operators,
                allow_quoted,
                max_gap_bytes,
                ..
            } => {
                let max_key = keys.iter().map(String::len).max().unwrap_or(0);
                let max_op = operators.iter().map(String::len).max().unwrap_or(0);
                max_key
                    .saturating_add(2)
                    .saturating_add(max_op)
                    .saturating_add(usize::from(*max_gap_bytes).saturating_mul(6))
                    .saturating_add(usize::from(*allow_quoted))
                    .saturating_add(4)
            }
            Self::DelimitedPair {
                left_pattern,
                delimiters,
                max_gap_bytes,
                ..
            } => {
                let left_max =
                    LinearPattern::parse(left_pattern).map_or(0, |p| p.max_match_bytes());
                let max_delim = delimiters.iter().map(String::len).max().unwrap_or(0);
                left_max
                    .saturating_add(max_delim)
                    .saturating_add(usize::from(*max_gap_bytes).saturating_mul(6))
                    .saturating_add(4)
            }
            Self::AnchoredWindow { max_left_bytes, .. } => usize::from(*max_left_bytes),
            Self::Regex
            | Self::PrefixAnchored { .. }
            | Self::LiteralSet { .. }
            | Self::TokenSequence { .. }
            | Self::CellValueOnly => 0,
        }
    }

    /// Static upper bound in bytes that candidate recognition needs to inspect right of `val_end`.
    #[must_use]
    pub const fn max_right_lookahead_bytes(&self) -> usize {
        match self {
            Self::KeyValueAssign { allow_quoted, .. } => (if *allow_quoted { 1 } else { 0 }) + 4,
            Self::DelimitedPair { .. } => 4,
            Self::AnchoredWindow {
                max_right_bytes, ..
            } => *max_right_bytes as usize,
            Self::Regex
            | Self::PrefixAnchored { .. }
            | Self::LiteralSet { .. }
            | Self::TokenSequence { .. }
            | Self::CellValueOnly => 0,
        }
    }

    /// Returns `true` if recognition depends on surrounding syntax/anchors or cell boundaries
    /// beyond the standalone value `Pattern IR`.
    #[must_use]
    pub const fn requires_external_context(&self) -> bool {
        matches!(
            self,
            Self::CellValueOnly
                | Self::KeyValueAssign { .. }
                | Self::DelimitedPair { .. }
                | Self::AnchoredWindow { .. }
        )
    }
}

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
    /// Case-insensitive exact field/column name weights.
    #[serde(default)]
    pub field_weights: BTreeMap<String, f64>,
    /// Case-insensitive context keyword weights within `[start - left_ctx, end + right_ctx)`.
    #[serde(default)]
    pub context_weights: BTreeMap<String, f64>,
    /// Left context window size in bytes.
    pub left_ctx: usize,
    /// Right context window size in bytes.
    pub right_ctx: usize,
    /// LLR bonus added in `scan_record` when a span covers the full trimmed non-empty cell.
    #[serde(default)]
    pub full_cell_llr: f64,
    /// Case-insensitive column-token weights used when no exact `field_weights` key matches.
    #[serde(default)]
    pub field_token_weights: BTreeMap<String, f64>,
    /// 1-hop peer detector LLR boosts across columns of the same record in `scan_record`.
    #[serde(default)]
    pub peer_detector_weights: BTreeMap<String, f64>,
    /// Optional alternative reporting threshold in `0.0..=1.0` for `HighRecall` profile.
    #[serde(default)]
    pub high_recall_threshold: Option<f64>,
    /// Multiplier applied to external analyzer/NER `external_llr` evidence (default `1.0`).
    #[serde(
        default = "default_external_llr_weight",
        skip_serializing_if = "is_default_external_llr_weight"
    )]
    pub external_llr_weight: f64,
}

const fn default_external_llr_weight() -> f64 {
    1.0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_external_llr_weight(weight: &f64) -> bool {
    (*weight - 1.0).abs() <= f64::EPSILON
}

/// Declarative external analyzer (`ML`/`NER`) policy attached to a detector.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalPolicy {
    /// Whether external analyzer signals may create standalone findings without a regex candidate.
    #[serde(default)]
    pub allow_standalone: bool,
    /// Optional base log-odds prior for standalone ML findings (falls back to `scoring.prior`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_prior: Option<f64>,
    /// Optional weight applied to `external_llr` for standalone ML findings
    /// (falls back to `scoring.external_llr_weight`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_llr_weight: Option<f64>,
    /// Optional reporting threshold override in `[0.0, 1.0]` for standalone ML in `Balanced`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_threshold_override: Option<f64>,
    /// Optional reporting threshold override in `[0.0, 1.0]` for standalone ML in `HighRecall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_high_recall_threshold_override: Option<f64>,
    /// Lightweight structural validators evaluated for standalone ML and offline `Reveal`/`Mask`
    /// (strictly without `ValidatorSpec::CustomValidator`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standalone_validators: Vec<ValidatorSpec>,
    /// Optional explicit validator strength override for conflict resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standalone_validator_strength: Option<ValidatorStrength>,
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
    /// Regional or regulatory jurisdiction tag (defaults to `"global"`).
    pub jurisdiction: String,
    /// Classification tags.
    pub tags: Vec<String>,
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
    /// Declarative candidate recognition strategy.
    pub recognizer: RecognizerSpec,
    /// Calibrated LLR scoring configuration.
    pub scoring: ScoringConfig,
    /// Default masking configuration for previews and redaction.
    pub mask_default: MaskConfig,
    /// Optional external analyzer (`ML`/`NER`) policy (requires `min_engine_abi >= 2`).
    pub external: Option<ExternalPolicy>,
}

impl Detector {
    /// Returns `true` when bare L0 pattern matching alone is insufficient without external context
    /// (`sigmoid(prior + pattern_llr) < report_threshold || recognizer.requires_external_context()`).
    #[must_use]
    pub fn requires_context(&self) -> bool {
        let base_conf = sigmoid(self.scoring.prior + self.scoring.pattern_llr);
        base_conf < self.scoring.report_threshold || self.recognizer.requires_external_context()
    }
}

fn sigmoid(x: f64) -> f64 {
    if x.is_nan() {
        return 0.0;
    }
    if x > 500.0 {
        1.0
    } else if x < -500.0 {
        0.0
    } else {
        1.0 / (1.0 + (-x).exp())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DetectorWire {
    pub key: String,
    pub version: Version,
    pub severity: Severity,
    pub category: String,
    #[serde(default = "default_jurisdiction")]
    pub jurisdiction: String,
    #[serde(default)]
    pub tags: Vec<String>,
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
    #[serde(default)]
    pub recognizer: RecognizerSpec,
    pub scoring: ScoringConfig,
    pub mask_default: MaskConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackPayloadWire {
    #[serde(default)]
    pub pack_id: String,
    pub pack_version: Version,
    #[serde(default = "default_legacy_engine_abi")]
    pub min_engine_abi: u16,
    pub detectors: Vec<DetectorWire>,
    pub dictionaries: InMemoryDictionaryProvider,
    #[serde(default)]
    pub locales: BTreeMap<String, String>,
}

pub(crate) fn validate_scoring_config(key: &str, scoring: &ScoringConfig) -> Result<(), String> {
    if !scoring.prior.is_finite()
        || !scoring.pattern_llr.is_finite()
        || !scoring.report_threshold.is_finite()
        || !(0.0..=1.0).contains(&scoring.report_threshold)
        || !scoring.full_cell_llr.is_finite()
    {
        return Err(format!("detector '{key}' has invalid scoring numbers"));
    }
    if scoring.field_weights.values().any(|v| !v.is_finite())
        || scoring.context_weights.values().any(|v| !v.is_finite())
        || scoring.field_token_weights.values().any(|v| !v.is_finite())
        || scoring
            .peer_detector_weights
            .values()
            .any(|v| !v.is_finite())
    {
        return Err(format!("detector '{key}' has non-finite scoring weights"));
    }
    if let Some(high_recall) = scoring.high_recall_threshold
        && (!high_recall.is_finite() || !(0.0..=1.0).contains(&high_recall))
    {
        return Err(format!(
            "detector '{key}' has invalid high_recall_threshold {high_recall}"
        ));
    }
    if !scoring.external_llr_weight.is_finite() || scoring.external_llr_weight < 0.0 {
        return Err(format!(
            "detector '{key}' has invalid external_llr_weight {}",
            scoring.external_llr_weight
        ));
    }
    Ok(())
}

pub(crate) fn validate_any_of_depth(key: &str, validators: &[ValidatorSpec]) -> Result<(), String> {
    for spec in validators {
        let depth = spec.any_of_depth();
        if depth > MAX_ANY_OF_DEPTH {
            return Err(format!(
                "detector '{key}' AnyOf/AllOf nesting depth {depth} exceeds maximum {MAX_ANY_OF_DEPTH}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn contains_custom_validator(validators: &[ValidatorSpec]) -> bool {
    validators.iter().any(|spec| match spec {
        ValidatorSpec::CustomValidator { .. } => true,
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            contains_custom_validator(validators)
        }
        _ => false,
    })
}

pub(crate) fn validate_external_policy(key: &str, external: &ExternalPolicy) -> Result<(), String> {
    if let Some(prior) = external.standalone_prior
        && !prior.is_finite()
    {
        return Err(format!(
            "detector '{key}' has non-finite external.standalone_prior {prior}"
        ));
    }
    if let Some(weight) = external.standalone_llr_weight
        && (!weight.is_finite() || weight < 0.0)
    {
        return Err(format!(
            "detector '{key}' has invalid external.standalone_llr_weight {weight}"
        ));
    }
    if let Some(thr) = external.standalone_threshold_override
        && (!thr.is_finite() || !(0.0..=1.0).contains(&thr))
    {
        return Err(format!(
            "detector '{key}' has invalid external.standalone_threshold_override {thr}"
        ));
    }
    if let Some(thr) = external.standalone_high_recall_threshold_override
        && (!thr.is_finite() || !(0.0..=1.0).contains(&thr))
    {
        return Err(format!(
            "detector '{key}' has invalid external.standalone_high_recall_threshold_override {thr}"
        ));
    }
    if contains_custom_validator(&external.standalone_validators) {
        return Err(format!(
            "detector '{key}' external.standalone_validators must not contain CustomValidator"
        ));
    }
    validate_any_of_depth(key, &external.standalone_validators)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_token_sequence(
    key: &str,
    word_counts: &[u8],
    min_word_len: u8,
    max_word_len: u8,
    token_rules: &[TokenRule],
    stop_dict_ref: Option<&str>,
    max_hyphen_parts: u8,
    sequences: &[TokenSequenceTemplate],
) -> Result<(), String> {
    if word_counts.is_empty() || word_counts.iter().any(|&c| !(1..=24).contains(&c)) {
        return Err(format!(
            "detector '{key}' token_sequence word_counts must be non-empty and in 1..=24"
        ));
    }
    if min_word_len < 1 || min_word_len > max_word_len {
        return Err(format!(
            "detector '{key}' token_sequence invalid word length bounds {min_word_len}..={max_word_len}"
        ));
    }
    if max_hyphen_parts < 1 {
        return Err(format!(
            "detector '{key}' token_sequence max_hyphen_parts must be >= 1"
        ));
    }
    if token_rules.is_empty() {
        return Err(format!(
            "detector '{key}' token_sequence requires non-empty token_rules"
        ));
    }
    for rule in token_rules {
        match rule {
            TokenRule::Dict { dict_ref } if dict_ref.is_empty() => {
                return Err(format!(
                    "detector '{key}' token_sequence dict rule requires non-empty dict_ref"
                ));
            }
            TokenRule::SuffixAny { suffixes }
                if suffixes.is_empty() || suffixes.iter().any(String::is_empty) =>
            {
                return Err(format!(
                    "detector '{key}' token_sequence suffix_any requires non-empty suffixes"
                ));
            }
            _ => {}
        }
    }
    if stop_dict_ref.is_some_and(str::is_empty) {
        return Err(format!(
            "detector '{key}' token_sequence stop_dict_ref cannot be empty"
        ));
    }
    for (seq_idx, seq) in sequences.iter().enumerate() {
        if seq.rules.is_empty() || seq.rules.len() > 24 {
            return Err(format!(
                "detector '{key}' token_sequence sequences[{seq_idx}].rules length must be in 1..=24"
            ));
        }
        for &rule_idx in &seq.rules {
            if usize::from(rule_idx) >= token_rules.len() {
                return Err(format!(
                    "detector '{key}' token_sequence sequences[{seq_idx}] rule index {rule_idx} out of bounds for {} token_rules",
                    token_rules.len()
                ));
            }
        }
        if let Some(comma_idx) = seq.comma_after_index
            && usize::from(comma_idx) + 1 >= seq.rules.len()
        {
            return Err(format!(
                "detector '{key}' token_sequence sequences[{seq_idx}] comma_after_index {comma_idx} out of bounds for sequence length {}",
                seq.rules.len()
            ));
        }
    }
    Ok(())
}

fn validate_delimited_pair(
    key: &str,
    left_pattern: &str,
    delimiters: &[String],
    max_gap_bytes: u8,
) -> Result<(), String> {
    if delimiters.is_empty() || delimiters.iter().any(String::is_empty) {
        return Err(format!(
            "detector '{key}' delimited_pair requires non-empty delimiters"
        ));
    }
    if max_gap_bytes > 32 {
        return Err(format!(
            "detector '{key}' delimited_pair max_gap_bytes {max_gap_bytes} exceeds 32"
        ));
    }
    let linear = LinearPattern::parse(left_pattern)
        .map_err(|e| format!("detector '{key}' delimited_pair invalid left_pattern: {e}"))?;
    if linear.max_match_bytes() > 256 {
        return Err(format!(
            "detector '{key}' delimited_pair left_pattern max_match_bytes {} exceeds 256",
            linear.max_match_bytes()
        ));
    }
    Ok(())
}

fn validate_anchored_window(
    key: &str,
    anchor_groups: &[AnchorGroup],
    min_distinct_groups: u8,
    max_left_bytes: u16,
    max_right_bytes: u16,
) -> Result<(), String> {
    if anchor_groups.is_empty()
        || anchor_groups
            .iter()
            .any(|g| g.literals.is_empty() || g.literals.iter().any(String::is_empty))
    {
        return Err(format!(
            "detector '{key}' anchored_window requires non-empty anchor_groups with non-empty literals"
        ));
    }
    if min_distinct_groups < 1 || usize::from(min_distinct_groups) > anchor_groups.len() {
        return Err(format!(
            "detector '{key}' anchored_window min_distinct_groups {min_distinct_groups} out of range 1..={}",
            anchor_groups.len()
        ));
    }
    if max_left_bytes > 512 || max_right_bytes > 512 {
        return Err(format!(
            "detector '{key}' anchored_window max_left_bytes/max_right_bytes exceeds 512"
        ));
    }
    Ok(())
}

pub(crate) fn validate_recognizer_spec(key: &str, rec: &RecognizerSpec) -> Result<(), String> {
    match rec {
        RecognizerSpec::Regex | RecognizerSpec::CellValueOnly => Ok(()),
        RecognizerSpec::PrefixAnchored { prefixes, .. } => {
            if prefixes.is_empty() || prefixes.iter().any(String::is_empty) {
                return Err(format!(
                    "detector '{key}' prefix_anchored requires non-empty prefixes"
                ));
            }
            Ok(())
        }
        RecognizerSpec::LiteralSet { dict_ref, .. } => {
            if dict_ref.is_empty() {
                return Err(format!(
                    "detector '{key}' literal_set requires non-empty dict_ref"
                ));
            }
            Ok(())
        }
        RecognizerSpec::TokenSequence {
            word_counts,
            min_word_len,
            max_word_len,
            token_rules,
            stop_dict_ref,
            max_hyphen_parts,
            sequences,
            ..
        } => validate_token_sequence(
            key,
            word_counts,
            *min_word_len,
            *max_word_len,
            token_rules,
            stop_dict_ref.as_deref(),
            *max_hyphen_parts,
            sequences,
        ),
        RecognizerSpec::KeyValueAssign {
            keys,
            operators,
            max_gap_bytes,
            ..
        } => {
            if keys.is_empty() || keys.iter().any(String::is_empty) {
                return Err(format!(
                    "detector '{key}' key_value_assign requires non-empty keys"
                ));
            }
            if operators.is_empty() || operators.iter().any(String::is_empty) {
                return Err(format!(
                    "detector '{key}' key_value_assign requires non-empty operators"
                ));
            }
            if *max_gap_bytes > 128 {
                return Err(format!(
                    "detector '{key}' key_value_assign max_gap_bytes {max_gap_bytes} exceeds 128"
                ));
            }
            Ok(())
        }
        RecognizerSpec::DelimitedPair {
            left_pattern,
            delimiters,
            max_gap_bytes,
            ..
        } => validate_delimited_pair(key, left_pattern, delimiters, *max_gap_bytes),
        RecognizerSpec::AnchoredWindow {
            anchor_groups,
            min_distinct_groups,
            max_left_bytes,
            max_right_bytes,
        } => validate_anchored_window(
            key,
            anchor_groups,
            *min_distinct_groups,
            *max_left_bytes,
            *max_right_bytes,
        ),
    }
}

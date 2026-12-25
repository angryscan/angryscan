//! Live 4-step span+boundary verification and streaming truncated-locator matcher.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;

pub use ads_engine_rust::UserSigBoundary;
use ads_engine_rust::{
    DEFAULT_SCRATCH_MAX_BYTES, EngineProgram, EngineScratch, RuleInput, ScanWindowContext,
    UserDictionaryInput, UserSignatureInput, align_utf8_left, eq_folded_ascii_cyrillic,
    fold_ascii_cyrillic_str,
};
use ads_mask::MaskConfig;
use ads_pack::{Detector, Pack, RecognizerSpec, ResolvedCatalog, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
use ads_types::{
    FindingFlags, Hmac256, Locator, LocatorSegment, NORMALIZER_VERSION_V1, Normalizer, Severity,
};
use ads_validate::{
    CustomValidator, DictionaryProvider, InMemoryDictionaryProvider, Verdict, validate_chain,
};
use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE};
use zeroize::Zeroizing;

use crate::key::LedgerMasterKey;

/// Default core window size in bytes for streaming `LOCATORS_TRUNCATED` passes (`64 KiB`).
pub const DEFAULT_STREAMING_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum span byte length accepted for offline `EXTERNAL_ANALYZER` / `Utf8Span` verification (`4096 B`).
pub const EXTERNAL_ANALYZER_MAX_SPAN_BYTES: usize = 4096;

/// Result of live 4-step span verification against current file bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpanVerifyStatus {
    /// Span matches `Pattern IR`, passes `BoundaryRule` and validators, and `value_hmac` matches.
    Verified,
    /// Span is out of bounds, invalid UTF-8, fails `is_anchored_match`, or fails a validator (`Verdict::Fail`).
    NotAMatch,
    /// Span matches `Pattern IR`, but adjacent bytes violate `BoundaryRule`.
    BoundaryBroken,
    /// Span matches `Pattern IR` and `BoundaryRule`, but normalized `value_hmac` differs from expected.
    ValueChanged,
    /// Verification passed pattern, boundary, and `value_hmac`, but a `CustomValidator` returned `Verdict::Unknown`.
    UnverifiedPluginError,
    /// External-analyzer finding cannot be verified offline (missing exact span, `LOCATORS_TRUNCATED`,
    /// out-of-bounds offset, or invalid UTF-8 boundary).
    Unverifiable,
}

/// Marker error indicating a detector uses `pcre2` and has no linear L0 matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedDetectorError;

/// Dynamic user-supplied literal signature specification for Reveal and Masker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSignatureSpec {
    /// Unique canonical key (must be non-empty).
    pub key: String,
    /// Non-empty UTF-8 literal to match.
    pub literal: String,
    /// Word/substring boundary requirement around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Enables ASCII + Cyrillic case-folding during matching and `UnicodeLowerCollapseWs` normalization.
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this signature.
    pub mask_default: MaskConfig,
}

impl UserSignatureSpec {
    /// Returns the canonical [`Normalizer`] used when computing `value_hmac` for this signature.
    #[must_use]
    pub const fn normalizer(&self) -> Normalizer {
        if self.case_insensitive {
            Normalizer::UnicodeLowerCollapseWs
        } else {
            Normalizer::Raw
        }
    }
}

/// Dynamic user-supplied linear regex specification for Reveal and Masker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRegexSpec {
    /// Unique canonical key (must be non-empty).
    pub key: String,
    /// Compiled linear pattern (`(?i:...)` already applied when `case_insensitive` was enabled).
    pub pattern: LinearPattern,
    /// Word/substring boundary requirement around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Canonical normalizer used for `value_hmac` verification (`AsciiLower` or `Raw`).
    pub normalizer: Normalizer,
    /// Default masking configuration for findings produced by this rule.
    pub mask_default: MaskConfig,
}

impl UserRegexSpec {
    /// Builds a synthetic linear regex [`Detector`] for `EngineProgram::compile` passes.
    #[must_use]
    pub fn to_synthetic_detector(&self) -> Detector {
        let version = "0.0.0".parse().expect("0.0.0 is valid semver");
        Detector {
            id: ads_types::DetectorId(0),
            key: self.key.clone(),
            version,
            severity: Severity::Medium,
            category: String::from("user_regex"),
            jurisdiction: String::new(),
            tags: Vec::new(),
            pattern: PatternSpec::Linear(self.pattern.clone()),
            capabilities_required: Vec::new(),
            boundary: user_sig_boundary_rule(self.boundary_mode),
            normalizer: self.normalizer,
            normalizer_version: NORMALIZER_VERSION_V1,
            validators: Vec::new(),
            recognizer: RecognizerSpec::Regex,
            scoring: ScoringConfig {
                prior: 0.0,
                report_threshold: 0.5,
                pattern_llr: 1.0,
                field_weights: BTreeMap::new(),
                context_weights: BTreeMap::new(),
                left_ctx: 0,
                right_ctx: 0,
                full_cell_llr: 0.0,
                field_token_weights: BTreeMap::new(),
                peer_detector_weights: BTreeMap::new(),
                high_recall_threshold: None,
                external_llr_weight: 1.0,
            },
            mask_default: self.mask_default,
            external: None,
        }
    }
}

/// Dynamic user-supplied dictionary specification for Reveal and Masker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDictionarySpec {
    /// Unique canonical key (must be non-empty).
    pub key: String,
    /// Raw non-empty UTF-8 dictionary entries (used for streaming `EngineProgram` passes).
    entries: Vec<String>,
    /// Lookup set of exact entries (`case_insensitive == false`) or `fold_ascii_cyrillic_str`
    /// pre-folded entries (`case_insensitive == true`), matching `AnchorLane` 1:1.
    folded_entries: BTreeSet<String>,
    /// Word/substring boundary requirement around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Enables ASCII + Cyrillic case-folding during matching and `UnicodeLowerCollapseWs`
    /// normalization for `value_hmac`.
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this dictionary.
    pub mask_default: MaskConfig,
    /// Maximum UTF-8 byte length across all dictionary entries.
    max_entry_bytes: usize,
}

impl UserDictionarySpec {
    /// Constructs a [`UserDictionarySpec`], pre-folding entries via
    /// [`ads_engine_rust::fold_ascii_cyrillic_str`] when `case_insensitive` is `true`.
    #[must_use]
    pub fn new(
        key: String,
        entries: Vec<String>,
        boundary_mode: UserSigBoundary,
        case_insensitive: bool,
        mask_default: MaskConfig,
    ) -> Self {
        let mut folded_entries = BTreeSet::new();
        let mut max_entry_bytes = 0usize;
        for entry in &entries {
            max_entry_bytes = max_entry_bytes.max(entry.len());
            if case_insensitive {
                let folded = fold_ascii_cyrillic_str(entry);
                max_entry_bytes = max_entry_bytes.max(folded.len());
                folded_entries.insert(folded);
            } else {
                folded_entries.insert(entry.clone());
            }
        }
        Self {
            key,
            entries,
            folded_entries,
            boundary_mode,
            case_insensitive,
            mask_default,
            max_entry_bytes,
        }
    }

    /// Returns the raw dictionary entries.
    #[must_use]
    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    /// Returns the pre-folded (or exact) lookup set matching `AnchorLane` semantics.
    #[must_use]
    pub const fn folded_entries(&self) -> &BTreeSet<String> {
        &self.folded_entries
    }

    /// Returns the maximum UTF-8 byte length across all dictionary entries.
    #[must_use]
    pub const fn max_entry_bytes(&self) -> usize {
        self.max_entry_bytes
    }

    /// Returns `true` if `span_str` matches an entry in this dictionary using the exact
    /// same matching semantics as `AnchorLane` (`fold_ascii_cyrillic_str`, NOT
    /// `UnicodeLowerCollapseWs`).
    #[must_use]
    pub fn matches_span(&self, span_str: &str) -> bool {
        if span_str.is_empty() || self.folded_entries.is_empty() {
            return false;
        }
        if self.case_insensitive {
            let folded = fold_ascii_cyrillic_str(span_str);
            self.folded_entries.contains(&folded)
        } else {
            self.folded_entries.contains(span_str)
        }
    }

    /// Returns the canonical [`Normalizer`] used when computing `value_hmac` for this dictionary.
    #[must_use]
    pub const fn normalizer(&self) -> Normalizer {
        if self.case_insensitive {
            Normalizer::UnicodeLowerCollapseWs
        } else {
            Normalizer::Raw
        }
    }

    /// Verifies `span` within UTF-8 `text` against this dictionary (membership -> boundary -> HMAC).
    #[must_use]
    pub fn verify_span_in_text(
        &self,
        text: &str,
        span: Range<usize>,
        starts_at_bof: bool,
        ends_at_eof: bool,
        master_key: &LedgerMasterKey,
        expected_value_hmac: Hmac256,
    ) -> SpanVerifyStatus {
        if span.start > span.end
            || span.end > text.len()
            || !text.is_char_boundary(span.start)
            || !text.is_char_boundary(span.end)
        {
            return SpanVerifyStatus::NotAMatch;
        }
        let span_str = &text[span.start..span.end];
        let boundary = user_sig_boundary_rule(self.boundary_mode);
        let boundary_ok =
            boundary.check_boundaries(text, span.start, span.end, starts_at_bof, ends_at_eof);
        self.verify_span_with_boundary_result(
            span_str,
            boundary_ok,
            master_key,
            expected_value_hmac,
        )
    }

    pub(crate) fn verify_span_with_boundary_result(
        &self,
        span_str: &str,
        boundary_ok: bool,
        master_key: &LedgerMasterKey,
        expected_value_hmac: Hmac256,
    ) -> SpanVerifyStatus {
        if !self.matches_span(span_str) {
            return SpanVerifyStatus::NotAMatch;
        }
        if !boundary_ok {
            return SpanVerifyStatus::BoundaryBroken;
        }
        let normalized = self.normalizer().normalize(span_str);
        let actual_hmac =
            master_key.compute_value_hmac(&self.key, NORMALIZER_VERSION_V1, normalized.as_bytes());
        if actual_hmac == expected_value_hmac {
            SpanVerifyStatus::Verified
        } else {
            SpanVerifyStatus::ValueChanged
        }
    }
}

/// Lookup interface providing [`Detector`] definitions, pack-local [`DictionaryProvider`]s,
/// dynamic [`UserSignatureSpec`] entries, dynamic [`UserRegexSpec`] entries, and dynamic
/// [`UserDictionarySpec`] entries.
pub trait DetectorCatalog {
    /// Looks up a detector by canonical `detector_key` along with its owning dictionary provider.
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)>;

    /// Looks up a dynamic user signature by canonical `detector_key`.
    fn get_user_signature(&self, _detector_key: &str) -> Option<&UserSignatureSpec> {
        None
    }

    /// Looks up a dynamic user linear regex matcher by canonical `detector_key`.
    fn get_user_regex(&self, _detector_key: &str) -> Option<&UserRegexSpec> {
        None
    }

    /// Looks up a dynamic user dictionary matcher by canonical `detector_key`.
    fn get_user_dictionary(&self, _detector_key: &str) -> Option<&UserDictionarySpec> {
        None
    }
}

impl DetectorCatalog for Pack {
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)> {
        let id = self.find_detector(detector_key)?;
        let det = self.detector(id)?;
        Some((det, Some(self.dictionaries())))
    }
}

impl DetectorCatalog for ResolvedCatalog {
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)> {
        let id = self.find_detector(detector_key)?;
        let resolved = self.detector(id)?;
        Some((&resolved.detector, Some(resolved.dictionaries())))
    }
}

impl DetectorCatalog for [Detector] {
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)> {
        self.iter()
            .find(|d| d.key == detector_key)
            .map(|d| (d, None))
    }
}

impl DetectorCatalog for Vec<Detector> {
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)> {
        self.as_slice().get_detector(detector_key)
    }
}

/// Simple in-memory [`DetectorCatalog`] holding [`Detector`] definitions,
/// [`UserSignatureSpec`] entries, and optional dictionaries.
#[derive(Debug, Clone, Default)]
pub struct InMemoryDetectorCatalog {
    detectors: BTreeMap<String, Detector>,
    user_signatures: BTreeMap<String, UserSignatureSpec>,
    user_regexes: BTreeMap<String, UserRegexSpec>,
    user_dictionaries: BTreeMap<String, UserDictionarySpec>,
    dictionaries: InMemoryDictionaryProvider,
}

impl InMemoryDetectorCatalog {
    /// Creates an empty [`InMemoryDetectorCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the [`InMemoryDictionaryProvider`] shared by detectors in this catalog.
    #[must_use]
    pub fn with_dictionaries(mut self, dictionaries: InMemoryDictionaryProvider) -> Self {
        self.dictionaries = dictionaries;
        self
    }

    /// Inserts or replaces a [`Detector`] keyed by `detector.key`.
    pub fn insert(&mut self, detector: Detector) {
        self.detectors.insert(detector.key.clone(), detector);
    }

    /// Inserts or replaces a [`UserSignatureSpec`] keyed by `sig.key`.
    pub fn insert_user_signature(&mut self, sig: UserSignatureSpec) {
        self.user_signatures.insert(sig.key.clone(), sig);
    }

    /// Inserts or replaces a [`UserRegexSpec`] keyed by `regex.key`.
    pub fn insert_user_regex(&mut self, regex: UserRegexSpec) {
        self.user_regexes.insert(regex.key.clone(), regex);
    }

    /// Inserts or replaces a [`UserDictionarySpec`] keyed by `dict.key`.
    pub fn insert_user_dictionary(&mut self, dict: UserDictionarySpec) {
        self.user_dictionaries.insert(dict.key.clone(), dict);
    }

    /// Returns a mutable reference to the catalog's dictionary provider.
    pub fn dictionaries_mut(&mut self) -> &mut InMemoryDictionaryProvider {
        &mut self.dictionaries
    }
}

impl DetectorCatalog for InMemoryDetectorCatalog {
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)> {
        self.detectors
            .get(detector_key)
            .map(|d| (d, Some(&self.dictionaries as &dyn DictionaryProvider)))
    }

    fn get_user_signature(&self, detector_key: &str) -> Option<&UserSignatureSpec> {
        self.user_signatures.get(detector_key)
    }

    fn get_user_regex(&self, detector_key: &str) -> Option<&UserRegexSpec> {
        self.user_regexes.get(detector_key)
    }

    fn get_user_dictionary(&self, detector_key: &str) -> Option<&UserDictionarySpec> {
        self.user_dictionaries.get(detector_key)
    }
}

/// Resolved rule entry looked up from a [`DetectorCatalog`] for live span verification and
/// candidate search.
#[derive(Clone, Copy)]
pub enum ResolvedCatalogRule<'a> {
    /// Compiled pack [`Detector`] paired with its optional [`DictionaryProvider`].
    Detector {
        /// Pack detector definition.
        detector: &'a Detector,
        /// Optional dictionary provider bound to the detector's pack.
        dictionaries: Option<&'a dyn DictionaryProvider>,
    },
    /// User-defined literal signature rule.
    UserSignature(&'a UserSignatureSpec),
    /// User-defined linear regular expression rule.
    UserRegex(&'a UserRegexSpec),
    /// User-defined literal dictionary rule.
    UserDictionary(&'a UserDictionarySpec),
}

impl fmt::Debug for ResolvedCatalogRule<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Detector { detector, .. } => f
                .debug_struct("ResolvedCatalogRule::Detector")
                .field("key", &detector.key)
                .finish_non_exhaustive(),
            Self::UserSignature(sig) => f.debug_tuple("UserSignature").field(&sig.key).finish(),
            Self::UserRegex(regex) => f.debug_tuple("UserRegex").field(&regex.key).finish(),
            Self::UserDictionary(dict) => f.debug_tuple("UserDictionary").field(&dict.key).finish(),
        }
    }
}

impl<'a> ResolvedCatalogRule<'a> {
    /// Returns `true` when this rule requires `pcre2` and cannot be verified by the linear L0 engine.
    #[must_use]
    pub const fn is_pcre2(&self) -> bool {
        match self {
            Self::Detector { detector, .. } => detector.pattern.is_pcre2(),
            Self::UserSignature(_) | Self::UserRegex(_) | Self::UserDictionary(_) => false,
        }
    }

    /// Returns the rule's default [`MaskConfig`].
    #[must_use]
    pub const fn mask_default(&self) -> MaskConfig {
        match self {
            Self::Detector { detector, .. } => detector.mask_default,
            Self::UserSignature(sig) => sig.mask_default,
            Self::UserRegex(regex) => regex.mask_default,
            Self::UserDictionary(dict) => dict.mask_default,
        }
    }

    /// Returns the canonical detector/rule key string.
    #[must_use]
    pub fn detector_key(&self) -> &'a str {
        match self {
            Self::Detector { detector, .. } => detector.key.as_str(),
            Self::UserSignature(sig) => sig.key.as_str(),
            Self::UserRegex(regex) => regex.key.as_str(),
            Self::UserDictionary(dict) => dict.key.as_str(),
        }
    }

    /// Returns the maximum UTF-8 byte length of a single match for this rule (`0` if `pcre2`).
    #[must_use]
    pub fn max_match_bytes(&self) -> usize {
        match self {
            Self::Detector { detector, .. } => detector
                .pattern
                .as_linear()
                .map_or(0, LinearPattern::max_match_bytes),
            Self::UserSignature(sig) => {
                if sig.case_insensitive {
                    sig.literal
                        .len()
                        .max(sig.literal.to_lowercase().len())
                        .max(sig.literal.len().saturating_mul(2))
                } else {
                    sig.literal.len()
                }
            }
            Self::UserRegex(regex) => regex.pattern.max_match_bytes(),
            Self::UserDictionary(dict) => dict.max_entry_bytes(),
        }
    }

    /// Returns the effective maximum UTF-8 span byte length, substituting
    /// [`EXTERNAL_ANALYZER_MAX_SPAN_BYTES`] when `is_external_analyzer` is `true`.
    #[must_use]
    pub fn effective_max_match_bytes(&self, is_external_analyzer: bool) -> usize {
        if is_external_analyzer {
            EXTERNAL_ANALYZER_MAX_SPAN_BYTES
        } else {
            self.max_match_bytes()
        }
    }
}

/// Looks up `detector_key` across detectors, user signatures, user regexes, and user dictionaries
/// in `catalog`.
#[must_use]
pub fn lookup_catalog_rule<'a>(
    catalog: &'a dyn DetectorCatalog,
    detector_key: &str,
) -> Option<ResolvedCatalogRule<'a>> {
    if let Some((detector, dictionaries)) = catalog.get_detector(detector_key) {
        Some(ResolvedCatalogRule::Detector {
            detector,
            dictionaries,
        })
    } else if let Some(sig) = catalog.get_user_signature(detector_key) {
        Some(ResolvedCatalogRule::UserSignature(sig))
    } else if let Some(regex) = catalog.get_user_regex(detector_key) {
        Some(ResolvedCatalogRule::UserRegex(regex))
    } else {
        catalog
            .get_user_dictionary(detector_key)
            .map(ResolvedCatalogRule::UserDictionary)
    }
}

#[must_use]
pub(crate) const fn user_sig_boundary_rule(mode: UserSigBoundary) -> BoundaryRule {
    match mode {
        UserSigBoundary::Substring => BoundaryRule::new(BoundarySpec::None, BoundarySpec::None),
        UserSigBoundary::WordPrefix => {
            BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None)
        }
        UserSigBoundary::WholeWord => {
            BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode)
        }
    }
}

/// Extracts `(start, end)` iff `locator` is a flat M0 file byte-range locator
/// (`locator.segments == [LocatorSegment::FileByteRange { start, end }]`).
#[must_use]
pub fn extract_flat_file_range(locator: &Locator) -> Option<(u64, u64)> {
    match locator.segments.as_slice() {
        [LocatorSegment::FileByteRange { start, end }] => Some((*start, *end)),
        _ => None,
    }
}

/// Returns the `(start, end)` byte range if `segments` ends with [`LocatorSegment::Utf8Span`].
#[must_use]
pub fn trailing_utf8_span(segments: &[LocatorSegment]) -> Option<(u64, u64)> {
    match segments.last() {
        Some(LocatorSegment::Utf8Span { start, end }) => Some((*start, *end)),
        _ => None,
    }
}

/// Returns `true` if `locator` ends with [`LocatorSegment::Utf8Span`].
#[must_use]
pub fn has_trailing_utf8_span(locator: &Locator) -> bool {
    trailing_utf8_span(&locator.segments).is_some()
}

/// Splits off a trailing [`LocatorSegment::Utf8Span`] from `segments`, returning
/// `(parent_segments, Some((start, end)))` if present, or `(segments, None)` otherwise.
#[must_use]
pub fn strip_trailing_utf8_span(
    segments: &[LocatorSegment],
) -> (&[LocatorSegment], Option<(u64, u64)>) {
    match segments.last() {
        Some(LocatorSegment::Utf8Span { start, end }) => {
            (&segments[..segments.len() - 1], Some((*start, *end)))
        }
        _ => (segments, None),
    }
}

/// Returns `true` when offline external-analyzer verification mode applies (either
/// [`FindingFlags::EXTERNAL_ANALYZER`] is set or `locator` carries a trailing `Utf8Span`).
#[must_use]
pub fn is_external_analyzer_locator(flags: FindingFlags, locator: &Locator) -> bool {
    is_external_analyzer_segments(flags, &locator.segments)
}

/// Returns `true` when offline external-analyzer verification mode applies for `(flags, segments)`.
#[must_use]
pub fn is_external_analyzer_segments(flags: FindingFlags, segments: &[LocatorSegment]) -> bool {
    flags.contains(FindingFlags::EXTERNAL_ANALYZER) || trailing_utf8_span(segments).is_some()
}

/// Normalizes `segments` into `(leaf_segments, exact_byte_range)` for ledger projection in
/// `MaskAllFindings`.
#[must_use]
pub fn extract_leaf_and_byte_range(
    segments: &[LocatorSegment],
) -> (Vec<LocatorSegment>, Option<(u64, u64)>) {
    let normalize_db_record = |prefix: &[LocatorSegment]| -> Vec<LocatorSegment> {
        let mut out = prefix.to_vec();
        if let Some(LocatorSegment::DbRecord { byte_range, .. }) = out.last_mut() {
            *byte_range = None;
        }
        out
    };

    if let Some(LocatorSegment::Utf8Span { start, end }) = segments.last() {
        let prefix = &segments[..segments.len() - 1];
        return (normalize_db_record(prefix), Some((*start, *end)));
    }

    if let Some(LocatorSegment::FileByteRange { start, end }) = segments.last() {
        let prefix = &segments[..segments.len() - 1];
        if matches!(
            prefix.last(),
            Some(LocatorSegment::SpreadsheetCell { sheet, .. }) if sheet == "csv"
        ) || matches!(prefix.last(), Some(LocatorSegment::JsonPath { .. }))
        {
            return (segments.to_vec(), None);
        }
        return (prefix.to_vec(), Some((*start, *end)));
    }

    if let Some(LocatorSegment::DbRecord { byte_range, .. }) = segments.last() {
        return (normalize_db_record(segments), *byte_range);
    }

    (segments.to_vec(), None)
}

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const UTF16LE_BOM: [u8; 2] = [0xFF, 0xFE];
const UTF16BE_BOM: [u8; 2] = [0xFE, 0xFF];

/// Reversible text encoding supported by Reveal and Masker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextCodec {
    Utf8,
    Utf16Le,
    Utf16Be,
    SingleByte(&'static Encoding),
}

impl TextCodec {
    #[must_use]
    pub(crate) fn from_label(label: &str) -> Option<Self> {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return None;
        }
        let normalized = match trimmed.to_ascii_lowercase().as_str() {
            "cp-1251" | "cp_1251" => "cp1251",
            "cp-1252" | "cp_1252" => "cp1252",
            "koi8r" | "koi8_r" => "koi8-r",
            "utf16le" | "utf-16-le" | "utf_16le" | "utf_16_le" => "utf-16le",
            "utf16be" | "utf-16-be" | "utf_16be" | "utf_16_be" => "utf-16be",
            "utf8" | "utf_8" => "utf-8",
            _ => trimmed,
        };
        let enc = Encoding::for_label(normalized.as_bytes())?;
        if enc == UTF_8 {
            Some(Self::Utf8)
        } else if enc == UTF_16LE {
            Some(Self::Utf16Le)
        } else if enc == UTF_16BE {
            Some(Self::Utf16Be)
        } else if enc.is_single_byte() {
            Some(Self::SingleByte(enc))
        } else {
            None
        }
    }

    #[must_use]
    pub(crate) fn detect_from_bom(head: &[u8]) -> Self {
        if head.starts_with(&UTF8_BOM) {
            Self::Utf8
        } else if head.starts_with(&UTF16LE_BOM) {
            Self::Utf16Le
        } else if head.starts_with(&UTF16BE_BOM) {
            Self::Utf16Be
        } else {
            Self::Utf8
        }
    }

    #[must_use]
    pub(crate) const fn is_utf16(self) -> bool {
        matches!(self, Self::Utf16Le | Self::Utf16Be)
    }

    #[must_use]
    pub(crate) const fn bom(self) -> &'static [u8] {
        match self {
            Self::Utf8 => &UTF8_BOM,
            Self::Utf16Le => &UTF16LE_BOM,
            Self::Utf16Be => &UTF16BE_BOM,
            Self::SingleByte(_) => &[],
        }
    }

    #[must_use]
    pub(crate) fn canonical_name(self) -> &'static str {
        match self {
            Self::Utf8 => UTF_8.name(),
            Self::Utf16Le => UTF_16LE.name(),
            Self::Utf16Be => UTF_16BE.name(),
            Self::SingleByte(enc) => enc.name(),
        }
    }

    pub(crate) fn decode_without_bom(self, bytes: &[u8]) -> String {
        match self {
            Self::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
            Self::Utf16Le => UTF_16LE.decode_without_bom_handling(bytes).0.into_owned(),
            Self::Utf16Be => UTF_16BE.decode_without_bom_handling(bytes).0.into_owned(),
            Self::SingleByte(enc) => enc.decode_without_bom_handling(bytes).0.into_owned(),
        }
    }

    #[must_use]
    pub(crate) fn encode_str(self, s: &str) -> Option<Vec<u8>> {
        match self {
            Self::Utf8 => Some(s.as_bytes().to_vec()),
            Self::Utf16Le => {
                let mut out = Vec::with_capacity(s.len().saturating_mul(2));
                for unit in s.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                Some(out)
            }
            Self::Utf16Be => {
                let mut out = Vec::with_capacity(s.len().saturating_mul(2));
                for unit in s.encode_utf16() {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
                Some(out)
            }
            Self::SingleByte(enc) => {
                let (cow, _, had_errors) = enc.encode(s);
                if had_errors {
                    None
                } else {
                    Some(cow.into_owned())
                }
            }
        }
    }
}

pub(crate) fn resolve_file_codec(
    encoding: Option<&str>,
    file: &mut File,
) -> io::Result<Result<TextCodec, String>> {
    if let Some(label) = encoding {
        return Ok(
            TextCodec::from_label(label).ok_or_else(|| format!("unsupported encoding: {label}"))
        );
    }
    file.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; 3];
    let mut read_len = 0usize;
    while read_len < head.len() {
        match file.read(&mut head[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Ok(TextCodec::detect_from_bom(&head[..read_len])))
}

pub(crate) fn resolve_bytes_codec(
    encoding: Option<&str>,
    bytes: &[u8],
) -> Result<TextCodec, String> {
    if let Some(label) = encoding {
        TextCodec::from_label(label).ok_or_else(|| format!("unsupported encoding: {label}"))
    } else {
        Ok(TextCodec::detect_from_bom(bytes))
    }
}

pub(crate) fn resolve_slice_codec(
    provider: &dyn crate::source_provider::SourceLocatorProvider,
    uri: &str,
    encoding: Option<&str>,
    slice: &crate::source_provider::SourceSlice,
) -> Result<TextCodec, String> {
    if let Some(label) = encoding {
        return TextCodec::from_label(label)
            .ok_or_else(|| format!("unsupported encoding: {label}"));
    }
    if slice.base_offset == 0 {
        return Ok(TextCodec::detect_from_bom(&slice.bytes));
    }
    match provider.read_at(uri, 0, 3) {
        Ok(Some(head)) => {
            let head = Zeroizing::new(head);
            Ok(TextCodec::detect_from_bom(&head))
        }
        Ok(None) | Err(crate::source_provider::SourceProviderError::UnsupportedLocator) => {
            Ok(TextCodec::Utf8)
        }
        Err(crate::source_provider::SourceProviderError::Io(msg)) => Err(msg),
    }
}

pub(crate) struct ByteWindowSlice<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) span: Range<usize>,
    pub(crate) at_file_start: bool,
    pub(crate) at_file_end: bool,
}

pub(crate) enum WindowVerifyError {
    UnsupportedDetector,
    Io(io::Error),
}

pub(crate) fn effective_max_match_bytes(
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
) -> Result<usize, WindowVerifyError> {
    if is_external_analyzer {
        Ok(EXTERNAL_ANALYZER_MAX_SPAN_BYTES)
    } else {
        rule_max_match_bytes(rule)
    }
}

pub(crate) fn rule_max_match_bytes(
    rule: ResolvedCatalogRule<'_>,
) -> Result<usize, WindowVerifyError> {
    match rule {
        ResolvedCatalogRule::Detector { detector, .. } => {
            let Some(linear) = detector.pattern.as_linear() else {
                return Err(WindowVerifyError::UnsupportedDetector);
            };
            Ok(linear.max_match_bytes())
        }
        ResolvedCatalogRule::UserSignature(sig) => Ok(sig.literal.len()),
        ResolvedCatalogRule::UserRegex(regex) => Ok(regex.pattern.max_match_bytes()),
        ResolvedCatalogRule::UserDictionary(dict) => Ok(dict.max_entry_bytes),
    }
}

fn compute_window_bounds(
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
) -> (u64, u64) {
    if codec.is_utf16() {
        let window_start = raw_start.saturating_sub(4) & !1;
        let raw_win_end = raw_end.saturating_add(4);
        let window_end = if raw_win_end >= file_len {
            file_len
        } else {
            raw_win_end & !1
        };
        (window_start, window_end)
    } else {
        let window_start = raw_start.saturating_sub(4);
        let window_end = raw_end.saturating_add(4).min(file_len);
        (window_start, window_end)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_decoded_window_slice(
    window_bytes: &[u8],
    window_start: u64,
    window_end: u64,
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), WindowVerifyError> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let Ok(rel_start) = usize::try_from(raw_start - window_start) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };
    let Ok(rel_end) = usize::try_from(raw_end - window_start) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };
    if rel_start > rel_end || rel_end > window_bytes.len() {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }

    if codec == TextCodec::Utf8 {
        let bom_skip = if window_start == 0
            && rel_start >= UTF8_BOM.len()
            && window_bytes.starts_with(&UTF8_BOM)
        {
            UTF8_BOM.len()
        } else {
            0
        };
        let slice_bytes = &window_bytes[bom_skip..];
        let span_start = rel_start - bom_skip;
        let span_end = rel_end - bom_skip;
        let window = ByteWindowSlice {
            bytes: slice_bytes,
            span: span_start..span_end,
            at_file_start: window_start == 0,
            at_file_end: window_end == file_len,
        };
        let status = verify_live_rule_span_window(
            &window,
            rule,
            is_external_analyzer,
            custom_validator,
            master_key,
            expected_value_hmac,
        )
        .map_err(|_| WindowVerifyError::UnsupportedDetector)?;
        return Ok((
            extract_span_string(slice_bytes, span_start, span_end),
            status,
        ));
    }

    let mut prefix_bytes = &window_bytes[..rel_start];
    let bom = codec.bom();
    if window_start == 0
        && !bom.is_empty()
        && prefix_bytes.len() >= bom.len()
        && prefix_bytes.starts_with(bom)
    {
        prefix_bytes = &prefix_bytes[bom.len()..];
    }
    let span_bytes = &window_bytes[rel_start..rel_end];
    let suffix_bytes = &window_bytes[rel_end..];

    let prefix_str = Zeroizing::new(codec.decode_without_bom(prefix_bytes));
    let span_str = Zeroizing::new(codec.decode_without_bom(span_bytes));
    let suffix_str = Zeroizing::new(codec.decode_without_bom(suffix_bytes));

    let mut decoded = Zeroizing::new(String::with_capacity(
        prefix_str.len() + span_str.len() + suffix_str.len(),
    ));
    decoded.push_str(&prefix_str);
    let utf8_span_start = decoded.len();
    decoded.push_str(&span_str);
    let utf8_span_end = decoded.len();
    decoded.push_str(&suffix_str);

    let window = ByteWindowSlice {
        bytes: decoded.as_bytes(),
        span: utf8_span_start..utf8_span_end,
        at_file_start: window_start == 0,
        at_file_end: window_end == file_len,
    };
    let status = verify_live_rule_span_window(
        &window,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
    .map_err(|_| WindowVerifyError::UnsupportedDetector)?;

    Ok((span_str, status))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_file_span_window(
    file: &mut File,
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), WindowVerifyError> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let max_match_bytes = effective_max_match_bytes(rule, is_external_analyzer)?;
    let max_raw_span_bytes = if codec.is_utf16() {
        max_match_bytes.saturating_mul(2)
    } else {
        max_match_bytes
    };

    if raw_start > raw_end || raw_end > file_len {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }

    let span_len = raw_end - raw_start;
    if span_len > max_raw_span_bytes as u64 {
        // Beyond max_match_bytes, anchored L0/signature match is impossible; avoid allocating large
        // buffers for bogus or oversized locators.
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }

    let (window_start, window_end) = compute_window_bounds(file_len, raw_start, raw_end, codec);
    let Ok(window_len) = usize::try_from(window_end - window_start) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };

    file.seek(SeekFrom::Start(window_start))
        .map_err(WindowVerifyError::Io)?;
    let mut window_bytes = Zeroizing::new(Vec::with_capacity(window_len));
    file.by_ref()
        .take(window_end - window_start)
        .read_to_end(&mut window_bytes)
        .map_err(WindowVerifyError::Io)?;

    verify_decoded_window_slice(
        &window_bytes,
        window_start,
        window_end,
        file_len,
        raw_start,
        raw_end,
        codec,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_bytes_span_window(
    file_bytes: &[u8],
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), WindowVerifyError> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let file_len = file_bytes.len() as u64;
    let max_match_bytes = effective_max_match_bytes(rule, is_external_analyzer)?;
    let max_raw_span_bytes = if codec.is_utf16() {
        max_match_bytes.saturating_mul(2)
    } else {
        max_match_bytes
    };

    if raw_start > raw_end || raw_end > file_len {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }
    if (raw_end - raw_start) > max_raw_span_bytes as u64 {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }

    let (window_start, window_end) = compute_window_bounds(file_len, raw_start, raw_end, codec);
    let Ok(ws) = usize::try_from(window_start) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };
    let Ok(we) = usize::try_from(window_end) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };

    verify_decoded_window_slice(
        &file_bytes[ws..we],
        window_start,
        window_end,
        file_len,
        raw_start,
        raw_end,
        codec,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_slice_span_window(
    slice: &crate::source_provider::SourceSlice,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), WindowVerifyError> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    let max_match_bytes = effective_max_match_bytes(rule, is_external_analyzer)?;
    let max_raw_span_bytes = if codec.is_utf16() {
        max_match_bytes.saturating_mul(2)
    } else {
        max_match_bytes
    };

    let window_start = slice.base_offset;
    let window_end = window_start.saturating_add(slice.bytes.len() as u64);
    let total_len = slice.total_len.unwrap_or(window_end).max(window_end);

    if raw_start < window_start
        || raw_start > raw_end
        || raw_end > window_end
        || (raw_end - raw_start) > max_raw_span_bytes as u64
    {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    }

    let (bound_start, bound_end) = compute_window_bounds(total_len, raw_start, raw_end, codec);
    let mut local_start = bound_start.clamp(window_start, raw_start);
    let mut local_end = bound_end.clamp(raw_end, window_end);
    if codec.is_utf16() {
        if (raw_start - local_start) % 2 == 1 {
            local_start += 1;
        }
        if (local_end - raw_end) % 2 == 1 {
            local_end -= 1;
        }
    }

    let Ok(slice_start) = usize::try_from(local_start - window_start) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };
    let Ok(slice_end) = usize::try_from(local_end - window_start) else {
        return Ok((Zeroizing::new(String::new()), invalid_status));
    };

    verify_decoded_window_slice(
        &slice.bytes[slice_start..slice_end],
        local_start,
        local_end,
        total_len,
        raw_start,
        raw_end,
        codec,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

fn extract_span_string(bytes: &[u8], start: usize, end: usize) -> Zeroizing<String> {
    if start <= end && end <= bytes.len() {
        match std::str::from_utf8(&bytes[start..end]) {
            Ok(s) => Zeroizing::new(String::from(s)),
            Err(_) => Zeroizing::new(String::from_utf8_lossy(&bytes[start..end]).into_owned()),
        }
    } else {
        Zeroizing::new(String::new())
    }
}

/// Executes steps 2–4 of live span verification on `file_bytes[span]`
/// (step 1 is key availability checked by the caller via [`crate::KeyLookup`]).
pub fn verify_live_span(
    file_bytes: &[u8],
    span: Range<usize>,
    detector: &Detector,
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    verify_live_span_with_flags(
        file_bytes,
        span,
        detector,
        FindingFlags::EMPTY,
        dictionaries,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

/// Executes live span verification on `file_bytes[span]` honoring `finding_flags`
/// (when [`FindingFlags::EXTERNAL_ANALYZER`] is set, runs 100% offline verification using
/// `BoundaryRule` + `external.standalone_validators` + `value_hmac` without `is_anchored_match`).
#[allow(clippy::too_many_arguments)]
pub fn verify_live_span_with_flags(
    file_bytes: &[u8],
    span: Range<usize>,
    detector: &Detector,
    finding_flags: FindingFlags,
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    verify_live_rule_span(
        file_bytes,
        span,
        ResolvedCatalogRule::Detector {
            detector,
            dictionaries,
        },
        finding_flags.contains(FindingFlags::EXTERNAL_ANALYZER),
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

pub(crate) fn verify_live_rule_span(
    file_bytes: &[u8],
    span: Range<usize>,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    let window = ByteWindowSlice {
        bytes: file_bytes,
        span,
        at_file_start: true,
        at_file_end: true,
    };
    verify_live_rule_span_window(
        &window,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

/// Verifies a candidate UTF-8 byte `span` inside `text` against `rule`, live boundaries,
/// validators, and `expected_value_hmac`.
///
/// `at_text_start` and `at_text_end` indicate whether the edges of `text` correspond to true
/// start/end boundaries of the enclosing document or logical stream.
#[allow(clippy::too_many_arguments)]
pub fn verify_rule_utf8_span_window(
    text: &str,
    span: Range<usize>,
    at_text_start: bool,
    at_text_end: bool,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    let invalid_status = if is_external_analyzer {
        SpanVerifyStatus::Unverifiable
    } else {
        SpanVerifyStatus::NotAMatch
    };
    if span.start > span.end
        || span.end > text.len()
        || !text.is_char_boundary(span.start)
        || !text.is_char_boundary(span.end)
    {
        return Ok(invalid_status);
    }
    let window = ByteWindowSlice {
        bytes: text.as_bytes(),
        span,
        at_file_start: at_text_start,
        at_file_end: at_text_end,
    };
    verify_live_rule_span_window(
        &window,
        rule,
        is_external_analyzer,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

/// Error returned when compiling or searching a [`ResolvedCatalogRule`] over in-memory UTF-8 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSearchError {
    /// The rule requires `pcre2` and cannot be executed by the linear L0 engine.
    UnsupportedDetector,
    /// Engine compilation or scratch allocation failed.
    Engine(String),
}

/// Candidate UTF-8 byte span yielded by [`CompiledRuleMatcher::scan_candidates`] paired with the
/// matching input rule indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCandidate<'a> {
    /// Candidate UTF-8 byte range inside the scanned text.
    pub span: Range<usize>,
    /// Indices into the `rules` slice passed to [`CompiledRuleMatcher::compile`].
    pub target_slots: &'a [usize],
}

/// Pre-compiled multi-rule linear text matcher mapping candidate spans back to input rule indices.
pub struct CompiledRuleMatcher {
    program: EngineProgram,
    scratch: EngineScratch,
    rule_to_target_slots: Vec<Vec<usize>>,
}

impl fmt::Debug for CompiledRuleMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledRuleMatcher")
            .field("compiled_rule_count", &self.rule_to_target_slots.len())
            .finish_non_exhaustive()
    }
}

impl CompiledRuleMatcher {
    /// Compiles one or more [`ResolvedCatalogRule`] entries (deduplicating identical keys) into a
    /// reusable matcher with pre-allocated scratch memory.
    #[allow(clippy::too_many_lines)]
    pub fn compile(rules: &[ResolvedCatalogRule<'_>]) -> Result<Self, RuleSearchError> {
        let mut det_slots: BTreeMap<&str, usize> = BTreeMap::new();
        let mut det_entries: Vec<DetectorSlot<'_>> = Vec::new();
        let mut regex_slots: BTreeMap<&str, usize> = BTreeMap::new();
        let mut regex_entries: Vec<(&UserRegexSpec, Vec<usize>)> = Vec::new();
        let mut sig_slots: BTreeMap<&str, usize> = BTreeMap::new();
        let mut sig_entries: Vec<(&UserSignatureSpec, Vec<usize>)> = Vec::new();
        let mut dict_slots: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dict_entries: Vec<(&UserDictionarySpec, Vec<usize>)> = Vec::new();

        for (slot_idx, &rule) in rules.iter().enumerate() {
            match rule {
                ResolvedCatalogRule::Detector {
                    detector,
                    dictionaries,
                } => {
                    if detector.pattern.is_pcre2() {
                        return Err(RuleSearchError::UnsupportedDetector);
                    }
                    push_slot_target(
                        &mut det_slots,
                        &mut det_entries,
                        detector.key.as_str(),
                        (detector, dictionaries),
                        slot_idx,
                    );
                }
                ResolvedCatalogRule::UserRegex(regex) => {
                    push_slot_target(
                        &mut regex_slots,
                        &mut regex_entries,
                        regex.key.as_str(),
                        regex,
                        slot_idx,
                    );
                }
                ResolvedCatalogRule::UserSignature(sig) => {
                    push_slot_target(
                        &mut sig_slots,
                        &mut sig_entries,
                        sig.key.as_str(),
                        sig,
                        slot_idx,
                    );
                }
                ResolvedCatalogRule::UserDictionary(dict) => {
                    push_slot_target(
                        &mut dict_slots,
                        &mut dict_entries,
                        dict.key.as_str(),
                        dict,
                        slot_idx,
                    );
                }
            }
        }

        let empty_dicts = InMemoryDictionaryProvider::new();
        let synthetic_regex_detectors: Vec<Detector> = regex_entries
            .iter()
            .map(|&(regex, _)| regex.to_synthetic_detector())
            .collect();
        let mut rule_inputs: Vec<RuleInput<'_>> =
            Vec::with_capacity(det_entries.len() + synthetic_regex_detectors.len());
        for &((detector, dictionaries), _) in &det_entries {
            rule_inputs.push(RuleInput {
                detector,
                dictionaries: dictionaries.unwrap_or(&empty_dicts),
            });
        }
        for detector in &synthetic_regex_detectors {
            rule_inputs.push(RuleInput {
                detector,
                dictionaries: &empty_dicts,
            });
        }
        let sig_inputs: Vec<UserSignatureInput<'_>> = sig_entries
            .iter()
            .map(|&(sig, _)| UserSignatureInput {
                literal: &sig.literal,
                boundary_mode: sig.boundary_mode,
                case_insensitive: sig.case_insensitive,
            })
            .collect();
        let dict_inputs: Vec<UserDictionaryInput<'_>> = dict_entries
            .iter()
            .map(|&(dict, _)| UserDictionaryInput {
                entries: dict.entries(),
                boundary_mode: dict.boundary_mode,
                case_insensitive: dict.case_insensitive,
            })
            .collect();

        let mut rule_to_target_slots = Vec::with_capacity(
            det_entries.len() + regex_entries.len() + sig_entries.len() + dict_entries.len(),
        );
        for (_, slots) in det_entries {
            rule_to_target_slots.push(slots);
        }
        for (_, slots) in regex_entries {
            rule_to_target_slots.push(slots);
        }
        for (_, slots) in sig_entries {
            rule_to_target_slots.push(slots);
        }
        for (_, slots) in dict_entries {
            rule_to_target_slots.push(slots);
        }

        let program =
            EngineProgram::compile_with_dictionaries(&rule_inputs, &sig_inputs, &dict_inputs)
                .map_err(|e| RuleSearchError::Engine(e.to_string()))?;
        let scratch = EngineScratch::new(&program, DEFAULT_SCRATCH_MAX_BYTES)
            .map_err(|e| RuleSearchError::Engine(e.to_string()))?;

        Ok(Self {
            program,
            scratch,
            rule_to_target_slots,
        })
    }

    /// Scans `text` as a complete logical unit (`is_bof = true, is_eof = true`) and yields each
    /// candidate UTF-8 byte range paired with the matching input rule indices.
    pub fn scan_candidates(
        &mut self,
        text: &str,
        is_cell: bool,
    ) -> Result<Vec<RuleCandidate<'_>>, String> {
        if text.is_empty() || self.rule_to_target_slots.is_empty() {
            return Ok(Vec::new());
        }
        let ctx = ScanWindowContext {
            text,
            core_range: 0..text.len(),
            is_bof: true,
            is_eof: true,
            is_cell,
        };
        let candidates = self
            .program
            .scan_window(&mut self.scratch, &ctx)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(candidates.len());
        for &cand in candidates {
            if let Some(slots) = self.rule_to_target_slots.get(cand.rule_index) {
                out.push(RuleCandidate {
                    span: cand.start..cand.end,
                    target_slots: slots.as_slice(),
                });
            }
        }
        Ok(out)
    }
}

/// Searches `text` for candidate matches of `rule` and runs 4-step live verification on each
/// candidate, returning the highest-priority `(span, matched_value, status)`.
pub fn search_and_verify_rule_in_text(
    text: &str,
    is_cell: bool,
    rule: ResolvedCatalogRule<'_>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Range<usize>, Zeroizing<String>, SpanVerifyStatus), RuleSearchError> {
    if text.is_empty() {
        return Ok((
            0..0,
            Zeroizing::new(String::new()),
            SpanVerifyStatus::NotAMatch,
        ));
    }

    let mut rule_matcher = CompiledRuleMatcher::compile(&[rule])?;
    let candidates = rule_matcher
        .scan_candidates(text, is_cell)
        .map_err(RuleSearchError::Engine)?;

    let mut best_mismatch: Option<(Range<usize>, SpanVerifyStatus)> = None;
    for cand in candidates {
        let span = cand.span;
        let status = verify_rule_utf8_span_window(
            text,
            span.clone(),
            true,
            true,
            rule,
            false,
            custom_validator,
            master_key,
            expected_value_hmac,
        )
        .map_err(|_| RuleSearchError::UnsupportedDetector)?;
        match status {
            SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError => {
                let value = Zeroizing::new(String::from(&text[span.clone()]));
                return Ok((span, value, status));
            }
            SpanVerifyStatus::Unverifiable => {
                best_mismatch = Some((span, status));
            }
            SpanVerifyStatus::ValueChanged => {
                if !matches!(best_mismatch, Some((_, SpanVerifyStatus::Unverifiable))) {
                    best_mismatch = Some((span, status));
                }
            }
            SpanVerifyStatus::BoundaryBroken => {
                if !matches!(
                    best_mismatch,
                    Some((
                        _,
                        SpanVerifyStatus::Unverifiable | SpanVerifyStatus::ValueChanged
                    ))
                ) {
                    best_mismatch = Some((span, status));
                }
            }
            SpanVerifyStatus::NotAMatch => {}
        }
    }

    if let Some((span, status)) = best_mismatch {
        let value = Zeroizing::new(String::from(&text[span.clone()]));
        Ok((span, value, status))
    } else {
        Ok((
            0..0,
            Zeroizing::new(String::new()),
            SpanVerifyStatus::NotAMatch,
        ))
    }
}

pub(crate) fn verify_live_rule_span_window(
    window: &ByteWindowSlice<'_>,
    rule: ResolvedCatalogRule<'_>,
    is_external_analyzer: bool,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    match rule {
        ResolvedCatalogRule::Detector {
            detector,
            dictionaries,
        } => verify_live_span_window(
            window,
            detector,
            is_external_analyzer,
            dictionaries,
            custom_validator,
            master_key,
            expected_value_hmac,
        ),
        ResolvedCatalogRule::UserSignature(sig) => Ok(verify_live_user_signature_window(
            window,
            sig,
            master_key,
            expected_value_hmac,
        )),
        ResolvedCatalogRule::UserRegex(regex) => Ok(verify_live_user_regex_window(
            window,
            regex,
            master_key,
            expected_value_hmac,
        )),
        ResolvedCatalogRule::UserDictionary(dict) => Ok(verify_live_user_dictionary_window(
            window,
            dict,
            master_key,
            expected_value_hmac,
        )),
    }
}

fn verify_live_user_dictionary_window(
    window: &ByteWindowSlice<'_>,
    dict: &UserDictionarySpec,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> SpanVerifyStatus {
    let (start, end) = (window.span.start, window.span.end);
    if start > end || end > window.bytes.len() {
        return SpanVerifyStatus::NotAMatch;
    }

    let Ok(span_str) = std::str::from_utf8(&window.bytes[start..end]) else {
        return SpanVerifyStatus::NotAMatch;
    };

    let boundary = user_sig_boundary_rule(dict.boundary_mode);
    let boundary_ok = check_window_boundaries(&boundary, window);
    dict.verify_span_with_boundary_result(span_str, boundary_ok, master_key, expected_value_hmac)
}

fn user_signature_matches(sig: &UserSignatureSpec, span_str: &str) -> bool {
    if sig.literal.is_empty() {
        return false;
    }
    if sig.case_insensitive {
        let folded = fold_ascii_cyrillic_str(&sig.literal);
        eq_folded_ascii_cyrillic(span_str.as_bytes(), folded.as_bytes())
    } else {
        span_str == sig.literal
    }
}

fn verify_live_user_signature_window(
    window: &ByteWindowSlice<'_>,
    sig: &UserSignatureSpec,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> SpanVerifyStatus {
    let (start, end) = (window.span.start, window.span.end);
    if start > end || end > window.bytes.len() {
        return SpanVerifyStatus::NotAMatch;
    }

    let Ok(span_str) = std::str::from_utf8(&window.bytes[start..end]) else {
        return SpanVerifyStatus::NotAMatch;
    };

    if !user_signature_matches(sig, span_str) {
        return SpanVerifyStatus::NotAMatch;
    }

    let boundary = user_sig_boundary_rule(sig.boundary_mode);
    if !check_window_boundaries(&boundary, window) {
        return SpanVerifyStatus::BoundaryBroken;
    }

    let normalized = sig.normalizer().normalize(span_str);
    let actual_hmac =
        master_key.compute_value_hmac(&sig.key, NORMALIZER_VERSION_V1, normalized.as_bytes());
    if actual_hmac != expected_value_hmac {
        return SpanVerifyStatus::ValueChanged;
    }

    SpanVerifyStatus::Verified
}

fn verify_live_user_regex_window(
    window: &ByteWindowSlice<'_>,
    regex: &UserRegexSpec,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> SpanVerifyStatus {
    let (start, end) = (window.span.start, window.span.end);
    if start > end || end > window.bytes.len() {
        return SpanVerifyStatus::NotAMatch;
    }

    let Ok(span_str) = std::str::from_utf8(&window.bytes[start..end]) else {
        return SpanVerifyStatus::NotAMatch;
    };

    if !regex.pattern.is_anchored_match(span_str) {
        return SpanVerifyStatus::NotAMatch;
    }

    let boundary = user_sig_boundary_rule(regex.boundary_mode);
    if !check_window_boundaries(&boundary, window) {
        return SpanVerifyStatus::BoundaryBroken;
    }

    let normalized = regex.normalizer.normalize(span_str);
    let actual_hmac =
        master_key.compute_value_hmac(&regex.key, NORMALIZER_VERSION_V1, normalized.as_bytes());
    if actual_hmac != expected_value_hmac {
        return SpanVerifyStatus::ValueChanged;
    }

    SpanVerifyStatus::Verified
}

pub(crate) fn verify_live_span_window(
    window: &ByteWindowSlice<'_>,
    detector: &Detector,
    is_external_analyzer: bool,
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    let (start, end) = (window.span.start, window.span.end);
    if is_external_analyzer {
        if start >= end
            || end > window.bytes.len()
            || (end - start) > EXTERNAL_ANALYZER_MAX_SPAN_BYTES
        {
            return Ok(SpanVerifyStatus::Unverifiable);
        }
        let Ok(span_str) = std::str::from_utf8(&window.bytes[start..end]) else {
            return Ok(SpanVerifyStatus::Unverifiable);
        };
        if !check_window_boundaries(&detector.boundary, window) {
            return Ok(SpanVerifyStatus::BoundaryBroken);
        }
        let normalized = detector.normalizer.normalize(span_str);
        let standalone_validators = detector
            .external
            .as_ref()
            .map_or(&[][..], |ext| ext.standalone_validators.as_slice());
        let mut validator_unknown = false;
        if !standalone_validators.is_empty() {
            let validation = validate_chain(
                standalone_validators,
                &detector.key,
                normalized.as_bytes(),
                dictionaries,
                custom_validator,
            );
            if validation.verdict == Verdict::Fail {
                return Ok(SpanVerifyStatus::NotAMatch);
            }
            validator_unknown = validation.verdict == Verdict::Unknown;
        }
        let actual_hmac = master_key.compute_value_hmac(
            &detector.key,
            detector.normalizer_version,
            normalized.as_bytes(),
        );
        if actual_hmac != expected_value_hmac {
            return Ok(SpanVerifyStatus::ValueChanged);
        }
        if validator_unknown {
            return Ok(SpanVerifyStatus::UnverifiedPluginError);
        }
        return Ok(SpanVerifyStatus::Verified);
    }

    let Some(linear) = detector.pattern.as_linear() else {
        return Err(UnsupportedDetectorError);
    };

    if start > end || end > window.bytes.len() {
        return Ok(SpanVerifyStatus::NotAMatch);
    }

    let Ok(span_str) = std::str::from_utf8(&window.bytes[start..end]) else {
        return Ok(SpanVerifyStatus::NotAMatch);
    };

    // Step 2: Anchored L0 Pattern IR match on current bytes.
    if !linear.is_anchored_match(span_str) {
        return Ok(SpanVerifyStatus::NotAMatch);
    }

    // Step 3: Live BoundaryRule verification against adjacent file bytes (O(1) local window).
    if !check_window_boundaries(&detector.boundary, window) {
        return Ok(SpanVerifyStatus::BoundaryBroken);
    }

    // Step 4: Normalize, run validator chain, and verify value_hmac.
    let normalized = detector.normalizer.normalize(span_str);
    let validation = validate_chain(
        &detector.validators,
        &detector.key,
        normalized.as_bytes(),
        dictionaries,
        custom_validator,
    );
    if validation.verdict == Verdict::Fail {
        return Ok(SpanVerifyStatus::NotAMatch);
    }

    let actual_hmac = master_key.compute_value_hmac(
        &detector.key,
        detector.normalizer_version,
        normalized.as_bytes(),
    );
    if actual_hmac != expected_value_hmac {
        return Ok(SpanVerifyStatus::ValueChanged);
    }

    if validation.verdict == Verdict::Unknown {
        Ok(SpanVerifyStatus::UnverifiedPluginError)
    } else {
        Ok(SpanVerifyStatus::Verified)
    }
}

/// Checks `boundary` around `window.bytes[window.span]` using an `O(1)` local UTF-8 window
/// of up to 4 bytes on each side.
#[must_use]
pub(crate) fn check_window_boundaries(
    boundary: &BoundaryRule,
    window: &ByteWindowSlice<'_>,
) -> bool {
    let (start, end) = (window.span.start, window.span.end);
    if start > end || end > window.bytes.len() {
        return false;
    }
    let starts_at_bof = window.at_file_start && start == 0;
    let ends_at_eof = window.at_file_end && end == window.bytes.len();

    let mut local_start = start;
    for back in 1..=4usize {
        if start < back {
            break;
        }
        let cand = start - back;
        if std::str::from_utf8(&window.bytes[cand..start]).is_ok() {
            local_start = cand;
            break;
        }
    }

    let mut local_end = end;
    for fwd in 1..=4usize {
        if end + fwd > window.bytes.len() {
            break;
        }
        let cand = end + fwd;
        if std::str::from_utf8(&window.bytes[end..cand]).is_ok() {
            local_end = cand;
            break;
        }
    }

    let Ok(local_str) = std::str::from_utf8(&window.bytes[local_start..local_end]) else {
        return false;
    };
    boundary.check_boundaries(
        local_str,
        start - local_start,
        end - local_start,
        starts_at_bof,
        ends_at_eof,
    )
}

pub(crate) struct StreamTarget<'a> {
    pub(crate) target_index: usize,
    pub(crate) rule: ResolvedCatalogRule<'a>,
    pub(crate) master_key: &'a LedgerMasterKey,
    pub(crate) expected_value_hmac: Hmac256,
}

pub(crate) struct StreamMatchedSpan {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) value: Zeroizing<String>,
    pub(crate) status: SpanVerifyStatus,
    pub(crate) target_index: usize,
}

enum CompiledRuleTargets<'a> {
    Detector {
        detector: &'a Detector,
        dictionaries: Option<&'a dyn DictionaryProvider>,
        target_indices: Vec<usize>,
    },
    UserRegex {
        regex: &'a UserRegexSpec,
        target_indices: Vec<usize>,
    },
    UserSignature {
        sig: &'a UserSignatureSpec,
        target_indices: Vec<usize>,
    },
    UserDictionary {
        dict: &'a UserDictionarySpec,
        target_indices: Vec<usize>,
    },
}

struct WindowScanParams {
    buf_file_offset: u64,
    core_start: usize,
    core_end: usize,
    window_end: usize,
    at_file_end: bool,
}

struct StreamGeometry {
    max_match_bytes: usize,
    left_keep_bytes: usize,
    max_right_lookahead: usize,
    right_margin: usize,
}

struct CompiledStreamPlan<'a> {
    program: EngineProgram,
    compiled_targets: Vec<CompiledRuleTargets<'a>>,
    geometry: StreamGeometry,
}

fn push_slot_target<'a, T>(
    slots: &mut BTreeMap<&'a str, usize>,
    entries: &mut Vec<(T, Vec<usize>)>,
    key: &'a str,
    val: T,
    idx: usize,
) {
    if let Some(&slot) = slots.get(key) {
        entries[slot].1.push(idx);
    } else {
        let slot = entries.len();
        slots.insert(key, slot);
        entries.push((val, vec![idx]));
    }
}

type DetectorSlot<'a> = (
    (&'a Detector, Option<&'a dyn DictionaryProvider>),
    Vec<usize>,
);

struct CollectedStreamSlots<'a> {
    det_entries: Vec<DetectorSlot<'a>>,
    regex_entries: Vec<(&'a UserRegexSpec, Vec<usize>)>,
    sig_entries: Vec<(&'a UserSignatureSpec, Vec<usize>)>,
    dict_entries: Vec<(&'a UserDictionarySpec, Vec<usize>)>,
    max_match_bytes: usize,
    max_det_left_lookback: usize,
    max_right_lookahead: usize,
}

fn collect_stream_slots<'a>(targets: &[StreamTarget<'a>]) -> io::Result<CollectedStreamSlots<'a>> {
    let mut max_match_bytes = 1usize;
    let mut max_det_left_lookback = 0usize;
    let mut max_right_lookahead = 0usize;

    let mut det_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut det_entries: Vec<DetectorSlot<'a>> = Vec::new();
    let mut regex_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut regex_entries: Vec<(&UserRegexSpec, Vec<usize>)> = Vec::new();
    let mut sig_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut sig_entries: Vec<(&UserSignatureSpec, Vec<usize>)> = Vec::new();
    let mut dict_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dict_entries: Vec<(&UserDictionarySpec, Vec<usize>)> = Vec::new();

    for (idx, t) in targets.iter().enumerate() {
        match t.rule {
            ResolvedCatalogRule::Detector {
                detector,
                dictionaries,
            } => {
                let Some(linear) = detector.pattern.as_linear() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("detector '{}' requires pcre2", detector.key),
                    ));
                };
                max_match_bytes = max_match_bytes.max(linear.max_match_bytes());
                max_det_left_lookback =
                    max_det_left_lookback.max(detector.recognizer.max_left_lookback_bytes());
                max_right_lookahead =
                    max_right_lookahead.max(detector.recognizer.max_right_lookahead_bytes());
                push_slot_target(
                    &mut det_slots,
                    &mut det_entries,
                    detector.key.as_str(),
                    (detector, dictionaries),
                    idx,
                );
            }
            ResolvedCatalogRule::UserRegex(regex) => {
                max_match_bytes = max_match_bytes.max(regex.pattern.max_match_bytes());
                push_slot_target(
                    &mut regex_slots,
                    &mut regex_entries,
                    regex.key.as_str(),
                    regex,
                    idx,
                );
            }
            ResolvedCatalogRule::UserSignature(sig) => {
                let folded_len = if sig.case_insensitive {
                    sig.literal.len().max(sig.literal.to_lowercase().len())
                } else {
                    sig.literal.len()
                };
                max_match_bytes = max_match_bytes.max(folded_len);
                push_slot_target(&mut sig_slots, &mut sig_entries, sig.key.as_str(), sig, idx);
            }
            ResolvedCatalogRule::UserDictionary(dict) => {
                max_match_bytes = max_match_bytes.max(dict.max_entry_bytes);
                push_slot_target(
                    &mut dict_slots,
                    &mut dict_entries,
                    dict.key.as_str(),
                    dict,
                    idx,
                );
            }
        }
    }

    Ok(CollectedStreamSlots {
        det_entries,
        regex_entries,
        sig_entries,
        dict_entries,
        max_match_bytes,
        max_det_left_lookback,
        max_right_lookahead,
    })
}

fn prepare_stream_program<'a>(targets: &[StreamTarget<'a>]) -> io::Result<CompiledStreamPlan<'a>> {
    let CollectedStreamSlots {
        det_entries,
        regex_entries,
        sig_entries,
        dict_entries,
        max_match_bytes,
        max_det_left_lookback,
        max_right_lookahead,
    } = collect_stream_slots(targets)?;

    let empty_dicts = InMemoryDictionaryProvider::new();
    let synthetic_regex_detectors: Vec<Detector> = regex_entries
        .iter()
        .map(|&(regex, _)| regex.to_synthetic_detector())
        .collect();
    let mut rule_inputs: Vec<RuleInput<'_>> =
        Vec::with_capacity(det_entries.len() + synthetic_regex_detectors.len());
    for &((detector, dictionaries), _) in &det_entries {
        rule_inputs.push(RuleInput {
            detector,
            dictionaries: dictionaries.unwrap_or(&empty_dicts),
        });
    }
    for detector in &synthetic_regex_detectors {
        rule_inputs.push(RuleInput {
            detector,
            dictionaries: &empty_dicts,
        });
    }
    let user_sig_inputs: Vec<UserSignatureInput<'_>> = sig_entries
        .iter()
        .map(|&(sig, _)| UserSignatureInput {
            literal: &sig.literal,
            boundary_mode: sig.boundary_mode,
            case_insensitive: sig.case_insensitive,
        })
        .collect();
    let user_dict_inputs: Vec<UserDictionaryInput<'_>> = dict_entries
        .iter()
        .map(|&(dict, _)| UserDictionaryInput {
            entries: &dict.entries,
            boundary_mode: dict.boundary_mode,
            case_insensitive: dict.case_insensitive,
        })
        .collect();

    let mut compiled_targets: Vec<CompiledRuleTargets<'_>> = Vec::with_capacity(
        det_entries.len() + regex_entries.len() + sig_entries.len() + dict_entries.len(),
    );
    for ((detector, dictionaries), target_indices) in det_entries {
        compiled_targets.push(CompiledRuleTargets::Detector {
            detector,
            dictionaries,
            target_indices,
        });
    }
    for (regex, target_indices) in regex_entries {
        compiled_targets.push(CompiledRuleTargets::UserRegex {
            regex,
            target_indices,
        });
    }
    for (sig, target_indices) in sig_entries {
        compiled_targets.push(CompiledRuleTargets::UserSignature {
            sig,
            target_indices,
        });
    }
    for (dict, target_indices) in dict_entries {
        compiled_targets.push(CompiledRuleTargets::UserDictionary {
            dict,
            target_indices,
        });
    }

    let program =
        EngineProgram::compile_with_dictionaries(&rule_inputs, &user_sig_inputs, &user_dict_inputs)
            .map_err(|e| io::Error::other(e.to_string()))?;

    let max_left_lookback = max_det_left_lookback.saturating_add(4);
    let left_keep_bytes = max_left_lookback.max(4);
    let right_margin = max_match_bytes
        .saturating_add(max_right_lookahead)
        .saturating_add(8);

    Ok(CompiledStreamPlan {
        program,
        compiled_targets,
        geometry: StreamGeometry {
            max_match_bytes,
            left_keep_bytes,
            max_right_lookahead,
            right_margin,
        },
    })
}

/// Performs a bounded-memory overlapping streaming scan of `reader` via `ads-engine-rust`
/// (`EngineProgram::scan_window` without L1 `Balanced` threshold cutoff) and returns
/// conflict-resolved non-overlapping spans matching the requested targets.
pub(crate) fn stream_find_matching_spans_with_codec<R: Read>(
    reader: &mut R,
    codec: TextCodec,
    targets: &[StreamTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
    chunk_core_bytes: usize,
) -> io::Result<Vec<StreamMatchedSpan>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    if codec == TextCodec::Utf8 {
        return stream_find_matching_spans_utf8(
            reader,
            targets,
            custom_validator,
            chunk_core_bytes,
        );
    }

    stream_find_matching_spans_transcoded(
        reader,
        codec,
        targets,
        custom_validator,
        chunk_core_bytes,
    )
}

fn read_leading_utf16_bom<R: Read>(
    reader: &mut R,
    codec: TextCodec,
    buf: &mut Vec<u8>,
    read_scratch: &mut [u8],
    eof_reached: &mut bool,
) -> io::Result<u64> {
    if !codec.is_utf16() {
        return Ok(0);
    }
    while !*eof_reached && buf.len() < 2 {
        match reader.read(&mut read_scratch[..2 - buf.len()]) {
            Ok(0) => *eof_reached = true,
            Ok(n) => buf.extend_from_slice(&read_scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let bom = codec.bom();
    if buf.len() >= bom.len() && buf.starts_with(bom) {
        buf.drain(..bom.len());
        Ok(bom.len() as u64)
    } else {
        Ok(0)
    }
}

fn fill_stream_buffer<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    read_scratch: &mut [u8],
    target_fill: usize,
    eof_reached: &mut bool,
) -> io::Result<()> {
    while !*eof_reached && buf.len() < target_fill {
        let want = (target_fill - buf.len()).min(read_scratch.len());
        match reader.read(&mut read_scratch[..want]) {
            Ok(0) => *eof_reached = true,
            Ok(n) => buf.extend_from_slice(&read_scratch[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_transcoded_window(
    window_bytes: &[u8],
    codec: TextCodec,
    buf_file_offset: u64,
    initial_data_offset: u64,
    core_start_in_buf: usize,
    core_end_in_buf: usize,
    eof_reached: bool,
    plan: &CompiledStreamPlan<'_>,
    scratch: &mut EngineScratch,
    targets: &[StreamTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
    decoded_buf: &mut String,
    runs: &mut Vec<DecodedRun>,
    raw_matches: &mut Vec<StreamMatchedSpan>,
) -> io::Result<()> {
    decode_window_with_runs(window_bytes, codec, decoded_buf, runs);
    let utf8_core_start = align_utf8_left(decoded_buf, raw_to_utf8(runs, core_start_in_buf));
    let utf8_core_end = align_utf8_left(decoded_buf, raw_to_utf8(runs, core_end_in_buf));
    let starts_at_bof = buf_file_offset == initial_data_offset;
    let ends_at_eof = eof_reached;

    let has_core =
        utf8_core_start < utf8_core_end || (ends_at_eof && utf8_core_end == decoded_buf.len());
    if !has_core || decoded_buf.is_empty() {
        return Ok(());
    }

    let ctx = ScanWindowContext {
        text: decoded_buf,
        core_range: utf8_core_start..utf8_core_end,
        is_bof: starts_at_bof,
        is_eof: ends_at_eof,
        is_cell: false,
    };
    let candidates = plan
        .program
        .scan_window(scratch, &ctx)
        .map_err(|e| io::Error::other(e.to_string()))?;

    for &cand in candidates {
        let abs_start = buf_file_offset + utf8_to_raw(runs, cand.start) as u64;
        let abs_end = buf_file_offset + utf8_to_raw(runs, cand.end) as u64;
        process_stream_candidate_at(
            decoded_buf,
            abs_start,
            abs_end,
            starts_at_bof,
            ends_at_eof,
            cand,
            targets,
            &plan.compiled_targets[cand.rule_index],
            custom_validator,
            raw_matches,
        );
    }
    Ok(())
}

fn transcoded_core_end(
    buf: &[u8],
    codec: TextCodec,
    core_start_in_buf: usize,
    core_bytes: usize,
    right_reserve: usize,
    window_end: usize,
    eof_reached: bool,
) -> usize {
    if eof_reached {
        return window_end;
    }
    let unit_scale = if codec.is_utf16() { 2usize } else { 1usize };
    let raw_end = (core_start_in_buf + core_bytes)
        .min(window_end.saturating_sub(right_reserve))
        .max(core_start_in_buf + unit_scale)
        .min(window_end);
    if codec.is_utf16() {
        align_utf16_boundary_backward(
            buf,
            core_start_in_buf,
            raw_end,
            window_end,
            codec == TextCodec::Utf16Be,
        )
    } else {
        raw_end
    }
}

fn transcoded_keep_from(
    buf: &[u8],
    codec: TextCodec,
    core_end_in_buf: usize,
    left_keep_bytes: usize,
) -> usize {
    let raw_keep = core_end_in_buf.saturating_sub(left_keep_bytes);
    if codec.is_utf16() {
        align_utf16_boundary_forward(buf, raw_keep, core_end_in_buf, codec == TextCodec::Utf16Be)
    } else {
        raw_keep
    }
}

fn stream_find_matching_spans_transcoded<R: Read>(
    reader: &mut R,
    codec: TextCodec,
    targets: &[StreamTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
    chunk_core_bytes: usize,
) -> io::Result<Vec<StreamMatchedSpan>> {
    let plan = prepare_stream_program(targets)?;
    let geo = &plan.geometry;
    let is_utf16 = codec.is_utf16();
    let unit_scale = if is_utf16 { 2usize } else { 1usize };
    let core_bytes = chunk_core_bytes.max(16).saturating_mul(unit_scale);
    let left_keep_bytes = geo.left_keep_bytes.saturating_mul(unit_scale);
    let right_margin = geo.right_margin.saturating_mul(unit_scale);
    let right_reserve = geo
        .max_match_bytes
        .saturating_add(geo.max_right_lookahead)
        .saturating_add(4)
        .saturating_mul(unit_scale);

    let window_cap = left_keep_bytes
        .saturating_add(core_bytes)
        .saturating_add(right_margin);
    let scratch_budget =
        ads_engine_rust::DEFAULT_SCRATCH_MAX_BYTES.max(window_cap.saturating_mul(16));
    let mut scratch = EngineScratch::new(&plan.program, scratch_budget)
        .map_err(|e| io::Error::other(e.to_string()))?;

    let mut buf: Vec<u8> = Vec::with_capacity(window_cap);
    let mut read_scratch = vec![0u8; 32 * 1024];
    let mut core_start_in_buf: usize = 0;
    let mut eof_reached = false;
    let mut raw_matches: Vec<StreamMatchedSpan> = Vec::new();
    let mut decoded_buf = String::with_capacity(window_cap);
    let mut runs: Vec<DecodedRun> = Vec::with_capacity(16);

    let initial_data_offset =
        read_leading_utf16_bom(reader, codec, &mut buf, &mut read_scratch, &mut eof_reached)?;
    let mut buf_file_offset = initial_data_offset;

    loop {
        let target_fill = core_start_in_buf + core_bytes + right_margin;
        fill_stream_buffer(
            reader,
            &mut buf,
            &mut read_scratch,
            target_fill,
            &mut eof_reached,
        )?;
        if buf.is_empty() {
            break;
        }

        let window_end = if eof_reached || !is_utf16 {
            buf.len()
        } else {
            trim_incomplete_trailing_utf16(&buf, codec == TextCodec::Utf16Be)
        };
        if window_end == 0 {
            if eof_reached {
                break;
            }
            continue;
        }

        let core_end_in_buf = transcoded_core_end(
            &buf,
            codec,
            core_start_in_buf,
            core_bytes,
            right_reserve,
            window_end,
            eof_reached,
        );

        scan_transcoded_window(
            &buf[..window_end],
            codec,
            buf_file_offset,
            initial_data_offset,
            core_start_in_buf,
            core_end_in_buf,
            eof_reached,
            &plan,
            &mut scratch,
            targets,
            custom_validator,
            &mut decoded_buf,
            &mut runs,
            &mut raw_matches,
        )?;

        if eof_reached || core_end_in_buf >= window_end {
            break;
        }

        let keep_from = transcoded_keep_from(&buf, codec, core_end_in_buf, left_keep_bytes);
        buf.drain(..keep_from);
        buf_file_offset += keep_from as u64;
        core_start_in_buf = core_end_in_buf - keep_from;
    }

    Ok(resolve_non_overlapping_stream_matches(raw_matches))
}

fn stream_find_matching_spans_utf8<R: Read>(
    reader: &mut R,
    targets: &[StreamTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
    chunk_core_bytes: usize,
) -> io::Result<Vec<StreamMatchedSpan>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let plan = prepare_stream_program(targets)?;
    let geo = &plan.geometry;
    let core_bytes = chunk_core_bytes.max(16);
    let window_cap = geo
        .left_keep_bytes
        .saturating_add(core_bytes)
        .saturating_add(geo.right_margin);
    let scratch_budget =
        ads_engine_rust::DEFAULT_SCRATCH_MAX_BYTES.max(window_cap.saturating_mul(16));
    let mut scratch = EngineScratch::new(&plan.program, scratch_budget)
        .map_err(|e| io::Error::other(e.to_string()))?;

    let mut buf: Vec<u8> = Vec::with_capacity(window_cap);
    let mut read_scratch = vec![0u8; 32 * 1024];
    let mut buf_file_offset: u64 = 0;
    let mut core_start_in_buf: usize = 0;
    let mut eof_reached = false;
    let mut raw_matches: Vec<StreamMatchedSpan> = Vec::new();

    loop {
        let target_fill = core_start_in_buf + core_bytes + geo.right_margin;
        while !eof_reached && buf.len() < target_fill {
            let want = (target_fill - buf.len()).min(read_scratch.len());
            match reader.read(&mut read_scratch[..want]) {
                Ok(0) => eof_reached = true,
                Ok(n) => buf.extend_from_slice(&read_scratch[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }

        if buf.is_empty() {
            break;
        }

        let window_end = if eof_reached {
            buf.len()
        } else {
            trim_incomplete_trailing_utf8(&buf)
        };

        let core_end_in_buf = if eof_reached {
            window_end
        } else {
            let right_reserve = geo
                .max_match_bytes
                .saturating_add(geo.max_right_lookahead)
                .saturating_add(4);
            let raw_end = (core_start_in_buf + core_bytes)
                .min(window_end.saturating_sub(right_reserve))
                .max(core_start_in_buf + 1)
                .min(window_end);
            align_char_boundary_backward(&buf, core_start_in_buf, raw_end)
        };

        let params = WindowScanParams {
            buf_file_offset,
            core_start: core_start_in_buf,
            core_end: core_end_in_buf,
            window_end,
            at_file_end: eof_reached,
        };
        scan_stream_window(
            &buf[..window_end],
            &params,
            &plan.program,
            &mut scratch,
            targets,
            &plan.compiled_targets,
            custom_validator,
            &mut raw_matches,
        )?;

        if eof_reached || core_end_in_buf >= window_end {
            break;
        }

        let raw_keep = core_end_in_buf.saturating_sub(geo.left_keep_bytes);
        let keep_from = align_char_boundary_forward(&buf, raw_keep, core_end_in_buf);
        buf.drain(..keep_from);
        buf_file_offset += keep_from as u64;
        core_start_in_buf = core_end_in_buf - keep_from;
    }

    Ok(resolve_non_overlapping_stream_matches(raw_matches))
}

#[allow(clippy::too_many_arguments)]
fn scan_stream_window(
    window_bytes: &[u8],
    params: &WindowScanParams,
    program: &EngineProgram,
    scratch: &mut EngineScratch,
    targets: &[StreamTarget<'_>],
    compiled_targets: &[CompiledRuleTargets<'_>],
    custom_validator: Option<&dyn CustomValidator>,
    out: &mut Vec<StreamMatchedSpan>,
) -> io::Result<()> {
    let at_file_start = params.buf_file_offset == 0;
    let mut sub_offset = 0usize;

    for chunk in window_bytes.utf8_chunks() {
        let sub_str = chunk.valid();
        if !sub_str.is_empty() {
            let sub_start = sub_offset;
            let sub_end = sub_start + sub_str.len();
            let sub_starts_at_bof = at_file_start && sub_start == 0;
            let sub_ends_at_eof = params.at_file_end && sub_end == params.window_end;

            let raw_rel_core_start = params
                .core_start
                .saturating_sub(sub_start)
                .min(sub_str.len());
            let raw_rel_core_end = params.core_end.saturating_sub(sub_start).min(sub_str.len());
            let rel_core_start = align_utf8_left(sub_str, raw_rel_core_start);
            let rel_core_end = align_utf8_left(sub_str, raw_rel_core_end);

            let has_core =
                rel_core_start < rel_core_end || (sub_ends_at_eof && rel_core_end == sub_str.len());
            if has_core {
                let ctx = ScanWindowContext {
                    text: sub_str,
                    core_range: rel_core_start..rel_core_end,
                    is_bof: sub_starts_at_bof,
                    is_eof: sub_ends_at_eof,
                    is_cell: false,
                };
                let candidates = program
                    .scan_window(scratch, &ctx)
                    .map_err(|e| io::Error::other(e.to_string()))?;

                for &cand in candidates {
                    let abs_start = params.buf_file_offset + (sub_start + cand.start) as u64;
                    let abs_end = params.buf_file_offset + (sub_start + cand.end) as u64;
                    process_stream_candidate_at(
                        sub_str,
                        abs_start,
                        abs_end,
                        sub_starts_at_bof,
                        sub_ends_at_eof,
                        cand,
                        targets,
                        &compiled_targets[cand.rule_index],
                        custom_validator,
                        out,
                    );
                }
            }
            sub_offset += sub_str.len();
        }
        sub_offset += chunk.invalid().len();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_matching_stream_targets(
    detector_key: &str,
    normalizer_version: u16,
    normalized_bytes: &[u8],
    raw_slice: &str,
    abs_start: u64,
    abs_end: u64,
    status: SpanVerifyStatus,
    targets: &[StreamTarget<'_>],
    target_indices: &[usize],
    out: &mut Vec<StreamMatchedSpan>,
) {
    for &target_idx in target_indices {
        let target = &targets[target_idx];
        let actual_hmac = target.master_key.compute_value_hmac(
            detector_key,
            normalizer_version,
            normalized_bytes,
        );
        if actual_hmac == target.expected_value_hmac {
            out.push(StreamMatchedSpan {
                start: abs_start,
                end: abs_end,
                value: Zeroizing::new(String::from(raw_slice)),
                status,
                target_index: target.target_index,
            });
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_stream_candidate_at(
    sub_str: &str,
    abs_start: u64,
    abs_end: u64,
    sub_starts_at_bof: bool,
    sub_ends_at_eof: bool,
    cand: ads_engine_rust::CandidateSpan,
    targets: &[StreamTarget<'_>],
    compiled_rule: &CompiledRuleTargets<'_>,
    custom_validator: Option<&dyn CustomValidator>,
    out: &mut Vec<StreamMatchedSpan>,
) {
    let raw_slice = &sub_str[cand.start..cand.end];

    let (key, boundary, normalizer, normalizer_version, status, target_indices) =
        match compiled_rule {
            CompiledRuleTargets::Detector {
                detector,
                dictionaries,
                target_indices,
            } => {
                if !detector.boundary.check_boundaries(
                    sub_str,
                    cand.start,
                    cand.end,
                    sub_starts_at_bof,
                    sub_ends_at_eof,
                ) {
                    return;
                }
                let normalized = detector.normalizer.normalize(raw_slice);
                let validation = validate_chain(
                    &detector.validators,
                    &detector.key,
                    normalized.as_bytes(),
                    *dictionaries,
                    custom_validator,
                );
                if validation.verdict == Verdict::Fail {
                    return;
                }
                let status = if validation.verdict == Verdict::Unknown {
                    SpanVerifyStatus::UnverifiedPluginError
                } else {
                    SpanVerifyStatus::Verified
                };
                emit_matching_stream_targets(
                    &detector.key,
                    detector.normalizer_version,
                    normalized.as_bytes(),
                    raw_slice,
                    abs_start,
                    abs_end,
                    status,
                    targets,
                    target_indices,
                    out,
                );
                return;
            }
            CompiledRuleTargets::UserRegex {
                regex,
                target_indices,
            } => (
                regex.key.as_str(),
                user_sig_boundary_rule(regex.boundary_mode),
                regex.normalizer,
                NORMALIZER_VERSION_V1,
                SpanVerifyStatus::Verified,
                target_indices,
            ),
            CompiledRuleTargets::UserSignature {
                sig,
                target_indices,
            } => (
                sig.key.as_str(),
                user_sig_boundary_rule(sig.boundary_mode),
                sig.normalizer(),
                NORMALIZER_VERSION_V1,
                SpanVerifyStatus::Verified,
                target_indices,
            ),
            CompiledRuleTargets::UserDictionary {
                dict,
                target_indices,
            } => (
                dict.key.as_str(),
                user_sig_boundary_rule(dict.boundary_mode),
                dict.normalizer(),
                NORMALIZER_VERSION_V1,
                SpanVerifyStatus::Verified,
                target_indices,
            ),
        };

    if !boundary.check_boundaries(
        sub_str,
        cand.start,
        cand.end,
        sub_starts_at_bof,
        sub_ends_at_eof,
    ) {
        return;
    }
    let norm_value = normalizer.normalize(raw_slice);
    emit_matching_stream_targets(
        key,
        normalizer_version,
        norm_value.as_bytes(),
        raw_slice,
        abs_start,
        abs_end,
        status,
        targets,
        target_indices,
        out,
    );
}

fn resolve_non_overlapping_stream_matches(
    mut matches: Vec<StreamMatchedSpan>,
) -> Vec<StreamMatchedSpan> {
    matches.sort_by(|a, b| {
        let len_a = a.end.saturating_sub(a.start);
        let len_b = b.end.saturating_sub(b.start);
        len_b
            .cmp(&len_a)
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.target_index.cmp(&b.target_index))
    });

    let mut non_empty: BTreeMap<u64, u64> = BTreeMap::new();
    let mut empty_positions: BTreeSet<u64> = BTreeSet::new();
    let mut accepted: Vec<StreamMatchedSpan> = Vec::with_capacity(matches.len());

    for cand in matches {
        if cand.start == cand.end {
            let pos = cand.start;
            let overlaps_empty = empty_positions.contains(&pos);
            let overlaps_non_empty = non_empty
                .range(..=pos)
                .next_back()
                .is_some_and(|(&es, &ee)| es < pos && pos < ee);
            if !overlaps_empty && !overlaps_non_empty {
                empty_positions.insert(pos);
                accepted.push(cand);
            }
        } else {
            let overlaps_prev = non_empty
                .range(..=cand.start)
                .next_back()
                .is_some_and(|(&_es, &ee)| cand.start < ee);
            let overlaps_next = non_empty
                .range(cand.start..)
                .next()
                .is_some_and(|(&es, &_ee)| es < cand.end);
            let inner_start = cand.start.saturating_add(1);
            let overlaps_empty = inner_start < cand.end
                && empty_positions
                    .range(inner_start..cand.end)
                    .next()
                    .is_some();
            if !overlaps_prev && !overlaps_next && !overlaps_empty {
                non_empty.insert(cand.start, cand.end);
                accepted.push(cand);
            }
        }
    }

    accepted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    accepted
}

const fn is_utf8_start_byte(b: u8) -> bool {
    (b & 0xC0) != 0x80
}

const fn utf8_expected_len(first: u8) -> usize {
    match first.leading_ones() {
        2 => 2,
        3 => 3,
        4 => 4,
        _ => 1,
    }
}

fn trim_incomplete_trailing_utf8(buf: &[u8]) -> usize {
    let len = buf.len();
    let search_start = len.saturating_sub(4);
    for idx in (search_start..len).rev() {
        if is_utf8_start_byte(buf[idx]) {
            let expected = utf8_expected_len(buf[idx]);
            if idx + expected > len {
                return idx;
            }
            return len;
        }
    }
    len
}

fn align_char_boundary_backward(buf: &[u8], min_pos: usize, pos: usize) -> usize {
    let mut p = pos.min(buf.len());
    let mut steps = 0usize;
    while p > min_pos && p < buf.len() && !is_utf8_start_byte(buf[p]) && steps < 3 {
        p -= 1;
        steps += 1;
    }
    p
}

fn align_char_boundary_forward(buf: &[u8], pos: usize, max_pos: usize) -> usize {
    let limit = max_pos.min(buf.len());
    let mut p = pos.min(limit);
    let mut steps = 0usize;
    while p < limit && !is_utf8_start_byte(buf[p]) && steps < 3 {
        p += 1;
        steps += 1;
    }
    p
}

#[derive(Debug, Clone, Copy)]
struct DecodedRun {
    utf8_start: usize,
    utf8_end: usize,
    raw_start: usize,
    raw_end: usize,
    raw_unit: u8,
    utf8_unit: u8,
}

fn push_decoded_run(
    runs: &mut Vec<DecodedRun>,
    utf8_pos: &mut usize,
    raw_pos: &mut usize,
    raw_unit: u8,
    utf8_unit: u8,
) {
    let raw_inc = usize::from(raw_unit);
    let utf8_inc = usize::from(utf8_unit);
    if let Some(last) = runs.last_mut()
        && last.raw_unit == raw_unit
        && last.utf8_unit == utf8_unit
    {
        last.raw_end += raw_inc;
        last.utf8_end += utf8_inc;
    } else {
        runs.push(DecodedRun {
            utf8_start: *utf8_pos,
            utf8_end: *utf8_pos + utf8_inc,
            raw_start: *raw_pos,
            raw_end: *raw_pos + raw_inc,
            raw_unit,
            utf8_unit,
        });
    }
    *raw_pos += raw_inc;
    *utf8_pos += utf8_inc;
}

fn read_utf16_unit(bytes: &[u8], offset: usize, big_endian: bool) -> u16 {
    if big_endian {
        u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
    } else {
        u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
    }
}

const fn is_high_surrogate(u: u16) -> bool {
    matches!(u, 0xD800..=0xDBFF)
}

const fn is_low_surrogate(u: u16) -> bool {
    matches!(u, 0xDC00..=0xDFFF)
}

fn trim_incomplete_trailing_utf16(buf: &[u8], big_endian: bool) -> usize {
    let even_len = buf.len() & !1;
    if even_len >= 2 && is_high_surrogate(read_utf16_unit(buf, even_len - 2, big_endian)) {
        even_len - 2
    } else {
        even_len
    }
}

fn align_utf16_boundary_backward(
    buf: &[u8],
    min_pos: usize,
    pos: usize,
    max_pos: usize,
    big_endian: bool,
) -> usize {
    let mut p = (pos.min(max_pos) & !1).max(min_pos);
    if p >= min_pos + 2 && p >= 2 && is_high_surrogate(read_utf16_unit(buf, p - 2, big_endian)) {
        if p - 2 > min_pos {
            p -= 2;
        } else if p + 2 <= max_pos {
            p += 2;
        }
    }
    p
}

fn align_utf16_boundary_forward(buf: &[u8], pos: usize, max_pos: usize, big_endian: bool) -> usize {
    let limit = max_pos.min(buf.len()) & !1;
    let mut p = pos.saturating_add(1) & !1;
    if p > limit {
        p = limit;
    }
    if p + 2 <= limit && is_low_surrogate(read_utf16_unit(buf, p, big_endian)) {
        p += 2;
    }
    p
}

fn decode_window_with_runs(
    raw: &[u8],
    codec: TextCodec,
    decoded: &mut String,
    runs: &mut Vec<DecodedRun>,
) {
    decoded.clear();
    runs.clear();
    let mut utf8_pos = 0usize;
    let mut raw_pos = 0usize;

    match codec {
        TextCodec::Utf8 => {
            *decoded = String::from_utf8_lossy(raw).into_owned();
        }
        TextCodec::SingleByte(enc) => {
            let mut enc_decoder = enc.new_decoder_without_bom_handling();
            let max_len = enc_decoder
                .max_utf8_buffer_length(raw.len())
                .unwrap_or(raw.len().saturating_mul(3).saturating_add(4));
            decoded.reserve(max_len);
            let _ = enc_decoder.decode_to_string(raw, decoded, true);
            for ch in decoded.chars() {
                let ulen = u8::try_from(ch.len_utf8()).unwrap_or(1);
                push_decoded_run(runs, &mut utf8_pos, &mut raw_pos, 1, ulen);
            }
        }
        TextCodec::Utf16Le | TextCodec::Utf16Be => {
            let big_endian = codec == TextCodec::Utf16Be;
            let pairs_end = raw.len() & !1;
            let mut i = 0usize;
            while i < pairs_end {
                let unit = read_utf16_unit(raw, i, big_endian);
                if is_high_surrogate(unit)
                    && i + 4 <= pairs_end
                    && is_low_surrogate(read_utf16_unit(raw, i + 2, big_endian))
                {
                    let lo = read_utf16_unit(raw, i + 2, big_endian);
                    let cp = 0x1_0000 + ((u32::from(unit - 0xD800) << 10) | u32::from(lo - 0xDC00));
                    let ch = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
                    decoded.push(ch);
                    let ulen = u8::try_from(ch.len_utf8()).unwrap_or(4);
                    push_decoded_run(runs, &mut utf8_pos, &mut raw_pos, 4, ulen);
                    i += 4;
                } else if is_high_surrogate(unit) || is_low_surrogate(unit) {
                    decoded.push(char::REPLACEMENT_CHARACTER);
                    push_decoded_run(runs, &mut utf8_pos, &mut raw_pos, 2, 3);
                    i += 2;
                } else {
                    let ch = char::from_u32(u32::from(unit)).unwrap_or(char::REPLACEMENT_CHARACTER);
                    decoded.push(ch);
                    let ulen = u8::try_from(ch.len_utf8()).unwrap_or(3);
                    push_decoded_run(runs, &mut utf8_pos, &mut raw_pos, 2, ulen);
                    i += 2;
                }
            }
            if raw.len() % 2 != 0 {
                decoded.push(char::REPLACEMENT_CHARACTER);
                push_decoded_run(runs, &mut utf8_pos, &mut raw_pos, 1, 3);
            }
        }
    }
}

fn raw_to_utf8(runs: &[DecodedRun], raw_offset: usize) -> usize {
    if raw_offset == 0 {
        return 0;
    }
    let idx = runs.partition_point(|r| r.raw_end <= raw_offset);
    let Some(run) = runs.get(idx) else {
        return runs.last().map_or(0, |r| r.utf8_end);
    };
    let delta = raw_offset.saturating_sub(run.raw_start);
    run.utf8_start + (delta / usize::from(run.raw_unit)) * usize::from(run.utf8_unit)
}

fn utf8_to_raw(runs: &[DecodedRun], utf8_offset: usize) -> usize {
    if utf8_offset == 0 {
        return 0;
    }
    let idx = runs.partition_point(|r| r.utf8_end <= utf8_offset);
    let Some(run) = runs.get(idx) else {
        return runs.last().map_or(0, |r| r.raw_end);
    };
    let delta = utf8_offset.saturating_sub(run.utf8_start);
    run.raw_start + (delta / usize::from(run.utf8_unit)) * usize::from(run.raw_unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_span(start: u64, end: u64, target_index: usize) -> StreamMatchedSpan {
        StreamMatchedSpan {
            start,
            end,
            value: Zeroizing::new(format!("{start}..{end}")),
            status: SpanVerifyStatus::Verified,
            target_index,
        }
    }

    fn naive_resolve(mut matches: Vec<StreamMatchedSpan>) -> Vec<StreamMatchedSpan> {
        matches.sort_by(|a, b| {
            let len_a = a.end.saturating_sub(a.start);
            let len_b = b.end.saturating_sub(b.start);
            len_b
                .cmp(&len_a)
                .then_with(|| a.start.cmp(&b.start))
                .then_with(|| a.target_index.cmp(&b.target_index))
        });

        let mut accepted: Vec<StreamMatchedSpan> = Vec::with_capacity(matches.len());
        for cand in matches {
            let overlaps = accepted.iter().any(|existing| {
                if cand.start == cand.end && existing.start == existing.end {
                    cand.start == existing.start
                } else {
                    cand.start < existing.end && existing.start < cand.end
                }
            });
            if !overlaps {
                accepted.push(cand);
            }
        }

        accepted.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
        accepted
    }

    #[test]
    fn resolve_non_overlapping_matches_is_equivalent_to_quadratic_reference() {
        let mut cases: Vec<StreamMatchedSpan> = vec![
            // Empty matches at boundaries, inside non-empty, and duplicated
            make_span(0, 0, 0),
            make_span(0, 0, 1),
            make_span(10, 20, 0),
            make_span(10, 10, 0),
            make_span(15, 15, 0),
            make_span(20, 20, 0),
            make_span(20, 20, 1),
            // Nested, overlapping, and touching intervals with tie-breakers
            make_span(12, 18, 1),
            make_span(5, 15, 0),
            make_span(18, 25, 0),
            make_span(20, 30, 1),
            make_span(20, 30, 0),
            make_span(30, 35, 0),
            make_span(30, 36, 2),
        ];

        // Add deterministic pseudo-random dense & overlapping candidates
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        for i in 0..1_500usize {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let start = (seed >> 16) % 400;
            let len = if seed.is_multiple_of(8) {
                0
            } else {
                ((seed >> 32) % 25) + 1
            };
            cases.push(make_span(start, start + len, i % 4));
        }

        let expected: Vec<(u64, u64, usize)> = naive_resolve(
            cases
                .iter()
                .map(|m| make_span(m.start, m.end, m.target_index))
                .collect(),
        )
        .into_iter()
        .map(|m| (m.start, m.end, m.target_index))
        .collect();

        let actual: Vec<(u64, u64, usize)> = resolve_non_overlapping_stream_matches(cases)
            .into_iter()
            .map(|m| (m.start, m.end, m.target_index))
            .collect();

        assert_eq!(actual, expected);
    }

    #[test]
    fn resolve_non_overlapping_matches_handles_large_truncated_scale() {
        let mut matches = Vec::with_capacity(110_000);
        // 50_000 disjoint 10-byte matches + 50_000 overlapping shorter matches + 10_000 empty matches
        for i in 0..50_000u64 {
            let start = i * 20;
            matches.push(make_span(start, start + 10, 0));
            matches.push(make_span(start + 2, start + 8, 1));
            if i % 5 == 0 {
                matches.push(make_span(start + 5, start + 5, 2));
                matches.push(make_span(start + 15, start + 15, 2));
            }
        }

        let resolved = resolve_non_overlapping_stream_matches(matches);
        assert_eq!(resolved.len(), 60_000);
        for pair in resolved.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            assert!(a.start <= b.start);
            if a.start == a.end && b.start == b.end {
                assert_ne!(a.start, b.start);
            } else {
                assert!(a.end <= b.start);
            }
        }
    }
}

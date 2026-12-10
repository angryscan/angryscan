//! Live 4-step span+boundary verification and streaming truncated-locator matcher.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;

pub use ads_engine_rust::UserSigBoundary;
use ads_engine_rust::{
    EngineProgram, EngineScratch, RuleInput, ScanWindowContext, UserSignatureInput,
    align_utf8_left, eq_folded_ascii_cyrillic, fold_ascii_cyrillic_str,
};
use ads_mask::MaskConfig;
use ads_pack::{Detector, Pack, ResolvedCatalog};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{Hmac256, Locator, LocatorSegment, NORMALIZER_VERSION_V1, Normalizer};
use ads_validate::{
    CustomValidator, DictionaryProvider, InMemoryDictionaryProvider, Verdict, validate_chain,
};
use zeroize::Zeroizing;

use crate::key::LedgerMasterKey;

/// Default core window size in bytes for streaming `LOCATORS_TRUNCATED` passes (`64 KiB`).
pub const DEFAULT_STREAMING_CHUNK_BYTES: usize = 64 * 1024;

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

/// Lookup interface providing [`Detector`] definitions, pack-local [`DictionaryProvider`]s,
/// and dynamic [`UserSignatureSpec`] entries.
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
}

#[derive(Clone, Copy)]
pub(crate) enum ResolvedCatalogRule<'a> {
    Detector {
        detector: &'a Detector,
        dictionaries: Option<&'a dyn DictionaryProvider>,
    },
    UserSignature(&'a UserSignatureSpec),
}

impl ResolvedCatalogRule<'_> {
    #[must_use]
    pub(crate) const fn is_pcre2(&self) -> bool {
        match self {
            Self::Detector { detector, .. } => detector.pattern.is_pcre2(),
            Self::UserSignature(_) => false,
        }
    }

    #[must_use]
    pub(crate) const fn mask_default(&self) -> MaskConfig {
        match self {
            Self::Detector { detector, .. } => detector.mask_default,
            Self::UserSignature(sig) => sig.mask_default,
        }
    }
}

pub(crate) fn lookup_catalog_rule<'a>(
    catalog: &'a dyn DetectorCatalog,
    detector_key: &str,
) -> Option<ResolvedCatalogRule<'a>> {
    if let Some((detector, dictionaries)) = catalog.get_detector(detector_key) {
        Some(ResolvedCatalogRule::Detector {
            detector,
            dictionaries,
        })
    } else {
        catalog
            .get_user_signature(detector_key)
            .map(ResolvedCatalogRule::UserSignature)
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_file_span_window(
    file: &mut File,
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    rule: ResolvedCatalogRule<'_>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), WindowVerifyError> {
    let max_match_bytes = match rule {
        ResolvedCatalogRule::Detector { detector, .. } => {
            let Some(linear) = detector.pattern.as_linear() else {
                return Err(WindowVerifyError::UnsupportedDetector);
            };
            linear.max_match_bytes()
        }
        ResolvedCatalogRule::UserSignature(sig) => sig.literal.len(),
    };

    if raw_start > raw_end || raw_end > file_len {
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    }

    let span_len = raw_end - raw_start;
    if span_len > max_match_bytes as u64 {
        // Beyond max_match_bytes, anchored L0/signature match is impossible; avoid allocating large
        // buffers for bogus or oversized locators.
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    }

    let window_start = raw_start.saturating_sub(4);
    let window_end = raw_end.saturating_add(4).min(file_len);
    let Ok(window_len) = usize::try_from(window_end - window_start) else {
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    };

    file.seek(SeekFrom::Start(window_start))
        .map_err(WindowVerifyError::Io)?;
    let mut window_bytes = Zeroizing::new(Vec::with_capacity(window_len));
    file.by_ref()
        .take(window_end - window_start)
        .read_to_end(&mut window_bytes)
        .map_err(WindowVerifyError::Io)?;

    let Ok(span_start) = usize::try_from(raw_start - window_start) else {
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    };
    let Ok(span_end) = usize::try_from(raw_end - window_start) else {
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    };

    let window = ByteWindowSlice {
        bytes: &window_bytes,
        span: span_start..span_end,
        at_file_start: window_start == 0,
        at_file_end: window_end == file_len,
    };

    let status = verify_live_rule_span_window(
        &window,
        rule,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
    .map_err(|_| WindowVerifyError::UnsupportedDetector)?;

    Ok((
        extract_span_string(&window_bytes, span_start, span_end),
        status,
    ))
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
    verify_live_rule_span(
        file_bytes,
        span,
        ResolvedCatalogRule::Detector {
            detector,
            dictionaries,
        },
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

pub(crate) fn verify_live_rule_span(
    file_bytes: &[u8],
    span: Range<usize>,
    rule: ResolvedCatalogRule<'_>,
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
        custom_validator,
        master_key,
        expected_value_hmac,
    )
}

pub(crate) fn verify_live_rule_span_window(
    window: &ByteWindowSlice<'_>,
    rule: ResolvedCatalogRule<'_>,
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
    }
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

pub(crate) fn verify_live_span_window(
    window: &ByteWindowSlice<'_>,
    detector: &Detector,
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<SpanVerifyStatus, UnsupportedDetectorError> {
    let Some(linear) = detector.pattern.as_linear() else {
        return Err(UnsupportedDetectorError);
    };

    let (start, end) = (window.span.start, window.span.end);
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
    UserSignature {
        sig: &'a UserSignatureSpec,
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

fn prepare_stream_program<'a>(targets: &[StreamTarget<'a>]) -> io::Result<CompiledStreamPlan<'a>> {
    let mut max_match_bytes = 1usize;
    let mut max_det_left_lookback = 0usize;
    let mut max_right_lookahead = 0usize;

    let mut det_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut det_entries: Vec<(&Detector, Option<&dyn DictionaryProvider>, Vec<usize>)> = Vec::new();
    let mut sig_slots: BTreeMap<&str, usize> = BTreeMap::new();
    let mut sig_entries: Vec<(&UserSignatureSpec, Vec<usize>)> = Vec::new();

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

                if let Some(&slot) = det_slots.get(detector.key.as_str()) {
                    det_entries[slot].2.push(idx);
                } else {
                    let slot = det_entries.len();
                    det_slots.insert(detector.key.as_str(), slot);
                    det_entries.push((detector, dictionaries, vec![idx]));
                }
            }
            ResolvedCatalogRule::UserSignature(sig) => {
                let folded_len = if sig.case_insensitive {
                    sig.literal.len().max(sig.literal.to_lowercase().len())
                } else {
                    sig.literal.len()
                };
                max_match_bytes = max_match_bytes.max(folded_len);

                if let Some(&slot) = sig_slots.get(sig.key.as_str()) {
                    sig_entries[slot].1.push(idx);
                } else {
                    let slot = sig_entries.len();
                    sig_slots.insert(sig.key.as_str(), slot);
                    sig_entries.push((sig, vec![idx]));
                }
            }
        }
    }

    let empty_dicts = InMemoryDictionaryProvider::new();
    let rule_inputs: Vec<RuleInput<'_>> = det_entries
        .iter()
        .map(|&(detector, dictionaries, _)| RuleInput {
            detector,
            dictionaries: dictionaries.unwrap_or(&empty_dicts),
        })
        .collect();
    let user_sig_inputs: Vec<UserSignatureInput<'_>> = sig_entries
        .iter()
        .map(|&(sig, _)| UserSignatureInput {
            literal: &sig.literal,
            boundary_mode: sig.boundary_mode,
            case_insensitive: sig.case_insensitive,
        })
        .collect();

    let mut compiled_targets: Vec<CompiledRuleTargets<'_>> =
        Vec::with_capacity(det_entries.len() + sig_entries.len());
    for (detector, dictionaries, target_indices) in det_entries {
        compiled_targets.push(CompiledRuleTargets::Detector {
            detector,
            dictionaries,
            target_indices,
        });
    }
    for (sig, target_indices) in sig_entries {
        compiled_targets.push(CompiledRuleTargets::UserSignature {
            sig,
            target_indices,
        });
    }

    let program = EngineProgram::compile(&rule_inputs, &user_sig_inputs)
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
pub(crate) fn stream_find_matching_spans<R: Read>(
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
                    process_stream_candidate(
                        sub_str,
                        sub_start,
                        params.buf_file_offset,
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
fn process_stream_candidate(
    sub_str: &str,
    sub_start: usize,
    buf_file_offset: u64,
    sub_starts_at_bof: bool,
    sub_ends_at_eof: bool,
    cand: ads_engine_rust::CandidateSpan,
    targets: &[StreamTarget<'_>],
    compiled_rule: &CompiledRuleTargets<'_>,
    custom_validator: Option<&dyn CustomValidator>,
    out: &mut Vec<StreamMatchedSpan>,
) {
    let raw_slice = &sub_str[cand.start..cand.end];
    let abs_start = buf_file_offset + (sub_start + cand.start) as u64;
    let abs_end = buf_file_offset + (sub_start + cand.end) as u64;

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

            for &target_idx in target_indices {
                let target = &targets[target_idx];
                let actual_hmac = target.master_key.compute_value_hmac(
                    &detector.key,
                    detector.normalizer_version,
                    normalized.as_bytes(),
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
        CompiledRuleTargets::UserSignature {
            sig,
            target_indices,
        } => {
            let boundary = user_sig_boundary_rule(sig.boundary_mode);
            if !boundary.check_boundaries(
                sub_str,
                cand.start,
                cand.end,
                sub_starts_at_bof,
                sub_ends_at_eof,
            ) {
                return;
            }
            let normalized = sig.normalizer().normalize(raw_slice);

            for &target_idx in target_indices {
                let target = &targets[target_idx];
                let actual_hmac = target.master_key.compute_value_hmac(
                    &sig.key,
                    NORMALIZER_VERSION_V1,
                    normalized.as_bytes(),
                );
                if actual_hmac == target.expected_value_hmac {
                    out.push(StreamMatchedSpan {
                        start: abs_start,
                        end: abs_end,
                        value: Zeroizing::new(String::from(raw_slice)),
                        status: SpanVerifyStatus::Verified,
                        target_index: target.target_index,
                    });
                }
            }
        }
    }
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

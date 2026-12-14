//! Privacy-preserving On-Demand finding context service (`RevealContextService`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ads_detect::{
    DetectionPlan, DetectionScratch, Finding, ScanProfile, ScratchBudget, scan_text_with_profile,
};
use ads_mask::{MaskConfig, MaskStrategy, mask_str_with_label};
use ads_pack::Detector;
use ads_types::{DetectorId, Hmac256, Locator};
use ads_validate::{CustomValidator, DictionaryProvider};
use zeroize::Zeroizing;

use crate::key::KeyLookup;
use crate::resolver::{
    DEFAULT_CONTEXT_RADIUS_CHARS, FlatFileLocatorResolver, LocatorResolver, ResolveLocatorRequest,
    ResolveOutcome, ResolvedContextMeta, head_chars, tail_chars,
};
use crate::verify::{
    DetectorCatalog, SpanVerifyStatus, UserRegexSpec, UserSignatureSpec, lookup_catalog_rule,
};

/// Extra characters requested around the display radius so neighboring PII near window edges
/// is still recognized before final snippet slicing in [`ContextDisplayMode::MaskAllFindings`].
pub const DEFAULT_SCAN_MARGIN_CHARS: usize = 64;

/// Context sanitization mode for [`RevealContextService`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContextDisplayMode {
    /// Default safe mode: masks the target finding and scans the window via `ads-detect`
    /// to mask all neighboring/overlapping PII as well.
    #[default]
    MaskAllFindings,
    /// Masks only the target finding while leaving surrounding text unmasked.
    MaskTargetOnly,
    /// Returns raw window text and `matched_value: Some(...)` in `Zeroizing<String>`.
    Raw,
}

/// Request for [`RevealContextService::reveal_context`].
#[derive(Clone)]
pub struct RevealContextRequest<'a> {
    /// Source file path on disk.
    pub file_path: &'a Path,
    /// Finding locator.
    pub locator: &'a Locator,
    /// Canonical detector or user-signature key.
    pub detector_key: &'a str,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
    /// Optional explicit text encoding label (`None` auto-detects BOM or defaults to UTF-8).
    pub encoding: Option<String>,
    /// Context display/sanitization mode (defaults to [`ContextDisplayMode::MaskAllFindings`]).
    pub mode: ContextDisplayMode,
    /// Requested context radius in characters around the target finding.
    pub context_radius_chars: usize,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
}

impl<'a> RevealContextRequest<'a> {
    /// Constructs a [`RevealContextRequest`] in [`ContextDisplayMode::MaskAllFindings`]
    /// with [`DEFAULT_CONTEXT_RADIUS_CHARS`].
    #[must_use]
    pub fn new(
        file_path: &'a Path,
        locator: &'a Locator,
        detector_key: &'a str,
        key_id: [u8; 32],
        expected_value_hmac: Hmac256,
    ) -> Self {
        Self {
            file_path,
            locator,
            detector_key,
            key_id,
            expected_value_hmac,
            encoding: None,
            mode: ContextDisplayMode::MaskAllFindings,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
            custom_validator: None,
        }
    }
}

impl fmt::Debug for RevealContextRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealContextRequest")
            .field("file_path", &self.file_path)
            .field("locator", &self.locator)
            .field("detector_key", &self.detector_key)
            .field("key_id", &hex::encode(self.key_id))
            .field("encoding", &self.encoding)
            .field("mode", &self.mode)
            .field("context_radius_chars", &self.context_radius_chars)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .finish()
    }
}

/// Outcome of [`RevealContextService::reveal_context`].
#[derive(Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RevealContextOutcome {
    /// Finding resolved and formatted according to `mode`.
    Revealed {
        /// Context snippet around the target (zeroized on drop, always redacted in `Debug`).
        snippet: Zeroizing<String>,
        /// Raw matched value (`Some(...)` strictly in [`ContextDisplayMode::Raw`], `None` otherwise).
        matched_value: Option<Zeroizing<String>>,
        /// Masked preview of the target finding.
        masked_preview: String,
        /// 4-step live verification verdict.
        status: SpanVerifyStatus,
        /// Effective display mode used for this outcome.
        mode: ContextDisplayMode,
        /// Structural metadata from the [`LocatorResolver`].
        metadata: ResolvedContextMeta,
    },
    /// No registered [`LocatorResolver`] supports this locator.
    UnsupportedLocator,
    /// Detector requires `pcre2` (no linear L0 matcher).
    UnsupportedDetector,
    /// Master key for `key_id` is unavailable.
    KeyUnavailable,
    /// Detector key was not found in the active [`DetectionPlan`].
    DetectorNotFound,
    /// Filesystem or format I/O failure.
    IoError(String),
}

impl fmt::Debug for RevealContextOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revealed {
                snippet: _,
                matched_value,
                masked_preview,
                status,
                mode,
                metadata,
            } => f
                .debug_struct("Revealed")
                .field("snippet", &"[REDACTED]")
                .field(
                    "matched_value",
                    &matched_value.as_ref().map(|_| "[REDACTED]"),
                )
                .field("masked_preview", masked_preview)
                .field("status", status)
                .field("mode", mode)
                .field("metadata", metadata)
                .finish(),
            Self::UnsupportedLocator => f.write_str("UnsupportedLocator"),
            Self::UnsupportedDetector => f.write_str("UnsupportedDetector"),
            Self::KeyUnavailable => f.write_str("KeyUnavailable"),
            Self::DetectorNotFound => f.write_str("DetectorNotFound"),
            Self::IoError(msg) => f.debug_tuple("IoError").field(msg).finish(),
        }
    }
}

/// [`DetectorCatalog`] adapter backed by an `Arc<DetectionPlan>`, including its user signatures
/// and user regexes.
#[derive(Debug, Clone)]
pub struct DetectionPlanCatalog {
    plan: Arc<DetectionPlan>,
    user_signatures: BTreeMap<String, UserSignatureSpec>,
    user_regexes: BTreeMap<String, UserRegexSpec>,
}

impl DetectionPlanCatalog {
    /// Creates a [`DetectionPlanCatalog`] from an active [`DetectionPlan`].
    #[must_use]
    pub fn new(plan: Arc<DetectionPlan>) -> Self {
        let user_signatures = plan
            .user_signatures()
            .iter()
            .map(|sig| {
                (
                    sig.key.clone(),
                    UserSignatureSpec {
                        key: sig.key.clone(),
                        literal: sig.literal.clone(),
                        boundary_mode: sig.boundary_mode,
                        case_insensitive: sig.case_insensitive,
                        mask_default: sig.mask_default,
                    },
                )
            })
            .collect();
        let user_regexes = plan
            .user_regexes()
            .iter()
            .map(|compiled| {
                (
                    compiled.rule.key.clone(),
                    UserRegexSpec {
                        key: compiled.rule.key.clone(),
                        pattern: compiled.pattern.clone(),
                        boundary_mode: compiled.rule.boundary_mode,
                        normalizer: compiled.normalizer(),
                        mask_default: compiled.rule.mask_default,
                    },
                )
            })
            .collect();
        Self {
            plan,
            user_signatures,
            user_regexes,
        }
    }

    /// Returns the underlying [`DetectionPlan`].
    #[must_use]
    pub const fn plan(&self) -> &Arc<DetectionPlan> {
        &self.plan
    }
}

impl From<Arc<DetectionPlan>> for DetectionPlanCatalog {
    fn from(plan: Arc<DetectionPlan>) -> Self {
        Self::new(plan)
    }
}

impl DetectorCatalog for DetectionPlanCatalog {
    fn get_detector(
        &self,
        detector_key: &str,
    ) -> Option<(&Detector, Option<&dyn DictionaryProvider>)> {
        let id = self.plan.find_detector(detector_key)?;
        let resolved = self.plan.detector(id)?;
        Some((&resolved.detector, Some(resolved.dictionaries())))
    }

    fn get_user_signature(&self, detector_key: &str) -> Option<&UserSignatureSpec> {
        self.user_signatures.get(detector_key)
    }

    fn get_user_regex(&self, detector_key: &str) -> Option<&UserRegexSpec> {
        self.user_regexes.get(detector_key)
    }
}

/// Privacy-preserving On-Demand finding context coordinator.
pub struct RevealContextService {
    plan: Arc<DetectionPlan>,
    catalog: DetectionPlanCatalog,
    resolvers: Vec<Box<dyn LocatorResolver>>,
    scratch: Mutex<Option<DetectionScratch>>,
    scan_margin_chars: usize,
}

impl fmt::Debug for RevealContextService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let resolver_names: Vec<&'static str> =
            self.resolvers.iter().map(|r| r.resolver_name()).collect();
        f.debug_struct("RevealContextService")
            .field("plan_id", &self.plan.plan_id())
            .field("resolvers", &resolver_names)
            .field("scan_margin_chars", &self.scan_margin_chars)
            .finish_non_exhaustive()
    }
}

impl RevealContextService {
    /// Creates a [`RevealContextService`] with [`FlatFileLocatorResolver`] as the default resolver.
    #[must_use]
    pub fn new(plan: Arc<DetectionPlan>) -> Self {
        let catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
        Self {
            plan,
            catalog,
            resolvers: vec![Box::new(FlatFileLocatorResolver)],
            scratch: Mutex::new(None),
            scan_margin_chars: DEFAULT_SCAN_MARGIN_CHARS,
        }
    }

    /// Builder helper that prepends `resolver` before existing resolvers (including flat fallback).
    #[must_use]
    pub fn with_resolver(mut self, resolver: Box<dyn LocatorResolver>) -> Self {
        self.prepend_resolver(resolver);
        self
    }

    /// Prepends `resolver` so format-specific resolvers run before the flat fallback.
    pub fn prepend_resolver(&mut self, resolver: Box<dyn LocatorResolver>) {
        self.resolvers.insert(0, resolver);
    }

    /// Overrides the extra edge-scan margin in characters used in [`ContextDisplayMode::MaskAllFindings`].
    #[must_use]
    pub const fn with_scan_margin_chars(mut self, scan_margin_chars: usize) -> Self {
        self.scan_margin_chars = scan_margin_chars;
        self
    }

    /// Returns the ordered names of registered [`LocatorResolver`]s.
    #[must_use]
    pub fn resolver_names(&self) -> Vec<&'static str> {
        self.resolvers.iter().map(|r| r.resolver_name()).collect()
    }

    /// Returns the underlying [`DetectionPlan`].
    #[must_use]
    pub const fn plan(&self) -> &Arc<DetectionPlan> {
        &self.plan
    }

    /// Returns the [`DetectionPlanCatalog`] adapter.
    #[must_use]
    pub const fn catalog(&self) -> &DetectionPlanCatalog {
        &self.catalog
    }

    /// Resolves, verifies, and sanitizes the context window for `req`.
    #[must_use]
    pub fn reveal_context(
        &self,
        req: &RevealContextRequest<'_>,
        keys: &dyn KeyLookup,
    ) -> RevealContextOutcome {
        let Some(resolver) = self
            .resolvers
            .iter()
            .find(|r| r.supports(req.file_path, req.locator))
        else {
            return RevealContextOutcome::UnsupportedLocator;
        };

        let resolve_radius = match req.mode {
            ContextDisplayMode::MaskAllFindings => req
                .context_radius_chars
                .saturating_add(self.scan_margin_chars),
            ContextDisplayMode::MaskTargetOnly | ContextDisplayMode::Raw => {
                req.context_radius_chars
            }
        };

        let resolve_req = ResolveLocatorRequest {
            file_path: req.file_path,
            locator: req.locator,
            detector_key: req.detector_key,
            key_id: req.key_id,
            expected_value_hmac: req.expected_value_hmac,
            encoding: req.encoding.clone(),
            context_radius_chars: resolve_radius,
            custom_validator: req.custom_validator,
        };

        let span = match resolver.resolve(&resolve_req, &self.catalog, keys) {
            ResolveOutcome::Resolved(span) => span,
            ResolveOutcome::UnsupportedLocator => return RevealContextOutcome::UnsupportedLocator,
            ResolveOutcome::UnsupportedDetector => {
                return RevealContextOutcome::UnsupportedDetector;
            }
            ResolveOutcome::KeyUnavailable => return RevealContextOutcome::KeyUnavailable,
            ResolveOutcome::DetectorNotFound => return RevealContextOutcome::DetectorNotFound,
            ResolveOutcome::IoError(msg) => return RevealContextOutcome::IoError(msg),
        };

        let match_start = span.match_range_in_window.start;
        let match_end = span.match_range_in_window.end;
        if span.context_window.get(match_start..match_end).is_none() {
            return RevealContextOutcome::IoError(String::from(
                "resolver returned invalid match_range_in_window",
            ));
        }

        let target_mask_cfg = lookup_catalog_rule(&self.catalog, req.detector_key)
            .map_or_else(MaskConfig::default, |rule| rule.mask_default());
        self.format_revealed_context(req, span, target_mask_cfg)
    }

    fn format_revealed_context(
        &self,
        req: &RevealContextRequest<'_>,
        span: crate::resolver::ResolvedLocatorSpan,
        target_mask_cfg: MaskConfig,
    ) -> RevealContextOutcome {
        let match_start = span.match_range_in_window.start;
        let match_end = span.match_range_in_window.end;
        let masked_preview =
            mask_str_with_label(&span.matched_value, &target_mask_cfg, req.detector_key);
        let radius = req.context_radius_chars;
        let prefix = &span.context_window[..match_start];
        let target_in_win = &span.context_window[match_start..match_end];
        let suffix = &span.context_window[match_end..];

        match req.mode {
            ContextDisplayMode::Raw => {
                let mut snippet = Zeroizing::new(String::new());
                snippet.push_str(tail_chars(prefix, radius));
                snippet.push_str(target_in_win);
                snippet.push_str(head_chars(suffix, radius));
                RevealContextOutcome::Revealed {
                    snippet,
                    matched_value: Some(span.matched_value),
                    masked_preview,
                    status: span.status,
                    mode: ContextDisplayMode::Raw,
                    metadata: span.metadata,
                }
            }
            ContextDisplayMode::MaskTargetOnly => {
                let masked_target =
                    mask_str_with_label(target_in_win, &target_mask_cfg, req.detector_key);
                let mut snippet = Zeroizing::new(String::new());
                snippet.push_str(tail_chars(prefix, radius));
                snippet.push_str(&masked_target);
                snippet.push_str(head_chars(suffix, radius));
                RevealContextOutcome::Revealed {
                    snippet,
                    matched_value: None,
                    masked_preview,
                    status: span.status,
                    mode: ContextDisplayMode::MaskTargetOnly,
                    metadata: span.metadata,
                }
            }
            ContextDisplayMode::MaskAllFindings => {
                let findings = match self
                    .scan_window_high_recall(span.context_window.as_str(), req.custom_validator)
                {
                    Ok(f) => f,
                    Err(msg) => return RevealContextOutcome::IoError(msg),
                };

                let (masked_prefix, masked_suffix) = mask_prefix_and_suffix(
                    &self.plan,
                    span.context_window.as_str(),
                    match_start,
                    match_end,
                    &findings,
                );
                let masked_target =
                    mask_str_with_label(target_in_win, &target_mask_cfg, req.detector_key);

                let mut snippet = Zeroizing::new(String::new());
                snippet.push_str(tail_chars(&masked_prefix, radius));
                snippet.push_str(&masked_target);
                snippet.push_str(head_chars(&masked_suffix, radius));

                RevealContextOutcome::Revealed {
                    snippet,
                    matched_value: None,
                    masked_preview,
                    status: span.status,
                    mode: ContextDisplayMode::MaskAllFindings,
                    metadata: span.metadata,
                }
            }
        }
    }

    fn scan_window_high_recall(
        &self,
        window_text: &str,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<Vec<Finding>, String> {
        let mut guard = self
            .scratch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            let scratch = DetectionScratch::new(&self.plan, ScratchBudget::default())
                .map_err(|e| e.to_string())?;
            *guard = Some(scratch);
        }
        let scratch = guard
            .as_mut()
            .expect("DetectionScratch initialized right above");
        let out = scan_text_with_profile(
            &self.plan,
            scratch,
            window_text,
            ScanProfile::HighRecall,
            custom_validator,
        )
        .map_err(|e| e.to_string())?;
        Ok(out.findings)
    }
}

fn mask_config_and_key_for_detector(
    plan: &DetectionPlan,
    detector_id: DetectorId,
) -> (MaskConfig, &str) {
    if let Some(resolved) = plan.detector(detector_id) {
        (
            resolved.detector.mask_default,
            resolved.detector.key.as_str(),
        )
    } else if let Some(sig) = plan.user_signature(detector_id) {
        (sig.mask_default, sig.key.as_str())
    } else if let Some(regex) = plan.user_regex(detector_id) {
        (regex.rule.mask_default, regex.rule.key.as_str())
    } else {
        (MaskConfig::default(), "")
    }
}

fn push_masked_segment(
    out: &mut Zeroizing<String>,
    window: &str,
    finding: &Finding,
    seg: std::ops::Range<usize>,
    cfg: &MaskConfig,
    full_masked: &str,
) -> Option<()> {
    let skipped = window.get(finding.start..seg.start)?;
    let covered = window.get(seg.start..seg.end)?;
    let full_orig = window.get(finding.start..finding.end)?;
    let is_unclipped = seg.start == finding.start && seg.end == finding.end;
    let is_redact_label = cfg.strategy == MaskStrategy::RedactLabel
        || full_masked.chars().count() != full_orig.chars().count();
    let covered_chars = covered.chars().count();
    if is_redact_label {
        if is_unclipped {
            out.push_str(full_masked);
        } else {
            out.extend(std::iter::repeat_n(cfg.mask_char, covered_chars));
        }
    } else {
        let char_start = skipped.chars().count();
        let char_end = char_start + covered_chars;
        out.push_str(slice_by_char_range(full_masked, char_start, char_end));
    }
    Some(())
}

fn slice_by_char_range(s: &str, char_start: usize, char_end: usize) -> &str {
    if char_start >= char_end {
        return "";
    }
    let byte_start = s
        .char_indices()
        .nth(char_start)
        .map_or(s.len(), |(idx, _)| idx);
    let byte_end = s
        .char_indices()
        .nth(char_end)
        .map_or(s.len(), |(idx, _)| idx);
    &s[byte_start..byte_end]
}

fn mask_prefix_and_suffix(
    plan: &DetectionPlan,
    window: &str,
    match_start: usize,
    match_end: usize,
    findings: &[Finding],
) -> (Zeroizing<String>, Zeroizing<String>) {
    let mut masked_prefix = Zeroizing::new(String::with_capacity(match_start));
    let mut prefix_cursor = 0usize;

    let mut masked_suffix = Zeroizing::new(String::with_capacity(window.len() - match_end));
    let mut suffix_cursor = match_end;

    for finding in findings {
        if finding.start >= finding.end || finding.end > window.len() {
            continue;
        }
        let Some(full_orig) = window.get(finding.start..finding.end) else {
            continue;
        };
        let (cfg, detector_key) = mask_config_and_key_for_detector(plan, finding.detector_id);
        let full_masked = mask_str_with_label(full_orig, &cfg, detector_key);

        if finding.start < match_start {
            let seg_start = finding.start.max(prefix_cursor);
            let seg_end = finding.end.min(match_start);
            if seg_start < seg_end && window.get(finding.start..seg_end).is_some() {
                masked_prefix.push_str(&window[prefix_cursor..seg_start]);
                let _ = push_masked_segment(
                    &mut masked_prefix,
                    window,
                    finding,
                    seg_start..seg_end,
                    &cfg,
                    &full_masked,
                );
                prefix_cursor = seg_end;
            }
        }

        if finding.end > match_end {
            let seg_start = finding.start.max(suffix_cursor);
            let seg_end = finding.end;
            if seg_start < seg_end && window.get(finding.start..seg_end).is_some() {
                masked_suffix.push_str(&window[suffix_cursor..seg_start]);
                let _ = push_masked_segment(
                    &mut masked_suffix,
                    window,
                    finding,
                    seg_start..seg_end,
                    &cfg,
                    &full_masked,
                );
                suffix_cursor = seg_end;
            }
        }
    }

    masked_prefix.push_str(&window[prefix_cursor..match_start]);
    masked_suffix.push_str(&window[suffix_cursor..]);

    (masked_prefix, masked_suffix)
}

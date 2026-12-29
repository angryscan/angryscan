//! Privacy-preserving On-Demand finding context service (`RevealContextService`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use ads_detect::{
    DetectionPlan, DetectionScratch, Finding, ScanProfile, ScratchBudget, scan_text_with_profile,
};
use ads_mask::{MaskConfig, MaskStrategy, mask_str_with_label};
use ads_pack::Detector;
use ads_types::{DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment};
use ads_validate::{CustomValidator, DictionaryProvider};
use zeroize::Zeroizing;

use crate::key::KeyLookup;
use crate::resolver::{
    DEFAULT_CONTEXT_RADIUS_CHARS, FlatFileLocatorResolver, LocatorResolver,
    REVEAL_CANCELLED_MESSAGE, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    head_chars, resolve_with_source_provider, tail_chars, uri_name_hint_path,
};
use crate::source_provider::{SourceLocatorProvider, is_non_file_uri, parse_file_uri_to_path};
use crate::verify::{
    DetectorCatalog, SpanVerifyStatus, UserDictionarySpec, UserRegexSpec, UserSignatureSpec,
    extract_leaf_and_byte_range, lookup_catalog_rule,
};

/// Extra characters requested around the display radius so neighboring PII near window edges
/// is still recognized before final snippet slicing in [`ContextDisplayMode::MaskAllFindings`].
pub const DEFAULT_SCAN_MARGIN_CHARS: usize = 64;

/// Deterministic fail-closed marker emitted instead of surrounding context in
/// [`ContextDisplayMode::MaskAllFindings`] when external ML analyzers were active and the
/// object's finding ledger is unavailable or truncated (`ObjectFlags::LOCATORS_TRUNCATED`).
pub const CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE: &str = "[CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE]";

/// Sibling finding span projected from `ScanStore` for [`ContextDisplayMode::MaskAllFindings`]
/// without re-running external ML analyzers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingFindingSpan {
    /// Canonical detector key (used for `RedactLabel` masking).
    pub detector_key: String,
    /// Normalized leaf locator segments (without trailing `Utf8Span` / narrowed `FileByteRange`).
    pub leaf_segments: Vec<LocatorSegment>,
    /// Byte range `[start, end)` within the canonical UTF-8 text of `leaf_segments`.
    pub byte_range: (u64, u64),
    /// Masking configuration for this sibling finding.
    pub mask_default: MaskConfig,
}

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
    /// Optional canonical source URI (used to route non-`file://` schemes via [`SourceLocatorProvider`]).
    pub source_uri: Option<&'a str>,
    /// Finding locator.
    pub locator: &'a Locator,
    /// Canonical detector or user-signature key.
    pub detector_key: &'a str,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
    /// Finding flags recorded at scan time (e.g. [`FindingFlags::EXTERNAL_ANALYZER`]).
    pub finding_flags: FindingFlags,
    /// Optional explicit text encoding label (`None` auto-detects BOM or defaults to UTF-8).
    pub encoding: Option<String>,
    /// Context display/sanitization mode (defaults to [`ContextDisplayMode::MaskAllFindings`]).
    pub mode: ContextDisplayMode,
    /// Requested context radius in characters around the target finding.
    pub context_radius_chars: usize,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Sibling findings from the same object ledger projected into [`ContextDisplayMode::MaskAllFindings`].
    pub sibling_findings: &'a [SiblingFindingSpan],
    /// Whether external ML analyzers were active for this scan or workspace.
    pub scan_had_analyzers: bool,
    /// Whether the object's finding ledger is unavailable or truncated (`LOCATORS_TRUNCATED`).
    pub ledger_unavailable_or_truncated: bool,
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
            source_uri: None,
            locator,
            detector_key,
            key_id,
            expected_value_hmac,
            finding_flags: FindingFlags::EMPTY,
            encoding: None,
            mode: ContextDisplayMode::MaskAllFindings,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
            custom_validator: None,
            sibling_findings: &[],
            scan_had_analyzers: false,
            ledger_unavailable_or_truncated: false,
        }
    }
}

impl fmt::Debug for RevealContextRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealContextRequest")
            .field("file_path", &self.file_path)
            .field("source_uri", &self.source_uri)
            .field("locator", &self.locator)
            .field("detector_key", &self.detector_key)
            .field("key_id", &hex::encode(self.key_id))
            .field("finding_flags", &self.finding_flags)
            .field("encoding", &self.encoding)
            .field("mode", &self.mode)
            .field("context_radius_chars", &self.context_radius_chars)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("sibling_findings_len", &self.sibling_findings.len())
            .field("scan_had_analyzers", &self.scan_had_analyzers)
            .field(
                "ledger_unavailable_or_truncated",
                &self.ledger_unavailable_or_truncated,
            )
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

/// [`DetectorCatalog`] adapter backed by an `Arc<DetectionPlan>`, including its user signatures,
/// user regexes, and lazily-initialized user dictionaries.
#[derive(Debug, Clone)]
pub struct DetectionPlanCatalog {
    plan: Arc<DetectionPlan>,
    user_signatures: BTreeMap<String, UserSignatureSpec>,
    user_regexes: BTreeMap<String, UserRegexSpec>,
    user_dictionaries: BTreeMap<String, (usize, Arc<OnceLock<UserDictionarySpec>>)>,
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
        let user_dictionaries = plan
            .user_dictionaries()
            .iter()
            .enumerate()
            .map(|(idx, compiled)| (compiled.rule.key.clone(), (idx, Arc::new(OnceLock::new()))))
            .collect();
        Self {
            plan,
            user_signatures,
            user_regexes,
            user_dictionaries,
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

    fn get_user_dictionary(&self, detector_key: &str) -> Option<&UserDictionarySpec> {
        let (idx, cell) = self.user_dictionaries.get(detector_key)?;
        let compiled = self.plan.user_dictionaries().get(*idx)?;
        Some(cell.get_or_init(|| {
            UserDictionarySpec::new(
                compiled.rule.key.clone(),
                compiled.rule.entries.clone(),
                compiled.rule.boundary_mode,
                compiled.rule.case_insensitive,
                compiled.rule.mask_default,
            )
        }))
    }
}

/// Privacy-preserving On-Demand finding context coordinator.
pub struct RevealContextService {
    plan: Arc<DetectionPlan>,
    catalog: DetectionPlanCatalog,
    resolvers: Vec<Box<dyn LocatorResolver>>,
    source_provider: Option<Arc<dyn SourceLocatorProvider>>,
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
            .field("has_source_provider", &self.source_provider.is_some())
            .field("scan_margin_chars", &self.scan_margin_chars)
            .finish_non_exhaustive()
    }
}

impl RevealContextService {
    /// Creates a [`RevealContextService`] with [`FlatFileLocatorResolver`] as the default resolver.
    #[must_use]
    pub fn new(plan: Arc<DetectionPlan>) -> Self {
        Self::from_catalog(DetectionPlanCatalog::new(plan))
    }

    /// Creates a [`RevealContextService`] reusing a pre-built [`DetectionPlanCatalog`].
    #[must_use]
    pub fn from_catalog(catalog: DetectionPlanCatalog) -> Self {
        let plan = Arc::clone(catalog.plan());
        Self {
            plan,
            catalog,
            resolvers: vec![Box::new(FlatFileLocatorResolver)],
            source_provider: None,
            scratch: Mutex::new(None),
            scan_margin_chars: DEFAULT_SCAN_MARGIN_CHARS,
        }
    }

    /// Attaches a default [`SourceLocatorProvider`] used for non-`file://` URIs.
    #[must_use]
    pub fn with_source_provider(mut self, provider: Arc<dyn SourceLocatorProvider>) -> Self {
        self.source_provider = Some(provider);
        self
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
        self.reveal_context_with_provider(req, keys, None)
    }

    /// Resolves, verifies, and sanitizes the context window for `req`, using `source_provider`
    /// (falling back to any provider configured via [`Self::with_source_provider`]) for
    /// non-`file://` URIs.
    #[must_use]
    pub fn reveal_context_with_provider(
        &self,
        req: &RevealContextRequest<'_>,
        keys: &dyn KeyLookup,
        source_provider: Option<Arc<dyn SourceLocatorProvider>>,
    ) -> RevealContextOutcome {
        let effective_provider = source_provider.or_else(|| self.source_provider.clone());
        let resolve_req = self.build_resolve_request(req, effective_provider.clone());

        let outcome = match self.route_request(req, effective_provider.as_deref()) {
            RequestRoute::Resolver(idx) => {
                self.resolvers[idx].resolve(&resolve_req, &self.catalog, keys)
            }
            RequestRoute::SourceProvider(uri) => resolve_with_source_provider(
                effective_provider.as_deref(),
                uri,
                &resolve_req,
                &self.catalog,
                keys,
            ),
            RequestRoute::Unsupported => return RevealContextOutcome::UnsupportedLocator,
        };

        self.finalize_resolve_outcome(req, outcome)
    }

    /// Resolves, verifies, and sanitizes context windows for a batch of `requests`, preserving
    /// 1-to-1 positional ordering while invoking [`LocatorResolver::resolve_batch`] once per
    /// matched resolver group so file/container opens are amortized strictly within this call.
    ///
    /// Checks `cancel()` before each resolver group and before formatting each resolved span;
    /// once cancelled, remaining items are returned as [`RevealContextOutcome::IoError`] with
    /// [`REVEAL_CANCELLED_MESSAGE`] without further I/O or scanning.
    #[must_use]
    pub fn reveal_contexts_batch_with_provider(
        &self,
        requests: &[RevealContextRequest<'_>],
        keys: &dyn KeyLookup,
        source_provider: Option<Arc<dyn SourceLocatorProvider>>,
        cancel: &dyn Fn() -> bool,
    ) -> Vec<RevealContextOutcome> {
        if requests.is_empty() {
            return Vec::new();
        }
        if cancel() {
            return vec![
                RevealContextOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE));
                requests.len()
            ];
        }

        let effective_provider = source_provider.or_else(|| self.source_provider.clone());
        let mut outcomes: Vec<Option<RevealContextOutcome>> = vec![None; requests.len()];
        let mut resolver_groups: Vec<Vec<usize>> = vec![Vec::new(); self.resolvers.len()];
        let mut provider_indices: Vec<(usize, &str)> = Vec::new();

        for (idx, req) in requests.iter().enumerate() {
            match self.route_request(req, effective_provider.as_deref()) {
                RequestRoute::Resolver(resolver_idx) => resolver_groups[resolver_idx].push(idx),
                RequestRoute::SourceProvider(uri) => provider_indices.push((idx, uri)),
                RequestRoute::Unsupported => {
                    outcomes[idx] = Some(RevealContextOutcome::UnsupportedLocator);
                }
            }
        }

        let mut cancelled = false;
        'groups: for (resolver_idx, indices) in resolver_groups.into_iter().enumerate() {
            if indices.is_empty() {
                continue;
            }
            if cancel() {
                cancelled = true;
                break;
            }
            let group_reqs: Vec<ResolveLocatorRequest<'_>> = indices
                .iter()
                .map(|&idx| self.build_resolve_request(&requests[idx], effective_provider.clone()))
                .collect();
            let group_outcomes = self.resolvers[resolver_idx].resolve_batch(
                &group_reqs,
                &self.catalog,
                keys,
                cancel,
            );
            let cancelled_in_resolve_batch = cancel();
            if cancelled_in_resolve_batch {
                cancelled = true;
            }
            let mut outcome_iter = group_outcomes.into_iter();
            for orig_idx in indices {
                if !cancelled_in_resolve_batch && cancel() {
                    cancelled = true;
                    break 'groups;
                }
                let Some(resolve_outcome) = outcome_iter.next() else {
                    outcomes[orig_idx] = Some(RevealContextOutcome::IoError(String::from(
                        "resolver returned fewer batch outcomes than requested",
                    )));
                    continue;
                };
                if cancelled_in_resolve_batch
                    && matches!(
                        &resolve_outcome,
                        ResolveOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE
                    )
                {
                    continue;
                }
                outcomes[orig_idx] =
                    Some(self.finalize_resolve_outcome(&requests[orig_idx], resolve_outcome));
            }
            if cancelled {
                break 'groups;
            }
        }

        if !cancelled {
            for (orig_idx, uri) in provider_indices {
                if cancel() {
                    break;
                }
                let resolve_req =
                    self.build_resolve_request(&requests[orig_idx], effective_provider.clone());
                let resolve_outcome = resolve_with_source_provider(
                    effective_provider.as_deref(),
                    uri,
                    &resolve_req,
                    &self.catalog,
                    keys,
                );
                outcomes[orig_idx] =
                    Some(self.finalize_resolve_outcome(&requests[orig_idx], resolve_outcome));
            }
        }

        outcomes
            .into_iter()
            .map(|opt| {
                opt.unwrap_or_else(|| {
                    RevealContextOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE))
                })
            })
            .collect()
    }

    fn build_resolve_request<'a>(
        &self,
        req: &RevealContextRequest<'a>,
        effective_provider: Option<Arc<dyn SourceLocatorProvider>>,
    ) -> ResolveLocatorRequest<'a> {
        let resolve_radius = match req.mode {
            ContextDisplayMode::MaskAllFindings => req
                .context_radius_chars
                .saturating_add(self.scan_margin_chars),
            ContextDisplayMode::MaskTargetOnly | ContextDisplayMode::Raw => {
                req.context_radius_chars
            }
        };

        ResolveLocatorRequest {
            file_path: req.file_path,
            source_uri: req.source_uri,
            locator: req.locator,
            detector_key: req.detector_key,
            key_id: req.key_id,
            expected_value_hmac: req.expected_value_hmac,
            finding_flags: req.finding_flags,
            encoding: req.encoding.clone(),
            context_radius_chars: resolve_radius,
            custom_validator: req.custom_validator,
            source_provider: effective_provider,
            restrict_context_to_leaf: req.scan_had_analyzers
                && req.mode == ContextDisplayMode::MaskAllFindings,
        }
    }

    fn route_request<'a>(
        &self,
        req: &RevealContextRequest<'a>,
        effective_provider: Option<&dyn SourceLocatorProvider>,
    ) -> RequestRoute<'a> {
        if let Some(uri) = req.source_uri.filter(|u| is_non_file_uri(u)) {
            if effective_provider.is_none() {
                return RequestRoute::Unsupported;
            }
            let virtual_path = uri_name_hint_path(uri);
            if let Some(idx) = self
                .resolvers
                .iter()
                .position(|r| r.supports_remote(uri, &virtual_path, req.locator))
            {
                RequestRoute::Resolver(idx)
            } else {
                RequestRoute::SourceProvider(uri)
            }
        } else {
            let parsed_fallback;
            let effective_path = if req.file_path.as_os_str().is_empty() {
                parsed_fallback = req
                    .source_uri
                    .and_then(parse_file_uri_to_path)
                    .unwrap_or_default();
                parsed_fallback.as_path()
            } else {
                req.file_path
            };
            if let Some(idx) = self
                .resolvers
                .iter()
                .position(|r| r.supports(effective_path, req.locator))
            {
                RequestRoute::Resolver(idx)
            } else if let Some(uri) = req.source_uri
                && effective_provider.is_some_and(|p| p.supports(uri, req.locator))
            {
                RequestRoute::SourceProvider(uri)
            } else {
                RequestRoute::Unsupported
            }
        }
    }

    fn finalize_resolve_outcome(
        &self,
        req: &RevealContextRequest<'_>,
        outcome: ResolveOutcome,
    ) -> RevealContextOutcome {
        let span = match outcome {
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
                if req.scan_had_analyzers
                    && (req.ledger_unavailable_or_truncated || span.leaf_coordinates_non_utf8)
                {
                    return RevealContextOutcome::Revealed {
                        snippet: Zeroizing::new(String::from(
                            CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE,
                        )),
                        matched_value: None,
                        masked_preview,
                        status: span.status,
                        mode: ContextDisplayMode::MaskAllFindings,
                        metadata: span.metadata,
                    };
                }

                let findings = match self
                    .scan_window_high_recall(span.context_window.as_str(), req.custom_validator)
                {
                    Ok(f) => f,
                    Err(msg) => return RevealContextOutcome::IoError(msg),
                };

                let mut mask_spans = collect_mask_spans(
                    &self.plan,
                    span.context_window.as_str(),
                    span.leaf_window_byte_offset,
                    req.locator,
                    &findings,
                    req.sibling_findings,
                );
                mask_spans.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));

                let (masked_prefix, masked_suffix) = mask_prefix_and_suffix(
                    span.context_window.as_str(),
                    match_start,
                    match_end,
                    &mask_spans,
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
    } else if let Some(dict) = plan.user_dictionary(detector_id) {
        (dict.mask_default, dict.key.as_str())
    } else {
        (MaskConfig::default(), "")
    }
}

struct MaskSpan {
    start: usize,
    end: usize,
    cfg: MaskConfig,
    detector_key: String,
}

fn collect_mask_spans(
    plan: &DetectionPlan,
    window: &str,
    leaf_window_byte_offset: u64,
    target_locator: &Locator,
    regex_findings: &[Finding],
    sibling_findings: &[SiblingFindingSpan],
) -> Vec<MaskSpan> {
    let mut out = Vec::with_capacity(regex_findings.len() + sibling_findings.len());
    for f in regex_findings {
        if f.start < f.end && f.end <= window.len() {
            let (cfg, detector_key) = mask_config_and_key_for_detector(plan, f.detector_id);
            out.push(MaskSpan {
                start: f.start,
                end: f.end,
                cfg,
                detector_key: detector_key.to_owned(),
            });
        }
    }

    if !sibling_findings.is_empty() && !window.is_empty() {
        let (target_leaf, _) = extract_leaf_and_byte_range(&target_locator.segments);
        let win_start = leaf_window_byte_offset;
        let win_end = win_start.saturating_add(u64::try_from(window.len()).unwrap_or(u64::MAX));
        for sib in sibling_findings {
            if sib.leaf_segments != target_leaf {
                continue;
            }
            let (s, e) = sib.byte_range;
            if s >= e || e <= win_start || s >= win_end {
                continue;
            }
            let mut local_s = usize::try_from(s.saturating_sub(win_start))
                .unwrap_or(0)
                .min(window.len());
            let mut local_e = usize::try_from(e.min(win_end).saturating_sub(win_start))
                .unwrap_or(window.len())
                .min(window.len());
            while local_s > 0 && !window.is_char_boundary(local_s) {
                local_s -= 1;
            }
            while local_e < window.len() && !window.is_char_boundary(local_e) {
                local_e += 1;
            }
            if local_s < local_e {
                out.push(MaskSpan {
                    start: local_s,
                    end: local_e,
                    cfg: sib.mask_default,
                    detector_key: sib.detector_key.clone(),
                });
            }
        }
    }

    out
}

fn push_masked_segment(
    out: &mut Zeroizing<String>,
    window: &str,
    span_start: usize,
    span_end: usize,
    seg: std::ops::Range<usize>,
    cfg: &MaskConfig,
    full_masked: &str,
) -> Option<()> {
    let skipped = window.get(span_start..seg.start)?;
    let covered = window.get(seg.start..seg.end)?;
    let full_orig = window.get(span_start..span_end)?;
    let is_unclipped = seg.start == span_start && seg.end == span_end;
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
    window: &str,
    match_start: usize,
    match_end: usize,
    spans: &[MaskSpan],
) -> (Zeroizing<String>, Zeroizing<String>) {
    let mut masked_prefix = Zeroizing::new(String::with_capacity(match_start));
    let mut prefix_cursor = 0usize;

    let mut masked_suffix = Zeroizing::new(String::with_capacity(window.len() - match_end));
    let mut suffix_cursor = match_end;

    for span in spans {
        if span.start >= span.end || span.end > window.len() {
            continue;
        }
        let Some(full_orig) = window.get(span.start..span.end) else {
            continue;
        };
        let full_masked = mask_str_with_label(full_orig, &span.cfg, &span.detector_key);

        if span.start < match_start {
            let seg_start = span.start.max(prefix_cursor);
            let seg_end = span.end.min(match_start);
            if seg_start < seg_end && window.get(span.start..seg_end).is_some() {
                masked_prefix.push_str(&window[prefix_cursor..seg_start]);
                let _ = push_masked_segment(
                    &mut masked_prefix,
                    window,
                    span.start,
                    span.end,
                    seg_start..seg_end,
                    &span.cfg,
                    &full_masked,
                );
                prefix_cursor = seg_end;
            }
        }

        if span.end > match_end {
            let seg_start = span.start.max(suffix_cursor);
            let seg_end = span.end;
            if seg_start < seg_end && window.get(span.start..seg_end).is_some() {
                masked_suffix.push_str(&window[suffix_cursor..seg_start]);
                let _ = push_masked_segment(
                    &mut masked_suffix,
                    window,
                    span.start,
                    span.end,
                    seg_start..seg_end,
                    &span.cfg,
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

enum RequestRoute<'a> {
    Resolver(usize),
    SourceProvider(&'a str),
    Unsupported,
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ads_detect::{PlanOptions, UserSignature};
    use ads_mask::MaskStrategy;
    use ads_types::{NORMALIZER_VERSION_V1, Severity};

    use super::*;
    use crate::key::LedgerMasterKey;
    use crate::verify::UserSigBoundary;

    fn test_plan_with_tokens() -> Arc<DetectionPlan> {
        let mut opts = PlanOptions::default();
        opts.user_signatures.push(UserSignature {
            key: String::from("user.tok_a"),
            literal: String::from("SECRET_ALPHA_1111"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig {
                strategy: MaskStrategy::Redact,
                mask_char: '*',
                ..MaskConfig::default()
            },
        });
        opts.user_signatures.push(UserSignature {
            key: String::from("user.tok_b"),
            literal: String::from("SECRET_BETA_2222"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig {
                strategy: MaskStrategy::Redact,
                mask_char: '#',
                ..MaskConfig::default()
            },
        });
        Arc::new(
            DetectionPlan::from_sources_with_options(
                std::iter::empty(),
                &std::collections::BTreeSet::new(),
                &opts,
            )
            .expect("compile plan"),
        )
    }

    #[test]
    fn resolve_batch_default_preserves_order_and_respects_cancel() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("sample.txt");
        let text = "first SECRET_ALPHA_1111 middle SECRET_BETA_2222 tail";
        fs::write(&file, text).expect("write");

        let plan = test_plan_with_tokens();
        let catalog = DetectionPlanCatalog::new(plan);
        let key = LedgerMasterKey::from_bytes([0x11; 32]);

        let pos_a = text.find("SECRET_ALPHA_1111").unwrap() as u64;
        let loc_a = Locator::new(
            file.to_string_lossy(),
            vec![LocatorSegment::FileByteRange {
                start: pos_a,
                end: pos_a + "SECRET_ALPHA_1111".len() as u64,
            }],
        );
        let hmac_a =
            key.compute_value_hmac("user.tok_a", NORMALIZER_VERSION_V1, b"SECRET_ALPHA_1111");

        let pos_b = text.find("SECRET_BETA_2222").unwrap() as u64;
        let loc_b = Locator::new(
            file.to_string_lossy(),
            vec![LocatorSegment::FileByteRange {
                start: pos_b,
                end: pos_b + "SECRET_BETA_2222".len() as u64,
            }],
        );
        let hmac_b =
            key.compute_value_hmac("user.tok_b", NORMALIZER_VERSION_V1, b"SECRET_BETA_2222");

        let reqs = vec![
            ResolveLocatorRequest::new(&file, &loc_b, "user.tok_b", *key.key_id(), hmac_b),
            ResolveLocatorRequest::new(&file, &loc_a, "user.tok_a", *key.key_id(), hmac_a),
        ];

        let resolver = FlatFileLocatorResolver;
        let outcomes = resolver.resolve_batch(&reqs, &catalog, &key, &|| false);
        assert_eq!(outcomes.len(), 2);
        match &outcomes[0] {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), "SECRET_BETA_2222");
            }
            other => panic!("expected Resolved[0], got {other:?}"),
        }
        match &outcomes[1] {
            ResolveOutcome::Resolved(span) => {
                assert_eq!(span.status, SpanVerifyStatus::Verified);
                assert_eq!(span.matched_value.as_str(), "SECRET_ALPHA_1111");
            }
            other => panic!("expected Resolved[1], got {other:?}"),
        }

        // Cancel after the first item: item 0 resolves, item 1 is cancelled.
        let calls = Cell::new(0usize);
        let cancelled_outcomes = resolver.resolve_batch(&reqs, &catalog, &key, &|| {
            let n = calls.get();
            calls.set(n + 1);
            n >= 1
        });
        assert_eq!(cancelled_outcomes.len(), 2);
        assert!(matches!(cancelled_outcomes[0], ResolveOutcome::Resolved(_)));
        assert_eq!(
            cancelled_outcomes[1],
            ResolveOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE))
        );
    }

    struct CountingBatchResolver {
        batch_calls: Arc<AtomicUsize>,
    }

    impl LocatorResolver for CountingBatchResolver {
        fn resolver_name(&self) -> &'static str {
            "counting-batch"
        }
        fn supports(&self, file_path: &Path, locator: &Locator) -> bool {
            FlatFileLocatorResolver.supports(file_path, locator)
        }
        fn resolve(
            &self,
            req: &ResolveLocatorRequest<'_>,
            catalog: &dyn DetectorCatalog,
            keys: &dyn KeyLookup,
        ) -> ResolveOutcome {
            FlatFileLocatorResolver.resolve(req, catalog, keys)
        }
        fn resolve_batch(
            &self,
            requests: &[ResolveLocatorRequest<'_>],
            catalog: &dyn DetectorCatalog,
            keys: &dyn KeyLookup,
            cancel: &dyn Fn() -> bool,
        ) -> Vec<ResolveOutcome> {
            self.batch_calls.fetch_add(1, Ordering::SeqCst);
            FlatFileLocatorResolver.resolve_batch(requests, catalog, keys, cancel)
        }
    }

    #[test]
    fn reveal_contexts_batch_preserves_order_masks_neighbors_and_cancels() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("batch.txt");
        let text = "lead SECRET_ALPHA_1111 and SECRET_BETA_2222 end";
        fs::write(&file, text).expect("write");

        let plan = test_plan_with_tokens();
        let key = LedgerMasterKey::from_bytes([0x22; 32]);

        let pos_a = text.find("SECRET_ALPHA_1111").unwrap() as u64;
        let loc_a = Locator::new(
            file.to_string_lossy(),
            vec![LocatorSegment::FileByteRange {
                start: pos_a,
                end: pos_a + "SECRET_ALPHA_1111".len() as u64,
            }],
        );
        let hmac_a =
            key.compute_value_hmac("user.tok_a", NORMALIZER_VERSION_V1, b"SECRET_ALPHA_1111");

        let pos_b = text.find("SECRET_BETA_2222").unwrap() as u64;
        let loc_b = Locator::new(
            file.to_string_lossy(),
            vec![LocatorSegment::FileByteRange {
                start: pos_b,
                end: pos_b + "SECRET_BETA_2222".len() as u64,
            }],
        );
        let hmac_b =
            key.compute_value_hmac("user.tok_b", NORMALIZER_VERSION_V1, b"SECRET_BETA_2222");

        let batch_calls = Arc::new(AtomicUsize::new(0));
        let service =
            RevealContextService::new(plan).with_resolver(Box::new(CountingBatchResolver {
                batch_calls: Arc::clone(&batch_calls),
            }));

        let mut req_b =
            RevealContextRequest::new(&file, &loc_b, "user.tok_b", *key.key_id(), hmac_b);
        req_b.mode = ContextDisplayMode::MaskAllFindings;
        let mut req_a =
            RevealContextRequest::new(&file, &loc_a, "user.tok_a", *key.key_id(), hmac_a);
        req_a.mode = ContextDisplayMode::MaskAllFindings;

        let reqs = vec![req_b.clone(), req_a.clone()];
        let outcomes = service.reveal_contexts_batch_with_provider(&reqs, &key, None, &|| false);
        assert_eq!(
            batch_calls.load(Ordering::SeqCst),
            1,
            "resolve_batch must be called once"
        );
        assert_eq!(outcomes.len(), 2);

        for outcome in &outcomes {
            match outcome {
                RevealContextOutcome::Revealed {
                    snippet,
                    matched_value,
                    status,
                    mode,
                    ..
                } => {
                    assert_eq!(*status, SpanVerifyStatus::Verified);
                    assert_eq!(*mode, ContextDisplayMode::MaskAllFindings);
                    assert!(matched_value.is_none());
                    assert!(
                        !snippet.contains("SECRET_ALPHA_1111"),
                        "neighbor ALPHA must be masked: {}",
                        snippet.as_str()
                    );
                    assert!(
                        !snippet.contains("SECRET_BETA_2222"),
                        "neighbor BETA must be masked: {}",
                        snippet.as_str()
                    );
                }
                other => panic!("expected Revealed, got {other:?}"),
            }
        }

        // Pre-cancelled batch does not invoke resolve_batch at all.
        let cancelled = service.reveal_contexts_batch_with_provider(&reqs, &key, None, &|| true);
        assert_eq!(batch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cancelled.len(), 2);
        assert!(cancelled.iter().all(|o| {
            matches!(o, RevealContextOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE)
        }));
    }

    #[test]
    fn reveal_contexts_batch_preserves_resolved_items_after_cancelled_slot() {
        use std::sync::atomic::AtomicBool;

        struct InterleavedCancelResolver {
            cancel_flag: Arc<AtomicBool>,
        }

        impl LocatorResolver for InterleavedCancelResolver {
            fn resolver_name(&self) -> &'static str {
                "interleaved-cancel-resolver"
            }

            fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
                true
            }

            fn resolve(
                &self,
                req: &ResolveLocatorRequest<'_>,
                catalog: &dyn DetectorCatalog,
                keys: &dyn KeyLookup,
            ) -> ResolveOutcome {
                FlatFileLocatorResolver.resolve(req, catalog, keys)
            }

            fn resolve_batch(
                &self,
                requests: &[ResolveLocatorRequest<'_>],
                catalog: &dyn DetectorCatalog,
                keys: &dyn KeyLookup,
                _cancel: &dyn Fn() -> bool,
            ) -> Vec<ResolveOutcome> {
                // Simulate grouped resolution: items 0 and 2 (same file) resolved, item 1 (other file) cancelled.
                self.cancel_flag.store(true, Ordering::SeqCst);
                vec![
                    FlatFileLocatorResolver.resolve(&requests[0], catalog, keys),
                    ResolveOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE)),
                    FlatFileLocatorResolver.resolve(&requests[2], catalog, keys),
                ]
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("interleaved.txt");
        let text = "lead SECRET_ALPHA_1111 and SECRET_BETA_2222 end";
        fs::write(&file, text).expect("write");

        let plan = test_plan_with_tokens();
        let key = LedgerMasterKey::from_bytes([0x33; 32]);

        let pos_a = text.find("SECRET_ALPHA_1111").unwrap() as u64;
        let loc_a = Locator::new(
            file.to_string_lossy(),
            vec![LocatorSegment::FileByteRange {
                start: pos_a,
                end: pos_a + "SECRET_ALPHA_1111".len() as u64,
            }],
        );
        let hmac_a =
            key.compute_value_hmac("user.tok_a", NORMALIZER_VERSION_V1, b"SECRET_ALPHA_1111");

        let pos_b = text.find("SECRET_BETA_2222").unwrap() as u64;
        let loc_b = Locator::new(
            file.to_string_lossy(),
            vec![LocatorSegment::FileByteRange {
                start: pos_b,
                end: pos_b + "SECRET_BETA_2222".len() as u64,
            }],
        );
        let hmac_b =
            key.compute_value_hmac("user.tok_b", NORMALIZER_VERSION_V1, b"SECRET_BETA_2222");

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let service =
            RevealContextService::new(plan).with_resolver(Box::new(InterleavedCancelResolver {
                cancel_flag: Arc::clone(&cancel_flag),
            }));

        let req0 = RevealContextRequest::new(&file, &loc_a, "user.tok_a", *key.key_id(), hmac_a);
        let req1 = RevealContextRequest::new(&file, &loc_b, "user.tok_b", *key.key_id(), hmac_b);
        let req2 = RevealContextRequest::new(&file, &loc_b, "user.tok_b", *key.key_id(), hmac_b);

        let outcomes =
            service.reveal_contexts_batch_with_provider(&[req0, req1, req2], &key, None, &|| {
                cancel_flag.load(Ordering::SeqCst)
            });
        assert_eq!(outcomes.len(), 3);
        assert!(
            matches!(
                outcomes[0],
                RevealContextOutcome::Revealed {
                    status: SpanVerifyStatus::Verified,
                    ..
                }
            ),
            "item 0 must be preserved as Revealed, got {:?}",
            outcomes[0]
        );
        assert!(
            matches!(&outcomes[1], RevealContextOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE),
            "item 1 must remain cancelled, got {:?}",
            outcomes[1]
        );
        assert!(
            matches!(
                outcomes[2],
                RevealContextOutcome::Revealed {
                    status: SpanVerifyStatus::Verified,
                    ..
                }
            ),
            "item 2 must be preserved as Revealed after cancelled slot, got {:?}",
            outcomes[2]
        );
    }
}

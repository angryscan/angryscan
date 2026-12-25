//! Deterministic format extractor registry, candidate ranking, and tiered escalation runner.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use ads_plugin::{PluginState, PluginSupervisor};
use ads_sink::{ErrorKind, SkipReason};

use crate::context::ExtractContext;
use crate::contracts::{
    EscalateReason, ExtractError, ExtractOutcome, ExtractRouteOutcome, ExtractorCapabilities,
    ExtractorTier, FormatExtractor, ProbeMatch,
};
use crate::emitter::{AttemptEmitter, ExtractSink};
use crate::source::{ExtractInput, ProbeInfo};

/// Matched candidate returned by [`ExtractorRegistry::route_candidates`] or [`ExtractorRegistry::escalation_chain`].
#[derive(Clone)]
pub struct CandidateMatch {
    /// Static capabilities of the matched extractor.
    pub capabilities: ExtractorCapabilities,
    /// Strength of the probe match for the current [`ProbeInfo`].
    pub probe_match: ProbeMatch,
    extractor: Arc<dyn FormatExtractor>,
}

impl CandidateMatch {
    /// Returns a reference to the underlying [`FormatExtractor`].
    #[must_use]
    pub fn extractor(&self) -> &Arc<dyn FormatExtractor> {
        &self.extractor
    }
}

impl fmt::Debug for CandidateMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateMatch")
            .field("capabilities", &self.capabilities)
            .field("probe_match", &self.probe_match)
            .finish_non_exhaustive()
    }
}

/// Lifecycle hook observing individual extractor attempts during tiered escalation.
pub trait AttemptObserver {
    /// Pure read-only check indicating whether a candidate is currently enabled
    /// (for example, not `DisabledFaulted`). Must never have side effects or record events.
    fn is_candidate_enabled(&self, _caps: &ExtractorCapabilities) -> bool {
        true
    }

    /// Called before running an attempt. Returning `false` skips the candidate.
    fn before_attempt(&self, _caps: &ExtractorCapabilities) -> bool {
        true
    }

    /// Called when an attempt finishes with [`ExtractOutcome::Completed`].
    fn on_completed(&self, _caps: &ExtractorCapabilities) {}

    /// Called when an attempt finishes with [`ExtractOutcome::Skipped`].
    fn on_skipped(&self, _caps: &ExtractorCapabilities, _reason: &SkipReason) {}

    /// Called when an attempt finishes with [`ExtractOutcome::Escalate`].
    ///
    /// Cooperative escalation MUST NOT be counted as a fault in [`PluginSupervisor`].
    fn on_escalate(&self, _caps: &ExtractorCapabilities, _reason: &EscalateReason) {}

    /// Called when an attempt fails with a hard [`ExtractError`].
    fn on_error(&self, _caps: &ExtractorCapabilities, _error: &ExtractError) {}
}

/// Default no-op [`AttemptObserver`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAttemptObserver;

impl AttemptObserver for NoopAttemptObserver {}

fn supervisor_before_attempt(supervisor: &Mutex<PluginSupervisor>) -> bool {
    let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
    guard.state() != PluginState::DisabledFaulted
}

fn supervisor_on_completed(supervisor: &Mutex<PluginSupervisor>) {
    let mut guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
    guard.record_success();
}

fn supervisor_on_error(supervisor: &Mutex<PluginSupervisor>, error: &ExtractError) {
    if matches!(
        error,
        ExtractError::Cancelled
            | ExtractError::Aborted(ErrorKind::PermissionDenied)
            | ExtractError::Sink(_)
    ) {
        return;
    }
    let mut guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
    guard.record_fault(error.to_string());
}

/// [`AttemptObserver`] integrating one or more [`PluginSupervisor`] instances without
/// penalizing `consecutive_faults` on cooperative [`ExtractOutcome::Escalate`].
pub struct SupervisorAttemptObserver<'a> {
    supervisors: BTreeMap<String, &'a Mutex<PluginSupervisor>>,
}

impl<'a> SupervisorAttemptObserver<'a> {
    /// Creates an empty [`SupervisorAttemptObserver`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            supervisors: BTreeMap::new(),
        }
    }

    /// Creates a [`SupervisorAttemptObserver`] observing a single optional [`PluginSupervisor`].
    #[must_use]
    pub fn from_option(supervisor: Option<&'a Mutex<PluginSupervisor>>) -> Self {
        let mut observer = Self::new();
        if let Some(sup) = supervisor {
            observer.add_supervisor(sup);
        }
        observer
    }

    /// Registers an additional [`PluginSupervisor`] matched by [`ExtractorCapabilities::id`].
    pub fn add_supervisor(&mut self, supervisor: &'a Mutex<PluginSupervisor>) {
        let plugin_id = {
            let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
            guard.plugin_id().to_owned()
        };
        self.supervisors.insert(plugin_id, supervisor);
    }

    fn find_supervisor(&self, plugin_id: &str) -> Option<&'a Mutex<PluginSupervisor>> {
        self.supervisors.get(plugin_id).copied()
    }
}

impl Default for SupervisorAttemptObserver<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl AttemptObserver for SupervisorAttemptObserver<'_> {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        self.find_supervisor(&caps.id)
            .is_none_or(supervisor_before_attempt)
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.find_supervisor(&caps.id)
            .is_none_or(supervisor_before_attempt)
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        if let Some(sup) = self.find_supervisor(&caps.id) {
            supervisor_on_completed(sup);
        }
    }

    fn on_escalate(&self, _caps: &ExtractorCapabilities, _reason: &EscalateReason) {
        // Deliberate no-op: cooperative escalation never increments `consecutive_faults`.
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        if let Some(sup) = self.find_supervisor(&caps.id) {
            supervisor_on_error(sup, error);
        }
    }
}

impl fmt::Debug for SupervisorAttemptObserver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisorAttemptObserver")
            .field("supervisor_count", &self.supervisors.len())
            .finish()
    }
}

/// `'static`, thread-safe [`AttemptObserver`] holding shared [`Arc<Mutex<PluginSupervisor>>`]
/// instances for concurrent `ads-flow` worker pools.
#[derive(Default, Clone)]
pub struct SharedSupervisorAttemptObserver {
    supervisors: BTreeMap<String, Arc<Mutex<PluginSupervisor>>>,
}

impl SharedSupervisorAttemptObserver {
    /// Creates an empty [`SharedSupervisorAttemptObserver`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            supervisors: BTreeMap::new(),
        }
    }

    /// Creates a [`SharedSupervisorAttemptObserver`] observing a single optional [`PluginSupervisor`].
    #[must_use]
    pub fn from_option(supervisor: Option<Arc<Mutex<PluginSupervisor>>>) -> Self {
        let mut observer = Self::new();
        if let Some(sup) = supervisor {
            observer.add_supervisor(sup);
        }
        observer
    }

    /// Registers an additional shared [`PluginSupervisor`] matched by [`ExtractorCapabilities::id`].
    pub fn add_supervisor(&mut self, supervisor: Arc<Mutex<PluginSupervisor>>) {
        let plugin_id = {
            let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
            guard.plugin_id().to_owned()
        };
        self.supervisors.insert(plugin_id, supervisor);
    }

    /// Builder-style helper registering an additional shared [`PluginSupervisor`].
    #[must_use]
    pub fn with_supervisor(mut self, supervisor: Arc<Mutex<PluginSupervisor>>) -> Self {
        self.add_supervisor(supervisor);
        self
    }

    /// Returns the registered supervisor handle for `plugin_id`, if present.
    #[must_use]
    pub fn supervisor(&self, plugin_id: &str) -> Option<&Arc<Mutex<PluginSupervisor>>> {
        self.supervisors.get(plugin_id)
    }
}

impl AttemptObserver for SharedSupervisorAttemptObserver {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        self.supervisors
            .get(&caps.id)
            .is_none_or(|sup| supervisor_before_attempt(sup))
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.supervisors
            .get(&caps.id)
            .is_none_or(|sup| supervisor_before_attempt(sup))
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        if let Some(sup) = self.supervisors.get(&caps.id) {
            supervisor_on_completed(sup);
        }
    }

    fn on_escalate(&self, _caps: &ExtractorCapabilities, _reason: &EscalateReason) {
        // Deliberate no-op: cooperative escalation never increments `consecutive_faults`.
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        if let Some(sup) = self.supervisors.get(&caps.id) {
            supervisor_on_error(sup, error);
        }
    }
}

impl fmt::Debug for SharedSupervisorAttemptObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSupervisorAttemptObserver")
            .field("supervisor_count", &self.supervisors.len())
            .finish()
    }
}

#[derive(Clone)]
struct RegisteredExtractor {
    capabilities: ExtractorCapabilities,
    extractor: Arc<dyn FormatExtractor>,
    enabled: bool,
    is_builtin: bool,
}

/// Extensible registry of [`FormatExtractor`] implementations with deterministic routing
/// and zero-double-count tiered escalation.
#[derive(Default, Clone)]
pub struct ExtractorRegistry {
    extractors: BTreeMap<String, RegisteredExtractor>,
}

impl ExtractorRegistry {
    /// Creates an empty [`ExtractorRegistry`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            extractors: BTreeMap::new(),
        }
    }

    /// Creates an [`ExtractorRegistry`] pre-populated with all built-in pure-Rust extractors.
    #[must_use]
    pub fn with_builtin_extractors() -> Self {
        let mut registry = Self::new();
        registry.register_builtin_extractors();
        registry
    }

    /// Registers all built-in pure-Rust extractors (`builtin.text`, `builtin.csv`,
    /// `builtin.json`, `builtin.yaml`, `builtin.xml`, `builtin.html`, `builtin.zip`,
    /// `builtin.tar`, `builtin.gzip`, `builtin.zstd`, `builtin.bzip2`, ...).
    pub fn register_builtin_extractors(&mut self) {
        self.register_entry(Arc::new(crate::text::TextExtractor::new()), true);
        self.register_entry(Arc::new(crate::csv::CsvExtractor::new()), true);
        self.register_entry(Arc::new(crate::json::JsonExtractor::new()), true);
        self.register_entry(Arc::new(crate::yaml::YamlExtractor::new()), true);
        self.register_entry(Arc::new(crate::xml::XmlExtractor::new()), true);
        self.register_entry(Arc::new(crate::html::HtmlExtractor::new()), true);
        self.register_entry(Arc::new(crate::archive::ZipExtractor::new()), true);
        self.register_entry(Arc::new(crate::archive::TarExtractor::new()), true);
        self.register_entry(Arc::new(crate::archive::GzipExtractor::new()), true);
        self.register_entry(Arc::new(crate::archive::ZstdExtractor::new()), true);
        self.register_entry(Arc::new(crate::archive::Bzip2Extractor::new()), true);
        self.register_entry(Arc::new(crate::ole2::Ole2Extractor::new()), true);
        self.register_entry(Arc::new(crate::ooxml::XlsxExtractor::new()), true);
        self.register_entry(Arc::new(crate::ooxml::DocxExtractor::new()), true);
        self.register_entry(Arc::new(crate::ooxml::PptxExtractor::new()), true);
        self.register_entry(Arc::new(crate::odf::OdsExtractor::new()), true);
        self.register_entry(Arc::new(crate::odf::OdtExtractor::new()), true);
        self.register_entry(Arc::new(crate::odf::OdpExtractor::new()), true);
        self.register_entry(Arc::new(crate::pdf::PdfFastExtractor::new()), true);
        self.register_entry(Arc::new(crate::email::EmlExtractor::new()), true);
        self.register_entry(Arc::new(crate::email::MboxExtractor::new()), true);
        self.register_entry(Arc::new(crate::rtf::RtfExtractor::new()), true);
        self.register_entry(Arc::new(crate::sevenz::SevenzExtractor::new()), true);
    }

    /// Registers (or replaces by `capabilities().id`) a [`FormatExtractor`].
    pub fn register(&mut self, extractor: Arc<dyn FormatExtractor>) {
        self.register_entry(extractor, false);
    }

    fn register_entry(&mut self, extractor: Arc<dyn FormatExtractor>, is_builtin: bool) {
        let capabilities = extractor.capabilities();
        self.extractors.insert(
            capabilities.id.clone(),
            RegisteredExtractor {
                capabilities,
                extractor,
                enabled: true,
                is_builtin,
            },
        );
    }

    /// Removes the extractor registered under `id`. Returns `true` if one was removed.
    pub fn unregister(&mut self, id: &str) -> bool {
        self.extractors.remove(id).is_some()
    }

    /// Disables the extractor registered under `id` so routing skips it.
    /// Returns `true` if `id` is registered.
    pub fn disable(&mut self, id: &str) -> bool {
        if let Some(entry) = self.extractors.get_mut(id) {
            entry.enabled = false;
            true
        } else {
            false
        }
    }

    /// Enables a previously disabled extractor registered under `id`.
    /// Returns `true` if `id` is registered.
    pub fn enable(&mut self, id: &str) -> bool {
        if let Some(entry) = self.extractors.get_mut(id) {
            entry.enabled = true;
            true
        } else {
            false
        }
    }

    /// Overrides the routing [`ExtractorTier`] of the extractor registered under `id`.
    /// Returns `true` if `id` is registered.
    pub fn override_tier(&mut self, id: &str, tier: ExtractorTier) -> bool {
        if let Some(entry) = self.extractors.get_mut(id) {
            entry.capabilities.tier = tier;
            true
        } else {
            false
        }
    }

    /// Returns the number of registered extractors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.extractors.len()
    }

    /// Returns `true` if no extractors have been registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.extractors.is_empty()
    }

    /// Returns `true` if at least one enabled external (non-built-in, e.g. OOP/WASM plugin)
    /// extractor is registered, indicating `probe()` may cross an IPC or sandbox boundary.
    #[must_use]
    pub fn has_external_extractors(&self) -> bool {
        self.extractors
            .values()
            .any(|entry| entry.enabled && !entry.is_builtin)
    }

    /// Returns `true` if at least one enabled, available OCR-capable extractor is registered.
    #[must_use]
    pub fn has_ocr_extractor(&self) -> bool {
        self.extractors.values().any(|entry| {
            entry.enabled && entry.capabilities.supports_ocr && entry.extractor.is_available()
        })
    }

    /// Returns `true` if at least one enabled, available OCR-capable extractor is registered
    /// and permitted by `observer` (pure read-only check via [`AttemptObserver::is_candidate_enabled`]).
    #[must_use]
    pub fn has_active_ocr_extractor(&self, observer: &dyn AttemptObserver) -> bool {
        self.extractors.values().any(|entry| {
            entry.enabled
                && entry.capabilities.supports_ocr
                && entry.extractor.is_available()
                && observer.is_candidate_enabled(&entry.capabilities)
        })
    }

    /// Returns all matching extractors ordered by:
    /// `ProbeMatch` descending (`ContainerSpecialized > Magic > ExtensionOnly`),
    /// then `(tier, priority, id)` ascending.
    #[must_use]
    pub fn route_candidates(&self, info: &ProbeInfo<'_>) -> Vec<CandidateMatch> {
        let mut matched: Vec<CandidateMatch> = self
            .extractors
            .values()
            .filter(|entry| entry.enabled)
            .filter_map(|entry| {
                let probe_match = entry.extractor.probe(info);
                probe_match.is_match().then(|| CandidateMatch {
                    capabilities: entry.capabilities.clone(),
                    probe_match,
                    extractor: Arc::clone(&entry.extractor),
                })
            })
            .collect();

        matched.sort_by(|a, b| {
            (
                Reverse(a.probe_match),
                a.capabilities.tier,
                a.capabilities.priority,
                &a.capabilities.id,
            )
                .cmp(&(
                    Reverse(b.probe_match),
                    b.capabilities.tier,
                    b.capabilities.priority,
                    &b.capabilities.id,
                ))
        });

        matched
    }

    /// Returns the deterministic tiered escalation chain for the highest-ranked matched format,
    /// ordered strictly by `(tier, priority, id)` ascending.
    #[must_use]
    pub fn escalation_chain(&self, info: &ProbeInfo<'_>) -> Vec<CandidateMatch> {
        let all = self.route_candidates(info);
        let Some(winner) = all.first() else {
            return Vec::new();
        };
        let winning_format = winner.capabilities.format_name.clone();
        let winner_caps = winner.capabilities.clone();
        let winner_probe = winner.probe_match;

        let mut chain: Vec<CandidateMatch> = all
            .into_iter()
            .filter(|candidate| {
                if candidate
                    .capabilities
                    .format_name
                    .eq_ignore_ascii_case(&winning_format)
                {
                    return true;
                }
                let cross_format_match = candidate.capabilities.supports_format(&winning_format)
                    || winner_caps.supports_format(&candidate.capabilities.format_name);
                cross_format_match && candidate.probe_match >= winner_probe
            })
            .collect();

        chain.sort_by(|a, b| {
            (
                a.capabilities.tier,
                a.capabilities.priority,
                &a.capabilities.id,
            )
                .cmp(&(
                    b.capabilities.tier,
                    b.capabilities.priority,
                    &b.capabilities.id,
                ))
        });

        chain
    }

    /// Routes and executes extraction recursively across nested containers,
    /// incrementing `depth + 1` and accumulating `LocatorSegment::ArchiveEntry` prefixes.
    pub fn extract_recursive(
        &self,
        info: &ProbeInfo<'_>,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        crate::archive::extract_recursive(self, info, input, ctx, sink)
    }

    /// Routes and executes extraction recursively across nested containers while forwarding
    /// `observer` to every container depth (`depth >= 0`).
    pub fn extract_recursive_with_observer(
        &self,
        info: &ProbeInfo<'_>,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
        observer: &dyn AttemptObserver,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        crate::archive::extract_recursive_with_observer(self, info, input, ctx, sink, observer)
    }

    /// Routes and executes extraction recursively across nested containers using a precomputed
    /// top-level `chain` (`depth == 0`) while probing nested children normally (`depth > 0`).
    pub fn extract_recursive_with_chain(
        &self,
        info: &ProbeInfo<'_>,
        chain: &[CandidateMatch],
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
        observer: &dyn AttemptObserver,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        crate::archive::extract_recursive_with_chain(self, info, chain, input, ctx, sink, observer)
    }

    /// Routes and executes extraction with zero-double-count tiered escalation.
    pub fn extract_with_escalation(
        &self,
        info: &ProbeInfo<'_>,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        let observer = NoopAttemptObserver;
        self.extract_with_escalation_observed(info, input, ctx, sink, &observer)
    }

    /// Convenience wrapper over [`ExtractorRegistry::extract_with_escalation_observed`] integrating
    /// an optional [`PluginSupervisor`].
    pub fn extract_with_supervisor(
        &self,
        info: &ProbeInfo<'_>,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
        supervisor: Option<&Mutex<PluginSupervisor>>,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        let observer = SupervisorAttemptObserver::from_option(supervisor);
        self.extract_with_escalation_observed(info, input, ctx, sink, &observer)
    }

    /// Alias for [`ExtractorRegistry::extract_with_escalation_observed`] taking `&dyn AttemptObserver`.
    pub fn extract_with_observer(
        &self,
        info: &ProbeInfo<'_>,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
        observer: &dyn AttemptObserver,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        self.extract_with_escalation_observed(info, input, ctx, sink, observer)
    }

    fn ocr_available_for_chain(
        &self,
        winning_format: &str,
        chain: &[CandidateMatch],
        observer: &dyn AttemptObserver,
    ) -> bool {
        if winning_format.eq_ignore_ascii_case("pdf") {
            chain.iter().any(|candidate| {
                candidate.capabilities.supports_ocr
                    && candidate.extractor.is_available()
                    && observer.is_candidate_enabled(&candidate.capabilities)
            })
        } else {
            self.has_active_ocr_extractor(observer)
        }
    }

    /// Routes and executes extraction with tiered escalation and an [`AttemptObserver`].
    pub fn extract_with_escalation_observed(
        &self,
        info: &ProbeInfo<'_>,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
        observer: &dyn AttemptObserver,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        ctx.check_cancelled()?;
        let chain = self.escalation_chain(info);
        self.extract_with_escalation_chain_observed(info, &chain, input, ctx, sink, observer)
    }

    /// Routes and executes extraction using a precomputed [`ExtractorRegistry::escalation_chain`]
    /// for `info`, avoiding redundant format probing when the caller already computed `chain`.
    pub fn extract_with_escalation_chain_observed(
        &self,
        info: &ProbeInfo<'_>,
        chain: &[CandidateMatch],
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        sink: &mut dyn ExtractSink,
        observer: &dyn AttemptObserver,
    ) -> Result<ExtractRouteOutcome, ExtractError> {
        ctx.check_cancelled()?;

        if chain.is_empty() {
            return Ok(ExtractRouteOutcome::Skipped(SkipReason::BinaryUnsupported));
        }

        let winning_format = chain[0].capabilities.format_name.clone();
        let mut last_escalation: Option<EscalateReason> = None;
        let mut attempted_any = false;

        let root_active_handle = if ctx.depth == 0 {
            ctx.active_handle.clone()
        } else {
            None
        };

        let ocr_available = self.ocr_available_for_chain(&winning_format, chain, observer);
        let effective_ctx = enrich_context_from_probe(ctx, info, ocr_available);

        if !input.is_random_access()
            && chain
                .iter()
                .any(|candidate| candidate.capabilities.requires_random_access)
        {
            let source =
                crate::archive::materialize_sequential_for_random_access(input, &effective_ctx)?;
            input.promote_to_random_access(source);
        }

        for candidate in chain {
            effective_ctx.check_cancelled()?;

            if !observer.before_attempt(&candidate.capabilities) {
                continue;
            }

            if attempted_any && let Err(err) = input.rewind() {
                if err.kind() == io::ErrorKind::Unsupported && last_escalation.is_some() {
                    break;
                }
                return Err(err.into());
            }
            attempted_any = true;

            let mut emitter = AttemptEmitter::new(sink, root_active_handle.clone());
            let result = candidate
                .extractor
                .extract(input, &effective_ctx, &mut emitter);

            match result {
                Ok(ExtractOutcome::Completed {
                    estimated,
                    encoding,
                    detected_format,
                }) => {
                    emitter.mark_committed()?;
                    input.commit_stream();
                    observer.on_completed(&candidate.capabilities);
                    return Ok(ExtractRouteOutcome::Completed {
                        extractor_id: candidate.capabilities.id.clone(),
                        format: detected_format.unwrap_or_else(|| winning_format.clone()),
                        tier: candidate.capabilities.tier,
                        estimated,
                        encoding,
                    });
                }
                Ok(ExtractOutcome::Skipped(reason)) => {
                    emitter.discard()?;
                    observer.on_skipped(&candidate.capabilities, &reason);
                    return Ok(ExtractRouteOutcome::Skipped(reason));
                }
                Ok(ExtractOutcome::Escalate(reason)) => {
                    emitter.discard()?;
                    observer.on_escalate(&candidate.capabilities, &reason);
                    last_escalation = Some(reason);
                }
                Err(err) => {
                    if !emitter.is_committed() {
                        emitter.discard_uncommitted();
                    }
                    if !emitter.had_sink_error() && !matches!(err, ExtractError::Sink(_)) {
                        observer.on_error(&candidate.capabilities, &err);
                    }
                    return Err(err);
                }
            }
        }

        if let Some(reason) = last_escalation {
            let suggested_plugin = reason.suggested_plugin(&winning_format);
            return Ok(ExtractRouteOutcome::Skipped(
                SkipReason::EscalationUnavailable {
                    format: winning_format,
                    reason: reason.reason_label(),
                    suggested_plugin,
                },
            ));
        }

        // All candidates were skipped by observer (e.g. every matched plugin was DisabledFaulted).
        Ok(ExtractRouteOutcome::Skipped(
            SkipReason::EscalationUnavailable {
                format: winning_format,
                reason: String::from("all_extractors_disabled"),
                suggested_plugin: None,
            },
        ))
    }
}

fn enrich_context_from_probe<'a, 'c>(
    ctx: &'a ExtractContext<'c>,
    info: &ProbeInfo<'_>,
    ocr_available: bool,
) -> Cow<'a, ExtractContext<'c>> {
    let need_ext = ctx.extension.is_none() && info.effective_extension().is_some();
    let need_mime = ctx.mime_hint.is_none() && info.mime_hint.is_some();
    let need_ocr = ctx.ocr_available != ocr_available;
    if !need_ext && !need_mime && !need_ocr {
        return Cow::Borrowed(ctx);
    }
    let mut cloned = ctx.clone();
    if need_ext && let Some(ext) = info.effective_extension() {
        cloned = cloned.with_extension(ext);
    }
    if need_mime && let Some(mime) = info.mime_hint {
        cloned = cloned.with_mime_hint(mime);
    }
    if need_ocr {
        cloned = cloned.with_ocr_available(ocr_available);
    }
    Cow::Owned(cloned)
}

impl fmt::Debug for ExtractorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.extractors.keys().map(String::as_str).collect();
        f.debug_struct("ExtractorRegistry")
            .field("extractors", &ids)
            .finish()
    }
}

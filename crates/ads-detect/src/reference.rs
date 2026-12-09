//! Reference synchronous detection engine (`ReferenceEngine`, `DetectionPlan`, `DetectionScratch`).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_pack::{
    OverlayDiagnostic, OverlayResolver, Pack, PackSourceKind, ResolvedCatalog, ResolvedDetector,
};
use ads_pattern::MatchSpan;
use ads_types::{
    CoreOverlapWindow, DetectorId, MAX_DETECTORS, PluginFaultSummary, split_utf8_overlap_windows,
};
use ads_validate::{CustomValidator, Verdict, validate_chain};

use crate::contracts::{Engine, Finding, Program, RecordField, ScanOutput, Scratch};
use crate::error::{DetectError, ScratchBudget};
use crate::resolver::{Candidate, resolve_conflicts};
use crate::scorer::{confidence_to_bp, score_candidate};

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct DetectionPlanInner {
    plan_id: u64,
    catalog: Arc<ResolvedCatalog>,
    max_left_ctx: usize,
    max_right_ctx: usize,
    max_match_bytes: usize,
}

/// Immutable compiled detection plan owning [`Arc<ResolvedCatalog>`] (`Send + Sync`).
#[derive(Debug, Clone)]
pub struct DetectionPlan {
    inner: Arc<DetectionPlanInner>,
}

impl DetectionPlan {
    /// Compiles a [`DetectionPlan`] from a single [`Pack`] against `host_capabilities`.
    pub fn from_pack(
        pack: Arc<Pack>,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self, DetectError> {
        Self::from_sources([(PackSourceKind::Builtin, pack)], host_capabilities)
    }

    /// Compiles a [`DetectionPlan`] by resolving `SemVer` overlays across `sources`.
    pub fn from_sources<I>(
        sources: I,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self, DetectError>
    where
        I: IntoIterator<Item = (PackSourceKind, Arc<Pack>)>,
    {
        let catalog = Arc::new(OverlayResolver::resolve(sources, host_capabilities)?);
        Self::from_catalog(catalog)
    }

    /// Wraps a pre-resolved [`Arc<ResolvedCatalog>`] into a [`DetectionPlan`].
    pub fn from_catalog(catalog: Arc<ResolvedCatalog>) -> Result<Self, DetectError> {
        if catalog.detector_count() > MAX_DETECTORS {
            return Err(DetectError::TooManyDetectors {
                count: catalog.detector_count(),
                max: MAX_DETECTORS,
            });
        }

        let mut max_left_ctx = 0usize;
        let mut max_right_ctx = 0usize;
        let mut max_match_bytes = 0usize;
        for resolved in catalog.detectors() {
            if resolved.detector.pattern.as_linear().is_some() {
                max_left_ctx = max_left_ctx.max(resolved.detector.scoring.left_ctx);
                max_right_ctx = max_right_ctx.max(resolved.detector.scoring.right_ctx);
                max_match_bytes = max_match_bytes.max(resolved.detector.pattern.max_match_bytes());
            }
        }

        let plan_id = NEXT_PLAN_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            inner: Arc::new(DetectionPlanInner {
                plan_id,
                catalog,
                max_left_ctx,
                max_right_ctx,
                max_match_bytes,
            }),
        })
    }

    /// Returns the unique runtime identifier of this plan.
    #[must_use]
    pub fn plan_id(&self) -> u64 {
        self.inner.plan_id
    }

    /// Returns the number of active detectors in this plan.
    #[must_use]
    pub fn detector_count(&self) -> usize {
        self.inner.catalog.detector_count()
    }

    /// Looks up an active detector's dense [`DetectorId`] by canonical `key`.
    #[must_use]
    pub fn find_detector(&self, key: &str) -> Option<DetectorId> {
        self.inner.catalog.find_detector(key)
    }

    /// Returns the canonical detector key for an active [`DetectorId`].
    #[must_use]
    pub fn detector_key(&self, id: DetectorId) -> Option<&str> {
        self.inner
            .catalog
            .detector(id)
            .map(|d| d.detector.key.as_str())
    }

    /// Returns the [`ResolvedDetector`] for `id`, if present.
    #[must_use]
    pub fn detector(&self, id: DetectorId) -> Option<&ResolvedDetector> {
        self.inner.catalog.detector(id)
    }

    /// Returns all active detectors sorted lexicographically by `detector_key`.
    #[must_use]
    pub fn detectors(&self) -> &[ResolvedDetector] {
        self.inner.catalog.detectors()
    }

    /// Returns diagnostics recorded during overlay/capability resolution.
    #[must_use]
    pub fn diagnostics(&self) -> &[OverlayDiagnostic] {
        self.inner.catalog.diagnostics()
    }

    /// Returns the underlying [`Arc<ResolvedCatalog>`].
    #[must_use]
    pub fn catalog(&self) -> &Arc<ResolvedCatalog> {
        &self.inner.catalog
    }

    /// Returns the maximum `left_ctx` across active linear detectors in this plan.
    #[must_use]
    pub fn max_left_ctx(&self) -> usize {
        self.inner.max_left_ctx
    }

    /// Returns the maximum `right_ctx` across active linear detectors in this plan.
    #[must_use]
    pub fn max_right_ctx(&self) -> usize {
        self.inner.max_right_ctx
    }

    /// Returns the maximum `max_match_bytes` across active linear detectors in this plan.
    #[must_use]
    pub fn max_match_bytes(&self) -> usize {
        self.inner.max_match_bytes
    }
}

impl Program for DetectionPlan {
    fn plan_id(&self) -> u64 {
        self.plan_id()
    }

    fn detector_count(&self) -> usize {
        self.detector_count()
    }

    fn find_detector(&self, key: &str) -> Option<DetectorId> {
        self.find_detector(key)
    }

    fn detector_key(&self, id: DetectorId) -> Option<&str> {
        self.detector_key(id)
    }

    fn diagnostics(&self) -> &[OverlayDiagnostic] {
        self.diagnostics()
    }
}

/// Per-worker mutable scratch buffers (`!Sync`), bound to a single [`DetectionPlan`].
#[derive(Debug)]
pub struct DetectionScratch {
    plan_id: u64,
    budget: ScratchBudget,
    candidates: Vec<Candidate>,
    accepted_spans: Vec<(usize, usize)>,
    peak_bytes: usize,
    _not_sync: PhantomData<Cell<()>>,
}

impl DetectionScratch {
    /// Creates a new [`DetectionScratch`] bound to `plan` and validated against `budget`.
    pub fn new(plan: &impl Program, budget: ScratchBudget) -> Result<Self, DetectError> {
        let validated = ScratchBudget::new(budget.max_bytes)?;
        Ok(Self {
            plan_id: plan.plan_id(),
            budget: validated,
            candidates: Vec::new(),
            accepted_spans: Vec::new(),
            peak_bytes: 0,
            _not_sync: PhantomData,
        })
    }

    /// Returns the `plan_id` this scratch is bound to.
    #[must_use]
    pub const fn plan_id(&self) -> u64 {
        self.plan_id
    }

    /// Returns the configured [`ScratchBudget`].
    #[must_use]
    pub const fn budget(&self) -> ScratchBudget {
        self.budget
    }

    /// Returns the peak working-buffer byte usage observed by this scratch.
    #[must_use]
    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    /// Clears transient candidate buffers while preserving allocated capacity.
    pub fn reset(&mut self) {
        self.candidates.clear();
        self.accepted_spans.clear();
    }

    fn ensure_plan(&self, plan: &DetectionPlan) -> Result<(), DetectError> {
        if self.plan_id != plan.plan_id() {
            return Err(DetectError::PlanMismatch {
                expected_plan_id: plan.plan_id(),
                actual_plan_id: self.plan_id,
            });
        }
        Ok(())
    }

    fn charge_working_bytes(&mut self, extra_working_bytes: usize) -> Result<(), DetectError> {
        let candidates_bytes = self.candidates.len().saturating_mul(size_of::<Candidate>());
        let accepted_bytes = self
            .accepted_spans
            .len()
            .saturating_mul(size_of::<(usize, usize)>());
        let used = candidates_bytes
            .saturating_add(accepted_bytes)
            .saturating_add(extra_working_bytes);
        if used > self.budget.max_bytes {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: used,
                limit: self.budget.max_bytes,
            });
        }
        if used > self.peak_bytes {
            self.peak_bytes = used;
        }
        Ok(())
    }

    fn push_candidate(
        &mut self,
        candidate: Candidate,
        extra_working_bytes: usize,
    ) -> Result<(), DetectError> {
        self.candidates.push(candidate);
        self.charge_working_bytes(extra_working_bytes)
    }
}

impl Scratch for DetectionScratch {
    fn plan_id(&self) -> u64 {
        self.plan_id()
    }

    fn budget(&self) -> ScratchBudget {
        self.budget()
    }

    fn peak_bytes(&self) -> usize {
        self.peak_bytes()
    }

    fn reset(&mut self) {
        self.reset();
    }
}

struct FaultTracker<'a> {
    inner: Option<&'a dyn CustomValidator>,
    faults: RefCell<BTreeMap<String, PluginFaultSummary>>,
}

impl<'a> FaultTracker<'a> {
    fn new(inner: Option<&'a dyn CustomValidator>) -> Self {
        Self {
            inner,
            faults: RefCell::new(BTreeMap::new()),
        }
    }

    fn into_faults(self) -> Vec<PluginFaultSummary> {
        self.faults.into_inner().into_values().collect()
    }
}

impl CustomValidator for FaultTracker<'_> {
    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        match self.inner {
            Some(cv) => cv.validate_batch(plugin_id, detector_key, candidates, out_verdicts),
            None => out_verdicts.fill(Verdict::Unknown),
        }

        let unknown_count = out_verdicts
            .iter()
            .filter(|&&v| v == Verdict::Unknown)
            .count();
        if unknown_count > 0 {
            let mut map = self.faults.borrow_mut();
            let entry = map
                .entry(plugin_id.to_owned())
                .or_insert_with(|| PluginFaultSummary {
                    plugin_id: plugin_id.to_owned(),
                    fault_count: 0,
                    disabled_faulted: false,
                    last_error: Some(String::from("custom validator returned unknown")),
                });
            entry.fault_count = entry.fault_count.saturating_add(unknown_count as u64);
        }
    }
}

/// Reference synchronous detection engine using `ads-pattern` L0 NFA matching,
/// `ads-validate` validation chains, calibrated LLR scoring, and greedy conflict resolution.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReferenceEngine;

impl ReferenceEngine {
    /// Creates a new [`ReferenceEngine`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Engine for ReferenceEngine {
    type Program = DetectionPlan;
    type Scratch = DetectionScratch;

    fn compile_pack(
        &self,
        pack: Arc<Pack>,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self::Program, DetectError> {
        DetectionPlan::from_pack(pack, host_capabilities)
    }

    fn compile_sources(
        &self,
        sources: &[(PackSourceKind, Arc<Pack>)],
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self::Program, DetectError> {
        DetectionPlan::from_sources(sources.iter().cloned(), host_capabilities)
    }

    fn new_scratch(
        &self,
        program: &Self::Program,
        budget: ScratchBudget,
    ) -> Result<Self::Scratch, DetectError> {
        DetectionScratch::new(program, budget)
    }

    fn scan_text(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scan_text(program, scratch, text, custom_validator)
    }

    fn scan_record(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scan_record(program, scratch, fields, custom_validator)
    }

    fn scan_text_striped(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        stripe_size: usize,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scan_text_striped(program, scratch, text, stripe_size, custom_validator)
    }
}

#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn collect_window_candidates(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window_text: &str,
    window_offset: usize,
    core_window: Option<(&CoreOverlapWindow, usize)>,
    is_bof: bool,
    is_eof: bool,
    field_index: Option<u32>,
    field_name: Option<&str>,
    tracker: &FaultTracker<'_>,
) -> Result<(), DetectError> {
    for resolved in plan.detectors() {
        let det = &resolved.detector;
        let Some(linear) = det.pattern.as_linear() else {
            continue;
        };

        let matches = linear.find_overlapping_matches(window_text);
        let matches_bytes = matches.len().saturating_mul(size_of::<MatchSpan>());
        scratch.charge_working_bytes(matches_bytes)?;

        for span in matches {
            let abs_start = window_offset + span.start;
            let abs_end = window_offset + span.end;

            if let Some((cw, total_len)) = core_window {
                let is_trailing_empty =
                    span.start == span.end && abs_start == total_len && cw.core_end == total_len;
                if !cw.contains_match_start(abs_start) && !is_trailing_empty {
                    continue;
                }
            }

            if !det
                .boundary
                .check_boundaries(window_text, span.start, span.end, is_bof, is_eof)
            {
                continue;
            }

            let confidence = score_candidate(
                &det.scoring,
                window_text,
                span.start,
                span.end,
                field_name,
                0.0,
            );
            if confidence < det.scoring.report_threshold {
                continue;
            }

            let normalized = det.normalizer.normalize(&window_text[span.start..span.end]);
            let norm_bytes = normalized.len();
            scratch.charge_working_bytes(matches_bytes.saturating_add(norm_bytes))?;

            let validation = validate_chain(
                &det.validators,
                &det.key,
                normalized.as_bytes(),
                Some(resolved.dictionaries()),
                Some(tracker),
            );
            if validation.verdict == Verdict::Fail {
                continue;
            }

            let cand = Candidate {
                detector_id: resolved.id,
                severity: det.severity,
                field_index,
                flags: validation.flags,
                strength: validation.strength,
                start: abs_start,
                end: abs_end,
                confidence,
                confidence_bp: confidence_to_bp(confidence),
            };
            scratch.push_candidate(cand, matches_bytes.saturating_add(norm_bytes))?;
        }
    }

    Ok(())
}

fn materialize_findings(plan: &DetectionPlan, winners: Vec<Candidate>) -> Vec<Finding> {
    winners
        .into_iter()
        .map(|cand| Finding {
            detector_id: cand.detector_id,
            detector_key: plan
                .detector_key(cand.detector_id)
                .unwrap_or_default()
                .to_owned(),
            severity: cand.severity,
            field_index: cand.field_index,
            flags: cand.flags,
            validator_strength: cand.strength,
            start: cand.start,
            end: cand.end,
            confidence: cand.confidence,
            confidence_bp: cand.confidence_bp,
        })
        .collect()
}

/// Scans a contiguous UTF-8 `text` buffer using `plan` and `scratch`.
pub fn scan_text(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    collect_window_candidates(
        plan, scratch, text, 0, None, true, true, None, None, &tracker,
    )?;

    let winners = resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
        plan.detector_key(id).unwrap_or_default()
    });
    scratch.charge_working_bytes(winners.len().saturating_mul(size_of::<Candidate>()))?;

    Ok(ScanOutput {
        findings: materialize_findings(plan, winners),
        plugin_faults: tracker.into_faults(),
    })
}

/// Scans a slice of named [`RecordField`] values, resolving overlapping span conflicts per field.
pub fn scan_record(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    let mut all_findings = Vec::new();

    for (idx, field) in fields.iter().enumerate() {
        scratch.reset();
        let field_index = u32::try_from(idx).unwrap_or(u32::MAX);
        collect_window_candidates(
            plan,
            scratch,
            field.value,
            0,
            None,
            true,
            true,
            Some(field_index),
            Some(field.name),
            &tracker,
        )?;

        let winners =
            resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
                plan.detector_key(id).unwrap_or_default()
            });
        scratch.charge_working_bytes(winners.len().saturating_mul(size_of::<Candidate>()))?;
        all_findings.extend(materialize_findings(plan, winners));
    }

    Ok(ScanOutput {
        findings: all_findings,
        plugin_faults: tracker.into_faults(),
    })
}

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes and performs global conflict
/// resolution after merging candidates from all stripes.
pub fn scan_text_striped(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    if text.is_empty() {
        return scan_text(plan, scratch, text, custom_validator);
    }

    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    let windows = split_utf8_overlap_windows(
        text.as_bytes(),
        stripe_size,
        plan.max_left_ctx(),
        plan.max_match_bytes(),
        plan.max_right_ctx(),
    );

    for window in &windows {
        let window_text = &text[window.window_start..window.window_end];
        collect_window_candidates(
            plan,
            scratch,
            window_text,
            window.window_start,
            Some((window, text.len())),
            window.is_bof,
            window.is_eof,
            None,
            None,
            &tracker,
        )?;
    }

    let winners = resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
        plan.detector_key(id).unwrap_or_default()
    });
    scratch.charge_working_bytes(winners.len().saturating_mul(size_of::<Candidate>()))?;

    Ok(ScanOutput {
        findings: materialize_findings(plan, winners),
        plugin_faults: tracker.into_faults(),
    })
}

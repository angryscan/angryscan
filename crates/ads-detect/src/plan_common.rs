//! Shared plan resolution, capability/option filtering, `UserSignature` validation,
//! `FaultTracker`, and two-phase 1-hop `peer_detector_weights` record orchestration.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::ops::Range;
use std::sync::Arc;

use ads_pack::{
    OverlayDiagnostic, OverlayResolver, Pack, PackSourceKind, ResolvedCatalog, ResolvedDetector,
};
use ads_pattern::BoundaryRule;
use ads_types::{DetectorId, MAX_DETECTORS, PluginFaultSummary};
use ads_validate::{CustomValidator, Verdict};

use crate::contracts::{
    CompiledUserRegex, Finding, PlanOptions, RecordField, ScanProfile, UserRegexRule, UserSignature,
};
use crate::error::{DetectError, ScratchBudget};
use crate::resolver::{Candidate, resolve_conflicts};
use crate::scorer::{
    CompiledFieldScoring, NormalizedFieldName, active_threshold, confidence_to_bp, sigmoid,
};

#[derive(Debug, Clone)]
pub(crate) struct ResolvedPlanInputs {
    pub(crate) detectors: Vec<ResolvedDetector>,
    pub(crate) user_signatures: Vec<UserSignature>,
    pub(crate) user_regexes: Vec<CompiledUserRegex>,
    pub(crate) key_to_id: BTreeMap<String, DetectorId>,
    pub(crate) diagnostics: Vec<OverlayDiagnostic>,
    pub(crate) max_left_ctx: usize,
    pub(crate) max_right_ctx: usize,
    pub(crate) max_match_bytes: usize,
    pub(crate) peer_entries: Vec<Vec<(DetectorId, f64)>>,
    pub(crate) positive_peer_boost_sum: Vec<f64>,
    pub(crate) has_any_peer_weights: bool,
    pub(crate) compiled_field_scoring: Vec<CompiledFieldScoring>,
    pub(crate) has_any_field_token_weights: bool,
}

impl ResolvedPlanInputs {
    pub(crate) fn detector_count(&self) -> usize {
        self.detectors.len() + self.user_signatures.len() + self.user_regexes.len()
    }

    pub(crate) fn find_detector(&self, key: &str) -> Option<DetectorId> {
        self.key_to_id.get(key).copied()
    }

    pub(crate) fn detector_key(&self, id: DetectorId) -> Option<&str> {
        let idx = id.as_usize();
        if idx < self.detectors.len() {
            Some(self.detectors[idx].detector.key.as_str())
        } else if let Some(sig) = self.user_signatures.get(idx - self.detectors.len()) {
            Some(sig.key.as_str())
        } else {
            self.user_regexes
                .get(idx - self.detectors.len() - self.user_signatures.len())
                .map(|r| r.rule.key.as_str())
        }
    }

    pub(crate) fn rule_boundary(&self, plan_rule_idx: usize) -> Option<&BoundaryRule> {
        if plan_rule_idx < self.detectors.len() {
            Some(&self.detectors[plan_rule_idx].detector.boundary)
        } else {
            let regex_base = self.detectors.len() + self.user_signatures.len();
            plan_rule_idx
                .checked_sub(regex_base)
                .and_then(|offset| self.user_regexes.get(offset))
                .map(|r| &r.boundary)
        }
    }
}

/// Filters out `"pcre2"` from `host_capabilities` for pure-Rust plans
/// (`DetectionPlan` and `ReferencePlan`), preserving all other capabilities.
#[must_use]
pub fn filter_pure_rust_capabilities(host_capabilities: &BTreeSet<String>) -> BTreeSet<String> {
    host_capabilities
        .iter()
        .filter(|cap| cap.as_str() != "pcre2")
        .cloned()
        .collect()
}

pub(crate) fn build_plan_inputs(
    sources: &[(PackSourceKind, Arc<Pack>)],
    host_capabilities: &BTreeSet<String>,
    options: &PlanOptions,
) -> Result<ResolvedPlanInputs, DetectError> {
    let mut pack_keys = BTreeSet::new();
    for (_, pack) in sources {
        for det in pack.detectors() {
            pack_keys.insert(det.key.clone());
        }
    }

    let supported_capabilities = filter_pure_rust_capabilities(host_capabilities);
    let catalog = OverlayResolver::resolve(sources.iter().cloned(), &supported_capabilities)?;
    let filtered: Vec<ResolvedDetector> = catalog
        .detectors()
        .iter()
        .filter(|resolved| matches_plan_filters(&resolved.detector, options))
        .cloned()
        .collect();

    finalize_plan_inputs(
        filtered,
        &pack_keys,
        &options.user_signatures,
        &options.user_regexes,
        catalog.diagnostics().to_vec(),
    )
}

pub(crate) fn build_plan_inputs_from_catalog(
    catalog: &ResolvedCatalog,
) -> Result<ResolvedPlanInputs, DetectError> {
    let mut pack_keys = BTreeSet::new();
    for resolved in catalog.detectors() {
        if resolved.detector.pattern.is_pcre2() {
            return Err(DetectError::UnsupportedCapability(String::from("pcre2")));
        }
        pack_keys.insert(resolved.detector.key.clone());
    }
    finalize_plan_inputs(
        catalog.detectors().to_vec(),
        &pack_keys,
        &[],
        &[],
        catalog.diagnostics().to_vec(),
    )
}

fn matches_plan_filters(det: &ads_pack::Detector, options: &PlanOptions) -> bool {
    if !options.include_keys.is_empty() && !options.include_keys.iter().any(|k| k == &det.key) {
        return false;
    }
    if options.exclude_keys.iter().any(|k| k == &det.key) {
        return false;
    }
    if !options.include_categories.is_empty()
        && !options
            .include_categories
            .iter()
            .any(|c| c == &det.category)
    {
        return false;
    }
    if !options.include_jurisdictions.is_empty()
        && !options
            .include_jurisdictions
            .iter()
            .any(|j| j == &det.jurisdiction)
    {
        return false;
    }
    true
}

fn validate_user_rules(
    user_signatures: &[UserSignature],
    user_regexes: &[UserRegexRule],
    pack_keys: &BTreeSet<String>,
) -> Result<Vec<CompiledUserRegex>, DetectError> {
    let mut seen_sig_keys = BTreeSet::new();
    for sig in user_signatures {
        if sig.key.is_empty() {
            return Err(DetectError::InvalidArgument(String::from(
                "user signature key must not be empty",
            )));
        }
        if sig.literal.is_empty() {
            return Err(DetectError::InvalidArgument(format!(
                "user signature '{}' literal must not be empty",
                sig.key
            )));
        }
        if pack_keys.contains(&sig.key) {
            return Err(DetectError::InvalidArgument(format!(
                "user signature key '{}' collides with pack detector key",
                sig.key
            )));
        }
        if !seen_sig_keys.insert(sig.key.as_str()) {
            return Err(DetectError::InvalidArgument(format!(
                "duplicate user signature key '{}'",
                sig.key
            )));
        }
    }

    let mut seen_regex_keys = BTreeSet::new();
    let mut compiled_regexes = Vec::with_capacity(user_regexes.len());
    for rule in user_regexes {
        if rule.key.trim().is_empty() {
            return Err(DetectError::InvalidArgument(String::from(
                "user regex key must not be empty",
            )));
        }
        if rule.pattern.is_empty() {
            return Err(DetectError::InvalidArgument(format!(
                "user regex '{}' pattern must not be empty",
                rule.key
            )));
        }
        if pack_keys.contains(&rule.key) {
            return Err(DetectError::InvalidArgument(format!(
                "user regex key '{}' collides with pack detector key",
                rule.key
            )));
        }
        if seen_sig_keys.contains(rule.key.as_str()) {
            return Err(DetectError::InvalidArgument(format!(
                "user regex key '{}' collides with user signature key",
                rule.key
            )));
        }
        if !seen_regex_keys.insert(rule.key.as_str()) {
            return Err(DetectError::InvalidArgument(format!(
                "duplicate user regex key '{}'",
                rule.key
            )));
        }
        let compiled =
            CompiledUserRegex::compile(rule.clone()).map_err(|source| DetectError::InvalidPattern {
                key: rule.key.clone(),
                source,
            })?;
        compiled_regexes.push(compiled);
    }
    Ok(compiled_regexes)
}

fn detector_window_bounds(det: &ads_pack::Detector) -> (usize, usize, usize) {
    if det.pattern.as_linear().is_none() {
        return (0, 0, 0);
    }
    let ctx_left = if det.scoring.left_ctx > 0 || !det.scoring.context_weights.is_empty() {
        det.scoring.left_ctx.saturating_add(4)
    } else {
        0
    };
    let ctx_right = if det.scoring.right_ctx > 0 || !det.scoring.context_weights.is_empty() {
        det.scoring.right_ctx.saturating_add(4)
    } else {
        0
    };
    (
        ctx_left.max(det.recognizer.max_left_lookback_bytes()),
        ctx_right.max(det.recognizer.max_right_lookahead_bytes()),
        det.pattern.max_match_bytes(),
    )
}

fn checked_detector_id(idx: usize, total_count: usize) -> Result<DetectorId, DetectError> {
    let raw_id = u16::try_from(idx).map_err(|_| DetectError::TooManyDetectors {
        count: total_count,
        max: MAX_DETECTORS,
    })?;
    DetectorId::new(raw_id).ok_or(DetectError::TooManyDetectors {
        count: total_count,
        max: MAX_DETECTORS,
    })
}

fn finalize_plan_inputs(
    mut detectors: Vec<ResolvedDetector>,
    pack_keys: &BTreeSet<String>,
    user_signatures: &[UserSignature],
    user_regex_rules: &[UserRegexRule],
    diagnostics: Vec<OverlayDiagnostic>,
) -> Result<ResolvedPlanInputs, DetectError> {
    let user_regexes = validate_user_rules(user_signatures, user_regex_rules, pack_keys)?;

    let total_count = detectors
        .len()
        .saturating_add(user_signatures.len())
        .saturating_add(user_regexes.len());
    if total_count > MAX_DETECTORS {
        return Err(DetectError::TooManyDetectors {
            count: total_count,
            max: MAX_DETECTORS,
        });
    }

    let mut key_to_id = BTreeMap::new();
    let mut max_left_ctx = 0usize;
    let mut max_right_ctx = 0usize;
    let mut max_match_bytes = 0usize;

    for (idx, resolved) in detectors.iter_mut().enumerate() {
        let id = checked_detector_id(idx, total_count)?;
        resolved.id = id;
        resolved.detector.id = id;
        key_to_id.insert(resolved.detector.key.clone(), id);

        let (left_b, right_b, match_b) = detector_window_bounds(&resolved.detector);
        max_left_ctx = max_left_ctx.max(left_b);
        max_right_ctx = max_right_ctx.max(right_b);
        max_match_bytes = max_match_bytes.max(match_b);
    }

    let base = detectors.len();
    for (offset, sig) in user_signatures.iter().enumerate() {
        let id = checked_detector_id(base + offset, total_count)?;
        key_to_id.insert(sig.key.clone(), id);
        max_match_bytes = max_match_bytes.max(sig.literal.len());
    }

    let regex_base = detectors.len() + user_signatures.len();
    for (offset, compiled) in user_regexes.iter().enumerate() {
        let id = checked_detector_id(regex_base + offset, total_count)?;
        key_to_id.insert(compiled.rule.key.clone(), id);
        max_match_bytes = max_match_bytes.max(compiled.pattern.max_match_bytes());
    }

    let mut peer_entries = Vec::with_capacity(detectors.len());
    let mut positive_peer_boost_sum = Vec::with_capacity(detectors.len());
    let mut has_any_peer_weights = false;
    let mut compiled_field_scoring = Vec::with_capacity(detectors.len());
    let mut has_any_field_token_weights = false;

    for resolved in &detectors {
        let mut entries = Vec::new();
        let mut pos_sum = 0.0;
        for (peer_key, &weight) in &resolved.detector.scoring.peer_detector_weights {
            if let Some(&peer_id) = key_to_id.get(peer_key) {
                entries.push((peer_id, weight));
                if weight > 0.0 && weight.is_finite() {
                    pos_sum += weight;
                }
            }
        }
        if !entries.is_empty() {
            has_any_peer_weights = true;
        }
        peer_entries.push(entries);
        positive_peer_boost_sum.push(pos_sum);

        let compiled = CompiledFieldScoring::from_scoring(&resolved.detector.scoring);
        if compiled.has_token_weights() {
            has_any_field_token_weights = true;
        }
        compiled_field_scoring.push(compiled);
    }

    Ok(ResolvedPlanInputs {
        detectors,
        user_signatures: user_signatures.to_vec(),
        user_regexes,
        key_to_id,
        diagnostics,
        max_left_ctx,
        max_right_ctx,
        max_match_bytes,
        peer_entries,
        positive_peer_boost_sum,
        has_any_peer_weights,
        compiled_field_scoring,
        has_any_field_token_weights,
    })
}

pub(crate) struct FaultTracker<'a> {
    inner: Option<&'a dyn CustomValidator>,
    faults: RefCell<BTreeMap<String, PluginFaultSummary>>,
}

impl<'a> FaultTracker<'a> {
    pub(crate) fn new(inner: Option<&'a dyn CustomValidator>) -> Self {
        Self {
            inner,
            faults: RefCell::new(BTreeMap::new()),
        }
    }

    pub(crate) fn record_fault(&self, fault: PluginFaultSummary) {
        let mut map = self.faults.borrow_mut();
        if let Some(existing) = map.get_mut(&fault.plugin_id) {
            existing.fault_count = existing.fault_count.saturating_add(fault.fault_count);
            existing.disabled_faulted |= fault.disabled_faulted;
            if fault.last_error.is_some() {
                existing.last_error = fault.last_error;
            }
        } else {
            map.insert(fault.plugin_id.clone(), fault);
        }
    }

    pub(crate) fn into_faults(self) -> Vec<PluginFaultSummary> {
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

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct PhaseCandidate {
    pub(crate) candidate: Candidate,
    pub(crate) logit_base: f64,
    pub(crate) passes_phase1: bool,
}

#[derive(Debug, Default)]
pub(crate) struct RecordPhaseBuffers {
    pub(crate) phase_candidates: Vec<PhaseCandidate>,
    pub(crate) field_ranges: Vec<Range<usize>>,
    pub(crate) confirmed_pairs: Vec<(u32, DetectorId)>,
    pub(crate) distinct_confirmed_counts: Vec<(DetectorId, u32)>,
}

impl RecordPhaseBuffers {
    pub(crate) fn clear(&mut self) {
        self.phase_candidates.clear();
        self.field_ranges.clear();
        self.confirmed_pairs.clear();
        self.distinct_confirmed_counts.clear();
    }

    pub(crate) fn byte_usage(&self) -> usize {
        self.phase_candidates
            .len()
            .saturating_mul(std::mem::size_of::<PhaseCandidate>())
            .saturating_add(
                self.field_ranges
                    .len()
                    .saturating_mul(std::mem::size_of::<Range<usize>>()),
            )
            .saturating_add(
                self.confirmed_pairs
                    .len()
                    .saturating_mul(std::mem::size_of::<(u32, DetectorId)>()),
            )
            .saturating_add(
                self.distinct_confirmed_counts
                    .len()
                    .saturating_mul(std::mem::size_of::<(DetectorId, u32)>()),
            )
    }

    pub(crate) fn finalize_confirmed_counts(&mut self) {
        self.confirmed_pairs.sort_unstable();
        self.confirmed_pairs.dedup();
        self.distinct_confirmed_counts.clear();

        let mut counts: BTreeMap<DetectorId, u32> = BTreeMap::new();
        for &(_field_idx, det_id) in &self.confirmed_pairs {
            *counts.entry(det_id).or_insert(0) += 1;
        }
        self.distinct_confirmed_counts.extend(counts);
    }

    pub(crate) fn is_peer_confirmed_in_other_column(
        &self,
        self_field_idx: u32,
        peer_id: DetectorId,
    ) -> bool {
        let Ok(idx) = self
            .distinct_confirmed_counts
            .binary_search_by_key(&peer_id, |&(id, _)| id)
        else {
            return false;
        };
        let total = self.distinct_confirmed_counts[idx].1;
        let in_self = u32::from(
            self.confirmed_pairs
                .binary_search(&(self_field_idx, peer_id))
                .is_ok(),
        );
        total > in_self
    }
}

pub(crate) fn materialize_findings(
    inputs: &ResolvedPlanInputs,
    winners: Vec<Candidate>,
) -> Vec<Finding> {
    winners
        .into_iter()
        .map(|cand| Finding {
            detector_id: cand.detector_id,
            detector_key: inputs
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

pub(crate) fn compute_shared_buffer_bytes(
    phase_bufs: &RecordPhaseBuffers,
    candidates: &[Candidate],
    accepted_spans: &[(usize, usize)],
    extra_bytes: usize,
) -> usize {
    phase_bufs
        .byte_usage()
        .saturating_add(candidates.len().saturating_mul(size_of::<Candidate>()))
        .saturating_add(
            accepted_spans
                .len()
                .saturating_mul(size_of::<(usize, usize)>()),
        )
        .saturating_add(extra_bytes)
}

pub(crate) fn bill_bytes(
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    used: usize,
) -> Result<(), DetectError> {
    if used > budget.max_bytes {
        return Err(DetectError::ScratchLimitExceeded {
            used_or_requested: used,
            limit: budget.max_bytes,
        });
    }
    if used > *peak_bytes {
        *peak_bytes = used;
    }
    Ok(())
}

pub(crate) trait RecordScanDriver {
    fn collect_field(
        &mut self,
        field_idx: u32,
        field: RecordField<'_>,
        normalized_field: &NormalizedFieldName,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError>;

    fn charge_buffers(
        &mut self,
        phase_bufs: &RecordPhaseBuffers,
        candidates_buf: &[Candidate],
        accepted_spans: &[(usize, usize)],
        extra_bytes: usize,
    ) -> Result<(), DetectError>;
}

fn run_single_pass_record_scan<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    fields: &[RecordField<'_>],
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    driver: &mut D,
) -> Result<Vec<Finding>, DetectError> {
    let mut all_findings = Vec::new();
    for (idx, &field) in fields.iter().enumerate() {
        let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        phase_bufs.phase_candidates.clear();
        let normalized_field =
            NormalizedFieldName::new(field.name, inputs.has_any_field_token_weights);
        driver.collect_field(field_idx, field, &normalized_field, phase_bufs)?;

        candidates_buf.clear();
        for pc in phase_bufs.phase_candidates.drain(..) {
            if pc.passes_phase1 {
                candidates_buf.push(pc.candidate);
            }
        }
        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;

        let winners = resolve_conflicts(candidates_buf, accepted_spans, |id| {
            inputs.detector_key(id).unwrap_or_default()
        });
        driver.charge_buffers(
            phase_bufs,
            candidates_buf,
            accepted_spans,
            winners.len().saturating_mul(size_of::<Candidate>()),
        )?;
        all_findings.extend(materialize_findings(inputs, winners));
        candidates_buf.clear();
        accepted_spans.clear();
    }
    Ok(all_findings)
}

pub(crate) fn run_two_phase_record_scan<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    driver: &mut D,
) -> Result<Vec<Finding>, DetectError> {
    phase_bufs.clear();

    // Fast single-pass path when no active detector uses `peer_detector_weights`.
    if !inputs.has_any_peer_weights {
        return run_single_pass_record_scan(
            inputs,
            fields,
            phase_bufs,
            candidates_buf,
            accepted_spans,
            driver,
        );
    }

    let mut all_findings = Vec::new();

    // Phase 1: collect all non-Fail candidates across columns & record Confirmed_1(i).
    for (idx, &field) in fields.iter().enumerate() {
        let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        let range_start = phase_bufs.phase_candidates.len();
        let normalized_field =
            NormalizedFieldName::new(field.name, inputs.has_any_field_token_weights);
        driver.collect_field(field_idx, field, &normalized_field, phase_bufs)?;
        let range_end = phase_bufs.phase_candidates.len();
        phase_bufs.field_ranges.push(range_start..range_end);

        candidates_buf.clear();
        for pc in &phase_bufs.phase_candidates[range_start..range_end] {
            if pc.passes_phase1 {
                candidates_buf.push(pc.candidate);
            }
        }
        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;

        let winners = resolve_conflicts(candidates_buf, accepted_spans, |id| {
            inputs.detector_key(id).unwrap_or_default()
        });
        for winner in winners {
            phase_bufs
                .confirmed_pairs
                .push((field_idx, winner.detector_id));
        }
        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;
        candidates_buf.clear();
        accepted_spans.clear();
    }

    phase_bufs.finalize_confirmed_counts();
    driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;

    // Phase 2: apply 1-hop `peer_detector_weights` from `\bigcup_{j != i} Confirmed_1(j)` per column.
    for (idx, range) in phase_bufs.field_ranges.iter().enumerate() {
        let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        candidates_buf.clear();

        for pc in &phase_bufs.phase_candidates[range.clone()] {
            let mut cand = pc.candidate;
            let det_idx = cand.detector_id.as_usize();
            if det_idx < inputs.detectors.len() && !inputs.peer_entries[det_idx].is_empty() {
                let mut logit = pc.logit_base;
                for &(peer_id, weight) in &inputs.peer_entries[det_idx] {
                    if phase_bufs.is_peer_confirmed_in_other_column(field_idx, peer_id) {
                        logit += weight;
                    }
                }
                let conf = sigmoid(logit);
                let threshold =
                    active_threshold(&inputs.detectors[det_idx].detector.scoring, profile);
                if conf < threshold {
                    continue;
                }
                cand.confidence = conf;
                cand.confidence_bp = confidence_to_bp(conf);
            } else if !pc.passes_phase1 {
                continue;
            }
            candidates_buf.push(cand);
        }

        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;
        let winners = resolve_conflicts(candidates_buf, accepted_spans, |id| {
            inputs.detector_key(id).unwrap_or_default()
        });
        driver.charge_buffers(
            phase_bufs,
            candidates_buf,
            accepted_spans,
            winners.len().saturating_mul(size_of::<Candidate>()),
        )?;
        all_findings.extend(materialize_findings(inputs, winners));
        candidates_buf.clear();
        accepted_spans.clear();
    }

    Ok(all_findings)
}

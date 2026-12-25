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
use ads_validate::{
    CustomValidator, DictionaryProvider, MAX_ANY_OF_DEPTH, ValidatorSpec, ValidatorStrength,
    Verdict, validate_chain,
};

use crate::contracts::{
    CalibrationCandidate, CompiledUserDictionary, CompiledUserRegex, Finding,
    MAX_USER_DICTIONARY_ENTRIES, MAX_USER_DICTIONARY_ENTRY_BYTES, PlanOptions, RecordField,
    ScanProfile, USER_RULE_RAW_LOGIT, UserDictionaryRule, UserRegexRule, UserSignature,
};
use crate::error::{DetectError, ScratchBudget};
use crate::resolver::{Candidate, resolve_conflicts};
use crate::scorer::{CompiledFieldScoring, active_threshold, confidence_to_bp, sigmoid};

pub(crate) const DEFAULT_STANDALONE_MAX_MATCH_BYTES: usize = 640;

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct ResolvedPlanInputs {
    pub(crate) detectors: Vec<ResolvedDetector>,
    pub(crate) user_signatures: Vec<UserSignature>,
    pub(crate) user_regexes: Vec<CompiledUserRegex>,
    pub(crate) user_dictionaries: Vec<CompiledUserDictionary>,
    pub(crate) key_to_id: BTreeMap<String, DetectorId>,
    pub(crate) diagnostics: Vec<OverlayDiagnostic>,
    pub(crate) max_left_ctx: usize,
    pub(crate) max_right_ctx: usize,
    pub(crate) max_match_bytes: usize,
    pub(crate) max_standalone_match_bytes: usize,
    pub(crate) peer_entries: Vec<Vec<(DetectorId, f64)>>,
    pub(crate) positive_peer_boost_sum: Vec<f64>,
    pub(crate) has_any_peer_weights: bool,
    pub(crate) compiled_field_scoring: Vec<CompiledFieldScoring>,
    pub(crate) detector_has_field_weights: Vec<bool>,
    pub(crate) has_any_field_token_weights: bool,
    pub(crate) has_any_empty_match_rule: bool,
    pub(crate) has_custom_validator: Vec<bool>,
    pub(crate) has_any_custom_validator: bool,
    pub(crate) custom_pairs: Vec<(String, String)>,
    pub(crate) custom_pair_lookup: BTreeMap<(String, String), u32>,
}

impl ResolvedPlanInputs {
    pub(crate) fn custom_pair_id(&self, plugin_id: &str, detector_key: &str) -> Option<u32> {
        self.custom_pair_lookup
            .iter()
            .find(|((pid, dkey), _)| pid == plugin_id && dkey == detector_key)
            .map(|(_, &id)| id)
    }
    pub(crate) fn detector_count(&self) -> usize {
        self.detectors.len()
            + self.user_signatures.len()
            + self.user_regexes.len()
            + self.user_dictionaries.len()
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
        } else if let Some(rx) = self
            .user_regexes
            .get(idx - self.detectors.len() - self.user_signatures.len())
        {
            Some(rx.rule.key.as_str())
        } else {
            self.user_dictionaries
                .get(
                    idx - self.detectors.len()
                        - self.user_signatures.len()
                        - self.user_regexes.len(),
                )
                .map(|d| d.rule.key.as_str())
        }
    }

    pub(crate) fn rule_boundary(&self, plan_rule_idx: usize) -> Option<&BoundaryRule> {
        if plan_rule_idx < self.detectors.len() {
            Some(&self.detectors[plan_rule_idx].detector.boundary)
        } else {
            let regex_base = self.detectors.len() + self.user_signatures.len();
            let dict_base = regex_base + self.user_regexes.len();
            if let Some(rx) = plan_rule_idx
                .checked_sub(regex_base)
                .and_then(|offset| self.user_regexes.get(offset))
            {
                Some(&rx.boundary)
            } else {
                plan_rule_idx
                    .checked_sub(dict_base)
                    .and_then(|offset| self.user_dictionaries.get(offset))
                    .map(|d| &d.boundary)
            }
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
        &options.user_dictionaries,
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

#[allow(clippy::too_many_lines)]
fn validate_user_rules(
    user_signatures: &[UserSignature],
    user_regexes: &[UserRegexRule],
    user_dictionaries: &[UserDictionaryRule],
    pack_keys: &BTreeSet<String>,
) -> Result<(Vec<CompiledUserRegex>, Vec<CompiledUserDictionary>), DetectError> {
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
        let compiled = CompiledUserRegex::compile(rule.clone()).map_err(|source| {
            DetectError::InvalidPattern {
                key: rule.key.clone(),
                source,
            }
        })?;
        compiled_regexes.push(compiled);
    }

    let mut seen_dict_keys = BTreeSet::new();
    let mut compiled_dicts = Vec::with_capacity(user_dictionaries.len());
    for dict in user_dictionaries {
        if dict.key.trim().is_empty() {
            return Err(DetectError::InvalidArgument(String::from(
                "user dictionary key must not be empty",
            )));
        }
        if pack_keys.contains(&dict.key) {
            return Err(DetectError::InvalidArgument(format!(
                "user dictionary key '{}' collides with pack detector key",
                dict.key
            )));
        }
        if seen_sig_keys.contains(dict.key.as_str()) {
            return Err(DetectError::InvalidArgument(format!(
                "user dictionary key '{}' collides with user signature key",
                dict.key
            )));
        }
        if seen_regex_keys.contains(dict.key.as_str()) {
            return Err(DetectError::InvalidArgument(format!(
                "user dictionary key '{}' collides with user regex key",
                dict.key
            )));
        }
        if !seen_dict_keys.insert(dict.key.as_str()) {
            return Err(DetectError::InvalidArgument(format!(
                "duplicate user dictionary key '{}'",
                dict.key
            )));
        }
        if dict.entries.is_empty() {
            return Err(DetectError::InvalidArgument(format!(
                "user dictionary '{}' entries must not be empty",
                dict.key
            )));
        }
        if dict.entries.len() > MAX_USER_DICTIONARY_ENTRIES {
            return Err(DetectError::InvalidArgument(format!(
                "user dictionary '{}' has {} entries, exceeding limit {}",
                dict.key,
                dict.entries.len(),
                MAX_USER_DICTIONARY_ENTRIES
            )));
        }
        for entry in &dict.entries {
            if entry.is_empty() {
                return Err(DetectError::InvalidArgument(format!(
                    "user dictionary '{}' must not contain empty entries",
                    dict.key
                )));
            }
            if entry.len() > MAX_USER_DICTIONARY_ENTRY_BYTES {
                return Err(DetectError::InvalidArgument(format!(
                    "user dictionary '{}' entry length {} exceeds limit {} bytes",
                    dict.key,
                    entry.len(),
                    MAX_USER_DICTIONARY_ENTRY_BYTES
                )));
            }
        }
        compiled_dicts.push(CompiledUserDictionary::new(dict.clone()));
    }

    Ok((compiled_regexes, compiled_dicts))
}

fn detector_window_bounds(det: &ads_pack::Detector) -> (usize, usize, usize) {
    let allow_standalone = det.external.as_ref().is_some_and(|e| e.allow_standalone);
    if det.pattern.as_linear().is_none() && !allow_standalone {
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
    let match_bytes = if det.pattern.as_linear().is_some() {
        det.pattern.max_match_bytes()
    } else {
        det.pattern
            .max_match_bytes()
            .max(DEFAULT_STANDALONE_MAX_MATCH_BYTES)
    };
    (
        ctx_left.max(det.recognizer.max_left_lookback_bytes()),
        ctx_right.max(det.recognizer.max_right_lookahead_bytes()),
        match_bytes,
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

#[allow(clippy::too_many_lines)]
fn finalize_plan_inputs(
    mut detectors: Vec<ResolvedDetector>,
    pack_keys: &BTreeSet<String>,
    user_signatures: &[UserSignature],
    user_regex_rules: &[UserRegexRule],
    user_dictionary_rules: &[UserDictionaryRule],
    diagnostics: Vec<OverlayDiagnostic>,
) -> Result<ResolvedPlanInputs, DetectError> {
    let (user_regexes, user_dictionaries) = validate_user_rules(
        user_signatures,
        user_regex_rules,
        user_dictionary_rules,
        pack_keys,
    )?;

    let total_count = detectors
        .len()
        .saturating_add(user_signatures.len())
        .saturating_add(user_regexes.len())
        .saturating_add(user_dictionaries.len());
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
    let mut has_any_standalone = false;
    let mut max_standalone_match_bytes = 0usize;

    for (idx, resolved) in detectors.iter_mut().enumerate() {
        let id = checked_detector_id(idx, total_count)?;
        resolved.id = id;
        resolved.detector.id = id;
        key_to_id.insert(resolved.detector.key.clone(), id);

        let (left_b, right_b, match_b) = detector_window_bounds(&resolved.detector);
        max_left_ctx = max_left_ctx.max(left_b);
        max_right_ctx = max_right_ctx.max(right_b);
        max_match_bytes = max_match_bytes.max(match_b);

        if resolved
            .detector
            .external
            .as_ref()
            .is_some_and(|e| e.allow_standalone)
        {
            has_any_standalone = true;
            max_standalone_match_bytes = max_standalone_match_bytes.max(match_b);
        }
    }

    let max_standalone_match_bytes = if has_any_standalone && max_standalone_match_bytes == 0 {
        DEFAULT_STANDALONE_MAX_MATCH_BYTES
    } else {
        max_standalone_match_bytes
    };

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

    let dict_base = regex_base + user_regexes.len();
    for (offset, compiled) in user_dictionaries.iter().enumerate() {
        let id = checked_detector_id(dict_base + offset, total_count)?;
        key_to_id.insert(compiled.rule.key.clone(), id);
        for entry in &compiled.rule.entries {
            max_match_bytes = max_match_bytes.max(entry.len());
        }
    }

    let mut peer_entries = Vec::with_capacity(detectors.len());
    let mut positive_peer_boost_sum = Vec::with_capacity(detectors.len());
    let mut has_any_peer_weights = false;
    let mut compiled_field_scoring = Vec::with_capacity(detectors.len());
    let mut detector_has_field_weights = Vec::with_capacity(detectors.len());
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

        let scoring = &resolved.detector.scoring;
        detector_has_field_weights
            .push(!scoring.field_weights.is_empty() || !scoring.field_token_weights.is_empty());
        let compiled = CompiledFieldScoring::from_scoring(scoring);
        if compiled.has_token_weights() {
            has_any_field_token_weights = true;
        }
        compiled_field_scoring.push(compiled);
    }

    let has_any_empty_match_rule = detectors.iter().any(|resolved| {
        resolved
            .detector
            .pattern
            .as_linear()
            .is_none_or(|linear| linear.min_match_bytes() == 0)
    }) || user_regexes
        .iter()
        .any(|compiled| compiled.pattern.min_match_bytes() == 0);

    let custom_index = build_custom_validator_index(&detectors);

    Ok(ResolvedPlanInputs {
        detectors,
        user_signatures: user_signatures.to_vec(),
        user_regexes,
        user_dictionaries,
        key_to_id,
        diagnostics,
        max_left_ctx,
        max_right_ctx,
        max_match_bytes,
        max_standalone_match_bytes,
        peer_entries,
        positive_peer_boost_sum,
        has_any_peer_weights,
        compiled_field_scoring,
        detector_has_field_weights,
        has_any_field_token_weights,
        has_any_empty_match_rule,
        has_custom_validator: custom_index.has_custom_validator,
        has_any_custom_validator: custom_index.has_any_custom_validator,
        custom_pairs: custom_index.custom_pairs,
        custom_pair_lookup: custom_index.custom_pair_lookup,
    })
}

#[cfg(test)]
pub(crate) fn finalize_plan_inputs_for_test(
    detectors: Vec<ResolvedDetector>,
) -> Result<ResolvedPlanInputs, DetectError> {
    let pack_keys: BTreeSet<String> = detectors.iter().map(|d| d.detector.key.clone()).collect();
    finalize_plan_inputs(detectors, &pack_keys, &[], &[], &[], Vec::new())
}

struct CustomValidatorIndex {
    has_custom_validator: Vec<bool>,
    has_any_custom_validator: bool,
    custom_pairs: Vec<(String, String)>,
    custom_pair_lookup: BTreeMap<(String, String), u32>,
}

fn build_custom_validator_index(detectors: &[ResolvedDetector]) -> CustomValidatorIndex {
    let mut has_custom_validator = Vec::with_capacity(detectors.len());
    let mut has_any_custom_validator = false;
    let mut custom_pair_set: BTreeSet<(String, String)> = BTreeSet::new();

    for resolved in detectors {
        let mut det_has_custom = false;
        for spec in &resolved.detector.validators {
            collect_custom_validator_pairs(
                spec,
                &resolved.detector.key,
                &mut det_has_custom,
                &mut custom_pair_set,
            );
        }
        let mut standalone_has_custom = false;
        if let Some(ext) = &resolved.detector.external {
            for spec in &ext.standalone_validators {
                collect_custom_validator_pairs(
                    spec,
                    &resolved.detector.key,
                    &mut standalone_has_custom,
                    &mut custom_pair_set,
                );
            }
        }
        has_any_custom_validator |= det_has_custom | standalone_has_custom;
        has_custom_validator.push(det_has_custom);
    }

    let custom_pairs: Vec<(String, String)> = custom_pair_set.into_iter().collect();
    let mut custom_pair_lookup = BTreeMap::new();
    for (idx, pair) in custom_pairs.iter().enumerate() {
        let pair_id = u32::try_from(idx).unwrap_or(u32::MAX);
        custom_pair_lookup.insert(pair.clone(), pair_id);
    }

    CustomValidatorIndex {
        has_custom_validator,
        has_any_custom_validator,
        custom_pairs,
        custom_pair_lookup,
    }
}

fn collect_custom_validator_pairs(
    spec: &ValidatorSpec,
    detector_key: &str,
    has_custom: &mut bool,
    pairs: &mut BTreeSet<(String, String)>,
) {
    match spec {
        ValidatorSpec::CustomValidator { plugin_id } => {
            *has_custom = true;
            pairs.insert((plugin_id.clone(), detector_key.to_owned()));
        }
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            for child in validators {
                collect_custom_validator_pairs(child, detector_key, has_custom, pairs);
            }
        }
        _ => {}
    }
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
    fn handles_plugin(&self, plugin_id: &str) -> bool {
        self.inner.is_some_and(|cv| cv.handles_plugin(plugin_id))
    }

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
            let summary = self.inner.and_then(|cv| cv.fault_summary(plugin_id));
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
            if let Some(summary) = summary {
                entry.fault_count = entry.fault_count.max(summary.fault_count);
                entry.disabled_faulted |= summary.disabled_faulted;
                if let Some(err) = summary.last_error {
                    entry.last_error = Some(err);
                }
            }
        }
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        self.inner.and_then(|cv| cv.fault_summary(plugin_id))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DeferredCustomRequest {
    pub(crate) pair_id: u32,
    pub(crate) norm_start: usize,
    pub(crate) norm_end: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum FlatPendingNode {
    Custom {
        slot: usize,
    },
    AnyOf {
        local_any_pass: bool,
        local_any_unknown: bool,
        local_best_strength: ValidatorStrength,
        children_start: usize,
        children_end: usize,
    },
    AllOf {
        local_max_strength: ValidatorStrength,
        local_saw_unknown: bool,
        children_start: usize,
        children_end: usize,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingCustomCandidate {
    pub(crate) candidate: Candidate,
    pub(crate) logit_base: f64,
    pub(crate) passes_phase1: bool,
    pub(crate) phase_candidate_idx: usize,
    pub(crate) matched_rel_span: Option<(usize, usize)>,
    pub(crate) strength_override: Option<ValidatorStrength>,
    pub(crate) local_max_strength: ValidatorStrength,
    pub(crate) local_saw_unknown: bool,
    pub(crate) nodes_start: usize,
    pub(crate) nodes_end: usize,
}

#[derive(Debug, Default)]
pub(crate) struct CustomBatchScratch {
    pub(crate) norm_bytes: Vec<u8>,
    pub(crate) requests: Vec<DeferredCustomRequest>,
    pub(crate) flat_nodes: Vec<FlatPendingNode>,
    pub(crate) pending_candidates: Vec<PendingCustomCandidate>,
    pub(crate) slot_verdicts: Vec<Verdict>,
    pub(crate) batch_verdicts: Vec<Verdict>,
    pub(crate) group_slots: Vec<usize>,
}

impl CustomBatchScratch {
    pub(crate) fn clear(&mut self) {
        self.norm_bytes.clear();
        self.requests.clear();
        self.flat_nodes.clear();
        self.pending_candidates.clear();
        self.slot_verdicts.clear();
        self.batch_verdicts.clear();
        self.group_slots.clear();
    }

    pub(crate) fn release_if_over_budget(&mut self, max_bytes: usize) {
        let cap_bytes = self
            .norm_bytes
            .capacity()
            .saturating_add(
                self.requests
                    .capacity()
                    .saturating_mul(size_of::<DeferredCustomRequest>()),
            )
            .saturating_add(
                self.flat_nodes
                    .capacity()
                    .saturating_mul(size_of::<FlatPendingNode>()),
            )
            .saturating_add(
                self.pending_candidates
                    .capacity()
                    .saturating_mul(size_of::<PendingCustomCandidate>()),
            )
            .saturating_add(
                self.slot_verdicts
                    .capacity()
                    .saturating_mul(size_of::<Verdict>()),
            )
            .saturating_add(
                self.batch_verdicts
                    .capacity()
                    .saturating_mul(size_of::<Verdict>()),
            )
            .saturating_add(
                self.group_slots
                    .capacity()
                    .saturating_mul(size_of::<usize>()),
            );
        if cap_bytes > max_bytes {
            *self = Self::default();
        }
    }

    pub(crate) fn byte_usage(&self) -> usize {
        self.norm_bytes
            .len()
            .saturating_add(
                self.requests
                    .len()
                    .saturating_mul(size_of::<DeferredCustomRequest>()),
            )
            .saturating_add(
                self.flat_nodes
                    .len()
                    .saturating_mul(size_of::<FlatPendingNode>()),
            )
            .saturating_add(
                self.pending_candidates
                    .len()
                    .saturating_mul(size_of::<PendingCustomCandidate>()),
            )
            .saturating_add(
                self.slot_verdicts
                    .len()
                    .saturating_mul(size_of::<Verdict>()),
            )
            .saturating_add(
                self.batch_verdicts
                    .len()
                    .saturating_mul(size_of::<Verdict>()),
            )
            .saturating_add(self.group_slots.len().saturating_mul(size_of::<usize>()))
    }
}

pub(crate) fn spec_has_custom_validator(spec: &ValidatorSpec) -> bool {
    match spec {
        ValidatorSpec::CustomValidator { .. } => true,
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            validators.iter().any(spec_has_custom_validator)
        }
        _ => false,
    }
}

fn exceeds_any_of_depth(spec: &ValidatorSpec, max_allowed: usize) -> bool {
    match spec {
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            max_allowed == 0
                || validators
                    .iter()
                    .any(|child| exceeds_any_of_depth(child, max_allowed - 1))
        }
        _ => false,
    }
}

enum ReducedNode {
    Resolved(Verdict, ValidatorStrength),
    Pending(FlatPendingNode),
}

fn reduce_node_for_batch(
    spec: &ValidatorSpec,
    inputs: &ResolvedPlanInputs,
    detector_key: &str,
    normalized: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    any_of_depth: usize,
    custom_batch: &mut CustomBatchScratch,
) -> ReducedNode {
    if !spec_has_custom_validator(spec) {
        let res = validate_chain(
            std::slice::from_ref(spec),
            detector_key,
            normalized,
            dictionaries,
            None,
        );
        return ReducedNode::Resolved(res.verdict, res.strength);
    }

    match spec {
        ValidatorSpec::CustomValidator { plugin_id } => {
            let slot = custom_batch.requests.len();
            let pair_id = inputs.custom_pair_id(plugin_id, detector_key).unwrap_or(0);
            custom_batch.requests.push(DeferredCustomRequest {
                pair_id,
                norm_start: 0,
                norm_end: 0,
            });
            ReducedNode::Pending(FlatPendingNode::Custom { slot })
        }
        ValidatorSpec::AnyOf { validators } => {
            if (any_of_depth == 0 && exceeds_any_of_depth(spec, MAX_ANY_OF_DEPTH))
                || any_of_depth >= MAX_ANY_OF_DEPTH
                || validators.is_empty()
            {
                return ReducedNode::Resolved(Verdict::Fail, ValidatorStrength::None);
            }
            let mut local_any_pass = false;
            let mut local_any_unknown = false;
            let mut local_best_strength = ValidatorStrength::None;
            let mut direct_children = Vec::new();
            for branch in validators {
                match reduce_node_for_batch(
                    branch,
                    inputs,
                    detector_key,
                    normalized,
                    dictionaries,
                    any_of_depth + 1,
                    custom_batch,
                ) {
                    ReducedNode::Resolved(Verdict::Pass, s) => {
                        local_any_pass = true;
                        local_best_strength = local_best_strength.max(s);
                    }
                    ReducedNode::Resolved(Verdict::Unknown, _) => {
                        local_any_unknown = true;
                    }
                    ReducedNode::Resolved(Verdict::Fail, _) => {}
                    ReducedNode::Pending(node) => {
                        direct_children.push(node);
                    }
                }
            }
            if direct_children.is_empty() {
                if local_any_pass {
                    ReducedNode::Resolved(Verdict::Pass, local_best_strength)
                } else if local_any_unknown {
                    ReducedNode::Resolved(Verdict::Unknown, ValidatorStrength::None)
                } else {
                    ReducedNode::Resolved(Verdict::Fail, ValidatorStrength::None)
                }
            } else {
                let children_start = custom_batch.flat_nodes.len();
                custom_batch.flat_nodes.extend(direct_children);
                let children_end = custom_batch.flat_nodes.len();
                ReducedNode::Pending(FlatPendingNode::AnyOf {
                    local_any_pass,
                    local_any_unknown,
                    local_best_strength,
                    children_start,
                    children_end,
                })
            }
        }
        ValidatorSpec::AllOf { validators } => reduce_all_of_for_batch(
            spec,
            validators,
            inputs,
            detector_key,
            normalized,
            dictionaries,
            any_of_depth,
            custom_batch,
        ),
        _ => unreachable!("handled by !spec_has_custom_validator"),
    }
}

#[allow(clippy::too_many_arguments)]
fn reduce_all_of_for_batch(
    spec: &ValidatorSpec,
    validators: &[ValidatorSpec],
    inputs: &ResolvedPlanInputs,
    detector_key: &str,
    normalized: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    any_of_depth: usize,
    custom_batch: &mut CustomBatchScratch,
) -> ReducedNode {
    if (any_of_depth == 0 && exceeds_any_of_depth(spec, MAX_ANY_OF_DEPTH))
        || any_of_depth >= MAX_ANY_OF_DEPTH
        || validators.is_empty()
    {
        return ReducedNode::Resolved(Verdict::Fail, ValidatorStrength::None);
    }
    let req_checkpoint = custom_batch.requests.len();
    let node_checkpoint = custom_batch.flat_nodes.len();
    let mut local_max_strength = ValidatorStrength::None;
    let mut local_saw_unknown = false;
    let mut direct_children = Vec::new();
    for branch in validators {
        match reduce_node_for_batch(
            branch,
            inputs,
            detector_key,
            normalized,
            dictionaries,
            any_of_depth + 1,
            custom_batch,
        ) {
            ReducedNode::Resolved(Verdict::Fail, _) => {
                custom_batch.requests.truncate(req_checkpoint);
                custom_batch.flat_nodes.truncate(node_checkpoint);
                return ReducedNode::Resolved(Verdict::Fail, ValidatorStrength::None);
            }
            ReducedNode::Resolved(Verdict::Pass, s) => {
                local_max_strength = local_max_strength.max(s);
            }
            ReducedNode::Resolved(Verdict::Unknown, _) => {
                local_saw_unknown = true;
            }
            ReducedNode::Pending(node) => {
                direct_children.push(node);
            }
        }
    }
    if direct_children.is_empty() {
        if local_saw_unknown {
            ReducedNode::Resolved(Verdict::Unknown, ValidatorStrength::None)
        } else {
            ReducedNode::Resolved(Verdict::Pass, local_max_strength)
        }
    } else {
        let children_start = custom_batch.flat_nodes.len();
        custom_batch.flat_nodes.extend(direct_children);
        let children_end = custom_batch.flat_nodes.len();
        ReducedNode::Pending(FlatPendingNode::AllOf {
            local_max_strength,
            local_saw_unknown,
            children_start,
            children_end,
        })
    }
}

pub(crate) enum ChainEvalOutcome {
    Rejected,
    Ready(ValidatorStrength, ads_types::FindingFlags),
    Deferred,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pre_evaluate_or_defer_chain(
    validators: &[ValidatorSpec],
    inputs: &ResolvedPlanInputs,
    detector_key: &str,
    normalized: &[u8],
    dictionaries: Option<&dyn DictionaryProvider>,
    candidate: Candidate,
    logit_base: f64,
    passes_phase1: bool,
    phase_candidate_idx: usize,
    matched_rel_span: Option<(usize, usize)>,
    strength_override: Option<ValidatorStrength>,
    custom_batch: &mut CustomBatchScratch,
) -> ChainEvalOutcome {
    let req_checkpoint = custom_batch.requests.len();
    let node_checkpoint = custom_batch.flat_nodes.len();

    let mut local_max_strength = ValidatorStrength::None;
    let mut local_saw_unknown = false;
    let mut top_pending = Vec::new();

    for spec in validators {
        match reduce_node_for_batch(
            spec,
            inputs,
            detector_key,
            normalized,
            dictionaries,
            0,
            custom_batch,
        ) {
            ReducedNode::Resolved(Verdict::Fail, _) => {
                custom_batch.requests.truncate(req_checkpoint);
                custom_batch.flat_nodes.truncate(node_checkpoint);
                return ChainEvalOutcome::Rejected;
            }
            ReducedNode::Resolved(Verdict::Pass, s) => {
                local_max_strength = local_max_strength.max(s);
            }
            ReducedNode::Resolved(Verdict::Unknown, _) => {
                local_saw_unknown = true;
            }
            ReducedNode::Pending(node) => {
                top_pending.push(node);
            }
        }
    }

    if top_pending.is_empty() {
        let flags = if local_saw_unknown {
            ads_types::FindingFlags::UNVERIFIED_PLUGIN_ERROR
        } else {
            ads_types::FindingFlags::EMPTY
        };
        return ChainEvalOutcome::Ready(local_max_strength, flags);
    }

    let norm_start = custom_batch.norm_bytes.len();
    custom_batch.norm_bytes.extend_from_slice(normalized);
    let norm_end = custom_batch.norm_bytes.len();
    for req in &mut custom_batch.requests[req_checkpoint..] {
        req.norm_start = norm_start;
        req.norm_end = norm_end;
    }

    let nodes_start = custom_batch.flat_nodes.len();
    custom_batch.flat_nodes.extend(top_pending);
    let nodes_end = custom_batch.flat_nodes.len();
    custom_batch
        .pending_candidates
        .push(PendingCustomCandidate {
            candidate,
            logit_base,
            passes_phase1,
            phase_candidate_idx,
            matched_rel_span,
            strength_override,
            local_max_strength,
            local_saw_unknown,
            nodes_start,
            nodes_end,
        });
    ChainEvalOutcome::Deferred
}

fn eval_flat_node(
    flat_nodes: &[FlatPendingNode],
    node: &FlatPendingNode,
    slot_verdicts: &[Verdict],
) -> (Verdict, ValidatorStrength) {
    match *node {
        FlatPendingNode::Custom { slot } => {
            let verdict = slot_verdicts[slot];
            let strength = if verdict == Verdict::Pass {
                ValidatorStrength::ChecksumOrCrypto
            } else {
                ValidatorStrength::None
            };
            (verdict, strength)
        }
        FlatPendingNode::AnyOf {
            local_any_pass,
            local_any_unknown,
            local_best_strength,
            children_start,
            children_end,
        } => {
            let mut any_pass = local_any_pass;
            let mut any_unknown = local_any_unknown;
            let mut best_strength = local_best_strength;
            for child in &flat_nodes[children_start..children_end] {
                let (v, s) = eval_flat_node(flat_nodes, child, slot_verdicts);
                match v {
                    Verdict::Pass => {
                        any_pass = true;
                        best_strength = best_strength.max(s);
                    }
                    Verdict::Unknown => {
                        any_unknown = true;
                    }
                    Verdict::Fail => {}
                }
            }
            if any_pass {
                (Verdict::Pass, best_strength)
            } else if any_unknown {
                (Verdict::Unknown, ValidatorStrength::None)
            } else {
                (Verdict::Fail, ValidatorStrength::None)
            }
        }
        FlatPendingNode::AllOf {
            local_max_strength,
            local_saw_unknown,
            children_start,
            children_end,
        } => {
            let mut max_strength = local_max_strength;
            let mut saw_unknown = local_saw_unknown;
            for child in &flat_nodes[children_start..children_end] {
                let (v, s) = eval_flat_node(flat_nodes, child, slot_verdicts);
                match v {
                    Verdict::Fail => return (Verdict::Fail, ValidatorStrength::None),
                    Verdict::Pass => {
                        max_strength = max_strength.max(s);
                    }
                    Verdict::Unknown => {
                        saw_unknown = true;
                    }
                }
            }
            if saw_unknown {
                (Verdict::Unknown, ValidatorStrength::None)
            } else {
                (Verdict::Pass, max_strength)
            }
        }
    }
}

pub(crate) fn finish_pending_candidate(
    pending: &PendingCustomCandidate,
    custom_batch: &CustomBatchScratch,
) -> Option<(ValidatorStrength, ads_types::FindingFlags)> {
    let mut max_strength = pending.local_max_strength;
    let mut saw_unknown = pending.local_saw_unknown;
    for node in &custom_batch.flat_nodes[pending.nodes_start..pending.nodes_end] {
        let (verdict, strength) =
            eval_flat_node(&custom_batch.flat_nodes, node, &custom_batch.slot_verdicts);
        match verdict {
            Verdict::Fail => return None,
            Verdict::Pass => {
                max_strength = max_strength.max(strength);
            }
            Verdict::Unknown => {
                saw_unknown = true;
            }
        }
    }
    let flags = if saw_unknown {
        ads_types::FindingFlags::UNVERIFIED_PLUGIN_ERROR
    } else {
        ads_types::FindingFlags::EMPTY
    };
    let effective_strength = pending.strength_override.unwrap_or(max_strength);
    Some((effective_strength, flags))
}

#[must_use]
pub(crate) fn active_candidate_threshold(
    det: &ads_pack::Detector,
    profile: ScanProfile,
    is_standalone: bool,
) -> f64 {
    if is_standalone && let Some(ext) = &det.external {
        let override_thr = match profile {
            ScanProfile::Balanced => ext.standalone_threshold_override,
            ScanProfile::HighRecall => ext.standalone_high_recall_threshold_override,
        };
        if let Some(thr) = override_thr {
            return thr;
        }
    }
    active_threshold(&det.scoring, profile)
}

pub(crate) fn execute_custom_validator_batches<F>(
    inputs: &ResolvedPlanInputs,
    custom_batch: &mut CustomBatchScratch,
    tracker: &FaultTracker<'_>,
    mut charge_extra: F,
) -> Result<(), DetectError>
where
    F: FnMut(&CustomBatchScratch, usize) -> Result<(), DetectError>,
{
    if custom_batch.requests.is_empty() {
        return Ok(());
    }

    custom_batch.slot_verdicts.clear();
    custom_batch
        .slot_verdicts
        .resize(custom_batch.requests.len(), Verdict::Unknown);
    custom_batch.group_slots.clear();
    custom_batch
        .group_slots
        .extend(0..custom_batch.requests.len());
    custom_batch
        .group_slots
        .sort_by_key(|&slot| custom_batch.requests[slot].pair_id);
    charge_extra(custom_batch, 0)?;

    let total = custom_batch.group_slots.len();
    let mut start = 0;
    while start < total {
        let pair_id = custom_batch.requests[custom_batch.group_slots[start]].pair_id;
        let mut end = start + 1;
        while end < total && custom_batch.requests[custom_batch.group_slots[end]].pair_id == pair_id
        {
            end += 1;
        }
        let run_len = end - start;
        custom_batch.batch_verdicts.clear();
        custom_batch
            .batch_verdicts
            .resize(run_len, Verdict::Unknown);
        let slices_bytes = run_len.saturating_mul(size_of::<&[u8]>());
        charge_extra(custom_batch, slices_bytes)?;

        let mut batch_slices: Vec<&[u8]> = Vec::with_capacity(run_len);
        for &slot in &custom_batch.group_slots[start..end] {
            let req = &custom_batch.requests[slot];
            batch_slices.push(&custom_batch.norm_bytes[req.norm_start..req.norm_end]);
        }
        let (plugin_id, detector_key) = &inputs.custom_pairs[pair_id as usize];
        tracker.validate_batch(
            plugin_id,
            detector_key,
            &batch_slices,
            &mut custom_batch.batch_verdicts,
        );
        for (&slot, &verdict) in custom_batch.group_slots[start..end]
            .iter()
            .zip(custom_batch.batch_verdicts.iter())
        {
            custom_batch.slot_verdicts[slot] = verdict;
        }
        start = end;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct PhaseCandidate {
    pub(crate) candidate: Candidate,
    pub(crate) logit_base: f64,
    pub(crate) passes_phase1: bool,
    pub(crate) rejected: bool,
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
        self.distinct_confirmed_counts.clear();
        if self.confirmed_pairs.is_empty() {
            return;
        }
        self.confirmed_pairs.sort_unstable();
        self.confirmed_pairs.dedup();

        self.distinct_confirmed_counts.extend(
            self.confirmed_pairs
                .iter()
                .map(|&(_field_idx, det_id)| (det_id, 1u32)),
        );
        self.distinct_confirmed_counts
            .sort_unstable_by_key(|&(id, _)| id);

        let mut write = 0usize;
        for read in 1..self.distinct_confirmed_counts.len() {
            let (id, count) = self.distinct_confirmed_counts[read];
            if self.distinct_confirmed_counts[write].0 == id {
                self.distinct_confirmed_counts[write].1 += count;
            } else {
                write += 1;
                self.distinct_confirmed_counts[write] = (id, count);
            }
        }
        self.distinct_confirmed_counts.truncate(write + 1);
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

pub(crate) fn sort_and_mark_survived_arbitration(
    diag_slice: &mut [CalibrationCandidate],
    winners: &[Candidate],
) {
    diag_slice.sort_by(|a, b| {
        a.field_index
            .cmp(&b.field_index)
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
            .then_with(|| b.passed_threshold.cmp(&a.passed_threshold))
            .then_with(|| b.raw_logit.total_cmp(&a.raw_logit))
    });
    let mut d_idx = 0usize;
    let mut w_idx = 0usize;
    while d_idx < diag_slice.len() && w_idx < winners.len() {
        if !diag_slice[d_idx].passed_threshold {
            d_idx += 1;
            continue;
        }
        let d = &diag_slice[d_idx];
        let w = &winners[w_idx];
        let key_d = (d.field_index, d.start, d.end, d.detector_id);
        let key_w = (w.field_index, w.start, w.end, w.detector_id);
        match key_d.cmp(&key_w) {
            std::cmp::Ordering::Less => d_idx += 1,
            std::cmp::Ordering::Greater => w_idx += 1,
            std::cmp::Ordering::Equal => {
                diag_slice[d_idx].survived_arbitration = true;
                d_idx += 1;
                w_idx += 1;
            }
        }
    }
}

pub(crate) fn calibration_candidates_bytes(
    out_candidates: &Option<&mut Vec<CalibrationCandidate>>,
) -> usize {
    out_candidates.as_ref().map_or(0, |v| {
        v.len().saturating_mul(size_of::<CalibrationCandidate>())
    })
}

pub(crate) fn phase_candidate_raw_logit(inputs: &ResolvedPlanInputs, pc: &PhaseCandidate) -> f64 {
    if pc.candidate.detector_id.as_usize() < inputs.detectors.len() {
        pc.logit_base
    } else {
        USER_RULE_RAW_LOGIT
    }
}

pub(crate) trait RecordScanDriver {
    fn collect_field(
        &mut self,
        field_idx: u32,
        field: RecordField<'_>,
        collect_subthreshold: bool,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError>;

    fn flush_custom_validators(
        &mut self,
        _phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError> {
        Ok(())
    }

    fn charge_buffers(
        &mut self,
        phase_bufs: &RecordPhaseBuffers,
        candidates_buf: &[Candidate],
        accepted_spans: &[(usize, usize)],
        extra_bytes: usize,
    ) -> Result<(), DetectError>;
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_pass_field_candidates<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    out_candidates: &mut Option<&mut Vec<CalibrationCandidate>>,
    all_findings: &mut Vec<Finding>,
    driver: &mut D,
    range: Option<Range<usize>>,
) -> Result<(), DetectError> {
    let field_diag_start = out_candidates.as_ref().map_or(0, |v| v.len());
    candidates_buf.clear();
    let push_pc = |pc: PhaseCandidate,
                   candidates_buf: &mut Vec<Candidate>,
                   out_cands: &mut Option<&mut Vec<CalibrationCandidate>>| {
        if pc.rejected {
            return;
        }
        if let Some(diag) = out_cands.as_deref_mut() {
            diag.push(CalibrationCandidate {
                detector_key: inputs
                    .detector_key(pc.candidate.detector_id)
                    .unwrap_or_default()
                    .to_owned(),
                detector_id: pc.candidate.detector_id,
                severity: pc.candidate.severity,
                field_index: pc.candidate.field_index,
                flags: pc.candidate.flags,
                validator_strength: pc.candidate.strength,
                start: pc.candidate.start,
                end: pc.candidate.end,
                confidence_bp: pc.candidate.confidence_bp,
                raw_logit: phase_candidate_raw_logit(inputs, &pc),
                passed_threshold: pc.passes_phase1,
                survived_arbitration: false,
            });
        }
        if pc.passes_phase1 {
            candidates_buf.push(pc.candidate);
        }
    };
    if let Some(r) = range {
        for &pc in &phase_bufs.phase_candidates[r] {
            push_pc(pc, candidates_buf, out_candidates);
        }
    } else {
        for pc in phase_bufs.phase_candidates.drain(..) {
            push_pc(pc, candidates_buf, out_candidates);
        }
    }

    let diag_bytes = calibration_candidates_bytes(out_candidates);
    driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, diag_bytes)?;

    let winners = resolve_conflicts(candidates_buf, accepted_spans, |id| {
        inputs.detector_key(id).unwrap_or_default()
    });
    driver.charge_buffers(
        phase_bufs,
        candidates_buf,
        accepted_spans,
        winners
            .len()
            .saturating_mul(size_of::<Candidate>())
            .saturating_add(diag_bytes),
    )?;
    if let Some(diag) = out_candidates.as_deref_mut() {
        sort_and_mark_survived_arbitration(&mut diag[field_diag_start..], &winners);
    }
    all_findings.extend(materialize_findings(inputs, winners));
    candidates_buf.clear();
    accepted_spans.clear();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_single_pass_record_scan<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    fields: &[RecordField<'_>],
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    mut out_candidates: Option<&mut Vec<CalibrationCandidate>>,
    driver: &mut D,
) -> Result<Vec<Finding>, DetectError> {
    let collect_subthreshold = out_candidates.is_some();
    let mut all_findings = Vec::new();
    if !inputs.has_any_custom_validator {
        for (idx, &field) in fields.iter().enumerate() {
            let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            phase_bufs.phase_candidates.clear();
            driver.collect_field(field_idx, field, collect_subthreshold, phase_bufs)?;
            if phase_bufs.phase_candidates.is_empty() {
                continue;
            }
            resolve_single_pass_field_candidates(
                inputs,
                phase_bufs,
                candidates_buf,
                accepted_spans,
                &mut out_candidates,
                &mut all_findings,
                driver,
                None,
            )?;
        }
        return Ok(all_findings);
    }

    for (idx, &field) in fields.iter().enumerate() {
        let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        let range_start = phase_bufs.phase_candidates.len();
        driver.collect_field(field_idx, field, collect_subthreshold, phase_bufs)?;
        let range_end = phase_bufs.phase_candidates.len();
        phase_bufs.field_ranges.push(range_start..range_end);
        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;
    }

    driver.flush_custom_validators(phase_bufs)?;
    driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;

    for range_idx in 0..phase_bufs.field_ranges.len() {
        let range = phase_bufs.field_ranges[range_idx].clone();
        if range.is_empty() {
            continue;
        }
        resolve_single_pass_field_candidates(
            inputs,
            phase_bufs,
            candidates_buf,
            accepted_spans,
            &mut out_candidates,
            &mut all_findings,
            driver,
            Some(range),
        )?;
    }
    Ok(all_findings)
}

fn resolve_phase1_field<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    field_idx: u32,
    range: Range<usize>,
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    driver: &mut D,
) -> Result<(), DetectError> {
    candidates_buf.clear();
    for pc in &phase_bufs.phase_candidates[range] {
        if !pc.rejected && pc.passes_phase1 {
            candidates_buf.push(pc.candidate);
        }
    }
    driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;
    if candidates_buf.is_empty() {
        return Ok(());
    }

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
    Ok(())
}

fn run_two_phase_phase1<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    fields: &[RecordField<'_>],
    collect_subthreshold: bool,
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    driver: &mut D,
) -> Result<(), DetectError> {
    if inputs.has_any_custom_validator {
        // Phase 1a: collect all fields and defer any CustomValidator nodes across the whole record.
        for (idx, &field) in fields.iter().enumerate() {
            let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            let range_start = phase_bufs.phase_candidates.len();
            driver.collect_field(field_idx, field, collect_subthreshold, phase_bufs)?;
            let range_end = phase_bufs.phase_candidates.len();
            phase_bufs.field_ranges.push(range_start..range_end);
            driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;
        }

        // Phase 1b: flush all CustomValidator batches once across the entire record before resolve_conflicts.
        driver.flush_custom_validators(phase_bufs)?;
        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;

        // Phase 1c: resolve conflicts per field and record Confirmed_1(i).
        for idx in 0..phase_bufs.field_ranges.len() {
            let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            let range = phase_bufs.field_ranges[idx].clone();
            resolve_phase1_field(
                inputs,
                field_idx,
                range,
                phase_bufs,
                candidates_buf,
                accepted_spans,
                driver,
            )?;
        }
    } else {
        for (idx, &field) in fields.iter().enumerate() {
            let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            let range_start = phase_bufs.phase_candidates.len();
            driver.collect_field(field_idx, field, collect_subthreshold, phase_bufs)?;
            let range_end = phase_bufs.phase_candidates.len();
            phase_bufs.field_ranges.push(range_start..range_end);
            resolve_phase1_field(
                inputs,
                field_idx,
                range_start..range_end,
                phase_bufs,
                candidates_buf,
                accepted_spans,
                driver,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn run_two_phase_record_scan<D: RecordScanDriver>(
    inputs: &ResolvedPlanInputs,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    phase_bufs: &mut RecordPhaseBuffers,
    candidates_buf: &mut Vec<Candidate>,
    accepted_spans: &mut Vec<(usize, usize)>,
    mut out_candidates: Option<&mut Vec<CalibrationCandidate>>,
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
            out_candidates,
            driver,
        );
    }

    let collect_subthreshold = out_candidates.is_some();
    let mut all_findings = Vec::new();
    run_two_phase_phase1(
        inputs,
        fields,
        collect_subthreshold,
        phase_bufs,
        candidates_buf,
        accepted_spans,
        driver,
    )?;

    phase_bufs.finalize_confirmed_counts();
    driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, 0)?;

    // Phase 2: apply 1-hop `peer_detector_weights` from `\bigcup_{j != i} Confirmed_1(j)` per column.
    for (idx, range) in phase_bufs.field_ranges.iter().enumerate() {
        if range.is_empty() {
            continue;
        }
        let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
        let field_diag_start = out_candidates.as_ref().map_or(0, |v| v.len());
        candidates_buf.clear();

        for pc in &phase_bufs.phase_candidates[range.clone()] {
            if pc.rejected {
                continue;
            }
            let mut cand = pc.candidate;
            let det_idx = cand.detector_id.as_usize();
            let (raw_logit, passed_threshold) = if det_idx < inputs.detectors.len() {
                if inputs.peer_entries[det_idx].is_empty() {
                    (pc.logit_base, pc.passes_phase1)
                } else {
                    let mut logit = pc.logit_base;
                    for &(peer_id, weight) in &inputs.peer_entries[det_idx] {
                        if phase_bufs.is_peer_confirmed_in_other_column(field_idx, peer_id) {
                            logit += weight;
                        }
                    }
                    let conf = sigmoid(logit);
                    let is_standalone = cand
                        .flags
                        .contains(ads_types::FindingFlags::EXTERNAL_ANALYZER);
                    let threshold = active_candidate_threshold(
                        &inputs.detectors[det_idx].detector,
                        profile,
                        is_standalone,
                    );
                    cand.confidence = conf;
                    cand.confidence_bp = confidence_to_bp(conf);
                    (logit, conf >= threshold)
                }
            } else {
                (USER_RULE_RAW_LOGIT, true)
            };

            if let Some(diag) = out_candidates.as_deref_mut() {
                diag.push(CalibrationCandidate {
                    detector_key: inputs
                        .detector_key(cand.detector_id)
                        .unwrap_or_default()
                        .to_owned(),
                    detector_id: cand.detector_id,
                    severity: cand.severity,
                    field_index: cand.field_index,
                    flags: cand.flags,
                    validator_strength: cand.strength,
                    start: cand.start,
                    end: cand.end,
                    confidence_bp: cand.confidence_bp,
                    raw_logit,
                    passed_threshold,
                    survived_arbitration: false,
                });
            }
            if passed_threshold {
                candidates_buf.push(cand);
            }
        }

        let diag_bytes = calibration_candidates_bytes(&out_candidates);
        driver.charge_buffers(phase_bufs, candidates_buf, accepted_spans, diag_bytes)?;
        let winners = resolve_conflicts(candidates_buf, accepted_spans, |id| {
            inputs.detector_key(id).unwrap_or_default()
        });
        driver.charge_buffers(
            phase_bufs,
            candidates_buf,
            accepted_spans,
            winners
                .len()
                .saturating_mul(size_of::<Candidate>())
                .saturating_add(diag_bytes),
        )?;
        if let Some(diag) = out_candidates.as_deref_mut() {
            sort_and_mark_survived_arbitration(&mut diag[field_diag_start..], &winners);
        }
        all_findings.extend(materialize_findings(inputs, winners));
        candidates_buf.clear();
        accepted_spans.clear();
    }

    Ok(all_findings)
}

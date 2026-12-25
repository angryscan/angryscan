//! Production synchronous detection coordinator (`RustEngine`, `DetectionPlan`,
//! `DetectionScratch`) backed by `ads-engine-rust` and optional
//! [`crate::contracts::CandidateBackend`]s.

mod analyzers;
mod compile;
mod scan_record;
mod scan_text;
mod scratch;
mod striped;

use std::collections::BTreeSet;
use std::sync::Arc;

use ads_engine_rust::{CandidateSpan, EngineScratch, ScanWindowContext};
use ads_pack::{Pack, PackSourceKind, ResolvedDetector};
use ads_types::{DetectorId, FindingFlags, Normalizer};
use ads_validate::{CustomValidator, ValidatorSpec, ValidatorStrength, Verdict, validate_chain};

use crate::contracts::{
    CandidateScanOutput, CandidateScratch, Engine, PlanOptions, RecordField, ScanOutput,
    ScanProfile, USER_RULE_RAW_LOGIT,
};
use crate::error::{DetectError, ScratchBudget};
use crate::plan_common::{
    ChainEvalOutcome, CustomBatchScratch, PhaseCandidate, ResolvedPlanInputs,
    active_candidate_threshold, bill_bytes, pre_evaluate_or_defer_chain,
};
use crate::resolver::Candidate;
use crate::scorer::{ContextScorer, compute_full_cell_llr, confidence_to_bp, sigmoid};
use crate::text::fold_lowercase_into;

use self::analyzers::{ActiveExternalSignal, mark_matching_signals_absorbed, match_external_llr};
use self::compile::CompiledExternalBackend;
use self::scratch::{
    ScratchCaches, bill_with_idle_caches, external_used_bytes_from, release_ctx_buf_if_over_budget,
    release_norm_buf_if_over_budget,
};

pub use compile::DetectionPlan;
pub use scan_record::{
    scan_record, scan_record_candidates_with_analyzers, scan_record_candidates_with_signals,
    scan_record_with_analyzers, scan_record_with_candidates, scan_record_with_profile,
    scan_record_with_signals,
};
pub use scan_text::{
    scan_text, scan_text_candidates_with_analyzers, scan_text_candidates_with_signals,
    scan_text_with_analyzers, scan_text_with_candidates, scan_text_with_profile,
    scan_text_with_signals,
};
pub use scratch::DetectionScratch;
pub use striped::{
    scan_text_striped, scan_text_striped_with_analyzers, scan_text_striped_with_profile,
    scan_window_candidates, scan_window_candidates_with_analyzers,
    scan_window_candidates_with_analyzers_and_core,
};

/// Production synchronous L1 detection engine powered by `ads-engine-rust`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustEngine;

impl RustEngine {
    /// Creates a new [`RustEngine`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Engine for RustEngine {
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

    fn compile_sources_with_options(
        &self,
        sources: &[(PackSourceKind, Arc<Pack>)],
        host_capabilities: &BTreeSet<String>,
        options: &PlanOptions,
    ) -> Result<Self::Program, DetectError> {
        DetectionPlan::from_sources_with_options(
            sources.iter().cloned(),
            host_capabilities,
            options,
        )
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

    fn scan_text_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scan_text_with_profile(program, scratch, text, profile, custom_validator)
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

    fn scan_record_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scan_record_with_profile(program, scratch, fields, profile, custom_validator)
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

    fn scan_text_striped_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        stripe_size: usize,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scan_text_striped_with_profile(
            program,
            scratch,
            text,
            stripe_size,
            profile,
            custom_validator,
        )
    }

    fn scan_text_with_candidates(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<CandidateScanOutput, DetectError> {
        scan_text_with_candidates(program, scratch, text, profile, custom_validator)
    }

    fn scan_record_with_candidates(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<CandidateScanOutput, DetectError> {
        scan_record_with_candidates(program, scratch, fields, profile, custom_validator)
    }
}

struct WindowEvalCtx<'a> {
    plan: &'a DetectionPlan,
    window_text: &'a str,
    window_offset: usize,
    window_is_bof: bool,
    window_is_eof: bool,
    field_index: Option<u32>,
    raw_field_name: Option<&'a str>,
    is_cell: bool,
    profile: ScanProfile,
}

const FAST_PREVALIDATE_MAX_SPAN_BYTES: usize = 128;

#[inline]
fn try_borrow_normalized(normalizer: Normalizer, input: &str) -> Option<&str> {
    match normalizer {
        Normalizer::Raw => Some(input),
        Normalizer::TrimWhitespace => Some(input.trim()),
        Normalizer::DigitsOnly => input
            .as_bytes()
            .iter()
            .all(u8::is_ascii_digit)
            .then_some(input),
        Normalizer::AsciiLower => {
            (!input.as_bytes().iter().any(u8::is_ascii_uppercase)).then_some(input)
        }
        Normalizer::StripSeparators => input
            .as_bytes()
            .iter()
            .all(u8::is_ascii_alphanumeric)
            .then_some(input),
        Normalizer::StripSeparatorsLower | Normalizer::UnicodeLowerCollapseWs => input
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            .then_some(input),
    }
}

fn normalize_into_scratch<'a>(
    normalizer: Normalizer,
    raw_span: &'a str,
    caches: &'a mut ScratchCaches,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_live_bytes: usize,
) -> Result<&'a [u8], DetectError> {
    if let Some(borrowed) = try_borrow_normalized(normalizer, raw_span) {
        bill_with_idle_caches(
            budget,
            peak_bytes,
            caches,
            base_live_bytes.saturating_add(borrowed.len()),
        )?;
        return Ok(borrowed.as_bytes());
    }

    if caches.norm_buf.capacity() > raw_span.len() {
        release_norm_buf_if_over_budget(
            &mut caches.norm_buf,
            base_live_bytes
                .saturating_add(caches.ctx_lower_buf.capacity())
                .saturating_add(caches.field_cache.byte_usage()),
            budget,
        );
    }
    let needed_norm_cap = caches.norm_buf.capacity().max(raw_span.len());
    if base_live_bytes
        .saturating_add(needed_norm_cap)
        .saturating_add(caches.ctx_lower_buf.capacity())
        .saturating_add(caches.field_cache.byte_usage())
        > budget.max_bytes
    {
        caches.ctx_lower_buf = Vec::new();
        if base_live_bytes
            .saturating_add(needed_norm_cap)
            .saturating_add(caches.field_cache.byte_usage())
            > budget.max_bytes
        {
            caches.field_cache.evict_entries_preserving_schema();
        }
    }
    bill_bytes(
        budget,
        peak_bytes,
        base_live_bytes
            .saturating_add(needed_norm_cap)
            .saturating_add(caches.ctx_lower_buf.capacity())
            .saturating_add(caches.field_cache.byte_usage()),
    )?;

    normalizer.normalize_into(raw_span, &mut caches.norm_buf);

    if base_live_bytes
        .saturating_add(caches.norm_buf.capacity())
        .saturating_add(caches.ctx_lower_buf.capacity())
        .saturating_add(caches.field_cache.byte_usage())
        > budget.max_bytes
    {
        caches.ctx_lower_buf = Vec::new();
        if base_live_bytes
            .saturating_add(caches.norm_buf.capacity())
            .saturating_add(caches.field_cache.byte_usage())
            > budget.max_bytes
        {
            caches.field_cache.evict_entries_preserving_schema();
        }
    }
    if let Err(err) = bill_bytes(
        budget,
        peak_bytes,
        base_live_bytes
            .saturating_add(caches.norm_buf.capacity())
            .saturating_add(caches.ctx_lower_buf.capacity())
            .saturating_add(caches.field_cache.byte_usage()),
    ) {
        caches.norm_buf = String::new();
        return Err(err);
    }

    Ok(caches.norm_buf.as_bytes())
}

#[allow(clippy::too_many_arguments)]
fn score_candidate_context(
    eval: &WindowEvalCtx<'_>,
    raw: CandidateSpan,
    scoring: &ads_pack::ScoringConfig,
    engine_peak: usize,
    caches: &mut ScratchCaches,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_other_bytes: usize,
) -> Result<f64, DetectError> {
    if scoring.context_weights.is_empty() {
        return Ok(0.0);
    }
    let ctx_slice = ContextScorer::context_slice(
        scoring,
        eval.window_text,
        raw.start,
        raw.end,
        eval.window_is_bof,
        eval.window_is_eof,
    );
    let base_live = engine_peak.saturating_add(base_other_bytes);
    if caches.ctx_lower_buf.capacity() > ctx_slice.text.len() {
        release_ctx_buf_if_over_budget(
            &mut caches.ctx_lower_buf,
            base_live
                .saturating_add(caches.norm_buf.capacity())
                .saturating_add(caches.field_cache.byte_usage()),
            budget,
        );
    }
    let needed_cap = caches.ctx_lower_buf.capacity().max(ctx_slice.text.len());
    if base_live
        .saturating_add(needed_cap)
        .saturating_add(caches.norm_buf.capacity())
        .saturating_add(caches.field_cache.byte_usage())
        > budget.max_bytes
    {
        caches.norm_buf = String::new();
        if base_live
            .saturating_add(needed_cap)
            .saturating_add(caches.field_cache.byte_usage())
            > budget.max_bytes
        {
            caches.field_cache.evict_entries_preserving_schema();
        }
    }
    bill_bytes(
        budget,
        peak_bytes,
        base_live
            .saturating_add(needed_cap)
            .saturating_add(caches.norm_buf.capacity())
            .saturating_add(caches.field_cache.byte_usage()),
    )?;
    if caches.ctx_lower_buf.capacity() < ctx_slice.text.len() {
        caches.ctx_lower_buf = Vec::with_capacity(ctx_slice.text.len());
    } else {
        caches.ctx_lower_buf.clear();
    }
    fold_lowercase_into(ctx_slice.text, &mut caches.ctx_lower_buf);
    if base_live
        .saturating_add(caches.ctx_lower_buf.capacity())
        .saturating_add(caches.norm_buf.capacity())
        .saturating_add(caches.field_cache.byte_usage())
        > budget.max_bytes
    {
        caches.norm_buf = String::new();
        if base_live
            .saturating_add(caches.ctx_lower_buf.capacity())
            .saturating_add(caches.field_cache.byte_usage())
            > budget.max_bytes
        {
            caches.field_cache.evict_entries_preserving_schema();
        }
    }
    if let Err(err) = bill_bytes(
        budget,
        peak_bytes,
        base_live
            .saturating_add(caches.ctx_lower_buf.capacity())
            .saturating_add(caches.norm_buf.capacity())
            .saturating_add(caches.field_cache.byte_usage()),
    ) {
        caches.ctx_lower_buf = Vec::new();
        return Err(err);
    }
    let folded_ctx = std::str::from_utf8(&caches.ctx_lower_buf).unwrap_or_default();
    Ok(eval.plan.inner.context_scorer.score_folded_window(
        raw.rule_index,
        folded_ctx,
        ctx_slice.left_edge_is_boundary,
        ctx_slice.right_edge_is_boundary,
    ))
}

#[derive(Clone, Copy)]
enum ScoreValidateOutcome {
    Rejected,
    Ready(PhaseCandidate),
    Deferred(PhaseCandidate),
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn score_and_validate_pack_candidate(
    eval: &WindowEvalCtx<'_>,
    rule_index: usize,
    span_start: usize,
    span_end: usize,
    from_recognizer: bool,
    raw_external_llr: f64,
    matched_rel_span: Option<(usize, usize)>,
    collect_subthreshold: bool,
    engine_peak: usize,
    caches: &mut ScratchCaches,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_other_bytes: usize,
    phase_candidate_idx: usize,
    custom_batch: &mut CustomBatchScratch,
) -> Result<ScoreValidateOutcome, DetectError> {
    let inputs = &eval.plan.inner.inputs;
    let abs_start = eval.window_offset + span_start;
    let abs_end = eval.window_offset + span_end;
    let resolved = &inputs.detectors[rule_index];
    let det = &resolved.detector;
    let val_meta = eval.plan.inner.detector_validation_meta[rule_index];
    let (active_validators, has_custom, strength_override, can_fast_prevalidate_rule) =
        if from_recognizer {
            (
                det.validators.as_slice(),
                inputs.has_custom_validator[rule_index],
                None,
                val_meta.fast_prevalidate_recognizer,
            )
        } else {
            let standalone_validators = det
                .external
                .as_ref()
                .map_or(&[][..], |e| e.standalone_validators.as_slice());
            let standalone_strength = det
                .external
                .as_ref()
                .and_then(|e| e.standalone_validator_strength);
            (
                standalone_validators,
                val_meta.standalone_has_custom,
                standalone_strength,
                val_meta.fast_prevalidate_standalone,
            )
        };

    let raw_span = &eval.window_text[span_start..span_end];
    let prevalidated = if !collect_subthreshold
        && !has_custom
        && can_fast_prevalidate_rule
        && raw_span.len() <= FAST_PREVALIDATE_MAX_SPAN_BYTES
    {
        let validation = {
            let normalized = normalize_into_scratch(
                det.normalizer,
                raw_span,
                caches,
                budget,
                peak_bytes,
                engine_peak
                    .saturating_add(base_other_bytes)
                    .saturating_add(custom_batch.byte_usage()),
            )?;
            validate_chain(
                active_validators,
                &det.key,
                normalized,
                Some(resolved.dictionaries()),
                None,
            )
        };
        if validation.verdict == Verdict::Fail {
            return Ok(ScoreValidateOutcome::Rejected);
        }
        Some(validation)
    } else {
        None
    };

    let field_llr = if inputs.detector_has_field_weights[rule_index]
        && let (Some(field_idx), Some(raw_name)) = (eval.field_index, eval.raw_field_name)
    {
        let used_without_field_cache = engine_peak
            .saturating_add(base_other_bytes)
            .saturating_add(custom_batch.byte_usage())
            .saturating_add(caches.ctx_lower_buf.capacity())
            .saturating_add(caches.norm_buf.capacity());
        caches.field_cache.score_field(
            &inputs.compiled_field_scoring[rule_index],
            field_idx,
            raw_name,
            inputs.has_any_field_token_weights,
            used_without_field_cache,
            budget,
            peak_bytes,
        )
    } else {
        0.0
    };
    let context_llr = score_candidate_context(
        eval,
        CandidateSpan {
            rule_index,
            start: span_start,
            end: span_end,
        },
        &det.scoring,
        engine_peak,
        caches,
        budget,
        peak_bytes,
        base_other_bytes.saturating_add(custom_batch.byte_usage()),
    )?;

    let (logit_base, threshold) = if from_recognizer {
        let full_cell_llr = if eval.is_cell {
            compute_full_cell_llr(&det.scoring, eval.window_text, span_start, span_end)
        } else {
            0.0
        };
        let positive_ext = raw_external_llr.max(0.0);
        let weighted_ext = positive_ext * det.scoring.external_llr_weight;
        let external_llr_contrib = if weighted_ext.is_finite() {
            weighted_ext
        } else {
            0.0
        };
        let logit = det.scoring.prior
            + det.scoring.pattern_llr
            + field_llr
            + context_llr
            + full_cell_llr
            + external_llr_contrib;
        (logit, active_candidate_threshold(det, eval.profile, false))
    } else {
        let external = det.external.as_ref();
        let prior = external
            .and_then(|e| e.standalone_prior)
            .unwrap_or(det.scoring.prior);
        let ext_weight = external
            .and_then(|e| e.standalone_llr_weight)
            .unwrap_or(det.scoring.external_llr_weight);
        let weighted_ext = raw_external_llr * ext_weight;
        let external_llr_contrib = if weighted_ext.is_finite() {
            weighted_ext
        } else {
            0.0
        };
        let logit = prior + context_llr + field_llr + external_llr_contrib;
        (logit, active_candidate_threshold(det, eval.profile, true))
    };

    let base_confidence = sigmoid(logit_base);
    let passes_phase1 = base_confidence >= threshold;

    let has_peers = eval.is_cell && !inputs.peer_entries[rule_index].is_empty();
    if !passes_phase1 && !collect_subthreshold {
        if !has_peers {
            return Ok(ScoreValidateOutcome::Rejected);
        }
        let max_possible = sigmoid(logit_base + inputs.positive_peer_boost_sum[rule_index]);
        if max_possible < threshold {
            return Ok(ScoreValidateOutcome::Rejected);
        }
    }

    let base_flags = if from_recognizer {
        FindingFlags::EMPTY
    } else {
        FindingFlags::EXTERNAL_ANALYZER
    };
    let base_candidate = Candidate {
        detector_id: resolved.id,
        severity: det.severity,
        field_index: eval.field_index,
        flags: base_flags,
        strength: ValidatorStrength::None,
        start: abs_start,
        end: abs_end,
        confidence: base_confidence,
        confidence_bp: confidence_to_bp(base_confidence),
    };

    if let Some(validation) = prevalidated {
        return Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
            candidate: Candidate {
                flags: base_candidate.flags | validation.flags,
                strength: strength_override.unwrap_or(validation.strength),
                ..base_candidate
            },
            logit_base,
            passes_phase1,
            rejected: false,
        }));
    }

    if active_validators.is_empty() {
        let transient_norm_len =
            try_borrow_normalized(det.normalizer, raw_span).map_or(raw_span.len(), str::len);
        let used_without_caches = engine_peak
            .saturating_add(base_other_bytes)
            .saturating_add(custom_batch.byte_usage())
            .saturating_add(transient_norm_len);
        bill_with_idle_caches(budget, peak_bytes, caches, used_without_caches)?;
        return Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
            candidate: Candidate {
                strength: strength_override.unwrap_or(ValidatorStrength::None),
                ..base_candidate
            },
            logit_base,
            passes_phase1,
            rejected: false,
        }));
    }

    validate_or_defer_pack_candidate(
        inputs,
        resolved,
        active_validators,
        has_custom,
        strength_override,
        matched_rel_span,
        raw_span,
        base_candidate,
        logit_base,
        passes_phase1,
        engine_peak,
        caches,
        budget,
        peak_bytes,
        base_other_bytes,
        phase_candidate_idx,
        custom_batch,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_or_defer_pack_candidate(
    inputs: &ResolvedPlanInputs,
    resolved: &ResolvedDetector,
    validators: &[ValidatorSpec],
    has_custom: bool,
    strength_override: Option<ValidatorStrength>,
    matched_rel_span: Option<(usize, usize)>,
    raw_span: &str,
    base_candidate: Candidate,
    logit_base: f64,
    passes_phase1: bool,
    engine_peak: usize,
    caches: &mut ScratchCaches,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_other_bytes: usize,
    phase_candidate_idx: usize,
    custom_batch: &mut CustomBatchScratch,
) -> Result<ScoreValidateOutcome, DetectError> {
    let det = &resolved.detector;
    let base_live = engine_peak
        .saturating_add(base_other_bytes)
        .saturating_add(custom_batch.byte_usage());

    if !has_custom {
        let validation = {
            let normalized = normalize_into_scratch(
                det.normalizer,
                raw_span,
                caches,
                budget,
                peak_bytes,
                base_live,
            )?;
            validate_chain(
                validators,
                &det.key,
                normalized,
                Some(resolved.dictionaries()),
                None,
            )
        };
        if validation.verdict == Verdict::Fail {
            return Ok(ScoreValidateOutcome::Rejected);
        }
        return Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
            candidate: Candidate {
                flags: base_candidate.flags | validation.flags,
                strength: strength_override.unwrap_or(validation.strength),
                ..base_candidate
            },
            logit_base,
            passes_phase1,
            rejected: false,
        }));
    }

    let chain_outcome = {
        let normalized = normalize_into_scratch(
            det.normalizer,
            raw_span,
            caches,
            budget,
            peak_bytes,
            base_live,
        )?;
        pre_evaluate_or_defer_chain(
            validators,
            inputs,
            &det.key,
            normalized,
            Some(resolved.dictionaries()),
            base_candidate,
            logit_base,
            passes_phase1,
            phase_candidate_idx,
            matched_rel_span,
            strength_override,
            custom_batch,
        )
    };
    match chain_outcome {
        ChainEvalOutcome::Rejected => Ok(ScoreValidateOutcome::Rejected),
        ChainEvalOutcome::Ready(strength, flags) => {
            let used_without_caches = engine_peak
                .saturating_add(base_other_bytes)
                .saturating_add(custom_batch.byte_usage());
            bill_with_idle_caches(budget, peak_bytes, caches, used_without_caches)?;
            Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
                candidate: Candidate {
                    flags: base_candidate.flags | flags,
                    strength: strength_override.unwrap_or(strength),
                    ..base_candidate
                },
                logit_base,
                passes_phase1,
                rejected: false,
            }))
        }
        ChainEvalOutcome::Deferred => {
            let used_without_caches = engine_peak
                .saturating_add(base_other_bytes)
                .saturating_add(custom_batch.byte_usage());
            bill_with_idle_caches(budget, peak_bytes, caches, used_without_caches)?;
            Ok(ScoreValidateOutcome::Deferred(PhaseCandidate {
                candidate: base_candidate,
                logit_base,
                passes_phase1,
                rejected: true,
            }))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_candidate_span(
    eval: &WindowEvalCtx<'_>,
    raw: CandidateSpan,
    active_signals: &mut [ActiveExternalSignal<'_>],
    collect_subthreshold: bool,
    engine_peak: usize,
    caches: &mut ScratchCaches,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_other_bytes: usize,
    phase_candidate_idx: usize,
    custom_batch: &mut CustomBatchScratch,
) -> Result<(ScoreValidateOutcome, bool), DetectError> {
    let inputs = &eval.plan.inner.inputs;
    let pack_count = inputs.detectors.len();
    let abs_start = eval.window_offset + raw.start;
    let abs_end = eval.window_offset + raw.end;

    if raw.rule_index >= pack_count {
        let sig_end = pack_count + inputs.user_signatures.len();
        let regex_end = sig_end + inputs.user_regexes.len();
        let id = DetectorId(u16::try_from(raw.rule_index).unwrap_or(DetectorId::MAX_ID));
        let severity = if raw.rule_index < sig_end {
            inputs.user_signatures[raw.rule_index - pack_count].severity
        } else if raw.rule_index < regex_end {
            inputs.user_regexes[raw.rule_index - sig_end].rule.severity
        } else {
            inputs.user_dictionaries[raw.rule_index - regex_end]
                .rule
                .severity
        };
        return Ok((
            ScoreValidateOutcome::Ready(PhaseCandidate {
                candidate: Candidate {
                    detector_id: id,
                    severity,
                    field_index: eval.field_index,
                    flags: FindingFlags::EMPTY,
                    strength: ValidatorStrength::None,
                    start: abs_start,
                    end: abs_end,
                    confidence: 1.0,
                    confidence_bp: 10_000,
                },
                logit_base: USER_RULE_RAW_LOGIT,
                passes_phase1: true,
                rejected: false,
            }),
            false,
        ));
    }

    let detector_id = inputs.detectors[raw.rule_index].id;
    let (raw_external_llr, has_signal_match) =
        match_external_llr(active_signals, detector_id, raw.start, raw.end);
    let matched_rel_span = has_signal_match.then_some((raw.start, raw.end));
    let outcome = score_and_validate_pack_candidate(
        eval,
        raw.rule_index,
        raw.start,
        raw.end,
        true,
        raw_external_llr,
        matched_rel_span,
        collect_subthreshold,
        engine_peak,
        caches,
        budget,
        peak_bytes,
        base_other_bytes,
        phase_candidate_idx,
        custom_batch,
    )?;
    if let ScoreValidateOutcome::Ready(pc) = outcome
        && pc.passes_phase1
        && let Some((rel_start, rel_end)) = matched_rel_span
    {
        mark_matching_signals_absorbed(active_signals, detector_id, rel_start, rel_end);
    }
    Ok((outcome, has_signal_match))
}

#[inline]
#[must_use]
fn contains_match_start(ctx: &ScanWindowContext<'_>, val_start: usize, val_end: usize) -> bool {
    if val_start >= ctx.core_range.start && val_start < ctx.core_range.end {
        return true;
    }
    val_start == val_end
        && val_start == ctx.text.len()
        && ctx.is_eof
        && ctx.core_range.end == ctx.text.len()
}

fn append_validated_external_spans(
    plan: &DetectionPlan,
    ext: &CompiledExternalBackend,
    win_ctx: &ScanWindowContext<'_>,
    raw_spans: &[CandidateSpan],
    merged_candidates: &mut Vec<CandidateSpan>,
) -> Result<(), DetectError> {
    for &raw in raw_spans {
        let plan_rule_idx = match ext.rule_to_plan.get(raw.rule_index) {
            None => {
                return Err(DetectError::InvalidArgument(format!(
                    "backend '{}' emitted out-of-range rule_index {} (claimed {})",
                    ext.backend_id,
                    raw.rule_index,
                    ext.rule_to_plan.len()
                )));
            }
            Some(None) => {
                return Err(DetectError::InvalidArgument(format!(
                    "backend '{}' emitted rejected rule_index {}",
                    ext.backend_id, raw.rule_index
                )));
            }
            Some(Some(plan_idx)) => *plan_idx,
        };
        if raw.start > raw.end
            || raw.end > win_ctx.text.len()
            || !win_ctx.text.is_char_boundary(raw.start)
            || !win_ctx.text.is_char_boundary(raw.end)
        {
            return Err(DetectError::InvalidArgument(format!(
                "backend '{}' emitted invalid UTF-8 span {}..{} for text len {}",
                ext.backend_id,
                raw.start,
                raw.end,
                win_ctx.text.len()
            )));
        }
        if !contains_match_start(win_ctx, raw.start, raw.end) {
            continue;
        }
        if let Some(boundary) = plan.inner.inputs.rule_boundary(plan_rule_idx)
            && !boundary.check_boundaries(
                win_ctx.text,
                raw.start,
                raw.end,
                win_ctx.is_bof,
                win_ctx.is_eof,
            )
        {
            continue;
        }
        merged_candidates.push(CandidateSpan {
            rule_index: plan_rule_idx,
            start: raw.start,
            end: raw.end,
        });
    }
    Ok(())
}

#[inline]
#[must_use]
fn rust_span_to_plan_index(plan: &DetectionPlan, rust_rule_index: usize) -> usize {
    let rust_det_count = plan.inner.rust_rule_to_plan.len();
    if rust_rule_index < rust_det_count {
        plan.inner.rust_rule_to_plan[rust_rule_index]
    } else {
        let user_offset = rust_rule_index - rust_det_count;
        let sig_count = plan.inner.inputs.user_signatures.len();
        if user_offset < sig_count {
            plan.inner.inputs.detectors.len() + user_offset
        } else {
            let dict_offset = user_offset - sig_count;
            plan.inner.inputs.detectors.len()
                + sig_count
                + plan.inner.inputs.user_regexes.len()
                + dict_offset
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_backends_for_window(
    plan: &DetectionPlan,
    engine_scratch: &mut EngineScratch,
    external_scratches: &mut [Box<dyn CandidateScratch>],
    ext_raw_buf: &mut Vec<CandidateSpan>,
    merged_candidates: &mut Vec<CandidateSpan>,
    win_ctx: &ScanWindowContext<'_>,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    caches: &mut ScratchCaches,
    shared_bytes: usize,
) -> Result<(usize, bool), DetectError> {
    plan.inner
        .engine_program
        .scan_window(engine_scratch, win_ctx)?;

    if plan.inner.external_backends.is_empty() {
        let used_without_caches = engine_scratch
            .window_peak_bytes()
            .saturating_add(shared_bytes);
        bill_with_idle_caches(budget, peak_bytes, caches, used_without_caches)?;
        return Ok((engine_scratch.current_used_bytes(), false));
    }

    merged_candidates.clear();
    for &span in engine_scratch.candidates() {
        merged_candidates.push(CandidateSpan {
            rule_index: rust_span_to_plan_index(plan, span.rule_index),
            start: span.start,
            end: span.end,
        });
    }

    for (idx, ext) in plan.inner.external_backends.iter().enumerate() {
        {
            let ext_scratch = &mut external_scratches[idx];
            ext_scratch.reset();
            ext_raw_buf.clear();
            ext.program
                .scan_window(ext_scratch.as_mut(), win_ctx, ext_raw_buf)?;
        }

        append_validated_external_spans(plan, ext, win_ctx, ext_raw_buf, merged_candidates)?;

        let used_during_ext = engine_scratch
            .window_peak_bytes()
            .saturating_add(external_used_bytes_from(
                external_scratches,
                ext_raw_buf,
                merged_candidates,
            ))
            .saturating_add(shared_bytes);
        bill_with_idle_caches(budget, peak_bytes, caches, used_during_ext)?;

        ext_raw_buf.clear();
        external_scratches[idx].reset();
    }

    merged_candidates.sort_unstable();
    merged_candidates.dedup();

    let ext_live = external_used_bytes_from(external_scratches, ext_raw_buf, merged_candidates);
    let used_without_caches = engine_scratch
        .window_peak_bytes()
        .saturating_add(ext_live)
        .saturating_add(shared_bytes);
    bill_with_idle_caches(budget, peak_bytes, caches, used_without_caches)?;

    Ok((
        engine_scratch.current_used_bytes().saturating_add(ext_live),
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::analyzers::{
        ANALYZER_MIN_RIGHT_PAD_BYTES, compute_analyzer_slice_bounds, run_analyzers_window_slice,
    };
    use super::*;
    use crate::contracts::{AnalyzerBackend, AnalyzerOutput, ExternalSpanSignal};
    use crate::plan_common::{
        DEFAULT_STANDALONE_MAX_MATCH_BYTES, FaultTracker, finalize_plan_inputs_for_test,
    };
    use ads_mask::{MaskConfig, MaskStrategy};
    use ads_pack::{
        ADSPACK_MAGIC, Detector, ExternalPolicy, Pack, PackLoadLimits, PackSourceKind,
        RecognizerSpec, ScoringConfig, TrustStore, compute_pack_key_id,
    };
    use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
    use ads_types::{Normalizer, Severity};
    use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
    use ciborium::cbor;
    use ed25519_dalek::{Signer, SigningKey};
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use std::collections::BTreeMap;

    fn dummy_pack() -> Arc<Pack> {
        let sk = SigningKey::from_bytes(&[99u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        let payload = cbor!({
            "pack_version" => "1.0.0",
            "detectors" => Vec::<ciborium::Value>::new(),
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);
        let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
        container.extend_from_slice(&header);
        container.extend_from_slice(&sig.to_bytes());
        container.extend_from_slice(&compressed);
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap())
    }

    struct StaticCv(Verdict);
    impl CustomValidator for StaticCv {
        fn validate_batch(
            &self,
            _plugin_id: &str,
            _detector_key: &str,
            _candidates: &[&[u8]],
            out_verdicts: &mut [Verdict],
        ) {
            out_verdicts.fill(self.0);
        }
    }

    struct StaticAnalyzer {
        key: &'static str,
    }
    impl AnalyzerBackend for StaticAnalyzer {
        fn analyze_text(&self, text: &str) -> AnalyzerOutput {
            AnalyzerOutput {
                signals: vec![ExternalSpanSignal {
                    detector_key: self.key.to_owned(),
                    start: 0,
                    end: text.len(),
                    field_index: None,
                    confidence_bp: 9500,
                    external_llr: 3.0,
                    boost_only: false,
                }],
                fault: None,
            }
        }
    }

    fn make_resolved_detector(
        key: &str,
        pattern: PatternSpec,
        external: Option<ExternalPolicy>,
    ) -> ResolvedDetector {
        ResolvedDetector {
            id: DetectorId(0),
            source: PackSourceKind::Builtin,
            source_pack: dummy_pack(),
            detector: Detector {
                id: DetectorId(0),
                key: key.to_owned(),
                version: semver::Version::new(1, 0, 0),
                severity: Severity::High,
                category: String::from("pii"),
                jurisdiction: String::from("global"),
                tags: Vec::new(),
                pattern,
                capabilities_required: Vec::new(),
                boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
                validators: Vec::new(),
                recognizer: RecognizerSpec::Regex,
                scoring: ScoringConfig {
                    prior: -1.0,
                    report_threshold: 0.5,
                    pattern_llr: 0.0,
                    left_ctx: 16,
                    right_ctx: 16,
                    context_weights: BTreeMap::new(),
                    field_weights: BTreeMap::new(),
                    full_cell_llr: 0.0,
                    field_token_weights: BTreeMap::new(),
                    peer_detector_weights: BTreeMap::new(),
                    high_recall_threshold: None,
                    external_llr_weight: 1.0,
                },
                mask_default: MaskConfig {
                    strategy: MaskStrategy::PreserveFormat,
                    keep_first: 2,
                    keep_last: 2,
                    mask_char: '*',
                },
                external,
            },
        }
    }

    #[test]
    fn deferred_standalone_ml_preserves_external_analyzer_flag_via_bitor() {
        let linear = LinearPattern::parse("NEVER_MATCH_XYZ").unwrap();
        let det = make_resolved_detector(
            "ner.deferred_ml",
            PatternSpec::Linear(linear),
            Some(ExternalPolicy {
                allow_standalone: true,
                standalone_validators: vec![ValidatorSpec::CustomValidator {
                    plugin_id: String::from("test.cv"),
                }],
                standalone_validator_strength: Some(ValidatorStrength::StructuralOrDictionary),
                ..ExternalPolicy::default()
            }),
        );
        let inputs = finalize_plan_inputs_for_test(vec![det]).unwrap();
        let plan = DetectionPlan::from_inputs_with_backends(inputs, &[]).unwrap();
        let mut scratch = plan
            .new_scratch(ScratchBudget::new(crate::DEFAULT_SCRATCH_MAX_BYTES).unwrap())
            .unwrap();
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(StaticAnalyzer {
            key: "ner.deferred_ml",
        });

        let cv_unk = StaticCv(Verdict::Unknown);
        let out_text = scan_text_with_analyzers(
            &plan,
            &mut scratch,
            "Сбербанк",
            ScanProfile::Balanced,
            Some(&cv_unk),
            &[Arc::clone(&analyzer)],
        )
        .unwrap();
        assert_eq!(out_text.findings.len(), 1);
        assert!(
            out_text.findings[0]
                .flags
                .contains(FindingFlags::EXTERNAL_ANALYZER | FindingFlags::UNVERIFIED_PLUGIN_ERROR)
        );
        assert_eq!(
            out_text.findings[0].validator_strength,
            ValidatorStrength::StructuralOrDictionary
        );

        let out_rec = scan_record_with_analyzers(
            &plan,
            &mut scratch,
            &[RecordField {
                name: "org",
                value: "Сбербанк",
            }],
            ScanProfile::Balanced,
            Some(&cv_unk),
            &[analyzer],
        )
        .unwrap();
        assert_eq!(out_rec.findings.len(), 1);
        assert!(
            out_rec.findings[0]
                .flags
                .contains(FindingFlags::EXTERNAL_ANALYZER | FindingFlags::UNVERIFIED_PLUGIN_ERROR)
        );
        assert_eq!(
            out_rec.findings[0].validator_strength,
            ValidatorStrength::StructuralOrDictionary
        );
    }

    #[test]
    fn non_linear_standalone_detector_uses_640_fallback_and_window_bounds() {
        let pcre_det = make_resolved_detector(
            "ner.nonlinear",
            PatternSpec::Pcre2 {
                raw_pattern: String::from("(?<=x)foo"),
                max_match_bytes: 0,
            },
            Some(ExternalPolicy {
                allow_standalone: true,
                ..ExternalPolicy::default()
            }),
        );
        let inputs = finalize_plan_inputs_for_test(vec![pcre_det]).unwrap();
        assert_eq!(
            inputs.max_standalone_match_bytes,
            DEFAULT_STANDALONE_MAX_MATCH_BYTES
        );
        assert!(inputs.max_left_ctx >= 16);
        assert!(inputs.max_right_ctx >= 16);
        assert!(inputs.max_match_bytes >= DEFAULT_STANDALONE_MAX_MATCH_BYTES);
    }

    #[test]
    fn mixed_linear_and_nonlinear_standalone_detectors_preserve_640_fallback() {
        let short_linear = LinearPattern::parse("SHORT_[A-Z]{1,10}").unwrap();
        let linear_det = make_resolved_detector(
            "ner.short_linear",
            PatternSpec::Linear(short_linear),
            Some(ExternalPolicy {
                allow_standalone: true,
                ..ExternalPolicy::default()
            }),
        );
        let pcre_det = make_resolved_detector(
            "ner.nonlinear",
            PatternSpec::Pcre2 {
                raw_pattern: String::from("(?<=x)foo"),
                max_match_bytes: 0,
            },
            Some(ExternalPolicy {
                allow_standalone: true,
                ..ExternalPolicy::default()
            }),
        );
        let inputs = finalize_plan_inputs_for_test(vec![linear_det, pcre_det]).unwrap();
        assert_eq!(
            inputs.max_standalone_match_bytes,
            DEFAULT_STANDALONE_MAX_MATCH_BYTES
        );
    }

    #[test]
    fn compute_analyzer_slice_bounds_multibyte_utf8_right_word_align_does_not_panic() {
        // Construct text where `raw_right` ends inside a Cyrillic word and
        // `pos + ANALYZER_WORD_ALIGN_MAX_BYTES` lands inside a 2-byte Cyrillic char
        // or a 3-byte UTF-8 punctuation char (`«`/`—`/`№`).
        let mut cyrillic_text = "a".repeat(20);
        // 128 B right pad + 64 B word align = 192 B; fill with Cyrillic + 3-byte chars.
        // Add an odd ASCII byte so 2-byte Cyrillic chars straddle even offsets like +64.
        cyrillic_text.push('x');
        for _ in 0..160 {
            cyrillic_text.push('Б'); // 2 bytes each
        }
        let core = 0..20;
        let bounds = compute_analyzer_slice_bounds(&cyrillic_text, &core, 0);
        assert!(cyrillic_text.is_char_boundary(bounds.start));
        assert!(cyrillic_text.is_char_boundary(bounds.end));
        assert!(bounds.end <= cyrillic_text.len());

        // 3-byte UTF-8 (`—`, `№`, `«`, `»`) right at `pos + 64`.
        let mut three_byte_text = "a".repeat(20);
        three_byte_text.push_str(&"б".repeat(65)); // 130 bytes (pos lands right inside or at boundary)
        three_byte_text.push_str(&"в".repeat(31)); // 62 bytes of alphanumeric after pos
        three_byte_text.push_str("№—«»"); // 3-byte chars straddling pos + 64
        three_byte_text.push_str("конец");
        for shift in 0..4 {
            let core_end = 20 + shift;
            if three_byte_text.is_char_boundary(core_end) {
                let b = compute_analyzer_slice_bounds(&three_byte_text, &(0..core_end), 0);
                assert!(three_byte_text.is_char_boundary(b.start));
                assert!(three_byte_text.is_char_boundary(b.end));
            }
        }
    }

    #[test]
    fn run_analyzers_window_slice_filters_out_of_slice_signals() {
        struct OutOfBoundsAnalyzer;
        impl AnalyzerBackend for OutOfBoundsAnalyzer {
            fn analyze_text(&self, text: &str) -> AnalyzerOutput {
                AnalyzerOutput {
                    signals: vec![
                        // Valid signal inside slice
                        ExternalSpanSignal {
                            detector_key: String::from("ner.oob"),
                            start: 0,
                            end: 4.min(text.len()),
                            field_index: None,
                            confidence_bp: 9500,
                            external_llr: 3.0,
                            boost_only: false,
                        },
                        // Out-of-slice signal (end > slice.len(), but would fit in full window_text)
                        ExternalSpanSignal {
                            detector_key: String::from("ner.oob"),
                            start: 0,
                            end: text.len() + 10,
                            field_index: None,
                            confidence_bp: 9500,
                            external_llr: 3.0,
                            boost_only: false,
                        },
                        // Inverted range (start > end)
                        ExternalSpanSignal {
                            detector_key: String::from("ner.oob"),
                            start: 4,
                            end: 2,
                            field_index: None,
                            confidence_bp: 9500,
                            external_llr: 3.0,
                            boost_only: false,
                        },
                    ],
                    fault: None,
                }
            }
        }

        let linear = LinearPattern::parse("NEVER_MATCH_OOB").unwrap();
        let det = make_resolved_detector(
            "ner.oob",
            PatternSpec::Linear(linear),
            Some(ExternalPolicy {
                allow_standalone: true,
                ..ExternalPolicy::default()
            }),
        );
        let inputs = finalize_plan_inputs_for_test(vec![det]).unwrap();
        let plan = DetectionPlan::from_inputs_with_backends(inputs, &[]).unwrap();
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(OutOfBoundsAnalyzer);
        let tracker = FaultTracker::new(None);
        // Make window_text much larger than slice_range so `text.len() + 10` would be <= window_text.len().
        let window_text = "a ".repeat(400);
        let core_range = 300..320;
        let signals =
            run_analyzers_window_slice(&plan, &[analyzer], &window_text, &core_range, &tracker);
        assert_eq!(signals.len(), 1);
        let slice_range = compute_analyzer_slice_bounds(
            &window_text,
            &core_range,
            plan.max_standalone_match_bytes(),
        );
        assert_eq!(signals[0].start, slice_range.start);
        assert_eq!(signals[0].end, slice_range.start + 4);
    }

    #[test]
    fn scan_text_striped_with_analyzers_guarantees_min_analyzer_padding_for_short_patterns() {
        use std::sync::Mutex;

        struct RecordingSliceLenAnalyzer {
            slices: Arc<Mutex<Vec<String>>>,
        }
        impl AnalyzerBackend for RecordingSliceLenAnalyzer {
            fn analyze_text(&self, text: &str) -> AnalyzerOutput {
                self.slices.lock().unwrap().push(text.to_owned());
                AnalyzerOutput {
                    signals: Vec::new(),
                    fault: None,
                }
            }
        }

        // Short linear boost-only detector: max_left_ctx=0, max_right_ctx=0, max_match_bytes=5,
        // max_standalone_match_bytes=0.
        let linear = LinearPattern::parse("TOKEN").unwrap();
        let mut det = make_resolved_detector("boost.short", PatternSpec::Linear(linear), None);
        det.detector.scoring.left_ctx = 0;
        det.detector.scoring.right_ctx = 0;
        let inputs = finalize_plan_inputs_for_test(vec![det]).unwrap();
        assert_eq!(inputs.max_left_ctx, 0);
        assert_eq!(inputs.max_right_ctx, 0);
        assert_eq!(inputs.max_standalone_match_bytes, 0);
        assert!(inputs.max_match_bytes < ANALYZER_MIN_RIGHT_PAD_BYTES);

        let plan = DetectionPlan::from_inputs_with_backends(inputs, &[]).unwrap();
        let mut scratch = plan
            .new_scratch(ScratchBudget::new(crate::DEFAULT_SCRATCH_MAX_BYTES).unwrap())
            .unwrap();
        let slices = Arc::new(Mutex::new(Vec::new()));
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(RecordingSliceLenAnalyzer {
            slices: Arc::clone(&slices),
        });

        // 3 stripes of 256 B each = 768 B total
        let text = "abcd ".repeat(160);
        let _ = scan_text_striped_with_analyzers(
            &plan,
            &mut scratch,
            &text,
            256,
            ScanProfile::Balanced,
            None,
            &[analyzer],
        )
        .unwrap();

        let recorded = slices.lock().unwrap();
        assert!(recorded.len() >= 3, "expected at least 3 stripes");
        // Middle stripe (index 1) has both left and right neighbors in `text`, so it must receive
        // stripe_size (~256 B) + ~128 B left pad + ~128 B right pad (> 256 + 200 B).
        assert!(
            recorded[1].len() >= 256 + 200,
            "middle stripe analyzer slice must include >=128 B left & right padding, got len={}",
            recorded[1].len()
        );
    }

    #[test]
    fn perf01_field_cache_zero_init_and_purges_across_schema_change_text_and_reset() {
        let linear = LinearPattern::parse(r"\d{4}").unwrap();
        let mut det = make_resolved_detector("test.pin", PatternSpec::Linear(linear), None);
        det.detector.scoring.prior = -1.0;
        det.detector.scoring.pattern_llr = 0.5;
        det.detector
            .scoring
            .field_token_weights
            .insert(String::from("pin"), 3.0);

        let inputs = finalize_plan_inputs_for_test(vec![det]).unwrap();
        let plan = DetectionPlan::from_inputs_with_backends(inputs, &[]).unwrap();
        let min_budget = ScratchBudget::new(crate::ADS_SCRATCH_MIN_BYTES).unwrap();
        let mut scratch = plan.new_scratch(min_budget).unwrap();

        // 0 B allocated for field_cache on new_scratch.
        assert_eq!(scratch.caches.field_cache.byte_usage(), 0);
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 0);

        // Clean/empty cells must NOT populate field_cache.
        let clean_row = [
            RecordField {
                name: "user_pin",
                value: "",
            },
            RecordField {
                name: "department_code",
                value: "FIN",
            },
        ];
        let out_clean = scan_record(&plan, &mut scratch, &clean_row, None).unwrap();
        assert_eq!(out_clean.findings.len(), 0);
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 0);
        assert_eq!(scratch.caches.field_cache.byte_usage(), 0);

        // Hit in col 0 populates ONLY col 0 in field_cache.
        let hit_row = [
            RecordField {
                name: "user_pin",
                value: "1234",
            },
            RecordField {
                name: "department_code",
                value: "FIN",
            },
        ];
        let out_hit = scan_record(&plan, &mut scratch, &hit_row, None).unwrap();
        assert_eq!(out_hit.findings.len(), 1);
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 1);
        assert!(scratch.caches.field_cache.byte_usage() > 0);
        assert!(scratch.peak_bytes() <= crate::ADS_SCRATCH_MIN_BYTES);

        // Schema change (different column name or count, e.g. next CSV object) purges old cache.
        let next_object_row = [
            RecordField {
                name: "other_col",
                value: "none",
            },
            RecordField {
                name: "department_code",
                value: "HR",
            },
        ];
        let _ = scan_record(&plan, &mut scratch, &next_object_row, None).unwrap();
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 0);
        assert_eq!(scratch.caches.field_cache.byte_usage(), 0);

        // Re-populate and verify scan_text and scratch.reset() both purge field_cache.
        let _ = scan_record(&plan, &mut scratch, &hit_row, None).unwrap();
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 1);
        let _ = scan_text(&plan, &mut scratch, "no hits", None).unwrap();
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 0);
        assert_eq!(scratch.caches.field_cache.byte_usage(), 0);

        let _ = scan_record(&plan, &mut scratch, &hit_row, None).unwrap();
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 1);
        scratch.reset();
        assert_eq!(scratch.caches.field_cache.cached_entry_count(), 0);
        assert_eq!(scratch.caches.field_cache.byte_usage(), 0);
    }

    #[test]
    fn perf01_nullable_empty_match_rule_is_not_short_circuited_on_empty_cell() {
        let nullable = LinearPattern::parse("a?").unwrap();
        assert_eq!(nullable.min_match_bytes(), 0);
        let mut det = make_resolved_detector("test.nullable", PatternSpec::Linear(nullable), None);
        det.detector.boundary = BoundaryRule::default();
        det.detector.scoring.prior = 1.0;
        det.detector.scoring.pattern_llr = 1.0;

        let inputs = finalize_plan_inputs_for_test(vec![det.clone()]).unwrap();
        assert!(inputs.has_any_empty_match_rule);

        let plan = DetectionPlan::from_inputs_with_backends(inputs, &[]).unwrap();
        let mut scratch = plan.new_scratch(ScratchBudget::default()).unwrap();

        let fields = [RecordField {
            name: "empty_cell",
            value: "",
        }];
        let out = scan_record(&plan, &mut scratch, &fields, None).unwrap();
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].start, 0);
        assert_eq!(out.findings[0].end, 0);
        assert_eq!(out.findings[0].field_index, Some(0));
    }

    #[test]
    fn perf01_finalize_confirmed_counts_preserves_confirmed_pairs_order_and_dedups() {
        use crate::plan_common::RecordPhaseBuffers;

        let mut bufs = RecordPhaseBuffers::default();
        let d1 = DetectorId(1);
        let d2 = DetectorId(2);
        let d3 = DetectorId(3);

        // Unsorted with duplicate (field_idx, det_id) and multi-column confirmations.
        bufs.confirmed_pairs.extend([
            (3, d2),
            (1, d1),
            (1, d1),
            (0, d2),
            (2, d1),
            (2, d3),
            (3, d2),
        ]);
        bufs.finalize_confirmed_counts();

        assert_eq!(
            bufs.confirmed_pairs,
            vec![(0, d2), (1, d1), (2, d1), (2, d3), (3, d2)]
        );
        assert_eq!(
            bufs.distinct_confirmed_counts,
            vec![(d1, 2), (d2, 2), (d3, 1)]
        );

        // d3 is ONLY in col 2 -> false for col 2, true for cols 0/1/3.
        assert!(!bufs.is_peer_confirmed_in_other_column(2, d3));
        assert!(bufs.is_peer_confirmed_in_other_column(0, d3));
        // d1 is in cols 1 and 2 -> true even for col 1 and col 2!
        assert!(bufs.is_peer_confirmed_in_other_column(1, d1));
        assert!(bufs.is_peer_confirmed_in_other_column(2, d1));
        assert!(!bufs.is_peer_confirmed_in_other_column(0, DetectorId(99)));
    }

    #[test]
    fn perf03_fast_l0_validator_classifier_excludes_all_heavy_and_custom_variants() {
        use super::compile::spec_is_fast_l0_validator;
        use ads_validate::{Base58Alphabet, TokenMatchMode};

        assert!(spec_is_fast_l0_validator(&ValidatorSpec::NotDegenerate));
        assert!(spec_is_fast_l0_validator(&ValidatorSpec::Luhn));
        assert!(spec_is_fast_l0_validator(&ValidatorSpec::Iso7064Mod97 {
            rotate_prefix: 4,
            expected_rem: 1,
        }));
        assert!(spec_is_fast_l0_validator(&ValidatorSpec::BinTableLookup {
            dict_ref: String::from("bins"),
            prefix_lens: None,
        }));

        let excluded = [
            ValidatorSpec::Bip39Checksum {
                dict_ref: String::from("bip39"),
            },
            ValidatorSpec::Base58Check {
                alphabet: Base58Alphabet::Bitcoin,
            },
            ValidatorSpec::DerAsn1Key,
            ValidatorSpec::PemBlock,
            ValidatorSpec::JwtHeader,
            ValidatorSpec::TokenSetCheck {
                dict_ref: String::from("toks"),
                match_mode: TokenMatchMode::All,
                token_indices: Vec::new(),
                case_fold: true,
                strip_punctuation: true,
                split_hyphenated: false,
                require_comma_after: None,
            },
            ValidatorSpec::CustomValidator {
                plugin_id: String::from("cv"),
            },
        ];

        for heavy in excluded {
            assert!(
                !spec_is_fast_l0_validator(&heavy),
                "expected {heavy:?} to be excluded from fast L0 pre-context validation"
            );
            assert!(!spec_is_fast_l0_validator(&ValidatorSpec::AllOf {
                validators: vec![ValidatorSpec::NotDegenerate, heavy.clone()],
            }));
            assert!(!spec_is_fast_l0_validator(&ValidatorSpec::AnyOf {
                validators: vec![ValidatorSpec::Luhn, heavy],
            }));
        }
    }

    #[test]
    fn perf03_prevalidation_respects_standalone_ml_bypass_subthreshold_and_norm_buf() {
        let linear = LinearPattern::parse(r"\d{4}-\d{4}-\d{4}-\d{4}").unwrap();
        let mut det = make_resolved_detector(
            "payment.card",
            PatternSpec::Linear(linear),
            Some(ExternalPolicy {
                allow_standalone: true,
                standalone_validators: Vec::new(),
                ..ExternalPolicy::default()
            }),
        );
        det.detector.normalizer = Normalizer::DigitsOnly;
        det.detector.validators = vec![ValidatorSpec::Luhn];
        det.detector.scoring.prior = -2.0;
        det.detector.scoring.pattern_llr = 0.0;
        det.detector
            .scoring
            .context_weights
            .insert(String::from("card"), 4.0);

        let inputs = finalize_plan_inputs_for_test(vec![det]).unwrap();
        let plan = DetectionPlan::from_inputs_with_backends(inputs, &[]).unwrap();
        assert!(plan.inner.detector_validation_meta[0].fast_prevalidate_recognizer);
        assert!(!plan.inner.detector_validation_meta[0].fast_prevalidate_standalone);

        let min_budget = ScratchBudget::new(crate::ADS_SCRATCH_MIN_BYTES).unwrap();
        let mut scratch = plan.new_scratch(min_budget).unwrap();
        assert_eq!(scratch.caches.norm_buf.capacity(), 0);
        assert_eq!(scratch.caches.ctx_lower_buf.capacity(), 0);

        // 1. Failing Luhn candidate short-circuits BEFORE context scoring (`ctx_lower_buf` stays 0 B).
        let fail_out = scan_text(&plan, &mut scratch, "card 4276-3800-1234-5670", None).unwrap();
        assert_eq!(fail_out.findings.len(), 0);
        assert_eq!(scratch.caches.ctx_lower_buf.capacity(), 0);
        assert!(scratch.caches.norm_buf.capacity() >= 19);
        assert!(scratch.peak_bytes() <= crate::ADS_SCRATCH_MIN_BYTES);

        // 2. Passing Luhn candidate scores context and emits finding without re-allocating.
        let ok_out = scan_text(&plan, &mut scratch, "card 4276-3800-1234-5679", None).unwrap();
        assert_eq!(ok_out.findings.len(), 1);
        assert!(scratch.caches.ctx_lower_buf.capacity() > 0);
        assert!(scratch.peak_bytes() <= crate::ADS_SCRATCH_MIN_BYTES);

        // 3. Standalone ML signal (`from_recognizer == false`) must NOT run `det.validators` (Luhn).
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(StaticAnalyzer {
            key: "payment.card",
        });
        let ml_out = scan_text_with_analyzers(
            &plan,
            &mut scratch,
            "NOTLUHNVAL",
            ScanProfile::Balanced,
            None,
            &[analyzer],
        )
        .unwrap();
        assert_eq!(ml_out.findings.len(), 1);
        assert!(
            ml_out.findings[0]
                .flags
                .contains(FindingFlags::EXTERNAL_ANALYZER)
        );

        // 4. `scan_text_with_candidates` (`collect_subthreshold == true`) still collects subthreshold valid Luhn.
        let sub_out = scan_text_with_candidates(
            &plan,
            &mut scratch,
            "no_keyword 4276-3800-1234-5679",
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        assert_eq!(sub_out.findings.len(), 0);
        assert_eq!(sub_out.candidates.len(), 1);
        assert!(!sub_out.candidates[0].passed_threshold);
    }
}

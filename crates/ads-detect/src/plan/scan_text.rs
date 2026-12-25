//! Contiguous UTF-8 text scanning entrypoints and single-window candidate collection.

use std::mem::size_of;
use std::ops::Range;
use std::sync::Arc;

use ads_engine_rust::{CandidateSpan, ScanWindowContext};
use ads_validate::CustomValidator;

use crate::contracts::{
    AnalyzerBackend, CalibrationCandidate, CandidateScanOutput, ExternalSpanSignal, ScanOutput,
    ScanProfile,
};
use crate::error::DetectError;
use crate::plan_common::{
    FaultTracker, PhaseCandidate, calibration_candidates_bytes, compute_shared_buffer_bytes,
    execute_custom_validator_batches, finish_pending_candidate, materialize_findings,
    phase_candidate_raw_logit, sort_and_mark_survived_arbitration,
};
use crate::resolver::{Candidate, resolve_conflicts};

use super::analyzers::{
    ActiveExternalSignal, mark_matching_signals_absorbed, prepare_active_signals,
    run_analyzers_text, select_deduped_standalone_signals,
};
use super::scratch::{bill_with_idle_caches, external_used_bytes_from};
use super::{
    DetectionPlan, DetectionScratch, ScoreValidateOutcome, WindowEvalCtx, eval_candidate_span,
    rust_span_to_plan_index, scan_backends_for_window, score_and_validate_pack_candidate,
};

fn record_ready_candidate(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    pc: PhaseCandidate,
    out_candidates: &mut Option<&mut Vec<CalibrationCandidate>>,
) -> Result<(), DetectError> {
    if let Some(diag) = out_candidates.as_deref_mut() {
        diag.push(CalibrationCandidate {
            detector_key: plan
                .inner
                .inputs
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
            raw_logit: phase_candidate_raw_logit(&plan.inner.inputs, &pc),
            passed_threshold: pc.passes_phase1,
            survived_arbitration: false,
        });
    }
    if pc.passes_phase1 {
        scratch.candidates.push(pc.candidate);
    }
    if pc.passes_phase1 || out_candidates.is_some() {
        let extra = calibration_candidates_bytes(out_candidates);
        scratch.charge_working_bytes(extra)?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::too_many_lines
)]
pub(super) fn collect_window_text_candidates(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window_text: &str,
    window_offset: usize,
    core_range: Range<usize>,
    is_bof: bool,
    is_eof: bool,
    profile: ScanProfile,
    tracker: &FaultTracker<'_>,
    external_signals: &[ExternalSpanSignal],
    mut out_candidates: Option<&mut Vec<CalibrationCandidate>>,
) -> Result<(), DetectError> {
    let collect_subthreshold = out_candidates.is_some();
    let win_ctx = ScanWindowContext {
        text: window_text,
        core_range,
        is_bof,
        is_eof,
        is_cell: false,
    };

    let shared_bytes = compute_shared_buffer_bytes(
        &scratch.phase_bufs,
        &scratch.candidates,
        &scratch.accepted_spans,
        scratch
            .custom_batch
            .byte_usage()
            .saturating_add(calibration_candidates_bytes(&out_candidates)),
    );
    let (engine_live, use_merged) = scan_backends_for_window(
        plan,
        &mut scratch.engine_scratch,
        &mut scratch.external_scratches,
        &mut scratch.ext_raw_buf,
        &mut scratch.merged_candidates,
        &win_ctx,
        scratch.budget,
        &mut scratch.peak_bytes,
        &mut scratch.caches,
        shared_bytes,
    )?;

    let eval = WindowEvalCtx {
        plan,
        window_text,
        window_offset,
        window_is_bof: is_bof,
        window_is_eof: is_eof,
        field_index: None,
        raw_field_name: None,
        is_cell: false,
        profile,
    };
    let mut active_signals = prepare_active_signals(plan, external_signals, window_text, None);

    let raw_len = if use_merged {
        scratch.merged_candidates.len()
    } else {
        scratch.engine_scratch.candidates().len()
    };
    for i in 0..raw_len {
        let raw = if use_merged {
            scratch.merged_candidates[i]
        } else {
            let span = scratch.engine_scratch.candidates()[i];
            CandidateSpan {
                rule_index: rust_span_to_plan_index(plan, span.rule_index),
                start: span.start,
                end: span.end,
            }
        };
        let diag_bytes = calibration_candidates_bytes(&out_candidates);
        let base_other = compute_shared_buffer_bytes(
            &scratch.phase_bufs,
            &scratch.candidates,
            &scratch.accepted_spans,
            diag_bytes,
        );
        let (outcome, _) = eval_candidate_span(
            &eval,
            raw,
            &mut active_signals,
            collect_subthreshold,
            engine_live,
            &mut scratch.caches,
            scratch.budget,
            &mut scratch.peak_bytes,
            base_other,
            0,
            &mut scratch.custom_batch,
        )?;
        if let ScoreValidateOutcome::Ready(pc) = outcome {
            record_ready_candidate(plan, scratch, pc, &mut out_candidates)?;
        }
    }

    // Flush deferred regex custom validators BEFORE evaluating standalone ML signals so
    // surviving deferred regex candidates absorb their matched ML signals and rejected ones do not.
    if !scratch.custom_batch.requests.is_empty() {
        flush_window_custom_validators(
            plan,
            scratch,
            tracker,
            &mut active_signals,
            out_candidates.as_deref_mut(),
        )?;
    }

    if !active_signals.is_empty() {
        let standalone_items = select_deduped_standalone_signals(
            plan,
            &active_signals,
            window_text,
            Some(&win_ctx.core_range),
            is_bof,
            is_eof,
        );
        for item in standalone_items {
            push_standalone_window_candidate(
                &eval,
                item,
                engine_live,
                scratch,
                out_candidates.as_deref_mut(),
            )?;
        }
    }

    if !scratch.custom_batch.requests.is_empty() {
        flush_window_custom_validators(plan, scratch, tracker, &mut [], out_candidates)?;
    }
    Ok(())
}

fn flush_window_custom_validators(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    tracker: &FaultTracker<'_>,
    active_signals: &mut [ActiveExternalSignal<'_>],
    mut out_candidates: Option<&mut Vec<CalibrationCandidate>>,
) -> Result<(), DetectError> {
    let ext_bytes = external_used_bytes_from(
        &scratch.external_scratches,
        &scratch.ext_raw_buf,
        &scratch.merged_candidates,
    );
    let diag_bytes = calibration_candidates_bytes(&out_candidates);
    let base_bytes = scratch
        .engine_scratch
        .current_used_bytes()
        .saturating_add(ext_bytes)
        .saturating_add(compute_shared_buffer_bytes(
            &scratch.phase_bufs,
            &scratch.candidates,
            &scratch.accepted_spans,
            diag_bytes,
        ));
    let budget = scratch.budget;
    let peak_bytes = &mut scratch.peak_bytes;
    let caches = &mut scratch.caches;
    execute_custom_validator_batches(
        &plan.inner.inputs,
        &mut scratch.custom_batch,
        tracker,
        |batch, extra| {
            let used = base_bytes
                .saturating_add(batch.byte_usage())
                .saturating_add(extra);
            bill_with_idle_caches(budget, peak_bytes, caches, used)
        },
    )?;
    for pending in &scratch.custom_batch.pending_candidates {
        if let Some((strength, flags)) = finish_pending_candidate(pending, &scratch.custom_batch) {
            let merged_flags = pending.candidate.flags | flags;
            if pending.passes_phase1
                && let Some((rel_start, rel_end)) = pending.matched_rel_span
            {
                mark_matching_signals_absorbed(
                    active_signals,
                    pending.candidate.detector_id,
                    rel_start,
                    rel_end,
                );
            }
            if let Some(diag) = out_candidates.as_deref_mut() {
                diag.push(CalibrationCandidate {
                    detector_key: plan
                        .inner
                        .inputs
                        .detector_key(pending.candidate.detector_id)
                        .unwrap_or_default()
                        .to_owned(),
                    detector_id: pending.candidate.detector_id,
                    severity: pending.candidate.severity,
                    field_index: pending.candidate.field_index,
                    flags: merged_flags,
                    validator_strength: strength,
                    start: pending.candidate.start,
                    end: pending.candidate.end,
                    confidence_bp: pending.candidate.confidence_bp,
                    raw_logit: pending.logit_base,
                    passed_threshold: pending.passes_phase1,
                    survived_arbitration: false,
                });
            }
            if pending.passes_phase1 {
                scratch.candidates.push(Candidate {
                    flags: merged_flags,
                    strength,
                    ..pending.candidate
                });
            }
        }
    }
    scratch.custom_batch.clear();
    let diag_bytes_after = calibration_candidates_bytes(&out_candidates);
    let live_after = scratch
        .engine_scratch
        .current_used_bytes()
        .saturating_add(ext_bytes)
        .saturating_add(compute_shared_buffer_bytes(
            &scratch.phase_bufs,
            &scratch.candidates,
            &scratch.accepted_spans,
            diag_bytes_after,
        ));
    scratch
        .custom_batch
        .release_if_over_budget(scratch.budget.max_bytes.saturating_sub(live_after));
    scratch.charge_working_bytes(diag_bytes_after)
}

fn push_standalone_window_candidate(
    eval: &WindowEvalCtx<'_>,
    item: &ActiveExternalSignal<'_>,
    engine_live: usize,
    scratch: &mut DetectionScratch,
    mut out_candidates: Option<&mut Vec<CalibrationCandidate>>,
) -> Result<(), DetectError> {
    let collect_subthreshold = out_candidates.is_some();
    let diag_bytes = calibration_candidates_bytes(&out_candidates);
    let base_other = compute_shared_buffer_bytes(
        &scratch.phase_bufs,
        &scratch.candidates,
        &scratch.accepted_spans,
        diag_bytes,
    );
    match score_and_validate_pack_candidate(
        eval,
        item.detector_id.as_usize(),
        item.sig.start,
        item.sig.end,
        false,
        item.ext_llr,
        None,
        collect_subthreshold,
        engine_live,
        &mut scratch.caches,
        scratch.budget,
        &mut scratch.peak_bytes,
        base_other,
        0,
        &mut scratch.custom_batch,
    )? {
        ScoreValidateOutcome::Ready(pc) => {
            record_ready_candidate(eval.plan, scratch, pc, &mut out_candidates)?;
        }
        ScoreValidateOutcome::Deferred(_) | ScoreValidateOutcome::Rejected => {}
    }
    Ok(())
}

/// Scans a contiguous UTF-8 `text` buffer using [`ScanProfile::Balanced`].
pub fn scan_text(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_text_with_profile(plan, scratch, text, ScanProfile::Balanced, custom_validator)
}

/// Scans a contiguous UTF-8 `text` buffer under the given [`ScanProfile`].
pub fn scan_text_with_profile(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_text_with_signals(plan, scratch, text, profile, custom_validator, &[])
}

/// Scans a contiguous UTF-8 `text` buffer under [`ScanProfile`], running external [`AnalyzerBackend`]s.
pub fn scan_text_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<ScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    let signals = run_analyzers_text(analyzers, text, &tracker);
    scan_text_with_signals_tracked(plan, scratch, text, profile, tracker, &signals)
}

/// Scans a contiguous UTF-8 `text` buffer under [`ScanProfile`] with precomputed [`ExternalSpanSignal`]s.
pub fn scan_text_with_signals(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    external_signals: &[ExternalSpanSignal],
) -> Result<ScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    scan_text_with_signals_tracked(plan, scratch, text, profile, tracker, external_signals)
}

/// Scans a contiguous UTF-8 `text` buffer under [`ScanProfile`], collecting all validated
/// candidates (including sub-threshold ones) for calibration diagnostics.
pub fn scan_text_with_candidates(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<CandidateScanOutput, DetectError> {
    scan_text_candidates_with_signals(plan, scratch, text, profile, custom_validator, &[])
}

/// Scans a contiguous UTF-8 `text` buffer under [`ScanProfile`] with [`AnalyzerBackend`]s,
/// collecting all validated candidates (including sub-threshold ones) for calibration diagnostics.
pub fn scan_text_candidates_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<CandidateScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    let signals = run_analyzers_text(analyzers, text, &tracker);
    scan_text_candidates_with_signals_tracked(plan, scratch, text, profile, tracker, &signals)
}

/// Scans a contiguous UTF-8 `text` buffer under [`ScanProfile`] with precomputed
/// [`ExternalSpanSignal`]s, collecting all validated candidates for calibration diagnostics.
pub fn scan_text_candidates_with_signals(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    external_signals: &[ExternalSpanSignal],
) -> Result<CandidateScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    scan_text_candidates_with_signals_tracked(
        plan,
        scratch,
        text,
        profile,
        tracker,
        external_signals,
    )
}

fn scan_text_with_signals_tracked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    tracker: FaultTracker<'_>,
    external_signals: &[ExternalSpanSignal],
) -> Result<ScanOutput, DetectError> {
    collect_window_text_candidates(
        plan,
        scratch,
        text,
        0,
        0..text.len(),
        true,
        true,
        profile,
        &tracker,
        external_signals,
        None,
    )?;

    let winners = resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
        plan.detector_key(id).unwrap_or_default()
    });
    scratch.charge_working_bytes(winners.len().saturating_mul(size_of::<Candidate>()))?;

    Ok(ScanOutput {
        findings: materialize_findings(&plan.inner.inputs, winners),
        plugin_faults: tracker.into_faults(),
    })
}

fn scan_text_candidates_with_signals_tracked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    tracker: FaultTracker<'_>,
    external_signals: &[ExternalSpanSignal],
) -> Result<CandidateScanOutput, DetectError> {
    let mut diag_candidates = Vec::new();
    collect_window_text_candidates(
        plan,
        scratch,
        text,
        0,
        0..text.len(),
        true,
        true,
        profile,
        &tracker,
        external_signals,
        Some(&mut diag_candidates),
    )?;

    let winners = resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
        plan.detector_key(id).unwrap_or_default()
    });
    scratch.charge_working_bytes(
        winners
            .len()
            .saturating_mul(size_of::<Candidate>())
            .saturating_add(
                diag_candidates
                    .len()
                    .saturating_mul(size_of::<CalibrationCandidate>()),
            ),
    )?;
    sort_and_mark_survived_arbitration(&mut diag_candidates, &winners);

    Ok(CandidateScanOutput {
        findings: materialize_findings(&plan.inner.inputs, winners),
        candidates: diag_candidates,
        plugin_faults: tracker.into_faults(),
    })
}

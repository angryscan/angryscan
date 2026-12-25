//! Structured record scanning (`scan_record*`) and two-phase peer-boost driver.

use std::sync::Arc;

use ads_engine_rust::{CandidateSpan, EngineScratch, ScanWindowContext};
use ads_validate::CustomValidator;

use crate::contracts::{
    AnalyzerBackend, CandidateScanOutput, CandidateScratch, ExternalSpanSignal, RecordField,
    ScanOutput, ScanProfile,
};
use crate::error::{DetectError, ScratchBudget};
use crate::plan_common::{
    CustomBatchScratch, FaultTracker, RecordPhaseBuffers, RecordScanDriver,
    compute_shared_buffer_bytes, execute_custom_validator_batches, finish_pending_candidate,
    run_two_phase_record_scan,
};
use crate::resolver::Candidate;

use super::analyzers::{
    ActiveExternalSignal, mark_matching_signals_absorbed, prepare_active_signals,
    run_analyzers_record, select_deduped_standalone_signals,
};
use super::scratch::{ScratchCaches, bill_with_idle_caches, external_used_bytes_from};
use super::{
    DetectionPlan, DetectionScratch, ScoreValidateOutcome, WindowEvalCtx, eval_candidate_span,
    rust_span_to_plan_index, scan_backends_for_window, score_and_validate_pack_candidate,
};

/// Scans a slice of named [`RecordField`] values using [`ScanProfile::Balanced`].
pub fn scan_record(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_record_with_profile(
        plan,
        scratch,
        fields,
        ScanProfile::Balanced,
        custom_validator,
    )
}

struct RustRecordDriver<'a> {
    plan: &'a DetectionPlan,
    engine_scratch: &'a mut EngineScratch,
    external_scratches: &'a mut [Box<dyn CandidateScratch>],
    ext_raw_buf: &'a mut Vec<CandidateSpan>,
    merged_candidates: &'a mut Vec<CandidateSpan>,
    caches: &'a mut ScratchCaches,
    custom_batch: &'a mut CustomBatchScratch,
    budget: ScratchBudget,
    peak_bytes: &'a mut usize,
    profile: ScanProfile,
    tracker: &'a FaultTracker<'a>,
    external_signals: &'a [ExternalSpanSignal],
}

impl RustRecordDriver<'_> {
    fn push_field_outcome(
        &mut self,
        outcome: ScoreValidateOutcome,
        engine_live: usize,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError> {
        let pc = match outcome {
            ScoreValidateOutcome::Rejected => return Ok(()),
            ScoreValidateOutcome::Ready(pc) | ScoreValidateOutcome::Deferred(pc) => pc,
        };
        phase_bufs.phase_candidates.push(pc);
        let used_without_caches = engine_live
            .saturating_add(phase_bufs.byte_usage())
            .saturating_add(self.custom_batch.byte_usage());
        bill_with_idle_caches(
            self.budget,
            self.peak_bytes,
            self.caches,
            used_without_caches,
        )
    }

    fn flush_custom_validators_with_signals(
        &mut self,
        phase_bufs: &mut RecordPhaseBuffers,
        mut active_signals: Option<&mut [ActiveExternalSignal<'_>]>,
    ) -> Result<(), DetectError> {
        if self.custom_batch.requests.is_empty() {
            return Ok(());
        }
        let ext_bytes = external_used_bytes_from(
            self.external_scratches,
            self.ext_raw_buf,
            self.merged_candidates,
        );
        let base_bytes = self
            .engine_scratch
            .current_used_bytes()
            .saturating_add(ext_bytes)
            .saturating_add(phase_bufs.byte_usage());
        let budget = self.budget;
        let peak_bytes = &mut *self.peak_bytes;
        let caches = &mut *self.caches;

        execute_custom_validator_batches(
            &self.plan.inner.inputs,
            self.custom_batch,
            self.tracker,
            |batch, extra| {
                let used = base_bytes
                    .saturating_add(batch.byte_usage())
                    .saturating_add(extra);
                bill_with_idle_caches(budget, peak_bytes, caches, used)
            },
        )?;

        for pending in &self.custom_batch.pending_candidates {
            if let Some((strength, flags)) = finish_pending_candidate(pending, self.custom_batch) {
                let pc = &mut phase_bufs.phase_candidates[pending.phase_candidate_idx];
                pc.candidate.strength = strength;
                pc.candidate.flags |= flags;
                pc.rejected = false;
                if pending.passes_phase1
                    && let Some((rel_start, rel_end)) = pending.matched_rel_span
                    && let Some(sigs) = active_signals.as_deref_mut()
                {
                    mark_matching_signals_absorbed(
                        sigs,
                        pending.candidate.detector_id,
                        rel_start,
                        rel_end,
                    );
                }
            }
        }
        self.custom_batch.clear();
        self.custom_batch
            .release_if_over_budget(self.budget.max_bytes.saturating_sub(base_bytes));
        Ok(())
    }
}

impl RecordScanDriver for RustRecordDriver<'_> {
    #[allow(clippy::too_many_lines)]
    fn collect_field(
        &mut self,
        field_idx: u32,
        field: RecordField<'_>,
        collect_subthreshold: bool,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError> {
        let mut active_signals = prepare_active_signals(
            self.plan,
            self.external_signals,
            field.value,
            Some(field_idx),
        );
        if field.value.is_empty()
            && !self.plan.inner.inputs.has_any_empty_match_rule
            && self.plan.inner.external_backends.is_empty()
            && active_signals.is_empty()
        {
            self.engine_scratch.reset();
            return Ok(());
        }

        let win_ctx = ScanWindowContext {
            text: field.value,
            core_range: 0..field.value.len(),
            is_bof: true,
            is_eof: true,
            is_cell: true,
        };
        let (engine_live, use_merged) = scan_backends_for_window(
            self.plan,
            self.engine_scratch,
            self.external_scratches,
            self.ext_raw_buf,
            self.merged_candidates,
            &win_ctx,
            self.budget,
            self.peak_bytes,
            self.caches,
            phase_bufs
                .byte_usage()
                .saturating_add(self.custom_batch.byte_usage()),
        )?;

        let eval = WindowEvalCtx {
            plan: self.plan,
            window_text: field.value,
            window_offset: 0,
            window_is_bof: true,
            window_is_eof: true,
            field_index: Some(field_idx),
            raw_field_name: Some(field.name),
            is_cell: true,
            profile: self.profile,
        };

        let raw_len = if use_merged {
            self.merged_candidates.len()
        } else {
            self.engine_scratch.candidates().len()
        };
        let mut had_deferred_signal_match = false;
        for i in 0..raw_len {
            let raw = if use_merged {
                self.merged_candidates[i]
            } else {
                let span = self.engine_scratch.candidates()[i];
                CandidateSpan {
                    rule_index: rust_span_to_plan_index(self.plan, span.rule_index),
                    start: span.start,
                    end: span.end,
                }
            };
            let base_phase = phase_bufs.byte_usage();
            let phase_idx = phase_bufs.phase_candidates.len();
            let (outcome, has_signal_match) = eval_candidate_span(
                &eval,
                raw,
                &mut active_signals,
                collect_subthreshold,
                engine_live,
                self.caches,
                self.budget,
                self.peak_bytes,
                base_phase,
                phase_idx,
                self.custom_batch,
            )?;
            if matches!(outcome, ScoreValidateOutcome::Deferred(_)) && has_signal_match {
                had_deferred_signal_match = true;
            }
            self.push_field_outcome(outcome, engine_live, phase_bufs)?;
        }

        if had_deferred_signal_match && !self.custom_batch.requests.is_empty() {
            self.flush_custom_validators_with_signals(phase_bufs, Some(&mut active_signals))?;
        }

        if !active_signals.is_empty() {
            let standalone_items = select_deduped_standalone_signals(
                self.plan,
                &active_signals,
                field.value,
                None,
                true,
                true,
            );
            for item in standalone_items {
                let base_phase = phase_bufs.byte_usage();
                let phase_idx = phase_bufs.phase_candidates.len();
                let outcome = score_and_validate_pack_candidate(
                    &eval,
                    item.detector_id.as_usize(),
                    item.sig.start,
                    item.sig.end,
                    false,
                    item.ext_llr,
                    None,
                    collect_subthreshold,
                    engine_live,
                    self.caches,
                    self.budget,
                    self.peak_bytes,
                    base_phase,
                    phase_idx,
                    self.custom_batch,
                )?;
                self.push_field_outcome(outcome, engine_live, phase_bufs)?;
            }
        }
        Ok(())
    }

    fn flush_custom_validators(
        &mut self,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError> {
        self.flush_custom_validators_with_signals(phase_bufs, None)
    }

    fn charge_buffers(
        &mut self,
        phase_bufs: &RecordPhaseBuffers,
        candidates_buf: &[Candidate],
        accepted_spans: &[(usize, usize)],
        extra_bytes: usize,
    ) -> Result<(), DetectError> {
        let ext_bytes = external_used_bytes_from(
            self.external_scratches,
            self.ext_raw_buf,
            self.merged_candidates,
        );
        let used_without_caches = self
            .engine_scratch
            .current_used_bytes()
            .saturating_add(ext_bytes)
            .saturating_add(compute_shared_buffer_bytes(
                phase_bufs,
                candidates_buf,
                accepted_spans,
                self.custom_batch.byte_usage().saturating_add(extra_bytes),
            ));
        bill_with_idle_caches(
            self.budget,
            self.peak_bytes,
            self.caches,
            used_without_caches,
        )
    }
}

/// Scans a slice of named [`RecordField`] values under the given [`ScanProfile`],
/// applying `full_cell_llr`, `field_weights`/`field_token_weights`, and two-phase 1-hop
/// `peer_detector_weights`.
pub fn scan_record_with_profile(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_record_with_signals(plan, scratch, fields, profile, custom_validator, &[])
}

/// Scans a slice of named [`RecordField`] values under [`ScanProfile`], running external [`AnalyzerBackend`]s.
pub fn scan_record_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<ScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset_for_record(fields);

    let tracker = FaultTracker::new(custom_validator);
    let signals = run_analyzers_record(analyzers, fields, &tracker);
    scan_record_with_signals_tracked(plan, scratch, fields, profile, tracker, &signals)
}

/// Scans a slice of named [`RecordField`] values under [`ScanProfile`] with precomputed [`ExternalSpanSignal`]s.
pub fn scan_record_with_signals(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    external_signals: &[ExternalSpanSignal],
) -> Result<ScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset_for_record(fields);

    let tracker = FaultTracker::new(custom_validator);
    scan_record_with_signals_tracked(plan, scratch, fields, profile, tracker, external_signals)
}

/// Scans a slice of named [`RecordField`] values under [`ScanProfile`], collecting all
/// validated candidates (including sub-threshold ones) for calibration diagnostics.
pub fn scan_record_with_candidates(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<CandidateScanOutput, DetectError> {
    scan_record_candidates_with_signals(plan, scratch, fields, profile, custom_validator, &[])
}

/// Scans a slice of named [`RecordField`] values under [`ScanProfile`] with [`AnalyzerBackend`]s,
/// collecting all validated candidates for calibration diagnostics.
pub fn scan_record_candidates_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<CandidateScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset_for_record(fields);

    let tracker = FaultTracker::new(custom_validator);
    let signals = run_analyzers_record(analyzers, fields, &tracker);
    scan_record_candidates_with_signals_tracked(plan, scratch, fields, profile, tracker, &signals)
}

/// Scans a slice of named [`RecordField`] values under [`ScanProfile`] with precomputed
/// [`ExternalSpanSignal`]s, collecting all validated candidates for calibration diagnostics.
pub fn scan_record_candidates_with_signals(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    external_signals: &[ExternalSpanSignal],
) -> Result<CandidateScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    scratch.reset_for_record(fields);

    let tracker = FaultTracker::new(custom_validator);
    scan_record_candidates_with_signals_tracked(
        plan,
        scratch,
        fields,
        profile,
        tracker,
        external_signals,
    )
}

fn scan_record_with_signals_tracked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    tracker: FaultTracker<'_>,
    external_signals: &[ExternalSpanSignal],
) -> Result<ScanOutput, DetectError> {
    let mut driver = RustRecordDriver {
        plan,
        engine_scratch: &mut scratch.engine_scratch,
        external_scratches: &mut scratch.external_scratches,
        ext_raw_buf: &mut scratch.ext_raw_buf,
        merged_candidates: &mut scratch.merged_candidates,
        caches: &mut scratch.caches,
        custom_batch: &mut scratch.custom_batch,
        budget: scratch.budget,
        peak_bytes: &mut scratch.peak_bytes,
        profile,
        tracker: &tracker,
        external_signals,
    };

    let findings = run_two_phase_record_scan(
        &plan.inner.inputs,
        fields,
        profile,
        &mut scratch.phase_bufs,
        &mut scratch.candidates,
        &mut scratch.accepted_spans,
        None,
        &mut driver,
    )?;

    Ok(ScanOutput {
        findings,
        plugin_faults: tracker.into_faults(),
    })
}

fn scan_record_candidates_with_signals_tracked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    tracker: FaultTracker<'_>,
    external_signals: &[ExternalSpanSignal],
) -> Result<CandidateScanOutput, DetectError> {
    let mut driver = RustRecordDriver {
        plan,
        engine_scratch: &mut scratch.engine_scratch,
        external_scratches: &mut scratch.external_scratches,
        ext_raw_buf: &mut scratch.ext_raw_buf,
        merged_candidates: &mut scratch.merged_candidates,
        caches: &mut scratch.caches,
        custom_batch: &mut scratch.custom_batch,
        budget: scratch.budget,
        peak_bytes: &mut scratch.peak_bytes,
        profile,
        tracker: &tracker,
        external_signals,
    };

    let mut diag_candidates = Vec::new();
    let findings = run_two_phase_record_scan(
        &plan.inner.inputs,
        fields,
        profile,
        &mut scratch.phase_bufs,
        &mut scratch.candidates,
        &mut scratch.accepted_spans,
        Some(&mut diag_candidates),
        &mut driver,
    )?;

    Ok(CandidateScanOutput {
        findings,
        candidates: diag_candidates,
        plugin_faults: tracker.into_faults(),
    })
}

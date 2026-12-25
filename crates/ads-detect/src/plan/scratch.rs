//! Per-worker mutable detection scratch space and working-buffer budget accounting.

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;
use std::mem::size_of;

use ads_engine_rust::{CandidateSpan, EngineScratch};

use crate::contracts::{CandidateScratch, Scratch};
use crate::error::{ADS_SCRATCH_MIN_BYTES, DetectError, ScratchBudget};
use crate::plan_common::{
    CustomBatchScratch, RecordPhaseBuffers, bill_bytes, compute_shared_buffer_bytes,
};
use crate::resolver::Candidate;

use super::DetectionPlan;

/// Per-worker mutable scratch buffers (`!Sync`), bound to a single [`DetectionPlan`].
pub struct DetectionScratch {
    pub(super) plan_id: u64,
    pub(super) budget: ScratchBudget,
    pub(super) engine_scratch: EngineScratch,
    pub(super) external_scratches: Vec<Box<dyn CandidateScratch>>,
    pub(super) ext_raw_buf: Vec<CandidateSpan>,
    pub(super) merged_candidates: Vec<CandidateSpan>,
    pub(super) ctx_lower_buf: Vec<u8>,
    pub(super) candidates: Vec<Candidate>,
    pub(super) accepted_spans: Vec<(usize, usize)>,
    pub(super) phase_bufs: RecordPhaseBuffers,
    pub(super) custom_batch: CustomBatchScratch,
    pub(super) peak_bytes: usize,
    _not_sync: PhantomData<Cell<()>>,
}

impl fmt::Debug for DetectionScratch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetectionScratch")
            .field("plan_id", &self.plan_id)
            .field("budget", &self.budget)
            .field("peak_bytes", &self.peak_bytes)
            .field("external_backends", &self.external_scratches.len())
            .finish_non_exhaustive()
    }
}

fn sum_external_scratch_bytes(scratches: &[Box<dyn CandidateScratch>]) -> usize {
    scratches
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.memory_bytes()))
}

pub(super) fn external_used_bytes_from(
    scratches: &[Box<dyn CandidateScratch>],
    ext_raw_buf: &[CandidateSpan],
    merged_candidates: &[CandidateSpan],
) -> usize {
    sum_external_scratch_bytes(scratches)
        .saturating_add(ext_raw_buf.len().saturating_mul(size_of::<CandidateSpan>()))
        .saturating_add(
            merged_candidates
                .len()
                .saturating_mul(size_of::<CandidateSpan>()),
        )
}

impl DetectionScratch {
    /// Creates a new [`DetectionScratch`] bound to `plan` and validated against `budget`.
    pub fn new(plan: &DetectionPlan, budget: ScratchBudget) -> Result<Self, DetectError> {
        let validated = ScratchBudget::new(budget.max_bytes)?;
        let mut external_scratches = Vec::with_capacity(plan.inner.external_backends.len());
        let mut ext_bytes = 0usize;
        for ext in &plan.inner.external_backends {
            let remaining_budget = ScratchBudget::new(
                validated
                    .max_bytes
                    .saturating_sub(ext_bytes)
                    .max(ADS_SCRATCH_MIN_BYTES),
            )?;
            let scratch = ext.program.new_scratch(remaining_budget)?;
            ext_bytes = ext_bytes.saturating_add(scratch.memory_bytes());
            if ext_bytes > validated.max_bytes {
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: ext_bytes,
                    limit: validated.max_bytes,
                });
            }
            external_scratches.push(scratch);
        }

        let remaining_for_rust = validated
            .max_bytes
            .saturating_sub(ext_bytes)
            .max(ADS_SCRATCH_MIN_BYTES);
        let engine_scratch = EngineScratch::new(&plan.inner.engine_program, remaining_for_rust)?;
        let initial_used = engine_scratch
            .current_used_bytes()
            .saturating_add(ext_bytes);
        if initial_used > validated.max_bytes {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: initial_used,
                limit: validated.max_bytes,
            });
        }
        let peak_bytes = engine_scratch.peak_bytes().saturating_add(ext_bytes);
        if peak_bytes > validated.max_bytes {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: peak_bytes,
                limit: validated.max_bytes,
            });
        }

        Ok(Self {
            plan_id: plan.plan_id(),
            budget: validated,
            engine_scratch,
            external_scratches,
            ext_raw_buf: Vec::new(),
            merged_candidates: Vec::new(),
            ctx_lower_buf: Vec::new(),
            candidates: Vec::new(),
            accepted_spans: Vec::new(),
            phase_bufs: RecordPhaseBuffers::default(),
            custom_batch: CustomBatchScratch::default(),
            peak_bytes,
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

    /// Returns the peak working-buffer byte usage observed across scans.
    #[must_use]
    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    /// Returns the current live working-buffer byte usage across all active backends and buffers.
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        self.engine_scratch
            .current_used_bytes()
            .saturating_add(external_used_bytes_from(
                &self.external_scratches,
                &self.ext_raw_buf,
                &self.merged_candidates,
            ))
            .saturating_add(compute_shared_buffer_bytes(
                &self.phase_bufs,
                &self.candidates,
                &self.accepted_spans,
                self.ctx_lower_buf
                    .capacity()
                    .saturating_add(self.custom_batch.byte_usage()),
            ))
    }

    /// Returns how many times `hybrid::dfa::DFA` fell back due to `MatchErrorKind::GaveUp`.
    #[must_use]
    pub const fn hybrid_gave_up_count(&self) -> u64 {
        self.engine_scratch.hybrid_gave_up_count()
    }

    /// Clears transient candidate and phase buffers while preserving allocated capacity
    /// that fits within the configured scratch budget.
    pub fn reset(&mut self) {
        self.engine_scratch.reset();
        for ext_scratch in &mut self.external_scratches {
            ext_scratch.reset();
        }
        self.ext_raw_buf.clear();
        self.merged_candidates.clear();
        self.ctx_lower_buf.clear();
        let base_used = self
            .engine_scratch
            .current_used_bytes()
            .saturating_add(sum_external_scratch_bytes(&self.external_scratches));
        release_ctx_buf_if_over_budget(&mut self.ctx_lower_buf, base_used, self.budget);
        self.candidates.clear();
        self.accepted_spans.clear();
        self.phase_bufs.clear();
        self.custom_batch.clear();
        self.custom_batch
            .release_if_over_budget(self.budget.max_bytes.saturating_sub(base_used));
    }

    pub(super) fn ensure_plan(&self, plan: &DetectionPlan) -> Result<(), DetectError> {
        if self.plan_id != plan.plan_id() {
            return Err(DetectError::PlanMismatch {
                expected_plan_id: plan.plan_id(),
                actual_plan_id: self.plan_id,
            });
        }
        Ok(())
    }

    pub(super) fn charge_working_bytes(&mut self, extra_bytes: usize) -> Result<(), DetectError> {
        let used_without_ctx = self
            .engine_scratch
            .current_used_bytes()
            .saturating_add(external_used_bytes_from(
                &self.external_scratches,
                &self.ext_raw_buf,
                &self.merged_candidates,
            ))
            .saturating_add(compute_shared_buffer_bytes(
                &self.phase_bufs,
                &self.candidates,
                &self.accepted_spans,
                self.custom_batch.byte_usage().saturating_add(extra_bytes),
            ));
        bill_with_idle_ctx_buf(
            self.budget,
            &mut self.peak_bytes,
            &mut self.ctx_lower_buf,
            used_without_ctx,
        )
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

pub(super) fn release_ctx_buf_if_over_budget(
    ctx_lower_buf: &mut Vec<u8>,
    used_without_ctx: usize,
    budget: ScratchBudget,
) {
    if ctx_lower_buf.capacity() > 0
        && used_without_ctx.saturating_add(ctx_lower_buf.capacity()) > budget.max_bytes
    {
        *ctx_lower_buf = Vec::new();
    }
}

pub(super) fn bill_with_idle_ctx_buf(
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    ctx_lower_buf: &mut Vec<u8>,
    used_without_ctx: usize,
) -> Result<(), DetectError> {
    release_ctx_buf_if_over_budget(ctx_lower_buf, used_without_ctx, budget);
    bill_bytes(
        budget,
        peak_bytes,
        used_without_ctx.saturating_add(ctx_lower_buf.capacity()),
    )
}

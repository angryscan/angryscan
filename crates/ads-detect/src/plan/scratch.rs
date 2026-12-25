//! Per-worker mutable detection scratch space and working-buffer budget accounting.

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;
use std::mem::size_of;

use ads_engine_rust::{CandidateSpan, EngineScratch};

use crate::contracts::{CandidateScratch, RecordField, Scratch};
use crate::error::{ADS_SCRATCH_MIN_BYTES, DetectError, ScratchBudget};
use crate::plan_common::{
    CustomBatchScratch, RecordPhaseBuffers, bill_bytes, compute_shared_buffer_bytes,
};
use crate::resolver::Candidate;
use crate::scorer::{CompiledFieldScoring, NormalizedFieldName};

use super::DetectionPlan;

const MAX_CACHED_FIELD_NAME_LEN: usize = 64;
const MAX_CACHED_FIELDS: usize = 32;
const MAX_FIELD_CACHE_BYTES: usize = 2048;
const EMPTY_FIELD_SLOT: u8 = u8::MAX;

struct CachedFieldEntry {
    field_idx: u32,
    raw_name: Box<str>,
    normalized: NormalizedFieldName,
}

fn upper_bound_token_count(name: &str) -> usize {
    if name.is_empty() {
        return 0;
    }
    let mut bound = 1usize;
    let mut prev_lower_or_digit = false;
    let mut prev_upper = false;
    for ch in name.chars() {
        if matches!(ch, '_' | '.' | '-' | '/') || ch.is_whitespace() {
            bound += 1;
            prev_lower_or_digit = false;
            prev_upper = false;
        } else if ch.is_uppercase() {
            if prev_lower_or_digit || prev_upper {
                bound += 1;
            }
            prev_lower_or_digit = false;
            prev_upper = true;
        } else {
            if prev_upper {
                bound += 1;
            }
            prev_lower_or_digit = ch.is_lowercase() || ch.is_numeric();
            prev_upper = false;
        }
    }
    bound
}

fn estimated_normalized_field_heap_bytes(raw_name: &str, with_tokens: bool) -> usize {
    let raw_box_bytes = raw_name.len();
    let folded_bytes = if raw_name.is_ascii() {
        raw_name.len()
    } else if raw_name.is_empty() {
        0
    } else {
        raw_name.len().saturating_mul(3).next_power_of_two()
    };
    let tokens_bytes = if !with_tokens || raw_name.is_empty() {
        0
    } else {
        let tok_bound = upper_bound_token_count(raw_name);
        let vec_cap = tok_bound.max(4).next_power_of_two();
        let chars_bound = if raw_name.is_ascii() {
            raw_name.len()
        } else {
            raw_name.len().saturating_mul(6)
        };
        vec_cap
            .saturating_mul(size_of::<String>())
            .saturating_add(chars_bound)
    };
    raw_box_bytes
        .saturating_add(folded_bytes)
        .saturating_add(tokens_bytes)
}

pub(super) struct FieldNameCache {
    schema_col_count: usize,
    slot_for_col: [u8; MAX_CACHED_FIELDS],
    entries: Vec<CachedFieldEntry>,
    entries_heap_bytes: usize,
}

impl Default for FieldNameCache {
    fn default() -> Self {
        Self {
            schema_col_count: 0,
            slot_for_col: [EMPTY_FIELD_SLOT; MAX_CACHED_FIELDS],
            entries: Vec::new(),
            entries_heap_bytes: 0,
        }
    }
}

impl FieldNameCache {
    #[inline]
    pub(super) fn byte_usage(&self) -> usize {
        self.entries
            .capacity()
            .saturating_mul(size_of::<CachedFieldEntry>())
            .saturating_add(self.entries_heap_bytes)
    }

    pub(super) fn clear_and_release(&mut self) {
        if self.entries.capacity() > 0 || self.schema_col_count != 0 {
            *self = Self::default();
        }
    }

    pub(super) fn evict_entries_preserving_schema(&mut self) {
        if self.entries.capacity() > 0 {
            self.slot_for_col = [EMPTY_FIELD_SLOT; MAX_CACHED_FIELDS];
            self.entries = Vec::new();
            self.entries_heap_bytes = 0;
        }
    }

    pub(super) fn prepare_for_record(&mut self, fields: &[RecordField<'_>], max_bytes: usize) {
        if self.entries.is_empty() {
            if self.entries.capacity() > 0 {
                self.entries = Vec::new();
            }
            self.schema_col_count = fields.len();
            return;
        }
        if fields.len() != self.schema_col_count
            || self.byte_usage() > max_bytes
            || !self.entries.iter().all(|entry| {
                fields
                    .get(entry.field_idx as usize)
                    .is_some_and(|f| f.name == &*entry.raw_name)
            })
        {
            *self = Self::default();
            self.schema_col_count = fields.len();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn score_field(
        &mut self,
        scoring: &CompiledFieldScoring,
        field_idx: u32,
        raw_name: &str,
        with_tokens: bool,
        used_without_field_cache: usize,
        budget: ScratchBudget,
        peak_bytes: &mut usize,
    ) -> f64 {
        let col_idx = field_idx as usize;
        if col_idx < MAX_CACHED_FIELDS {
            let slot = self.slot_for_col[col_idx];
            if slot != EMPTY_FIELD_SLOT {
                let entry = &self.entries[slot as usize];
                if &*entry.raw_name == raw_name {
                    return scoring.score(Some(&entry.normalized));
                }
            }
        } else if let Some(entry) = self
            .entries
            .iter()
            .find(|e| e.field_idx == field_idx && &*e.raw_name == raw_name)
        {
            return scoring.score(Some(&entry.normalized));
        }

        let normalized = NormalizedFieldName::new(raw_name, with_tokens);
        let score = scoring.score(Some(&normalized));

        if raw_name.len() <= MAX_CACHED_FIELD_NAME_LEN
            && self.entries.len() < MAX_CACHED_FIELDS
            && (col_idx >= MAX_CACHED_FIELDS || self.slot_for_col[col_idx] == EMPTY_FIELD_SLOT)
        {
            let entry_heap_bytes = estimated_normalized_field_heap_bytes(raw_name, with_tokens);
            let next_cap = if self.entries.len() < self.entries.capacity() {
                self.entries.capacity()
            } else if self.entries.capacity() == 0 {
                8
            } else {
                (self.entries.capacity() * 2).min(MAX_CACHED_FIELDS)
            };
            let projected_cache_bytes = next_cap
                .saturating_mul(size_of::<CachedFieldEntry>())
                .saturating_add(self.entries_heap_bytes)
                .saturating_add(entry_heap_bytes);
            let cache_cap = MAX_FIELD_CACHE_BYTES.min(budget.max_bytes / 2);

            if projected_cache_bytes <= cache_cap
                && used_without_field_cache.saturating_add(projected_cache_bytes)
                    <= budget.max_bytes
            {
                if self.entries.len() == self.entries.capacity() {
                    self.entries.reserve_exact(next_cap - self.entries.len());
                }
                let actual_cache_bytes = self
                    .entries
                    .capacity()
                    .saturating_mul(size_of::<CachedFieldEntry>())
                    .saturating_add(self.entries_heap_bytes)
                    .saturating_add(entry_heap_bytes);
                if actual_cache_bytes <= cache_cap
                    && used_without_field_cache.saturating_add(actual_cache_bytes)
                        <= budget.max_bytes
                {
                    let slot_idx = self.entries.len();
                    self.entries.push(CachedFieldEntry {
                        field_idx,
                        raw_name: Box::from(raw_name),
                        normalized,
                    });
                    self.entries_heap_bytes =
                        self.entries_heap_bytes.saturating_add(entry_heap_bytes);
                    if col_idx < MAX_CACHED_FIELDS {
                        self.slot_for_col[col_idx] =
                            u8::try_from(slot_idx).unwrap_or(EMPTY_FIELD_SLOT);
                    }
                    let total_used = used_without_field_cache.saturating_add(self.byte_usage());
                    if total_used > *peak_bytes {
                        *peak_bytes = total_used;
                    }
                } else if self.entries.is_empty() && self.entries.capacity() > 0 {
                    self.evict_entries_preserving_schema();
                }
            }
        }

        score
    }

    #[cfg(test)]
    pub(super) fn cached_entry_count(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Default)]
pub(super) struct ScratchCaches {
    pub(super) ctx_lower_buf: Vec<u8>,
    pub(super) norm_buf: String,
    pub(super) field_cache: FieldNameCache,
}

impl ScratchCaches {
    #[inline]
    pub(super) fn byte_usage(&self) -> usize {
        self.ctx_lower_buf
            .capacity()
            .saturating_add(self.norm_buf.capacity())
            .saturating_add(self.field_cache.byte_usage())
    }
}

/// Per-worker mutable scratch buffers (`!Sync`), bound to a single [`DetectionPlan`].
pub struct DetectionScratch {
    pub(super) plan_id: u64,
    pub(super) budget: ScratchBudget,
    pub(super) engine_scratch: EngineScratch,
    pub(super) external_scratches: Vec<Box<dyn CandidateScratch>>,
    pub(super) ext_raw_buf: Vec<CandidateSpan>,
    pub(super) merged_candidates: Vec<CandidateSpan>,
    pub(super) caches: ScratchCaches,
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
            caches: ScratchCaches::default(),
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
                self.caches
                    .byte_usage()
                    .saturating_add(self.custom_batch.byte_usage()),
            ))
    }

    /// Returns how many times `hybrid::dfa::DFA` fell back due to `MatchErrorKind::GaveUp`.
    #[must_use]
    pub const fn hybrid_gave_up_count(&self) -> u64 {
        self.engine_scratch.hybrid_gave_up_count()
    }

    fn reset_transient_buffers(&mut self) -> usize {
        self.engine_scratch.reset();
        for ext_scratch in &mut self.external_scratches {
            ext_scratch.reset();
        }
        self.ext_raw_buf.clear();
        self.merged_candidates.clear();
        self.caches.ctx_lower_buf.clear();
        self.caches.norm_buf.clear();
        let base_used = self
            .engine_scratch
            .current_used_bytes()
            .saturating_add(sum_external_scratch_bytes(&self.external_scratches));
        release_ctx_buf_if_over_budget(&mut self.caches.ctx_lower_buf, base_used, self.budget);
        release_norm_buf_if_over_budget(
            &mut self.caches.norm_buf,
            base_used.saturating_add(self.caches.ctx_lower_buf.capacity()),
            self.budget,
        );
        self.candidates.clear();
        self.accepted_spans.clear();
        self.phase_bufs.clear();
        self.custom_batch.clear();
        self.custom_batch
            .release_if_over_budget(self.budget.max_bytes.saturating_sub(base_used));
        base_used
    }

    /// Clears transient candidate and phase buffers while preserving allocated capacity
    /// that fits within the configured scratch budget.
    pub fn reset(&mut self) {
        self.caches.field_cache.clear_and_release();
        let _ = self.reset_transient_buffers();
    }

    pub(super) fn reset_for_record(&mut self, fields: &[RecordField<'_>]) {
        let base_used = self.reset_transient_buffers();
        let remaining_for_field_cache = self.budget.max_bytes.saturating_sub(
            base_used
                .saturating_add(self.caches.ctx_lower_buf.capacity())
                .saturating_add(self.caches.norm_buf.capacity()),
        );
        self.caches
            .field_cache
            .prepare_for_record(fields, remaining_for_field_cache);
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
        let used_without_caches = self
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
        bill_with_idle_caches(
            self.budget,
            &mut self.peak_bytes,
            &mut self.caches,
            used_without_caches,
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

pub(super) fn release_norm_buf_if_over_budget(
    norm_buf: &mut String,
    used_without_norm: usize,
    budget: ScratchBudget,
) {
    if norm_buf.capacity() > 0
        && used_without_norm.saturating_add(norm_buf.capacity()) > budget.max_bytes
    {
        *norm_buf = String::new();
    }
}

pub(super) fn release_idle_caches_if_over_budget(
    caches: &mut ScratchCaches,
    used_without_caches: usize,
    budget: ScratchBudget,
) {
    if used_without_caches.saturating_add(caches.byte_usage()) > budget.max_bytes {
        release_ctx_buf_if_over_budget(
            &mut caches.ctx_lower_buf,
            used_without_caches
                .saturating_add(caches.norm_buf.capacity())
                .saturating_add(caches.field_cache.byte_usage()),
            budget,
        );
        release_norm_buf_if_over_budget(
            &mut caches.norm_buf,
            used_without_caches
                .saturating_add(caches.ctx_lower_buf.capacity())
                .saturating_add(caches.field_cache.byte_usage()),
            budget,
        );
        if used_without_caches.saturating_add(caches.byte_usage()) > budget.max_bytes {
            caches.field_cache.evict_entries_preserving_schema();
        }
    }
}

pub(super) fn bill_with_idle_caches(
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    caches: &mut ScratchCaches,
    used_without_caches: usize,
) -> Result<(), DetectError> {
    release_idle_caches_if_over_budget(caches, used_without_caches, budget);
    bill_bytes(
        budget,
        peak_bytes,
        used_without_caches.saturating_add(caches.byte_usage()),
    )
}

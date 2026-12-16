//! Production synchronous detection coordinator (`RustEngine`, `DetectionPlan`,
//! `DetectionScratch`) backed by `ads-engine-rust` and optional [`CandidateBackend`]s.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;
use std::mem::size_of;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_engine_rust::{
    CandidateSpan, EngineProgram, EngineScratch, ScanWindowContext, UserSignatureInput,
};
use ads_pack::{OverlayDiagnostic, Pack, PackSourceKind, ResolvedCatalog, ResolvedDetector};
use ads_types::{DetectorId, FindingFlags, split_utf8_overlap_windows};
use ads_validate::{CustomValidator, ValidatorStrength, Verdict, validate_chain};

use crate::contracts::{
    AnalyzerBackend, CalibrationCandidate, CandidateBackend, CandidateProgram, CandidateRule,
    CandidateScanOutput, CandidateScratch, CompiledUserRegex, Engine, ExternalSpanSignal,
    PlanOptions, Program, RecordField, ScanOutput, ScanProfile, Scratch, USER_RULE_RAW_LOGIT,
    UserSignature, WindowScanOutput, WindowSlice,
};
use crate::error::{ADS_SCRATCH_MIN_BYTES, DetectError, ScratchBudget};
use crate::plan_common::{
    ChainEvalOutcome, CustomBatchScratch, FaultTracker, PhaseCandidate, RecordPhaseBuffers,
    RecordScanDriver, ResolvedPlanInputs, bill_bytes, build_plan_inputs,
    build_plan_inputs_from_catalog, calibration_candidates_bytes, compute_shared_buffer_bytes,
    execute_custom_validator_batches, finish_pending_candidate, materialize_findings,
    phase_candidate_raw_logit, pre_evaluate_or_defer_chain, run_two_phase_record_scan,
    sort_and_mark_survived_arbitration,
};
use crate::resolver::{
    Candidate, StreamCandidate, resolve_closed_components_before, resolve_conflicts, spans_overlap,
};
use crate::rust_backend::compile_engine_program;
use crate::scorer::{
    ContextScorer, NormalizedFieldName, active_threshold, compute_full_cell_llr, confidence_to_bp,
    sigmoid,
};
use crate::text::fold_lowercase_into;

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

struct CompiledExternalBackend {
    backend_id: String,
    program: Box<dyn CandidateProgram>,
    rule_to_plan: Vec<usize>,
}

impl fmt::Debug for CompiledExternalBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledExternalBackend")
            .field("backend_id", &self.backend_id)
            .field("claimed_rules", &self.rule_to_plan.len())
            .field("scratch_bytes", &self.program.scratch_bytes())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct DetectionPlanInner {
    plan_id: u64,
    inputs: ResolvedPlanInputs,
    engine_program: EngineProgram,
    rust_rule_to_plan: Vec<usize>,
    external_backends: Vec<CompiledExternalBackend>,
    context_scorer: ContextScorer,
}

/// Immutable compiled production detection plan (`Send + Sync`) backed by `ads-engine-rust`
/// and optional external [`CandidateBackend`]s.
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
        let owned: Vec<(PackSourceKind, Arc<Pack>)> = sources.into_iter().collect();
        Self::from_sources_with_options(owned, host_capabilities, &PlanOptions::default())
    }

    /// Compiles a [`DetectionPlan`] across `sources` with [`PlanOptions`] filtering and `UserSignature`s.
    pub fn from_sources_with_options<I>(
        sources: I,
        host_capabilities: &BTreeSet<String>,
        options: &PlanOptions,
    ) -> Result<Self, DetectError>
    where
        I: IntoIterator<Item = (PackSourceKind, Arc<Pack>)>,
    {
        Self::from_sources_with_backends(sources, host_capabilities, options, &[])
    }

    /// Compiles a [`DetectionPlan`] across `sources` with [`PlanOptions`] and external
    /// [`CandidateBackend`]s using first-claim hybrid rule partitioning and pure-Rust fallback.
    pub fn from_sources_with_backends<I>(
        sources: I,
        host_capabilities: &BTreeSet<String>,
        options: &PlanOptions,
        backends: &[Arc<dyn CandidateBackend>],
    ) -> Result<Self, DetectError>
    where
        I: IntoIterator<Item = (PackSourceKind, Arc<Pack>)>,
    {
        let owned: Vec<(PackSourceKind, Arc<Pack>)> = sources.into_iter().collect();
        let inputs = build_plan_inputs(&owned, host_capabilities, options)?;
        Self::from_inputs_with_backends(inputs, backends)
    }

    /// Wraps a pre-resolved [`Arc<ResolvedCatalog>`] into a [`DetectionPlan`].
    #[allow(clippy::needless_pass_by_value)]
    pub fn from_catalog(catalog: Arc<ResolvedCatalog>) -> Result<Self, DetectError> {
        Self::from_catalog_with_backends(catalog, &[])
    }

    /// Wraps a pre-resolved [`Arc<ResolvedCatalog>`] into a [`DetectionPlan`] with external
    /// [`CandidateBackend`]s using first-claim hybrid rule partitioning and pure-Rust fallback.
    #[allow(clippy::needless_pass_by_value)]
    pub fn from_catalog_with_backends(
        catalog: Arc<ResolvedCatalog>,
        backends: &[Arc<dyn CandidateBackend>],
    ) -> Result<Self, DetectError> {
        let inputs = build_plan_inputs_from_catalog(&catalog)?;
        Self::from_inputs_with_backends(inputs, backends)
    }

    fn from_inputs_with_backends(
        inputs: ResolvedPlanInputs,
        backends: &[Arc<dyn CandidateBackend>],
    ) -> Result<Self, DetectError> {
        let mut ext_buckets: Vec<Vec<(usize, CandidateRule<'_>)>> =
            vec![Vec::new(); backends.len()];
        let mut rust_rules: Vec<CandidateRule<'_>> = Vec::new();
        let mut rust_rule_to_plan: Vec<usize> = Vec::new();

        for (plan_idx, resolved) in inputs.detectors.iter().enumerate() {
            let rule = CandidateRule::Pack(resolved);
            if let Some(b_idx) = backends.iter().position(|b| b.claim_rule(rule)) {
                ext_buckets[b_idx].push((plan_idx, rule));
            } else {
                rust_rule_to_plan.push(plan_idx);
                rust_rules.push(rule);
            }
        }

        let regex_base = inputs.detectors.len() + inputs.user_signatures.len();
        for (offset, compiled) in inputs.user_regexes.iter().enumerate() {
            let plan_idx = regex_base + offset;
            let rule = CandidateRule::UserRegex(compiled);
            if let Some(b_idx) = backends.iter().position(|b| b.claim_rule(rule)) {
                ext_buckets[b_idx].push((plan_idx, rule));
            } else {
                rust_rule_to_plan.push(plan_idx);
                rust_rules.push(rule);
            }
        }

        let mut external_backends = Vec::new();
        for (b_idx, bucket) in ext_buckets.into_iter().enumerate() {
            if bucket.is_empty() {
                continue;
            }
            let rule_to_plan: Vec<usize> = bucket.iter().map(|(idx, _)| *idx).collect();
            let claimed: Vec<CandidateRule<'_>> = bucket.into_iter().map(|(_, r)| r).collect();
            let program = backends[b_idx].compile(&claimed)?;
            external_backends.push(CompiledExternalBackend {
                backend_id: backends[b_idx].backend_id().to_owned(),
                program,
                rule_to_plan,
            });
        }

        let user_sigs: Vec<UserSignatureInput<'_>> = inputs
            .user_signatures
            .iter()
            .map(|s| UserSignatureInput {
                literal: &s.literal,
                boundary_mode: s.boundary_mode,
                case_insensitive: s.case_insensitive,
            })
            .collect();

        let engine_program = compile_engine_program(&rust_rules, &user_sigs)?;
        let context_scorer =
            ContextScorer::build(&inputs.detectors).map_err(DetectError::InvalidArgument)?;
        let plan_id = NEXT_PLAN_ID.fetch_add(1, Ordering::Relaxed);

        Ok(Self {
            inner: Arc::new(DetectionPlanInner {
                plan_id,
                inputs,
                engine_program,
                rust_rule_to_plan,
                external_backends,
                context_scorer,
            }),
        })
    }

    /// Allocates a new [`DetectionScratch`] bound to this plan under `budget`.
    pub fn new_scratch(&self, budget: ScratchBudget) -> Result<DetectionScratch, DetectError> {
        DetectionScratch::new(self, budget)
    }

    /// Returns the unique runtime identifier of this plan.
    #[must_use]
    pub fn plan_id(&self) -> u64 {
        self.inner.plan_id
    }

    /// Returns the number of active detectors (pack detectors + user signatures) in this plan.
    #[must_use]
    pub fn detector_count(&self) -> usize {
        self.inner.inputs.detector_count()
    }

    /// Looks up an active detector's dense [`DetectorId`] by canonical `key`.
    #[must_use]
    pub fn find_detector(&self, key: &str) -> Option<DetectorId> {
        self.inner.inputs.find_detector(key)
    }

    /// Returns the canonical detector key for an active [`DetectorId`].
    #[must_use]
    pub fn detector_key(&self, id: DetectorId) -> Option<&str> {
        self.inner.inputs.detector_key(id)
    }

    /// Returns the [`ResolvedDetector`] for `id`, if `id` corresponds to a pack detector.
    #[must_use]
    pub fn detector(&self, id: DetectorId) -> Option<&ResolvedDetector> {
        self.inner.inputs.detectors.get(id.as_usize())
    }

    /// Returns all active pack detectors sorted lexicographically by `detector_key`.
    #[must_use]
    pub fn detectors(&self) -> &[ResolvedDetector] {
        &self.inner.inputs.detectors
    }

    /// Returns the [`UserSignature`] for `id`, if `id` corresponds to a user signature.
    #[must_use]
    pub fn user_signature(&self, id: DetectorId) -> Option<&UserSignature> {
        let base = self.inner.inputs.detectors.len();
        id.as_usize()
            .checked_sub(base)
            .and_then(|offset| self.inner.inputs.user_signatures.get(offset))
    }

    /// Returns all dynamic [`UserSignature`]s registered in this plan.
    #[must_use]
    pub fn user_signatures(&self) -> &[UserSignature] {
        &self.inner.inputs.user_signatures
    }

    /// Returns the [`CompiledUserRegex`] for `id`, if `id` corresponds to a user regex rule.
    #[must_use]
    pub fn user_regex(&self, id: DetectorId) -> Option<&CompiledUserRegex> {
        let base = self.inner.inputs.detectors.len() + self.inner.inputs.user_signatures.len();
        id.as_usize()
            .checked_sub(base)
            .and_then(|offset| self.inner.inputs.user_regexes.get(offset))
    }

    /// Returns all dynamic [`CompiledUserRegex`] rules registered in this plan.
    #[must_use]
    pub fn user_regexes(&self) -> &[CompiledUserRegex] {
        &self.inner.inputs.user_regexes
    }

    /// Returns diagnostics recorded during overlay/capability resolution.
    #[must_use]
    pub fn diagnostics(&self) -> &[OverlayDiagnostic] {
        &self.inner.inputs.diagnostics
    }

    /// Returns the maximum left context/lookback bytes across active rules in this plan.
    #[must_use]
    pub fn max_left_ctx(&self) -> usize {
        self.inner.inputs.max_left_ctx
    }

    /// Returns the maximum right context/lookahead bytes across active rules in this plan.
    #[must_use]
    pub fn max_right_ctx(&self) -> usize {
        self.inner.inputs.max_right_ctx
    }

    /// Returns the maximum match bytes across active detectors and user signatures in this plan.
    #[must_use]
    pub fn max_match_bytes(&self) -> usize {
        self.inner.inputs.max_match_bytes
    }

    /// Returns `true` if `RegexLane` promoted to an immutable Tier 0 `dense::DFA`.
    #[must_use]
    pub fn has_dense_dfa(&self) -> bool {
        self.inner.engine_program.has_dense_dfa()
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
pub struct DetectionScratch {
    plan_id: u64,
    budget: ScratchBudget,
    engine_scratch: EngineScratch,
    external_scratches: Vec<Box<dyn CandidateScratch>>,
    ext_raw_buf: Vec<CandidateSpan>,
    merged_candidates: Vec<CandidateSpan>,
    ctx_lower_buf: Vec<u8>,
    candidates: Vec<Candidate>,
    accepted_spans: Vec<(usize, usize)>,
    phase_bufs: RecordPhaseBuffers,
    custom_batch: CustomBatchScratch,
    peak_bytes: usize,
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

fn external_used_bytes_from(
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

    fn ensure_plan(&self, plan: &DetectionPlan) -> Result<(), DetectError> {
        if self.plan_id != plan.plan_id() {
            return Err(DetectError::PlanMismatch {
                expected_plan_id: plan.plan_id(),
                actual_plan_id: self.plan_id,
            });
        }
        Ok(())
    }

    fn charge_working_bytes(&mut self, extra_bytes: usize) -> Result<(), DetectError> {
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

fn release_ctx_buf_if_over_budget(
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

fn bill_with_idle_ctx_buf(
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
    field: Option<&'a NormalizedFieldName>,
    is_cell: bool,
    profile: ScanProfile,
}

#[allow(clippy::too_many_arguments)]
fn score_candidate_context(
    eval: &WindowEvalCtx<'_>,
    raw: CandidateSpan,
    scoring: &ads_pack::ScoringConfig,
    engine_peak: usize,
    ctx_lower_buf: &mut Vec<u8>,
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
    if ctx_lower_buf.capacity() > ctx_slice.text.len() {
        release_ctx_buf_if_over_budget(
            ctx_lower_buf,
            engine_peak.saturating_add(base_other_bytes),
            budget,
        );
    }
    let needed_cap = ctx_lower_buf.capacity().max(ctx_slice.text.len());
    bill_bytes(
        budget,
        peak_bytes,
        engine_peak
            .saturating_add(needed_cap)
            .saturating_add(base_other_bytes),
    )?;
    if ctx_lower_buf.capacity() < ctx_slice.text.len() {
        *ctx_lower_buf = Vec::with_capacity(ctx_slice.text.len());
    } else {
        ctx_lower_buf.clear();
    }
    fold_lowercase_into(ctx_slice.text, ctx_lower_buf);
    if let Err(err) = bill_bytes(
        budget,
        peak_bytes,
        engine_peak
            .saturating_add(ctx_lower_buf.capacity())
            .saturating_add(base_other_bytes),
    ) {
        *ctx_lower_buf = Vec::new();
        return Err(err);
    }
    let folded_ctx = std::str::from_utf8(ctx_lower_buf).unwrap_or_default();
    Ok(eval.plan.inner.context_scorer.score_folded_window(
        raw.rule_index,
        folded_ctx,
        ctx_slice.left_edge_is_boundary,
        ctx_slice.right_edge_is_boundary,
    ))
}

struct ActiveExternalSignal<'a> {
    sig: &'a ExternalSpanSignal,
    detector_id: DetectorId,
    ext_llr: f64,
    matched: bool,
}

fn prepare_active_signals<'a>(
    plan: &DetectionPlan,
    signals: &'a [ExternalSpanSignal],
    text: &str,
    field_index: Option<u32>,
) -> Vec<ActiveExternalSignal<'a>> {
    if signals.is_empty() {
        return Vec::new();
    }
    let pack_count = plan.inner.inputs.detectors.len();
    let mut active = Vec::new();
    for sig in signals {
        if sig.field_index != field_index {
            continue;
        }
        if sig.start > sig.end
            || sig.end > text.len()
            || !text.is_char_boundary(sig.start)
            || !text.is_char_boundary(sig.end)
        {
            continue;
        }
        let Some(detector_id) = plan.find_detector(&sig.detector_key) else {
            continue;
        };
        if detector_id.as_usize() >= pack_count {
            continue;
        }
        if !sig.external_llr.is_finite() {
            continue;
        }
        if plan.inner.inputs.detectors[detector_id.as_usize()]
            .detector
            .scoring
            .external_llr_weight
            == 0.0
        {
            continue;
        }
        active.push(ActiveExternalSignal {
            sig,
            detector_id,
            ext_llr: sig.external_llr,
            matched: false,
        });
    }
    active
}

fn match_external_llr(
    active_signals: &mut [ActiveExternalSignal<'_>],
    detector_id: DetectorId,
    span_start: usize,
    span_end: usize,
) -> f64 {
    if active_signals.is_empty() {
        return 0.0;
    }
    let mut best: Option<(bool, usize, f64)> = None;
    for item in active_signals.iter_mut() {
        if item.detector_id != detector_id {
            continue;
        }
        let is_exact = item.sig.start == span_start && item.sig.end == span_end;
        let overlap_len = if is_exact {
            span_end.saturating_sub(span_start)
        } else if spans_overlap(span_start, span_end, item.sig.start, item.sig.end) {
            let ov_start = span_start.max(item.sig.start);
            let ov_end = span_end.min(item.sig.end);
            ov_end.saturating_sub(ov_start)
        } else {
            continue;
        };
        item.matched = true;
        let cand = (is_exact, overlap_len, item.ext_llr);
        let replace = match best {
            None => true,
            Some((b_exact, b_len, b_llr)) => {
                (is_exact, overlap_len) > (b_exact, b_len)
                    || ((is_exact, overlap_len) == (b_exact, b_len)
                        && item.ext_llr.total_cmp(&b_llr).is_gt())
            }
        };
        if replace {
            best = Some(cand);
        }
    }
    best.map_or(0.0, |(_, _, llr)| llr)
}

fn run_analyzers_text(
    analyzers: &[Arc<dyn AnalyzerBackend>],
    text: &str,
    tracker: &FaultTracker<'_>,
) -> Vec<ExternalSpanSignal> {
    if analyzers.is_empty() {
        return Vec::new();
    }
    let mut signals = Vec::new();
    for analyzer in analyzers {
        let out = analyzer.analyze_text(text);
        if let Some(fault) = out.fault {
            tracker.record_fault(fault);
        }
        signals.extend(out.signals);
    }
    signals
}

fn run_analyzers_record(
    analyzers: &[Arc<dyn AnalyzerBackend>],
    fields: &[RecordField<'_>],
    tracker: &FaultTracker<'_>,
) -> Vec<ExternalSpanSignal> {
    if analyzers.is_empty() {
        return Vec::new();
    }
    let mut signals = Vec::new();
    for analyzer in analyzers {
        let out = analyzer.analyze_record(fields);
        if let Some(fault) = out.fault {
            tracker.record_fault(fault);
        }
        signals.extend(out.signals);
    }
    signals
}

#[derive(Clone, Copy)]
enum ScoreValidateOutcome {
    Rejected,
    Ready(PhaseCandidate),
    Deferred(PhaseCandidate),
}

#[allow(clippy::too_many_arguments)]
fn score_and_validate_pack_candidate(
    eval: &WindowEvalCtx<'_>,
    rule_index: usize,
    span_start: usize,
    span_end: usize,
    include_pattern_llr: bool,
    raw_external_llr: f64,
    collect_subthreshold: bool,
    engine_peak: usize,
    ctx_lower_buf: &mut Vec<u8>,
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
    let field_llr = inputs.compiled_field_scoring[rule_index].score(eval.field);
    let context_llr = score_candidate_context(
        eval,
        CandidateSpan {
            rule_index,
            start: span_start,
            end: span_end,
        },
        &det.scoring,
        engine_peak,
        ctx_lower_buf,
        budget,
        peak_bytes,
        base_other_bytes.saturating_add(custom_batch.byte_usage()),
    )?;

    let full_cell_llr = if eval.is_cell {
        compute_full_cell_llr(&det.scoring, eval.window_text, span_start, span_end)
    } else {
        0.0
    };

    let pattern_llr = if include_pattern_llr {
        det.scoring.pattern_llr
    } else {
        0.0
    };
    let weighted_ext = raw_external_llr * det.scoring.external_llr_weight;
    let external_llr_contrib = if weighted_ext.is_finite() {
        weighted_ext
    } else {
        0.0
    };

    let logit_base = det.scoring.prior
        + pattern_llr
        + field_llr
        + context_llr
        + full_cell_llr
        + external_llr_contrib;
    let base_confidence = sigmoid(logit_base);
    let threshold = active_threshold(&det.scoring, eval.profile);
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

    let normalized = det
        .normalizer
        .normalize(&eval.window_text[span_start..span_end]);
    let base_candidate = Candidate {
        detector_id: resolved.id,
        severity: det.severity,
        field_index: eval.field_index,
        flags: FindingFlags::EMPTY,
        strength: ValidatorStrength::None,
        start: abs_start,
        end: abs_end,
        confidence: base_confidence,
        confidence_bp: confidence_to_bp(base_confidence),
    };

    validate_or_defer_pack_candidate(
        inputs,
        rule_index,
        resolved,
        normalized.as_bytes(),
        base_candidate,
        logit_base,
        passes_phase1,
        engine_peak,
        ctx_lower_buf,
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
    rule_index: usize,
    resolved: &ResolvedDetector,
    normalized: &[u8],
    base_candidate: Candidate,
    logit_base: f64,
    passes_phase1: bool,
    engine_peak: usize,
    ctx_lower_buf: &mut Vec<u8>,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_other_bytes: usize,
    phase_candidate_idx: usize,
    custom_batch: &mut CustomBatchScratch,
) -> Result<ScoreValidateOutcome, DetectError> {
    let det = &resolved.detector;
    if !inputs.has_custom_validator[rule_index] {
        let used_without_ctx = engine_peak
            .saturating_add(base_other_bytes)
            .saturating_add(custom_batch.byte_usage())
            .saturating_add(normalized.len());
        bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_without_ctx)?;

        let validation = validate_chain(
            &det.validators,
            &det.key,
            normalized,
            Some(resolved.dictionaries()),
            None,
        );
        if validation.verdict == Verdict::Fail {
            return Ok(ScoreValidateOutcome::Rejected);
        }
        return Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
            candidate: Candidate {
                flags: validation.flags,
                strength: validation.strength,
                ..base_candidate
            },
            logit_base,
            passes_phase1,
            rejected: false,
        }));
    }

    match pre_evaluate_or_defer_chain(
        &det.validators,
        inputs,
        &det.key,
        normalized,
        Some(resolved.dictionaries()),
        base_candidate,
        logit_base,
        passes_phase1,
        phase_candidate_idx,
        custom_batch,
    ) {
        ChainEvalOutcome::Rejected => Ok(ScoreValidateOutcome::Rejected),
        ChainEvalOutcome::Ready(strength, flags) => {
            let used_without_ctx = engine_peak
                .saturating_add(base_other_bytes)
                .saturating_add(custom_batch.byte_usage())
                .saturating_add(normalized.len());
            bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_without_ctx)?;
            Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
                candidate: Candidate {
                    flags,
                    strength,
                    ..base_candidate
                },
                logit_base,
                passes_phase1,
                rejected: false,
            }))
        }
        ChainEvalOutcome::Deferred => {
            let used_without_ctx = engine_peak
                .saturating_add(base_other_bytes)
                .saturating_add(custom_batch.byte_usage());
            bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_without_ctx)?;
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
    ctx_lower_buf: &mut Vec<u8>,
    budget: ScratchBudget,
    peak_bytes: &mut usize,
    base_other_bytes: usize,
    phase_candidate_idx: usize,
    custom_batch: &mut CustomBatchScratch,
) -> Result<ScoreValidateOutcome, DetectError> {
    let inputs = &eval.plan.inner.inputs;
    let pack_count = inputs.detectors.len();
    let abs_start = eval.window_offset + raw.start;
    let abs_end = eval.window_offset + raw.end;

    if raw.rule_index >= pack_count {
        let sig_end = pack_count + inputs.user_signatures.len();
        let id = DetectorId(u16::try_from(raw.rule_index).unwrap_or(DetectorId::MAX_ID));
        let severity = if raw.rule_index < sig_end {
            inputs.user_signatures[raw.rule_index - pack_count].severity
        } else {
            inputs.user_regexes[raw.rule_index - sig_end].rule.severity
        };
        return Ok(ScoreValidateOutcome::Ready(PhaseCandidate {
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
        }));
    }

    let detector_id = inputs.detectors[raw.rule_index].id;
    let raw_external_llr = match_external_llr(active_signals, detector_id, raw.start, raw.end);
    score_and_validate_pack_candidate(
        eval,
        raw.rule_index,
        raw.start,
        raw.end,
        true,
        raw_external_llr,
        collect_subthreshold,
        engine_peak,
        ctx_lower_buf,
        budget,
        peak_bytes,
        base_other_bytes,
        phase_candidate_idx,
        custom_batch,
    )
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
        let Some(&plan_rule_idx) = ext.rule_to_plan.get(raw.rule_index) else {
            return Err(DetectError::InvalidArgument(format!(
                "backend '{}' emitted out-of-range rule_index {} (claimed {})",
                ext.backend_id,
                raw.rule_index,
                ext.rule_to_plan.len()
            )));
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
        plan.inner.inputs.detectors.len() + (rust_rule_index - rust_det_count)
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
    ctx_lower_buf: &mut Vec<u8>,
    shared_bytes: usize,
) -> Result<(usize, bool), DetectError> {
    plan.inner
        .engine_program
        .scan_window(engine_scratch, win_ctx)?;

    if plan.inner.external_backends.is_empty() {
        let used_without_ctx = engine_scratch
            .window_peak_bytes()
            .saturating_add(shared_bytes);
        bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_without_ctx)?;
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
        bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_during_ext)?;

        ext_raw_buf.clear();
        external_scratches[idx].reset();
    }

    merged_candidates.sort_unstable();
    merged_candidates.dedup();

    let ext_live = external_used_bytes_from(external_scratches, ext_raw_buf, merged_candidates);
    let used_without_ctx = engine_scratch
        .window_peak_bytes()
        .saturating_add(ext_live)
        .saturating_add(shared_bytes);
    bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_without_ctx)?;

    Ok((
        engine_scratch.current_used_bytes().saturating_add(ext_live),
        true,
    ))
}

fn record_ready_candidate(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    pc: PhaseCandidate,
    out_candidates: &mut Option<&mut Vec<CalibrationCandidate>>,
) -> Result<(), DetectError> {
    if let Some(diag) = out_candidates.as_deref_mut() {
        diag.push(CalibrationCandidate {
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

#[allow(clippy::too_many_arguments, clippy::similar_names)]
fn collect_window_text_candidates(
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
        &mut scratch.ctx_lower_buf,
        shared_bytes,
    )?;

    let eval = WindowEvalCtx {
        plan,
        window_text,
        window_offset,
        window_is_bof: is_bof,
        window_is_eof: is_eof,
        field_index: None,
        field: None,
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
        if let ScoreValidateOutcome::Ready(pc) = eval_candidate_span(
            &eval,
            raw,
            &mut active_signals,
            collect_subthreshold,
            engine_live,
            &mut scratch.ctx_lower_buf,
            scratch.budget,
            &mut scratch.peak_bytes,
            base_other,
            0,
            &mut scratch.custom_batch,
        )? {
            record_ready_candidate(plan, scratch, pc, &mut out_candidates)?;
        }
    }

    for item in &active_signals {
        if item.matched || item.sig.start >= item.sig.end || item.ext_llr <= 0.0 {
            continue;
        }
        if !contains_match_start(&win_ctx, item.sig.start, item.sig.end) {
            continue;
        }
        push_standalone_window_candidate(
            &eval,
            item,
            engine_live,
            scratch,
            out_candidates.as_deref_mut(),
        )?;
    }

    if !scratch.custom_batch.requests.is_empty() {
        flush_window_custom_validators(plan, scratch, tracker, out_candidates)?;
    }
    Ok(())
}

fn flush_window_custom_validators(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    tracker: &FaultTracker<'_>,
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
    let ctx_lower_buf = &mut scratch.ctx_lower_buf;
    execute_custom_validator_batches(
        &plan.inner.inputs,
        &mut scratch.custom_batch,
        tracker,
        |batch, extra| {
            let used = base_bytes
                .saturating_add(batch.byte_usage())
                .saturating_add(extra);
            bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used)
        },
    )?;
    for pending in &scratch.custom_batch.pending_candidates {
        if let Some((strength, flags)) = finish_pending_candidate(pending, &scratch.custom_batch) {
            if let Some(diag) = out_candidates.as_deref_mut() {
                diag.push(CalibrationCandidate {
                    detector_id: pending.candidate.detector_id,
                    severity: pending.candidate.severity,
                    field_index: pending.candidate.field_index,
                    flags,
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
                    flags,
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
    if let ScoreValidateOutcome::Ready(pc) = score_and_validate_pack_candidate(
        eval,
        item.detector_id.as_usize(),
        item.sig.start,
        item.sig.end,
        false,
        item.ext_llr,
        collect_subthreshold,
        engine_live,
        &mut scratch.ctx_lower_buf,
        scratch.budget,
        &mut scratch.peak_bytes,
        base_other,
        0,
        &mut scratch.custom_batch,
    )? {
        record_ready_candidate(eval.plan, scratch, pc, &mut out_candidates)?;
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
    ctx_lower_buf: &'a mut Vec<u8>,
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
        let used_without_ctx = engine_live
            .saturating_add(phase_bufs.byte_usage())
            .saturating_add(self.custom_batch.byte_usage());
        bill_with_idle_ctx_buf(
            self.budget,
            self.peak_bytes,
            self.ctx_lower_buf,
            used_without_ctx,
        )
    }
}

impl RecordScanDriver for RustRecordDriver<'_> {
    fn collect_field(
        &mut self,
        field_idx: u32,
        field: RecordField<'_>,
        normalized_field: &NormalizedFieldName,
        collect_subthreshold: bool,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError> {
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
            self.ctx_lower_buf,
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
            field: Some(normalized_field),
            is_cell: true,
            profile: self.profile,
        };
        let mut active_signals = prepare_active_signals(
            self.plan,
            self.external_signals,
            field.value,
            Some(field_idx),
        );

        let raw_len = if use_merged {
            self.merged_candidates.len()
        } else {
            self.engine_scratch.candidates().len()
        };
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
            let outcome = eval_candidate_span(
                &eval,
                raw,
                &mut active_signals,
                collect_subthreshold,
                engine_live,
                self.ctx_lower_buf,
                self.budget,
                self.peak_bytes,
                base_phase,
                phase_idx,
                self.custom_batch,
            )?;
            self.push_field_outcome(outcome, engine_live, phase_bufs)?;
        }

        for item in &active_signals {
            if item.matched || item.sig.start >= item.sig.end || item.ext_llr <= 0.0 {
                continue;
            }
            let base_phase = phase_bufs.byte_usage();
            let phase_idx = phase_bufs.phase_candidates.len();
            let outcome = score_and_validate_pack_candidate(
                &eval,
                item.detector_id.as_usize(),
                item.sig.start,
                item.sig.end,
                false,
                item.ext_llr,
                collect_subthreshold,
                engine_live,
                self.ctx_lower_buf,
                self.budget,
                self.peak_bytes,
                base_phase,
                phase_idx,
                self.custom_batch,
            )?;
            self.push_field_outcome(outcome, engine_live, phase_bufs)?;
        }
        Ok(())
    }

    fn flush_custom_validators(
        &mut self,
        phase_bufs: &mut RecordPhaseBuffers,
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
        let ctx_lower_buf = &mut *self.ctx_lower_buf;

        execute_custom_validator_batches(
            &self.plan.inner.inputs,
            self.custom_batch,
            self.tracker,
            |batch, extra| {
                let used = base_bytes
                    .saturating_add(batch.byte_usage())
                    .saturating_add(extra);
                bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used)
            },
        )?;

        for pending in &self.custom_batch.pending_candidates {
            if let Some((strength, flags)) = finish_pending_candidate(pending, self.custom_batch) {
                let pc = &mut phase_bufs.phase_candidates[pending.phase_candidate_idx];
                pc.candidate.strength = strength;
                pc.candidate.flags = flags;
                pc.rejected = false;
            }
        }
        self.custom_batch.clear();
        self.custom_batch
            .release_if_over_budget(self.budget.max_bytes.saturating_sub(base_bytes));
        Ok(())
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
        let used_without_ctx = self
            .engine_scratch
            .current_used_bytes()
            .saturating_add(ext_bytes)
            .saturating_add(compute_shared_buffer_bytes(
                phase_bufs,
                candidates_buf,
                accepted_spans,
                self.custom_batch.byte_usage().saturating_add(extra_bytes),
            ));
        bill_with_idle_ctx_buf(
            self.budget,
            self.peak_bytes,
            self.ctx_lower_buf,
            used_without_ctx,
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
    scratch.reset();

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
    scratch.reset();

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
    scratch.reset();

    let tracker = FaultTracker::new(custom_validator);
    let signals = run_analyzers_record(analyzers, fields, &tracker);
    scan_record_candidates_with_signals_tracked(
        plan, scratch, fields, profile, tracker, &signals,
    )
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
    scratch.reset();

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
        ctx_lower_buf: &mut scratch.ctx_lower_buf,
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
        ctx_lower_buf: &mut scratch.ctx_lower_buf,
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

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes using [`ScanProfile::Balanced`].
pub fn scan_text_striped(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_text_striped_with_profile(
        plan,
        scratch,
        text,
        stripe_size,
        ScanProfile::Balanced,
        custom_validator,
    )
}

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes under the given [`ScanProfile`].
pub fn scan_text_striped_with_profile(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<ScanOutput, DetectError> {
    scan_text_striped_with_analyzers(
        plan,
        scratch,
        text,
        stripe_size,
        profile,
        custom_validator,
        &[],
    )
}

/// Scans `text` in UTF-8-aligned overlapping `core_range` stripes under [`ScanProfile`],
/// running external [`AnalyzerBackend`]s per window.
#[allow(clippy::too_many_arguments)]
pub fn scan_text_striped_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    stripe_size: usize,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<ScanOutput, DetectError> {
    if text.is_empty() {
        return scan_text_with_analyzers(plan, scratch, text, profile, custom_validator, analyzers);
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

    let mut findings = Vec::new();
    let window_count = windows.len();
    for (idx, window) in windows.iter().enumerate() {
        let window_text = &text[window.window_start..window.window_end];
        let core_range =
            (window.core_start - window.window_start)..(window.core_end - window.window_start);
        let signals = run_analyzers_text(analyzers, window_text, &tracker);
        collect_window_text_candidates(
            plan,
            scratch,
            window_text,
            window.window_start,
            core_range,
            window.is_bof,
            window.is_eof,
            profile,
            &tracker,
            &signals,
            None,
        )?;
        let flush_cutoff = (idx + 1 < window_count).then_some(window.core_end);
        let flushed = resolve_closed_components_before(
            &mut scratch.candidates,
            &mut scratch.accepted_spans,
            flush_cutoff,
            |id| plan.detector_key(id).unwrap_or_default(),
        );
        scratch.charge_working_bytes(flushed.working_bytes())?;
        findings.extend(materialize_findings(&plan.inner.inputs, flushed.winners));
    }

    Ok(ScanOutput {
        findings,
        plugin_faults: tracker.into_faults(),
    })
}

fn validate_window_slice(window: &WindowSlice<'_>) -> Result<Range<usize>, DetectError> {
    let meta = window.window;
    if meta.window_start > meta.window_end {
        return Err(DetectError::InvalidArgument(format!(
            "invalid window range: window_start ({}) > window_end ({})",
            meta.window_start, meta.window_end
        )));
    }
    let expected_len = meta.window_end - meta.window_start;
    let actual_len = u64::try_from(window.bytes.len()).map_err(|_| {
        DetectError::InvalidArgument(String::from("window slice length does not fit in u64"))
    })?;
    if actual_len != expected_len {
        return Err(DetectError::InvalidArgument(format!(
            "window slice length mismatch: bytes.len() ({actual_len}) != window_len() ({expected_len})"
        )));
    }
    if meta.core_start < meta.window_start {
        return Err(DetectError::InvalidArgument(format!(
            "invalid core range: core_start ({}) < window_start ({})",
            meta.core_start, meta.window_start
        )));
    }
    if meta.core_end > meta.window_end {
        return Err(DetectError::InvalidArgument(format!(
            "invalid core range: core_end ({}) > window_end ({})",
            meta.core_end, meta.window_end
        )));
    }
    if meta.core_start > meta.core_end {
        return Err(DetectError::InvalidArgument(format!(
            "invalid core range: core_start ({}) > core_end ({})",
            meta.core_start, meta.core_end
        )));
    }

    let core_start_rel = usize::try_from(meta.core_start - meta.window_start).map_err(|_| {
        DetectError::InvalidArgument(String::from("core_start offset does not fit in usize"))
    })?;
    let core_end_rel = usize::try_from(meta.core_end - meta.window_start).map_err(|_| {
        DetectError::InvalidArgument(String::from("core_end offset does not fit in usize"))
    })?;

    if !window.bytes.is_char_boundary(core_start_rel)
        || !window.bytes.is_char_boundary(core_end_rel)
    {
        return Err(DetectError::InvalidArgument(String::from(
            "core_start/core_end must lie on UTF-8 character boundaries",
        )));
    }

    Ok(core_start_rel..core_end_rel)
}

/// Scans a single UTF-8 [`WindowSlice`] independently using [`DetectionScratch`] without
/// performing cross-window conflict resolution, returning owned `u64`-offset [`StreamCandidate`]s.
pub fn scan_window_candidates(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window: WindowSlice<'_>,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<WindowScanOutput, DetectError> {
    scan_window_candidates_with_analyzers(plan, scratch, window, profile, custom_validator, &[])
}

/// Scans a single UTF-8 [`WindowSlice`] independently using [`DetectionScratch`] and external
/// [`AnalyzerBackend`]s without performing cross-window conflict resolution.
pub fn scan_window_candidates_with_analyzers(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window: WindowSlice<'_>,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<WindowScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    let core_range = validate_window_slice(&window)?;
    scratch.reset();

    if core_range.is_empty()
        && !(window.bytes.is_empty() && window.window.is_bof && window.window.is_eof)
    {
        return Ok(WindowScanOutput::default());
    }

    let tracker = FaultTracker::new(custom_validator);
    let signals = run_analyzers_text(analyzers, window.bytes, &tracker);
    collect_window_text_candidates(
        plan,
        scratch,
        window.bytes,
        0,
        core_range,
        window.window.is_bof,
        window.window.is_eof,
        profile,
        &tracker,
        &signals,
        None,
    )?;

    let window_start = window.window.window_start;
    let mut candidates = Vec::with_capacity(scratch.candidates.len());
    for cand in scratch.candidates.drain(..) {
        let local_start = u64::try_from(cand.start).map_err(|_| {
            DetectError::InvalidArgument(String::from("candidate start does not fit in u64"))
        })?;
        let local_end = u64::try_from(cand.end).map_err(|_| {
            DetectError::InvalidArgument(String::from("candidate end does not fit in u64"))
        })?;
        let abs_start = window_start.checked_add(local_start).ok_or_else(|| {
            DetectError::InvalidArgument(String::from("candidate start overflows u64"))
        })?;
        let abs_end = window_start.checked_add(local_end).ok_or_else(|| {
            DetectError::InvalidArgument(String::from("candidate end overflows u64"))
        })?;
        let is_eof_empty = cand.start == cand.end
            && cand.start == window.bytes.len()
            && window.window.is_eof
            && window.window.core_end == window.window.window_end
            && (window.window.core_start < window.window.core_end
                || (window.bytes.is_empty() && window.window.is_bof));
        if !window.window.contains_match_start(abs_start) && !is_eof_empty {
            continue;
        }
        candidates.push(StreamCandidate {
            detector_id: cand.detector_id,
            severity: cand.severity,
            field_index: cand.field_index,
            flags: cand.flags,
            validator_strength: cand.strength,
            start: abs_start,
            end: abs_end,
            confidence: cand.confidence,
            confidence_bp: cand.confidence_bp,
        });
    }

    Ok(WindowScanOutput {
        candidates,
        plugin_faults: tracker.into_faults(),
    })
}

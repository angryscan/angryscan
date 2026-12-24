//! Production synchronous detection coordinator (`RustEngine`, `DetectionPlan`,
//! `DetectionScratch`) backed by `ads-engine-rust` and optional [`CandidateBackend`]s.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;
use std::mem::size_of;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_engine_rust::{
    CandidateSpan, DenseDfaStatus, EngineProgram, EngineScratch, EngineTier, RustEngineDiagnostics,
    ScanWindowContext, UserDictionaryInput, UserSignatureInput,
};
use ads_pack::{OverlayDiagnostic, Pack, PackSourceKind, ResolvedCatalog, ResolvedDetector};
use ads_types::{DetectorId, FindingFlags, split_utf8_overlap_windows};
use ads_validate::{CustomValidator, ValidatorStrength, Verdict, validate_chain};

use crate::contracts::{
    AnalyzerBackend, BackendDiagnostics, BackendEngineMeta, CalibrationCandidate, CandidateBackend,
    CandidateCompileWarning, CandidateProgram, CandidateRule, CandidateScanOutput,
    CandidateScratch, CompiledUserDictionary, CompiledUserRegex, DetectionPlanDiagnostics, Engine,
    ExternalSpanSignal, PlanOptions, Program, RecordField, RuleEnginePlacement, ScanOutput,
    ScanProfile, Scratch, USER_RULE_RAW_LOGIT, UserDictionaryRule, UserRuleDiagnostic,
    UserSignature, WindowScanOutput, WindowSlice,
};
use crate::error::{ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, ScratchBudget};
use crate::plan_common::{
    ChainEvalOutcome, CustomBatchScratch, FaultTracker, PhaseCandidate, RecordPhaseBuffers,
    RecordScanDriver, ResolvedPlanInputs, active_candidate_threshold, bill_bytes,
    build_plan_inputs, build_plan_inputs_from_catalog, calibration_candidates_bytes,
    compute_shared_buffer_bytes, execute_custom_validator_batches, finish_pending_candidate,
    materialize_findings, phase_candidate_raw_logit, pre_evaluate_or_defer_chain,
    run_two_phase_record_scan, sort_and_mark_survived_arbitration, spec_has_custom_validator,
};
use crate::resolver::{
    Candidate, StreamCandidate, resolve_closed_components_before, resolve_conflicts,
};
use crate::rust_backend::compile_engine_program;
use crate::scorer::{
    ContextScorer, NormalizedFieldName, compute_full_cell_llr, confidence_to_bp, sigmoid,
};
use crate::text::fold_lowercase_into;

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

struct CompiledExternalBackend {
    backend_id: String,
    engine_meta: Option<BackendEngineMeta>,
    program: Box<dyn CandidateProgram>,
    rule_to_plan: Vec<Option<usize>>,
    fallback_rule_count: usize,
}

impl fmt::Debug for CompiledExternalBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledExternalBackend")
            .field("backend_id", &self.backend_id)
            .field("engine_meta", &self.engine_meta)
            .field("claimed_rules", &self.rule_to_plan.len())
            .field("fallback_rule_count", &self.fallback_rule_count)
            .field("scratch_bytes", &self.program.scratch_bytes())
            .finish_non_exhaustive()
    }
}

fn external_backend_diagnostics(
    ext: &CompiledExternalBackend,
    budget: ScratchBudget,
) -> BackendDiagnostics {
    ext.program
        .program_diagnostics(budget)
        .unwrap_or_else(|| BackendDiagnostics {
            backend_id: ext.backend_id.clone(),
            database_bytes: 0,
            scratch_bytes: ext.program.scratch_bytes() as u64,
            claimed_rule_count: ext.rule_to_plan.len(),
            som_rule_count: ext
                .rule_to_plan
                .len()
                .saturating_sub(ext.fallback_rule_count),
            end_only_rule_count: 0,
            fallback_rule_count: ext.fallback_rule_count,
            compact_fallback_active: false,
        })
}

#[derive(Debug)]
struct DetectionPlanInner {
    plan_id: u64,
    inputs: ResolvedPlanInputs,
    engine_program: EngineProgram,
    rust_rule_to_plan: Vec<usize>,
    external_backends: Vec<CompiledExternalBackend>,
    compile_warnings: Vec<CandidateCompileWarning>,
    rejected_plan_indices: BTreeSet<usize>,
    context_scorer: ContextScorer,
}

/// Immutable compiled production detection plan (`Send + Sync`) backed by `ads-engine-rust`
/// and optional external [`CandidateBackend`]s.
#[derive(Debug, Clone)]
pub struct DetectionPlan {
    inner: Arc<DetectionPlanInner>,
}

fn compile_external_backend_bucket<'a>(
    backend: &dyn CandidateBackend,
    bucket: Vec<(usize, CandidateRule<'a>)>,
    rust_rules: &mut Vec<CandidateRule<'a>>,
    rust_rule_to_plan: &mut Vec<usize>,
    rejected_plan_indices: &mut BTreeSet<usize>,
    compile_warnings: &mut Vec<CandidateCompileWarning>,
) -> Result<Option<CompiledExternalBackend>, DetectError> {
    let plan_indices: Vec<usize> = bucket.iter().map(|(idx, _)| *idx).collect();
    let claimed: Vec<CandidateRule<'a>> = bucket.into_iter().map(|(_, r)| r).collect();
    let output = backend.compile_with_fallback(&claimed)?;
    compile_warnings.extend(output.warnings);

    let mut unique_rejected = BTreeSet::new();
    for idx in output.rejected_indices {
        if idx >= claimed.len() {
            return Err(DetectError::InvalidArgument(format!(
                "backend '{}' returned out-of-range rejected rule index {} (claimed {})",
                backend.backend_id(),
                idx,
                claimed.len()
            )));
        }
        unique_rejected.insert(idx);
    }

    if let Some(program) = output.program {
        let mut rule_to_plan = Vec::with_capacity(claimed.len());
        for (local_idx, (&plan_idx, &rule)) in plan_indices.iter().zip(claimed.iter()).enumerate() {
            if unique_rejected.contains(&local_idx) {
                rule_to_plan.push(None);
                rejected_plan_indices.insert(plan_idx);
                rust_rule_to_plan.push(plan_idx);
                rust_rules.push(rule);
            } else {
                rule_to_plan.push(Some(plan_idx));
            }
        }
        Ok(Some(CompiledExternalBackend {
            backend_id: backend.backend_id().to_owned(),
            engine_meta: backend.engine_meta(),
            program,
            rule_to_plan,
            fallback_rule_count: unique_rejected.len(),
        }))
    } else {
        for (&plan_idx, &rule) in plan_indices.iter().zip(claimed.iter()) {
            rejected_plan_indices.insert(plan_idx);
            rust_rule_to_plan.push(plan_idx);
            rust_rules.push(rule);
        }
        Ok(None)
    }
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
        let mut compile_warnings = Vec::new();
        let mut rejected_plan_indices = BTreeSet::new();

        for (b_idx, bucket) in ext_buckets.into_iter().enumerate() {
            if bucket.is_empty() {
                continue;
            }
            if let Some(compiled_ext) = compile_external_backend_bucket(
                backends[b_idx].as_ref(),
                bucket,
                &mut rust_rules,
                &mut rust_rule_to_plan,
                &mut rejected_plan_indices,
                &mut compile_warnings,
            )? {
                external_backends.push(compiled_ext);
            }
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

        let user_dicts: Vec<UserDictionaryInput<'_>> = inputs
            .user_dictionaries
            .iter()
            .map(|d| UserDictionaryInput {
                entries: &d.rule.entries,
                boundary_mode: d.rule.boundary_mode,
                case_insensitive: d.rule.case_insensitive,
            })
            .collect();

        let engine_program = compile_engine_program(&rust_rules, &user_sigs, &user_dicts)?;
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
                compile_warnings,
                rejected_plan_indices,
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

    /// Returns the [`UserDictionaryRule`] for `id`, if `id` corresponds to a user dictionary.
    #[must_use]
    pub fn user_dictionary(&self, id: DetectorId) -> Option<&UserDictionaryRule> {
        let base = self.inner.inputs.detectors.len()
            + self.inner.inputs.user_signatures.len()
            + self.inner.inputs.user_regexes.len();
        id.as_usize()
            .checked_sub(base)
            .and_then(|offset| self.inner.inputs.user_dictionaries.get(offset))
            .map(|d| &d.rule)
    }

    /// Returns all dynamic [`CompiledUserDictionary`] rules registered in this plan.
    #[must_use]
    pub fn user_dictionaries(&self) -> &[CompiledUserDictionary] {
        &self.inner.inputs.user_dictionaries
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

    /// Returns the maximum match bytes across linear standalone-enabled detectors in this plan
    /// (`allow_standalone == true` and linear pattern), falling back to `640` bytes when
    /// standalone detectors exist without a linear limit, or `0` when none exist.
    #[must_use]
    pub fn max_standalone_match_bytes(&self) -> usize {
        self.inner.inputs.max_standalone_match_bytes
    }

    /// Returns `true` if `RegexLane` promoted to an immutable Tier 0 `dense::DFA`.
    #[must_use]
    pub fn has_dense_dfa(&self) -> bool {
        self.inner.engine_program.has_dense_dfa()
    }

    /// Returns typed compilation warnings emitted by external backends during plan compilation.
    #[must_use]
    pub fn compile_warnings(&self) -> &[CandidateCompileWarning] {
        &self.inner.compile_warnings
    }

    /// Returns the identifiers of active external backends attached to this plan in registration order.
    #[must_use]
    pub fn backend_ids(&self) -> Vec<&str> {
        self.inner
            .external_backends
            .iter()
            .map(|ext| ext.backend_id.as_str())
            .collect()
    }

    /// Returns pure-Rust engine compilation and tier diagnostics for `budget`.
    #[must_use]
    pub fn rust_engine_diagnostics(&self, budget: ScratchBudget) -> RustEngineDiagnostics {
        self.inner.engine_program.diagnostics(budget.max_bytes())
    }

    /// Returns metadata and diagnostics (evaluated under [`ScratchBudget::default()`] /
    /// [`DEFAULT_SCRATCH_MAX_BYTES`]) for all active external backends that supply
    /// [`BackendEngineMeta`].
    #[must_use]
    pub fn active_engine_meta(&self) -> Vec<(String, BackendEngineMeta, BackendDiagnostics)> {
        let default_budget = ScratchBudget::default();
        self.inner
            .external_backends
            .iter()
            .filter_map(|ext| {
                let meta = ext.engine_meta.clone()?;
                let diag = external_backend_diagnostics(ext, default_budget);
                Some((ext.backend_id.clone(), meta, diag))
            })
            .collect()
    }

    /// Returns a complete compilation, tier, and per-user-regex diagnostics snapshot for `budget`.
    #[must_use]
    pub fn plan_diagnostics(&self, budget: ScratchBudget) -> DetectionPlanDiagnostics {
        let effective_total_budget = if budget.max_bytes() == 0 {
            DEFAULT_SCRATCH_MAX_BYTES
        } else {
            budget.max_bytes()
        };

        let mut active_backends = Vec::with_capacity(self.inner.external_backends.len());
        let mut ext_scratch_bytes = 0usize;
        for ext in &self.inner.external_backends {
            let remaining = ScratchBudget {
                max_bytes: effective_total_budget
                    .saturating_sub(ext_scratch_bytes)
                    .max(ADS_SCRATCH_MIN_BYTES),
            };
            let diag = external_backend_diagnostics(ext, remaining);
            ext_scratch_bytes = ext_scratch_bytes
                .saturating_add(usize::try_from(diag.scratch_bytes).unwrap_or(usize::MAX));
            active_backends.push(diag);
        }

        let remaining_rust_budget = effective_total_budget
            .saturating_sub(ext_scratch_bytes)
            .max(ADS_SCRATCH_MIN_BYTES);
        let rust_diag = self.inner.engine_program.diagnostics(remaining_rust_budget);

        let mut ext_plan_lookup: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
        for (ext_idx, ext) in self.inner.external_backends.iter().enumerate() {
            for (local_rule_idx, maybe_plan_idx) in ext.rule_to_plan.iter().enumerate() {
                if let Some(plan_idx) = maybe_plan_idx {
                    ext_plan_lookup.insert(*plan_idx, (ext_idx, local_rule_idx));
                }
            }
        }

        let dense_built = matches!(rust_diag.dense_dfa_status, DenseDfaStatus::Built { .. });
        let regex_base =
            self.inner.inputs.detectors.len() + self.inner.inputs.user_signatures.len();
        let mut user_regex_diagnostics = Vec::with_capacity(self.inner.inputs.user_regexes.len());

        for (offset, compiled) in self.inner.inputs.user_regexes.iter().enumerate() {
            let plan_idx = regex_base + offset;
            let (placement, triggers_dense_dfa_fallback) = if let Some(&(ext_idx, local_rule_idx)) =
                ext_plan_lookup.get(&plan_idx)
            {
                let placement = self.inner.external_backends[ext_idx]
                    .program
                    .rule_placement(local_rule_idx)
                    .unwrap_or(RuleEnginePlacement::ExternalEngineSom);
                (placement, false)
            } else if self.inner.rejected_plan_indices.contains(&plan_idx) {
                let in_regex_lane = compiled.pattern.required_literal_prefixes().is_empty();
                (
                    RuleEnginePlacement::RustFallbackFromBackend,
                    in_regex_lane && !dense_built,
                )
            } else if !compiled.pattern.required_literal_prefixes().is_empty() {
                (RuleEnginePlacement::AnchorLanePrefix, false)
            } else {
                let placement = match rust_diag.tier {
                    EngineTier::DenseDfa | EngineTier::Empty => RuleEnginePlacement::RustDenseDfa,
                    EngineTier::HybridDfa => RuleEnginePlacement::RustHybridDfa,
                    EngineTier::CompactFallback => RuleEnginePlacement::RustCompactFallback,
                };
                (placement, !dense_built)
            };

            user_regex_diagnostics.push(UserRuleDiagnostic {
                key: compiled.rule.key.clone(),
                pattern_bytes: compiled.rule.pattern.len(),
                max_match_bytes: compiled.pattern.max_match_bytes(),
                placement,
                triggers_dense_dfa_fallback,
            });
        }

        let mut warnings: Vec<String> = self
            .inner
            .compile_warnings
            .iter()
            .map(ToString::to_string)
            .collect();

        let fallback_keys: Vec<&str> = user_regex_diagnostics
            .iter()
            .filter(|d| d.triggers_dense_dfa_fallback)
            .map(|d| d.key.as_str())
            .collect();
        if !fallback_keys.is_empty() {
            warnings.push(format!(
                "user regex rule(s) [{}] routed to pure-Rust RegexLane without dense DFA (tier={:?}, status={:?})",
                fallback_keys.join(", "),
                rust_diag.tier,
                rust_diag.dense_dfa_status,
            ));
        }

        DetectionPlanDiagnostics {
            rust_tier: rust_diag.tier,
            dense_dfa_status: rust_diag.dense_dfa_status,
            regex_lane_rule_count: rust_diag.regex_lane_rule_count,
            anchor_lane_rule_count: rust_diag.anchor_lane_rule_count,
            token_lane_rule_count: rust_diag.token_lane_rule_count,
            active_backends,
            total_rules: self.detector_count(),
            user_regex_diagnostics,
            estimated_rust_fallback_rules: self.inner.rejected_plan_indices.len(),
            warnings,
        }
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
        if !sig.external_llr.is_finite() || sig.external_llr <= 0.0 {
            continue;
        }
        let det = &plan.inner.inputs.detectors[detector_id.as_usize()].detector;
        let allow_standalone = det.external.as_ref().is_some_and(|e| e.allow_standalone);
        if det.scoring.external_llr_weight == 0.0 && !allow_standalone {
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

#[inline]
fn signal_matches_span(sig: &ExternalSpanSignal, span_start: usize, span_end: usize) -> bool {
    let ov_start = span_start.max(sig.start);
    let ov_end = span_end.min(sig.end);
    let inter = ov_end.saturating_sub(ov_start);
    if inter == 0 {
        return false;
    }
    let union_start = span_start.min(sig.start);
    let union_end = span_end.max(sig.end);
    let union = union_end.saturating_sub(union_start);
    let matches_iou = (inter as u128).saturating_mul(2) >= (union as u128);
    let matches_boost_contains = sig.boost_only && sig.start >= span_start && sig.end <= span_end;
    matches_iou || matches_boost_contains
}

fn mark_matching_signals_absorbed(
    active_signals: &mut [ActiveExternalSignal<'_>],
    detector_id: DetectorId,
    span_start: usize,
    span_end: usize,
) {
    for item in active_signals.iter_mut() {
        if item.detector_id == detector_id && signal_matches_span(item.sig, span_start, span_end) {
            item.matched = true;
        }
    }
}

fn match_external_llr(
    active_signals: &[ActiveExternalSignal<'_>],
    detector_id: DetectorId,
    span_start: usize,
    span_end: usize,
) -> (f64, bool) {
    if active_signals.is_empty() {
        return (0.0, false);
    }
    let mut best: Option<(bool, usize, f64)> = None;
    for item in active_signals {
        if item.detector_id != detector_id {
            continue;
        }
        if !signal_matches_span(item.sig, span_start, span_end) {
            continue;
        }
        let ov_start = span_start.max(item.sig.start);
        let ov_end = span_end.min(item.sig.end);
        let inter = ov_end.saturating_sub(ov_start);
        let is_exact = item.sig.start == span_start && item.sig.end == span_end;
        let cand = (is_exact, inter, item.ext_llr);
        let replace = match best {
            None => true,
            Some((b_exact, b_len, b_llr)) => {
                (is_exact, inter) > (b_exact, b_len)
                    || ((is_exact, inter) == (b_exact, b_len)
                        && item.ext_llr.total_cmp(&b_llr).is_gt())
            }
        };
        if replace {
            best = Some(cand);
        }
    }
    best.map_or((0.0, false), |(_, _, llr)| (llr, true))
}

const ANALYZER_LEFT_PAD_BYTES: usize = 128;
const ANALYZER_MIN_RIGHT_PAD_BYTES: usize = 128;
const ANALYZER_WORD_ALIGN_MAX_BYTES: usize = 64;

fn compute_analyzer_slice_bounds(
    text: &str,
    core_range: &Range<usize>,
    max_standalone_match_bytes: usize,
) -> Range<usize> {
    let slice_start = if core_range.start == 0 {
        0
    } else {
        let raw_left = core_range.start.saturating_sub(ANALYZER_LEFT_PAD_BYTES);
        let mut pos = raw_left;
        while pos < core_range.start && !text.is_char_boundary(pos) {
            pos += 1;
        }
        if pos > 0
            && pos < core_range.start
            && text[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        {
            while pos < core_range.start {
                let Some(ch) = text[pos..core_range.start].chars().next() else {
                    break;
                };
                if !ch.is_alphanumeric() {
                    break;
                }
                pos += ch.len_utf8();
            }
        }
        pos
    };

    let right_pad = ANALYZER_MIN_RIGHT_PAD_BYTES.max(max_standalone_match_bytes);
    let raw_right = core_range.end.saturating_add(right_pad).min(text.len());
    let slice_end = if raw_right >= text.len() {
        text.len()
    } else {
        let mut pos = raw_right;
        while pos < text.len() && !text.is_char_boundary(pos) {
            pos += 1;
        }
        let limit = pos
            .saturating_add(ANALYZER_WORD_ALIGN_MAX_BYTES)
            .min(text.len());
        if pos > 0
            && pos < limit
            && text[..pos]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
        {
            while pos < limit {
                let Some(ch) = text[pos..].chars().next() else {
                    break;
                };
                if !ch.is_alphanumeric() || pos.saturating_add(ch.len_utf8()) > limit {
                    break;
                }
                pos += ch.len_utf8();
            }
        }
        pos
    };

    slice_start..slice_end
}

fn run_analyzers_window_slice(
    plan: &DetectionPlan,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    window_text: &str,
    core_range: &Range<usize>,
    tracker: &FaultTracker<'_>,
) -> Vec<ExternalSpanSignal> {
    if analyzers.is_empty() {
        return Vec::new();
    }
    let slice_range =
        compute_analyzer_slice_bounds(window_text, core_range, plan.max_standalone_match_bytes());
    let slice_text = &window_text[slice_range.clone()];
    let mut signals = run_analyzers_text(analyzers, slice_text, tracker);
    signals.retain(|sig| sig.start <= sig.end && sig.end <= slice_text.len());
    if slice_range.start > 0 {
        for sig in &mut signals {
            sig.start = sig.start.saturating_add(slice_range.start);
            sig.end = sig.end.saturating_add(slice_range.start);
        }
    }
    signals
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

    let normalized = det
        .normalizer
        .normalize(&eval.window_text[span_start..span_end]);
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

    validate_or_defer_pack_candidate(
        inputs,
        rule_index,
        resolved,
        from_recognizer,
        matched_rel_span,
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
    from_recognizer: bool,
    matched_rel_span: Option<(usize, usize)>,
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
    let (validators, has_custom, strength_override) = if from_recognizer {
        (
            det.validators.as_slice(),
            inputs.has_custom_validator[rule_index],
            None,
        )
    } else {
        let standalone_validators = det
            .external
            .as_ref()
            .map_or(&[][..], |e| e.standalone_validators.as_slice());
        let standalone_has_custom = standalone_validators.iter().any(spec_has_custom_validator);
        let standalone_strength = det
            .external
            .as_ref()
            .and_then(|e| e.standalone_validator_strength);
        (
            standalone_validators,
            standalone_has_custom,
            standalone_strength,
        )
    };

    if !has_custom {
        let used_without_ctx = engine_peak
            .saturating_add(base_other_bytes)
            .saturating_add(custom_batch.byte_usage())
            .saturating_add(normalized.len());
        bill_with_idle_ctx_buf(budget, peak_bytes, ctx_lower_buf, used_without_ctx)?;

        let validation = validate_chain(
            validators,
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
                flags: base_candidate.flags | validation.flags,
                strength: strength_override.unwrap_or(validation.strength),
                ..base_candidate
            },
            logit_base,
            passes_phase1,
            rejected: false,
        }));
    }

    match pre_evaluate_or_defer_chain(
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
        ctx_lower_buf,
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

#[allow(clippy::similar_names)]
fn select_deduped_standalone_signals<'a>(
    plan: &DetectionPlan,
    active_signals: &'a [ActiveExternalSignal<'a>],
    text: &str,
    standalone_core: Option<&Range<usize>>,
    is_bof: bool,
    is_eof: bool,
) -> Vec<&'a ActiveExternalSignal<'a>> {
    let mut best_by_span: std::collections::BTreeMap<
        (DetectorId, usize, usize),
        &'a ActiveExternalSignal<'a>,
    > = std::collections::BTreeMap::new();
    for item in active_signals {
        if item.matched || item.sig.boost_only || item.ext_llr <= 0.0 {
            continue;
        }
        let det = &plan.inner.inputs.detectors[item.detector_id.as_usize()].detector;
        if !det.external.as_ref().is_some_and(|e| e.allow_standalone) {
            continue;
        }
        let start = item.sig.start;
        let end = item.sig.end;
        if start >= end
            || end > text.len()
            || !text.is_char_boundary(start)
            || !text.is_char_boundary(end)
        {
            continue;
        }
        if let Some(core) = standalone_core
            && !(start >= core.start && start < core.end)
        {
            continue;
        }
        if !det
            .boundary
            .check_boundaries(text, start, end, is_bof, is_eof)
        {
            continue;
        }
        let key = (item.detector_id, start, end);
        match best_by_span.get_mut(&key) {
            Some(existing) => {
                if item.ext_llr.total_cmp(&existing.ext_llr).is_gt() {
                    *existing = item;
                }
            }
            None => {
                best_by_span.insert(key, item);
            }
        }
    }
    best_by_span.into_values().collect()
}

#[allow(
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::too_many_lines
)]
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
        let (outcome, _) = eval_candidate_span(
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
        &mut scratch.ctx_lower_buf,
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
                self.ctx_lower_buf,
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
    let (left_ctx, match_bytes) = if analyzers.is_empty() {
        (plan.max_left_ctx(), plan.max_match_bytes())
    } else {
        (
            plan.max_left_ctx().max(ANALYZER_LEFT_PAD_BYTES),
            plan.max_match_bytes()
                .max(ANALYZER_MIN_RIGHT_PAD_BYTES)
                .max(plan.max_standalone_match_bytes()),
        )
    };
    let windows = split_utf8_overlap_windows(
        text.as_bytes(),
        stripe_size,
        left_ctx,
        match_bytes,
        plan.max_right_ctx(),
    );

    let mut findings = Vec::new();
    let window_count = windows.len();
    for (idx, window) in windows.iter().enumerate() {
        let window_text = &text[window.window_start..window.window_end];
        let core_range =
            (window.core_start - window.window_start)..(window.core_end - window.window_start);
        let signals =
            run_analyzers_window_slice(plan, analyzers, window_text, &core_range, &tracker);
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
    scan_window_candidates_with_analyzers_and_core(
        plan,
        scratch,
        window,
        None,
        profile,
        custom_validator,
        analyzers,
    )
}

/// Scans a single UTF-8 [`WindowSlice`] independently using [`DetectionScratch`] and external
/// [`AnalyzerBackend`]s, allowing callers (such as `PendingTailState`) to pass a tighter
/// `analyzer_core_range` (`core_start_rel..core_end_rel`) separately from the full window used
/// for regex context and neighbor masking.
///
/// When `analyzer_core_range` is `Some`, external analyzers are invoked on a bounded UTF-8 slice
/// around `analyzer_core_range` (`left_pad <= 128 B`, `right_pad = max(128, plan.max_standalone_match_bytes())`),
/// returned signals are shifted back into full-window coordinates, and candidate ownership (both
/// regex and standalone ML, deduplicated by `(detector_id, start, end)`) is governed by
/// `window.window.core_start..window.window.core_end`. Callers that pass a full-window core (such
/// as `PendingTailState` for `SanitizedAllFindings` neighbor masking) therefore receive standalone
/// ML candidates from the analyzer's left/right padding and filter emitted candidates to their own
/// emission core range.
pub fn scan_window_candidates_with_analyzers_and_core(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    window: WindowSlice<'_>,
    analyzer_core_range: Option<Range<usize>>,
    profile: ScanProfile,
    custom_validator: Option<&dyn CustomValidator>,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<WindowScanOutput, DetectError> {
    scratch.ensure_plan(plan)?;
    let core_range = validate_window_slice(&window)?;
    let analyzer_core = match analyzer_core_range {
        Some(r) => {
            if r.start > r.end
                || r.end > window.bytes.len()
                || !window.bytes.is_char_boundary(r.start)
                || !window.bytes.is_char_boundary(r.end)
            {
                return Err(DetectError::InvalidArgument(String::from(
                    "analyzer_core_range must be a valid UTF-8 sub-range within window.bytes",
                )));
            }
            r
        }
        None => core_range.clone(),
    };
    scratch.reset();

    if core_range.is_empty()
        && !(window.bytes.is_empty() && window.window.is_bof && window.window.is_eof)
    {
        return Ok(WindowScanOutput::default());
    }

    let tracker = FaultTracker::new(custom_validator);
    let signals =
        run_analyzers_window_slice(plan, analyzers, window.bytes, &analyzer_core, &tracker);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::AnalyzerOutput;
    use crate::plan_common::{DEFAULT_STANDALONE_MAX_MATCH_BYTES, finalize_plan_inputs_for_test};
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
}

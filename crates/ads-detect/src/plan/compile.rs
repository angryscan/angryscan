//! Detection plan compilation, hybrid backend partitioning, and plan diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_engine_rust::{
    DenseDfaStatus, EngineProgram, EngineTier, RustEngineDiagnostics, UserDictionaryInput,
    UserSignatureInput,
};
use ads_pack::{OverlayDiagnostic, Pack, PackSourceKind, ResolvedCatalog, ResolvedDetector};
use ads_types::DetectorId;
use ads_validate::ValidatorSpec;

use crate::contracts::{
    BackendDiagnostics, BackendEngineMeta, CandidateBackend, CandidateCompileWarning,
    CandidateProgram, CandidateRule, CompiledUserDictionary, CompiledUserRegex,
    DetectionPlanDiagnostics, PlanOptions, Program, RuleEnginePlacement, UserDictionaryRule,
    UserRuleDiagnostic, UserSignature,
};
use crate::error::{ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, ScratchBudget};
use crate::plan_common::{
    ResolvedPlanInputs, build_plan_inputs, build_plan_inputs_from_catalog,
    spec_has_custom_validator,
};
use crate::rust_backend::compile_engine_program;
use crate::scorer::ContextScorer;

use super::DetectionScratch;

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

pub(super) struct CompiledExternalBackend {
    pub(super) backend_id: String,
    pub(super) engine_meta: Option<BackendEngineMeta>,
    pub(super) program: Box<dyn CandidateProgram>,
    pub(super) rule_to_plan: Vec<Option<usize>>,
    pub(super) fallback_rule_count: usize,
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

pub(super) fn spec_is_fast_l0_validator(spec: &ValidatorSpec) -> bool {
    match spec {
        ValidatorSpec::NotDegenerate
        | ValidatorSpec::Luhn
        | ValidatorSpec::LuhnMod10 { .. }
        | ValidatorSpec::WeightedMod { .. }
        | ValidatorSpec::Mod97
        | ValidatorSpec::Iso7064Mod97 { .. }
        | ValidatorSpec::Verhoeff
        | ValidatorSpec::Damm
        | ValidatorSpec::Bech32
        | ValidatorSpec::CashAddrChecksum { .. }
        | ValidatorSpec::Crc16Checksum { .. }
        | ValidatorSpec::CalendarDate
        | ValidatorSpec::BinTableLookup { .. }
        | ValidatorSpec::FstSetMember { .. }
        | ValidatorSpec::NumericRange { .. }
        | ValidatorSpec::CalendarDateRange { .. }
        | ValidatorSpec::TokenStats { .. }
        | ValidatorSpec::SequenceQuality { .. }
        | ValidatorSpec::SecretQuality { .. }
        | ValidatorSpec::ShannonEntropy { .. } => true,
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            validators.iter().all(spec_is_fast_l0_validator)
        }
        ValidatorSpec::Bip39Checksum { .. }
        | ValidatorSpec::Base58Check { .. }
        | ValidatorSpec::DerAsn1Key
        | ValidatorSpec::PemBlock
        | ValidatorSpec::JwtHeader
        | ValidatorSpec::TokenSetCheck { .. }
        | ValidatorSpec::CustomValidator { .. } => false,
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct DetectorValidationMeta {
    pub(super) standalone_has_custom: bool,
    pub(super) fast_prevalidate_recognizer: bool,
    pub(super) fast_prevalidate_standalone: bool,
}

impl DetectorValidationMeta {
    fn from_detector(det: &ads_pack::Detector, recognizer_has_custom: bool) -> Self {
        let has_context = !det.scoring.context_weights.is_empty();
        let fast_prevalidate_recognizer = has_context
            && !recognizer_has_custom
            && !det.validators.is_empty()
            && det.validators.iter().all(spec_is_fast_l0_validator);

        let standalone_validators = det
            .external
            .as_ref()
            .map_or(&[][..], |e| e.standalone_validators.as_slice());
        let standalone_has_custom = standalone_validators.iter().any(spec_has_custom_validator);
        let fast_prevalidate_standalone = has_context
            && !standalone_has_custom
            && !standalone_validators.is_empty()
            && standalone_validators.iter().all(spec_is_fast_l0_validator);

        Self {
            standalone_has_custom,
            fast_prevalidate_recognizer,
            fast_prevalidate_standalone,
        }
    }
}

#[derive(Debug)]
pub(super) struct DetectionPlanInner {
    pub(super) plan_id: u64,
    pub(super) inputs: ResolvedPlanInputs,
    pub(super) detector_validation_meta: Vec<DetectorValidationMeta>,
    pub(super) engine_program: EngineProgram,
    pub(super) rust_rule_to_plan: Vec<usize>,
    pub(super) external_backends: Vec<CompiledExternalBackend>,
    pub(super) compile_warnings: Vec<CandidateCompileWarning>,
    pub(super) rejected_plan_indices: BTreeSet<usize>,
    pub(super) context_scorer: ContextScorer,
}

/// Immutable compiled production detection plan (`Send + Sync`) backed by `ads-engine-rust`
/// and optional external [`CandidateBackend`]s.
#[derive(Debug, Clone)]
pub struct DetectionPlan {
    pub(super) inner: Arc<DetectionPlanInner>,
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

    pub(super) fn from_inputs_with_backends(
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
        let detector_validation_meta = inputs
            .detectors
            .iter()
            .enumerate()
            .map(|(idx, resolved)| {
                DetectorValidationMeta::from_detector(
                    &resolved.detector,
                    inputs.has_custom_validator[idx],
                )
            })
            .collect();
        let plan_id = NEXT_PLAN_ID.fetch_add(1, Ordering::Relaxed);

        Ok(Self {
            inner: Arc::new(DetectionPlanInner {
                plan_id,
                inputs,
                detector_validation_meta,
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

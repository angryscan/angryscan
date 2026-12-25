//! Reference synchronous detection engine (`ReferenceEngine`, `ReferencePlan`, `ReferenceScratch`).
//!
//! Independent `O(D * N)` oracle implementation without `ads-engine-rust` scan lanes,
//! supporting all 8 `RecognizerSpec` variants, `UserSignature`, M1 scoring, and `ScanProfile`.

mod recognizers;
mod token_sequence;

use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};
use std::marker::PhantomData;
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ads_engine_rust::{UserSigBoundary, fold_ascii_cyrillic_str};
use ads_pack::{
    Detector, OverlayDiagnostic, Pack, PackSourceKind, RecognizerSpec, ResolvedCatalog,
    ResolvedDetector,
};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern};
use ads_types::{DetectorId, FindingFlags, split_utf8_overlap_windows};
use ads_validate::{CustomValidator, ValidatorStrength, Verdict, validate_chain};

use crate::contracts::{
    CalibrationCandidate, CandidateScanOutput, CompiledUserDictionary, CompiledUserRegex, Engine,
    PlanOptions, Program, RecordField, ScanOutput, ScanProfile, Scratch, USER_RULE_RAW_LOGIT,
    UserDictionaryRule, UserSignature,
};
use crate::error::{DetectError, ScratchBudget};
use crate::plan_common::{
    FaultTracker, PhaseCandidate, RecordPhaseBuffers, RecordScanDriver, ResolvedPlanInputs,
    bill_bytes, build_plan_inputs, build_plan_inputs_from_catalog, compute_shared_buffer_bytes,
    materialize_findings, phase_candidate_raw_logit, run_two_phase_record_scan,
    sort_and_mark_survived_arbitration,
};
use crate::resolver::{Candidate, resolve_closed_components_before, resolve_conflicts};
use crate::scorer::{
    NormalizedFieldName, active_threshold, compute_context_llr_with_bounds, compute_full_cell_llr,
    confidence_to_bp, sigmoid,
};
use crate::text::starts_with_ascii_cyrillic_ci;

use recognizers::{RefWindow, match_recognizer_spans, passes_ownership_and_boundary};

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct RefUserDictIndex {
    entries: HashSet<Vec<u8>>,
    lengths_by_first_byte: [Vec<usize>; 256],
}

impl RefUserDictIndex {
    fn build(compiled: &CompiledUserDictionary) -> Self {
        let mut entries = HashSet::with_capacity(compiled.rule.entries.len());
        let mut lengths_by_first_byte: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
        for entry in &compiled.rule.entries {
            if entry.is_empty() {
                continue;
            }
            let key = if compiled.rule.case_insensitive {
                fold_ascii_cyrillic_str(entry).into_bytes()
            } else {
                entry.as_bytes().to_vec()
            };
            let b0 = usize::from(key[0]);
            let len = key.len();
            if entries.insert(key) {
                lengths_by_first_byte[b0].push(len);
            }
        }
        for lens in &mut lengths_by_first_byte {
            lens.sort_unstable();
            lens.dedup();
        }
        Self {
            entries,
            lengths_by_first_byte,
        }
    }
}

#[derive(Debug)]
struct ReferencePlanInner {
    plan_id: u64,
    inputs: ResolvedPlanInputs,
    user_dict_indices: Vec<RefUserDictIndex>,
}

/// Immutable compiled reference detection plan (`Send + Sync`).
#[derive(Debug, Clone)]
pub struct ReferencePlan {
    inner: Arc<ReferencePlanInner>,
}

impl ReferencePlan {
    /// Compiles a [`ReferencePlan`] from a single [`Pack`] against `host_capabilities`.
    pub fn from_pack(
        pack: Arc<Pack>,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self, DetectError> {
        Self::from_sources([(PackSourceKind::Builtin, pack)], host_capabilities)
    }

    /// Compiles a [`ReferencePlan`] by resolving `SemVer` overlays across `sources`.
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

    /// Compiles a [`ReferencePlan`] across `sources` with [`PlanOptions`] filtering and `UserSignature`s.
    pub fn from_sources_with_options<I>(
        sources: I,
        host_capabilities: &BTreeSet<String>,
        options: &PlanOptions,
    ) -> Result<Self, DetectError>
    where
        I: IntoIterator<Item = (PackSourceKind, Arc<Pack>)>,
    {
        let owned: Vec<(PackSourceKind, Arc<Pack>)> = sources.into_iter().collect();
        let inputs = build_plan_inputs(&owned, host_capabilities, options)?;
        Self::from_inputs(inputs)
    }

    /// Wraps a pre-resolved [`Arc<ResolvedCatalog>`] into a [`ReferencePlan`].
    #[allow(clippy::needless_pass_by_value)]
    pub fn from_catalog(catalog: Arc<ResolvedCatalog>) -> Result<Self, DetectError> {
        let inputs = build_plan_inputs_from_catalog(&catalog)?;
        Self::from_inputs(inputs)
    }

    fn from_inputs(inputs: ResolvedPlanInputs) -> Result<Self, DetectError> {
        for resolved in &inputs.detectors {
            validate_reference_recognizer(&resolved.detector)?;
        }
        let user_dict_indices: Vec<RefUserDictIndex> = inputs
            .user_dictionaries
            .iter()
            .map(RefUserDictIndex::build)
            .collect();
        let plan_id = NEXT_PLAN_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            inner: Arc::new(ReferencePlanInner {
                plan_id,
                inputs,
                user_dict_indices,
            }),
        })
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

    /// Returns the [`ResolvedDetector`] for `id`, if present.
    #[must_use]
    pub fn detector(&self, id: DetectorId) -> Option<&ResolvedDetector> {
        self.inner.inputs.detectors.get(id.as_usize())
    }

    /// Returns all active pack detectors sorted lexicographically by `detector_key`.
    #[must_use]
    pub fn detectors(&self) -> &[ResolvedDetector] {
        &self.inner.inputs.detectors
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
}

impl Program for ReferencePlan {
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

fn validate_reference_recognizer(det: &Detector) -> Result<(), DetectError> {
    match &det.recognizer {
        RecognizerSpec::TokenSequence {
            word_counts,
            min_word_len,
            max_word_len,
            token_rules,
            max_hyphen_parts,
            sequences,
            ..
        } => {
            if word_counts.is_empty() || word_counts.iter().any(|&c| !(1..=24).contains(&c)) {
                return Err(DetectError::InvalidArgument(format!(
                    "detector '{}' token_sequence word_counts must be non-empty and in 1..=24",
                    det.key
                )));
            }
            if *min_word_len < 1 || *min_word_len > *max_word_len {
                return Err(DetectError::InvalidArgument(format!(
                    "detector '{}' token_sequence invalid word length bounds {min_word_len}..={max_word_len}",
                    det.key
                )));
            }
            if *max_hyphen_parts < 1 {
                return Err(DetectError::InvalidArgument(format!(
                    "detector '{}' token_sequence max_hyphen_parts must be >= 1",
                    det.key
                )));
            }
            if token_rules.is_empty() {
                return Err(DetectError::InvalidArgument(format!(
                    "detector '{}' token_sequence requires non-empty token_rules",
                    det.key
                )));
            }
            for (seq_idx, seq) in sequences.iter().enumerate() {
                if seq.rules.is_empty() || seq.rules.len() > 24 {
                    return Err(DetectError::InvalidArgument(format!(
                        "detector '{}' token_sequence sequences[{seq_idx}].rules length must be in 1..=24",
                        det.key
                    )));
                }
                for &rule_idx in &seq.rules {
                    if usize::from(rule_idx) >= token_rules.len() {
                        return Err(DetectError::InvalidArgument(format!(
                            "detector '{}' token_sequence sequences[{seq_idx}] rule index {rule_idx} out of bounds",
                            det.key
                        )));
                    }
                }
                if let Some(comma_idx) = seq.comma_after_index
                    && usize::from(comma_idx) + 1 >= seq.rules.len()
                {
                    return Err(DetectError::InvalidArgument(format!(
                        "detector '{}' token_sequence sequences[{seq_idx}] comma_after_index {comma_idx} out of bounds",
                        det.key
                    )));
                }
            }
        }
        RecognizerSpec::DelimitedPair { left_pattern, .. } => {
            LinearPattern::parse(left_pattern).map_err(|e| {
                DetectError::InvalidArgument(format!(
                    "detector '{}' delimited_pair invalid left_pattern: {e}",
                    det.key
                ))
            })?;
        }
        _ => {}
    }
    Ok(())
}

/// Per-worker mutable scratch buffers (`!Sync`), bound to a single [`ReferencePlan`].
#[derive(Debug)]
pub struct ReferenceScratch {
    plan_id: u64,
    budget: ScratchBudget,
    candidates: Vec<Candidate>,
    accepted_spans: Vec<(usize, usize)>,
    phase_bufs: RecordPhaseBuffers,
    peak_bytes: usize,
    _not_sync: PhantomData<Cell<()>>,
}

impl ReferenceScratch {
    /// Creates a new [`ReferenceScratch`] bound to `plan` and validated against `budget`.
    pub fn new(plan: &ReferencePlan, budget: ScratchBudget) -> Result<Self, DetectError> {
        let validated = ScratchBudget::new(budget.max_bytes)?;
        Ok(Self {
            plan_id: plan.plan_id(),
            budget: validated,
            candidates: Vec::new(),
            accepted_spans: Vec::new(),
            phase_bufs: RecordPhaseBuffers::default(),
            peak_bytes: 0,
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

    /// Returns the peak working-buffer byte usage observed by this scratch.
    #[must_use]
    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    /// Clears transient candidate buffers while preserving allocated capacity.
    pub fn reset(&mut self) {
        self.candidates.clear();
        self.accepted_spans.clear();
        self.phase_bufs.clear();
    }

    fn ensure_plan(&self, plan: &ReferencePlan) -> Result<(), DetectError> {
        if self.plan_id != plan.plan_id() {
            return Err(DetectError::PlanMismatch {
                expected_plan_id: plan.plan_id(),
                actual_plan_id: self.plan_id,
            });
        }
        Ok(())
    }

    fn charge_working_bytes(&mut self, extra_working_bytes: usize) -> Result<(), DetectError> {
        let used = compute_shared_buffer_bytes(
            &self.phase_bufs,
            &self.candidates,
            &self.accepted_spans,
            extra_working_bytes,
        );
        bill_bytes(self.budget, &mut self.peak_bytes, used)
    }
}

impl Scratch for ReferenceScratch {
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

struct RefRecordDriver<'a> {
    program: &'a ReferencePlan,
    budget: ScratchBudget,
    peak_bytes: &'a mut usize,
    profile: ScanProfile,
    tracker: &'a FaultTracker<'a>,
}

impl RecordScanDriver for RefRecordDriver<'_> {
    fn collect_field(
        &mut self,
        field_idx: u32,
        field: RecordField<'_>,
        collect_subthreshold: bool,
        phase_bufs: &mut RecordPhaseBuffers,
    ) -> Result<(), DetectError> {
        let normalized_field = NormalizedFieldName::new(
            field.name,
            self.program.inner.inputs.has_any_field_token_weights,
        );
        let budget = self.budget;
        let peak_bytes = &mut *self.peak_bytes;
        let win = RefWindow {
            text: field.value,
            offset: 0,
            core_window: None,
            is_bof: true,
            is_eof: true,
            is_cell: true,
            field_index: Some(field_idx),
            field: Some(&normalized_field),
        };
        collect_window_candidates(
            self.program,
            &win,
            self.profile,
            self.tracker,
            collect_subthreshold,
            |pc| {
                phase_bufs.phase_candidates.push(pc);
                let used = compute_shared_buffer_bytes(phase_bufs, &[], &[], 0);
                bill_bytes(budget, peak_bytes, used)
            },
        )
    }

    fn charge_buffers(
        &mut self,
        phase_bufs: &RecordPhaseBuffers,
        candidates_buf: &[Candidate],
        accepted_spans: &[(usize, usize)],
        extra_bytes: usize,
    ) -> Result<(), DetectError> {
        let used =
            compute_shared_buffer_bytes(phase_bufs, candidates_buf, accepted_spans, extra_bytes);
        bill_bytes(self.budget, self.peak_bytes, used)
    }
}

/// Reference synchronous detection engine (`O(D * N)` oracle) supporting all M1 mechanisms.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReferenceEngine;

impl ReferenceEngine {
    /// Creates a new [`ReferenceEngine`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Engine for ReferenceEngine {
    type Program = ReferencePlan;
    type Scratch = ReferenceScratch;

    fn compile_pack(
        &self,
        pack: Arc<Pack>,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self::Program, DetectError> {
        ReferencePlan::from_pack(pack, host_capabilities)
    }

    fn compile_sources(
        &self,
        sources: &[(PackSourceKind, Arc<Pack>)],
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self::Program, DetectError> {
        ReferencePlan::from_sources(sources.iter().cloned(), host_capabilities)
    }

    fn compile_sources_with_options(
        &self,
        sources: &[(PackSourceKind, Arc<Pack>)],
        host_capabilities: &BTreeSet<String>,
        options: &PlanOptions,
    ) -> Result<Self::Program, DetectError> {
        ReferencePlan::from_sources_with_options(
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
        ReferenceScratch::new(program, budget)
    }

    fn scan_text(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        self.scan_text_with_profile(
            program,
            scratch,
            text,
            ScanProfile::Balanced,
            custom_validator,
        )
    }

    fn scan_text_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scratch.ensure_plan(program)?;
        scratch.reset();

        let tracker = FaultTracker::new(custom_validator);
        let budget = scratch.budget;
        let peak_bytes = &mut scratch.peak_bytes;
        let mut collected = Vec::new();
        let win = RefWindow {
            text,
            offset: 0,
            core_window: None,
            is_bof: true,
            is_eof: true,
            is_cell: false,
            field_index: None,
            field: None,
        };
        collect_window_candidates(program, &win, profile, &tracker, false, |pc| {
            if pc.passes_phase1 {
                collected.push(pc.candidate);
            }
            let used = collected.len().saturating_mul(size_of::<Candidate>());
            bill_bytes(budget, peak_bytes, used)
        })?;
        scratch.candidates = collected;
        scratch.charge_working_bytes(0)?;

        let winners =
            resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
                program.detector_key(id).unwrap_or_default()
            });
        scratch.charge_working_bytes(winners.len().saturating_mul(size_of::<Candidate>()))?;

        Ok(ScanOutput {
            findings: materialize_findings(&program.inner.inputs, winners),
            plugin_faults: tracker.into_faults(),
        })
    }

    fn scan_record(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        self.scan_record_with_profile(
            program,
            scratch,
            fields,
            ScanProfile::Balanced,
            custom_validator,
        )
    }

    fn scan_record_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        scratch.ensure_plan(program)?;
        scratch.reset();

        let tracker = FaultTracker::new(custom_validator);
        let mut driver = RefRecordDriver {
            program,
            budget: scratch.budget,
            peak_bytes: &mut scratch.peak_bytes,
            profile,
            tracker: &tracker,
        };

        let findings = run_two_phase_record_scan(
            &program.inner.inputs,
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

    fn scan_text_striped(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        stripe_size: usize,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError> {
        self.scan_text_striped_with_profile(
            program,
            scratch,
            text,
            stripe_size,
            ScanProfile::Balanced,
            custom_validator,
        )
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
        if text.is_empty() {
            return self.scan_text_with_profile(program, scratch, text, profile, custom_validator);
        }

        scratch.ensure_plan(program)?;
        scratch.reset();

        let tracker = FaultTracker::new(custom_validator);
        let windows = split_utf8_overlap_windows(
            text.as_bytes(),
            stripe_size,
            program.max_left_ctx(),
            program.max_match_bytes(),
            program.max_right_ctx(),
        );

        let mut findings = Vec::new();
        let window_count = windows.len();
        for (idx, window) in windows.iter().enumerate() {
            let win = RefWindow {
                text: &text[window.window_start..window.window_end],
                offset: window.window_start,
                core_window: Some((window, text.len())),
                is_bof: window.is_bof,
                is_eof: window.is_eof,
                is_cell: false,
                field_index: None,
                field: None,
            };
            let budget = scratch.budget;
            let peak_bytes = &mut scratch.peak_bytes;
            let candidates = &mut scratch.candidates;
            let accepted_spans = &mut scratch.accepted_spans;
            let phase_bufs = &mut scratch.phase_bufs;
            collect_window_candidates(program, &win, profile, &tracker, false, |pc| {
                if pc.passes_phase1 {
                    candidates.push(pc.candidate);
                }
                let used = compute_shared_buffer_bytes(phase_bufs, candidates, accepted_spans, 0);
                bill_bytes(budget, peak_bytes, used)
            })?;

            let flush_cutoff = (idx + 1 < window_count).then_some(window.core_end);
            let flushed = resolve_closed_components_before(
                &mut scratch.candidates,
                &mut scratch.accepted_spans,
                flush_cutoff,
                |id| program.detector_key(id).unwrap_or_default(),
            );
            scratch.charge_working_bytes(flushed.working_bytes())?;
            findings.extend(materialize_findings(&program.inner.inputs, flushed.winners));
        }

        Ok(ScanOutput {
            findings,
            plugin_faults: tracker.into_faults(),
        })
    }

    fn scan_text_with_candidates(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<CandidateScanOutput, DetectError> {
        scratch.ensure_plan(program)?;
        scratch.reset();

        let tracker = FaultTracker::new(custom_validator);
        let budget = scratch.budget;
        let peak_bytes = &mut scratch.peak_bytes;
        let mut collected = Vec::new();
        let mut diag_candidates = Vec::new();
        let win = RefWindow {
            text,
            offset: 0,
            core_window: None,
            is_bof: true,
            is_eof: true,
            is_cell: false,
            field_index: None,
            field: None,
        };
        collect_window_candidates(program, &win, profile, &tracker, true, |pc| {
            diag_candidates.push(CalibrationCandidate {
                detector_key: program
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
                raw_logit: phase_candidate_raw_logit(&program.inner.inputs, &pc),
                passed_threshold: pc.passes_phase1,
                survived_arbitration: false,
            });
            if pc.passes_phase1 {
                collected.push(pc.candidate);
            }
            let used = collected
                .len()
                .saturating_mul(size_of::<Candidate>())
                .saturating_add(
                    diag_candidates
                        .len()
                        .saturating_mul(size_of::<CalibrationCandidate>()),
                );
            bill_bytes(budget, peak_bytes, used)
        })?;
        scratch.candidates = collected;
        scratch.charge_working_bytes(
            diag_candidates
                .len()
                .saturating_mul(size_of::<CalibrationCandidate>()),
        )?;

        let winners =
            resolve_conflicts(&mut scratch.candidates, &mut scratch.accepted_spans, |id| {
                program.detector_key(id).unwrap_or_default()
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
            findings: materialize_findings(&program.inner.inputs, winners),
            candidates: diag_candidates,
            plugin_faults: tracker.into_faults(),
        })
    }

    fn scan_record_with_candidates(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<CandidateScanOutput, DetectError> {
        scratch.ensure_plan(program)?;
        scratch.reset();

        let tracker = FaultTracker::new(custom_validator);
        let mut driver = RefRecordDriver {
            program,
            budget: scratch.budget,
            peak_bytes: &mut scratch.peak_bytes,
            profile,
            tracker: &tracker,
        };

        let mut diag_candidates = Vec::new();
        let findings = run_two_phase_record_scan(
            &program.inner.inputs,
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
}

fn collect_window_candidates<F>(
    plan: &ReferencePlan,
    win: &RefWindow<'_>,
    profile: ScanProfile,
    tracker: &FaultTracker<'_>,
    collect_subthreshold: bool,
    mut on_candidate: F,
) -> Result<(), DetectError>
where
    F: FnMut(PhaseCandidate) -> Result<(), DetectError>,
{
    let inputs = &plan.inner.inputs;

    for (rule_idx, resolved) in inputs.detectors.iter().enumerate() {
        let det = &resolved.detector;
        let Some(linear) = det.pattern.as_linear() else {
            continue;
        };

        for (span_start, span_end) in
            match_recognizer_spans(det, linear, resolved.dictionaries(), win)
        {
            if let Some(pc) = score_and_validate_ref(
                inputs,
                rule_idx,
                resolved,
                det,
                win,
                span_start,
                span_end,
                profile,
                tracker,
                collect_subthreshold,
            ) {
                on_candidate(pc)?;
            }
        }
    }

    collect_user_signature_candidates(inputs, win, &mut on_candidate)?;
    collect_user_regex_candidates(inputs, win, &mut on_candidate)?;
    collect_user_dictionary_candidates(
        inputs,
        &plan.inner.user_dict_indices,
        win,
        &mut on_candidate,
    )
}

#[allow(clippy::too_many_arguments)]
fn score_and_validate_ref(
    inputs: &ResolvedPlanInputs,
    rule_idx: usize,
    resolved: &ResolvedDetector,
    det: &Detector,
    win: &RefWindow<'_>,
    span_start: usize,
    span_end: usize,
    profile: ScanProfile,
    tracker: &FaultTracker<'_>,
    collect_subthreshold: bool,
) -> Option<PhaseCandidate> {
    let field_llr = inputs.compiled_field_scoring[rule_idx].score(win.field);
    let context_llr = compute_context_llr_with_bounds(
        &det.scoring,
        win.text,
        span_start,
        span_end,
        win.is_bof,
        win.is_eof,
    );
    let full_cell_llr = if win.is_cell {
        compute_full_cell_llr(&det.scoring, win.text, span_start, span_end)
    } else {
        0.0
    };

    let logit_base =
        det.scoring.prior + det.scoring.pattern_llr + field_llr + context_llr + full_cell_llr;
    let base_confidence = sigmoid(logit_base);
    let threshold = active_threshold(&det.scoring, profile);
    let passes_phase1 = base_confidence >= threshold;

    let has_peers = win.is_cell && !inputs.peer_entries[rule_idx].is_empty();
    if !passes_phase1 && !collect_subthreshold {
        if !has_peers {
            return None;
        }
        let max_possible = sigmoid(logit_base + inputs.positive_peer_boost_sum[rule_idx]);
        if max_possible < threshold {
            return None;
        }
    }

    let normalized = det.normalizer.normalize(&win.text[span_start..span_end]);
    let validation = validate_chain(
        &det.validators,
        &det.key,
        normalized.as_bytes(),
        Some(resolved.dictionaries()),
        Some(tracker),
    );
    if validation.verdict == Verdict::Fail {
        return None;
    }

    Some(PhaseCandidate {
        candidate: Candidate {
            detector_id: resolved.id,
            severity: det.severity,
            field_index: win.field_index,
            flags: validation.flags,
            strength: validation.strength,
            start: win.offset + span_start,
            end: win.offset + span_end,
            confidence: base_confidence,
            confidence_bp: confidence_to_bp(base_confidence),
        },
        logit_base,
        passes_phase1,
        rejected: false,
    })
}

fn collect_user_signature_candidates<F>(
    inputs: &ResolvedPlanInputs,
    win: &RefWindow<'_>,
    on_candidate: &mut F,
) -> Result<(), DetectError>
where
    F: FnMut(PhaseCandidate) -> Result<(), DetectError>,
{
    let sig_base = inputs.detectors.len();
    for (offset, sig) in inputs.user_signatures.iter().enumerate() {
        let boundary = match sig.boundary_mode {
            UserSigBoundary::Substring => BoundaryRule::default(),
            UserSigBoundary::WordPrefix => {
                BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None)
            }
            UserSigBoundary::WholeWord => BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        };
        let lit_len = sig.literal.len();
        let id = DetectorId(u16::try_from(sig_base + offset).unwrap_or(DetectorId::MAX_ID));

        for (pos, _) in win.text.char_indices() {
            let matches = if sig.case_insensitive {
                starts_with_ascii_cyrillic_ci(&win.text[pos..], &sig.literal)
            } else {
                win.text[pos..].starts_with(&sig.literal)
            };
            if !matches {
                continue;
            }
            let end = pos + lit_len;
            if !passes_ownership_and_boundary(win, &boundary, pos, end) {
                continue;
            }
            on_candidate(PhaseCandidate {
                candidate: Candidate {
                    detector_id: id,
                    severity: sig.severity,
                    field_index: win.field_index,
                    flags: FindingFlags::EMPTY,
                    strength: ValidatorStrength::None,
                    start: win.offset + pos,
                    end: win.offset + end,
                    confidence: 1.0,
                    confidence_bp: 10_000,
                },
                logit_base: USER_RULE_RAW_LOGIT,
                passes_phase1: true,
                rejected: false,
            })?;
        }
    }
    Ok(())
}

fn collect_user_regex_candidates<F>(
    inputs: &ResolvedPlanInputs,
    win: &RefWindow<'_>,
    on_candidate: &mut F,
) -> Result<(), DetectError>
where
    F: FnMut(PhaseCandidate) -> Result<(), DetectError>,
{
    let regex_base = inputs.detectors.len() + inputs.user_signatures.len();
    for (offset, compiled) in inputs.user_regexes.iter().enumerate() {
        let id = DetectorId(u16::try_from(regex_base + offset).unwrap_or(DetectorId::MAX_ID));
        for span in compiled.pattern.find_overlapping_matches(win.text) {
            if !passes_ownership_and_boundary(win, &compiled.boundary, span.start, span.end) {
                continue;
            }
            on_candidate(PhaseCandidate {
                candidate: Candidate {
                    detector_id: id,
                    severity: compiled.rule.severity,
                    field_index: win.field_index,
                    flags: FindingFlags::EMPTY,
                    strength: ValidatorStrength::None,
                    start: win.offset + span.start,
                    end: win.offset + span.end,
                    confidence: 1.0,
                    confidence_bp: 10_000,
                },
                logit_base: USER_RULE_RAW_LOGIT,
                passes_phase1: true,
                rejected: false,
            })?;
        }
    }
    Ok(())
}

fn collect_user_dictionary_candidates<F>(
    inputs: &ResolvedPlanInputs,
    dict_indices: &[RefUserDictIndex],
    win: &RefWindow<'_>,
    on_candidate: &mut F,
) -> Result<(), DetectError>
where
    F: FnMut(PhaseCandidate) -> Result<(), DetectError>,
{
    if inputs.user_dictionaries.is_empty() || win.text.is_empty() {
        return Ok(());
    }
    let needs_folded = inputs
        .user_dictionaries
        .iter()
        .any(|d| d.rule.case_insensitive);
    let folded_text = needs_folded.then(|| fold_ascii_cyrillic_str(win.text));
    let raw_bytes = win.text.as_bytes();
    let folded_bytes = folded_text.as_deref().map(str::as_bytes);

    let dict_base =
        inputs.detectors.len() + inputs.user_signatures.len() + inputs.user_regexes.len();
    for (offset, (compiled, index)) in inputs
        .user_dictionaries
        .iter()
        .zip(dict_indices.iter())
        .enumerate()
    {
        let id = DetectorId(u16::try_from(dict_base + offset).unwrap_or(DetectorId::MAX_ID));
        let scan_bytes = if compiled.rule.case_insensitive {
            folded_bytes.unwrap_or(raw_bytes)
        } else {
            raw_bytes
        };

        for (pos, _) in win.text.char_indices() {
            let b0 = usize::from(scan_bytes[pos]);
            let lens = &index.lengths_by_first_byte[b0];
            if lens.is_empty() {
                continue;
            }
            for &entry_len in lens {
                let end = pos + entry_len;
                if end > scan_bytes.len() || !win.text.is_char_boundary(end) {
                    continue;
                }
                if !index.entries.contains(&scan_bytes[pos..end]) {
                    continue;
                }
                if !passes_ownership_and_boundary(win, &compiled.boundary, pos, end) {
                    continue;
                }
                on_candidate(PhaseCandidate {
                    candidate: Candidate {
                        detector_id: id,
                        severity: compiled.rule.severity,
                        field_index: win.field_index,
                        flags: FindingFlags::EMPTY,
                        strength: ValidatorStrength::None,
                        start: win.offset + pos,
                        end: win.offset + end,
                        confidence: 1.0,
                        confidence_bp: 10_000,
                    },
                    logit_base: USER_RULE_RAW_LOGIT,
                    passes_phase1: true,
                    rejected: false,
                })?;
            }
        }
    }
    Ok(())
}

//! `PluginEngineAdapter`: native in-process v1.3 `PluginKind::Engine` adapter implementing
//! `ads_detect::CandidateBackend` / `CandidateProgram` with exact S1 match resolution and
//! `CompactPatternFallback`.

use std::any::Any;
use std::mem::size_of;
use std::sync::Arc;

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, BackendDiagnostics, BackendEngineMeta, CandidateBackend,
    CandidateCompileOutput, CandidateCompileWarning, CandidateProgram, CandidateRule,
    CandidateScratch, CandidateSpan, DEFAULT_SCRATCH_MAX_BYTES, DetectError, RuleEnginePlacement,
    ScanWindowContext, ScratchBudget,
};
use ads_mem::MemoryGovernor;
use ads_pack::RecognizerSpec;
use ads_pattern::{
    BoundaryRule, Dialect, LinearPattern, PatternScratch, ScratchBudgetExceeded, SuffixOverlapClass,
};
use ads_plugin::{
    ADS_ENGINE_MATCH_END_ONLY, AdsEngineMatchV1, NativeTrustOrigin, PluginError, PluginKind,
};
use serde::Serialize;

use crate::native_in_process::{
    INITIAL_ENGINE_MATCH_BUF_CAP, LoadedNativePlugin, NativeEngineCompileOutcome,
    NativeEngineProgram, NativeEngineRuleStatus, NativeEngineScratch, NativeInProcessRuntime,
};
use crate::verify::VerifiedInstalledModule;

const DEFAULT_ENGINE_DIALECT: &str = "vectorscan";
const VECTORSCAN_CAPABILITIES: &[&str] = &["vectorscan"];

/// Host adapter bridging a trusted in-process v1.3 `PluginKind::Engine` cdylib into
/// `ads_detect::CandidateBackend`.
#[derive(Debug, Clone)]
pub struct PluginEngineAdapter {
    plugin: Arc<LoadedNativePlugin>,
    backend_id: String,
    plugin_id: String,
    version: String,
    max_db_budget_bytes: u64,
}

impl PluginEngineAdapter {
    /// Constructs a [`PluginEngineAdapter`] from an already-loaded [`LoadedNativePlugin`].
    ///
    /// Enforces defense-in-depth checks:
    /// - Rejects [`NativeTrustOrigin::Untrusted`] with [`PluginError::IsolationPolicyViolation`].
    /// - Rejects non-`Engine` plugins with [`PluginError::UnsupportedPluginKind`].
    /// - Invokes `probe_platform()`; if it returns `ADS_ERR_UNSUPPORTED` (`15`), the plugin is
    ///   dropped cleanly and the error is propagated to the caller.
    pub fn new(
        plugin: Arc<LoadedNativePlugin>,
        plugin_id: impl Into<String>,
        version: impl Into<String>,
        trust: NativeTrustOrigin,
        max_db_budget_bytes: u64,
    ) -> Result<Self, PluginError> {
        if trust == NativeTrustOrigin::Untrusted {
            return Err(PluginError::IsolationPolicyViolation(String::from(
                "engine plugins cannot run in-process when Untrusted",
            )));
        }
        if plugin.kind() != PluginKind::Engine {
            return Err(PluginError::UnsupportedPluginKind(plugin.kind()));
        }
        plugin.probe_platform()?;
        Ok(Self {
            plugin,
            backend_id: String::from(DEFAULT_ENGINE_DIALECT),
            plugin_id: plugin_id.into(),
            version: version.into(),
            max_db_budget_bytes,
        })
    }

    /// Loads a verified installed `Engine` module strictly in-process (`NativeInProcess`) and
    /// validates trust, v1.3 ABI, and `probe_platform()`.
    pub fn load_in_process(
        verified: &VerifiedInstalledModule,
        cfg_json: &[u8],
        governor: Arc<MemoryGovernor>,
        max_db_budget_bytes: u64,
    ) -> Result<Self, PluginError> {
        if verified.trust_origin == NativeTrustOrigin::Untrusted {
            return Err(PluginError::IsolationPolicyViolation(String::from(
                "engine plugins cannot run in-process when Untrusted",
            )));
        }
        if verified.module.kind != PluginKind::Engine {
            return Err(PluginError::UnsupportedPluginKind(verified.module.kind));
        }
        let loaded = Arc::new(NativeInProcessRuntime::load_verified(
            verified, cfg_json, governor,
        )?);
        Self::new(
            loaded,
            verified.module.id.clone(),
            verified.module.version.to_string(),
            verified.trust_origin,
            max_db_budget_bytes,
        )
    }

    /// Overrides the reported backend dialect identifier (defaults to `"vectorscan"`).
    #[must_use]
    pub fn with_dialect(mut self, dialect: impl Into<String>) -> Self {
        self.backend_id = dialect.into();
        self
    }

    /// Returns the configured post-compile database admission budget in bytes (`0` = unbounded).
    #[must_use]
    pub const fn max_db_budget_bytes(&self) -> u64 {
        self.max_db_budget_bytes
    }
}

#[derive(Serialize)]
struct EngineRulesPayload<'a> {
    schema_version: u32,
    dialect: &'a str,
    rules: Vec<EngineRuleEntry>,
}

#[derive(Serialize)]
struct EngineRuleEntry {
    rule_index: usize,
    pattern: String,
    min_match_bytes: usize,
    max_match_bytes: usize,
    utf8: bool,
    want_som: bool,
}

fn extract_linear_pattern(rule: CandidateRule<'_>) -> Option<&LinearPattern> {
    match rule {
        CandidateRule::Pack(resolved) => {
            if matches!(resolved.detector.recognizer, RecognizerSpec::Regex) {
                resolved.detector.pattern.as_linear()
            } else {
                None
            }
        }
        CandidateRule::UserRegex(compiled) => Some(&compiled.pattern),
    }
}

impl CandidateBackend for PluginEngineAdapter {
    fn backend_id(&self) -> &str {
        &self.backend_id
    }

    fn supported_capabilities(&self) -> &[&str] {
        VECTORSCAN_CAPABILITIES
    }

    fn engine_meta(&self) -> Option<BackendEngineMeta> {
        Some(BackendEngineMeta {
            plugin_id: self.plugin_id.clone(),
            version: self.version.clone(),
        })
    }

    fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
        let Some(linear) = extract_linear_pattern(rule) else {
            return false;
        };
        if linear.min_match_bytes() == 0 {
            return false;
        }
        linear
            .export(Dialect::Vectorscan, rule.boundary().clone())
            .is_ok()
    }

    fn compile(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        let output = self.compile_with_fallback(rules)?;
        output.program.ok_or_else(|| {
            let reason = output.warnings.first().map_or_else(
                || String::from("external engine rejected all claimed rules"),
                ToString::to_string,
            );
            DetectError::InvalidArgument(reason)
        })
    }

    #[allow(clippy::too_many_lines)]
    fn compile_with_fallback(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<CandidateCompileOutput, DetectError> {
        if rules.is_empty() {
            return Ok(CandidateCompileOutput {
                program: None,
                rejected_indices: Vec::new(),
                warnings: Vec::new(),
            });
        }

        let mut entries = Vec::with_capacity(rules.len());
        let mut compiled_rules = Vec::with_capacity(rules.len());

        for (rule_index, &rule) in rules.iter().enumerate() {
            let linear = extract_linear_pattern(rule).ok_or_else(|| {
                DetectError::InvalidArgument(format!(
                    "rule '{}' at index {rule_index} has no linear pattern",
                    rule.key()
                ))
            })?;
            if linear.min_match_bytes() == 0 {
                return Err(DetectError::InvalidArgument(format!(
                    "rule '{}' at index {rule_index} is nullable (min_match_bytes == 0)",
                    rule.key()
                )));
            }
            let boundary = rule.boundary().clone();
            let exported = linear
                .export(Dialect::Vectorscan, boundary.clone())
                .map_err(|err| DetectError::InvalidPattern {
                    key: rule.key().to_owned(),
                    source: err,
                })?;
            let overlap_class = linear.classify_suffix_overlap(&boundary);
            let want_som = overlap_class != SuffixOverlapClass::FixedLength;
            let utf8 = linear.can_match_non_ascii();

            entries.push(EngineRuleEntry {
                rule_index,
                pattern: exported.core_pattern,
                min_match_bytes: linear.min_match_bytes(),
                max_match_bytes: linear.max_match_bytes(),
                utf8,
                want_som,
            });
            compiled_rules.push(CompiledEngineRule {
                pattern: linear.clone(),
                boundary,
                min_match_bytes: linear.min_match_bytes(),
                max_match_bytes: linear.max_match_bytes(),
                overlap_class,
            });
        }

        let payload = EngineRulesPayload {
            schema_version: 1,
            dialect: &self.backend_id,
            rules: entries,
        };
        let json_bytes = serde_json::to_vec(&payload).map_err(|err| {
            DetectError::InvalidArgument(format!("failed to serialize engine rules JSON: {err}"))
        })?;

        let native_program = match self.plugin.compile_engine_rules_checked(&json_bytes) {
            Ok(NativeEngineCompileOutcome::Compiled(prog)) => prog,
            Ok(NativeEngineCompileOutcome::ProgramInfoUnsupported) => {
                return Ok(CandidateCompileOutput {
                    program: None,
                    rejected_indices: (0..rules.len()).collect(),
                    warnings: vec![CandidateCompileWarning::EngineProgramInfoUnsupported {
                        backend_id: self.backend_id.clone(),
                        plugin_id: self.plugin_id.clone(),
                        version: self.version.clone(),
                    }],
                });
            }
            Err(err) => {
                return Err(DetectError::InvalidArgument(format!(
                    "engine compile_rules failed: {err}"
                )));
            }
        };

        if native_program.rule_statuses().len() != rules.len() {
            return Err(DetectError::InvalidArgument(format!(
                "engine get_program_info returned {} rule statuses for {} rules",
                native_program.rule_statuses().len(),
                rules.len()
            )));
        }

        if self.max_db_budget_bytes > 0
            && native_program.database_bytes() > self.max_db_budget_bytes
        {
            let database_bytes = native_program.database_bytes();
            drop(native_program);
            return Ok(CandidateCompileOutput {
                program: None,
                rejected_indices: (0..rules.len()).collect(),
                warnings: vec![CandidateCompileWarning::EngineSkippedMemoryBudget {
                    backend_id: self.backend_id.clone(),
                    plugin_id: self.plugin_id.clone(),
                    version: self.version.clone(),
                    database_bytes,
                    budget_bytes: self.max_db_budget_bytes,
                }],
            });
        }

        let mut rejected_indices = Vec::new();
        let mut som_rule_count = 0usize;
        let mut end_only_rule_count = 0usize;
        for (idx, &status) in native_program.rule_statuses().iter().enumerate() {
            match status {
                NativeEngineRuleStatus::Rejected => rejected_indices.push(idx),
                NativeEngineRuleStatus::EndOnly => end_only_rule_count += 1,
                NativeEngineRuleStatus::SomLeftmost => som_rule_count += 1,
            }
        }

        if rejected_indices.len() == rules.len() {
            drop(native_program);
            return Ok(CandidateCompileOutput {
                program: None,
                rejected_indices,
                warnings: Vec::new(),
            });
        }

        Ok(CandidateCompileOutput {
            program: Some(Box::new(PluginEngineProgram {
                backend_id: self.backend_id.clone(),
                native_program: Arc::new(native_program),
                rules: compiled_rules,
                som_rule_count,
                end_only_rule_count,
                fallback_rule_count: rejected_indices.len(),
            })),
            rejected_indices,
            warnings: Vec::new(),
        })
    }
}

#[derive(Debug, Clone)]
struct CompiledEngineRule {
    pattern: LinearPattern,
    boundary: BoundaryRule,
    min_match_bytes: usize,
    max_match_bytes: usize,
    overlap_class: SuffixOverlapClass,
}

#[derive(Debug)]
struct PluginEngineProgram {
    backend_id: String,
    native_program: Arc<NativeEngineProgram>,
    rules: Vec<CompiledEngineRule>,
    som_rule_count: usize,
    end_only_rule_count: usize,
    fallback_rule_count: usize,
}

impl PluginEngineProgram {
    fn normal_scratch_footprint(&self) -> usize {
        let hs_scratch_bytes =
            usize::try_from(self.native_program.scratch_bytes()).unwrap_or(usize::MAX);
        let initial_match_buf_bytes =
            INITIAL_ENGINE_MATCH_BUF_CAP.saturating_mul(size_of::<AdsEngineMatchV1>());
        hs_scratch_bytes
            .saturating_add(initial_match_buf_bytes)
            .saturating_add(size_of::<PatternScratch>())
    }

    fn normal_mode_threshold(&self) -> usize {
        self.normal_scratch_footprint()
            .saturating_add(ADS_SCRATCH_MIN_BYTES)
    }

    fn normalized_budget(budget: ScratchBudget) -> usize {
        if budget.max_bytes == 0 {
            DEFAULT_SCRATCH_MAX_BYTES
        } else {
            budget.max_bytes
        }
    }

    fn uses_compact_fallback(&self, budget: ScratchBudget) -> bool {
        Self::normalized_budget(budget) < self.normal_mode_threshold()
    }
}

#[derive(Debug)]
struct CompactPatternFallback {
    pattern_scratch: PatternScratch,
    max_budget_bytes: usize,
}

#[derive(Debug)]
enum PluginEngineScratch {
    Normal {
        native: NativeEngineScratch,
        max_budget_bytes: usize,
    },
    Compact(CompactPatternFallback),
}

impl CandidateScratch for PluginEngineScratch {
    fn memory_bytes(&self) -> usize {
        match self {
            Self::Normal { native, .. } => native.memory_bytes(),
            Self::Compact(compact) => compact.pattern_scratch.total_bytes(),
        }
    }

    fn reset(&mut self) {
        match self {
            Self::Normal { native, .. } => native.reset(),
            Self::Compact(compact) => {
                if compact.pattern_scratch.heap_bytes() > 0 {
                    let limit = compact
                        .pattern_scratch
                        .max_bytes()
                        .unwrap_or(compact.max_budget_bytes);
                    compact.pattern_scratch = PatternScratch::with_max_bytes(limit);
                }
            }
        }
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

impl CandidateProgram for PluginEngineProgram {
    fn new_scratch(&self, budget: ScratchBudget) -> Result<Box<dyn CandidateScratch>, DetectError> {
        let remaining_budget = Self::normalized_budget(budget);
        if remaining_budget < self.normal_mode_threshold() {
            if remaining_budget < size_of::<PatternScratch>() {
                return Err(DetectError::ScratchLimitExceeded {
                    used_or_requested: size_of::<PatternScratch>(),
                    limit: remaining_budget,
                });
            }
            let pattern_scratch_max = remaining_budget
                .saturating_sub(ADS_SCRATCH_MIN_BYTES)
                .max(size_of::<PatternScratch>());
            return Ok(Box::new(PluginEngineScratch::Compact(
                CompactPatternFallback {
                    pattern_scratch: PatternScratch::with_max_bytes(pattern_scratch_max),
                    max_budget_bytes: remaining_budget,
                },
            )));
        }

        let native = self.native_program.new_scratch().map_err(|err| {
            DetectError::InvalidArgument(format!("engine new_scratch failed: {err}"))
        })?;
        Ok(Box::new(PluginEngineScratch::Normal {
            native,
            max_budget_bytes: remaining_budget,
        }))
    }

    fn scratch_bytes(&self) -> usize {
        self.normal_scratch_footprint()
    }

    fn scan_window(
        &self,
        scratch: &mut dyn CandidateScratch,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        let engine_scratch = scratch
            .as_any_mut()
            .and_then(|any| any.downcast_mut::<PluginEngineScratch>())
            .ok_or_else(|| {
                DetectError::InvalidArgument(String::from(
                    "mismatched CandidateScratch passed to PluginEngineProgram",
                ))
            })?;

        match engine_scratch {
            PluginEngineScratch::Compact(compact) => self.scan_compact(compact, ctx, out),
            PluginEngineScratch::Normal {
                native,
                max_budget_bytes,
            } => self.scan_normal(native, *max_budget_bytes, ctx, out),
        }
    }

    fn program_diagnostics(&self, budget: ScratchBudget) -> Option<BackendDiagnostics> {
        let compact_fallback_active = self.uses_compact_fallback(budget);
        let scratch_bytes = if compact_fallback_active {
            size_of::<PatternScratch>() as u64
        } else {
            self.scratch_bytes() as u64
        };
        Some(BackendDiagnostics {
            backend_id: self.backend_id.clone(),
            database_bytes: self.native_program.database_bytes(),
            scratch_bytes,
            claimed_rule_count: self.rules.len(),
            som_rule_count: self.som_rule_count,
            end_only_rule_count: self.end_only_rule_count,
            fallback_rule_count: self.fallback_rule_count,
            compact_fallback_active,
        })
    }

    fn rule_placement(&self, rule_index: usize) -> Option<RuleEnginePlacement> {
        let &status = self.native_program.rule_statuses().get(rule_index)?;
        let rule = self.rules.get(rule_index)?;
        Some(match status {
            NativeEngineRuleStatus::Rejected => RuleEnginePlacement::RustFallbackFromBackend,
            NativeEngineRuleStatus::EndOnly => RuleEnginePlacement::ExternalEngineEndOnly,
            NativeEngineRuleStatus::SomLeftmost => match rule.overlap_class {
                SuffixOverlapClass::MayHaveLeftOkOverlap => {
                    RuleEnginePlacement::ExternalEngineSomInnerCheck
                }
                SuffixOverlapClass::FixedLength | SuffixOverlapClass::SafeUniqueStart => {
                    RuleEnginePlacement::ExternalEngineSom
                }
            },
        })
    }
}

impl PluginEngineProgram {
    fn scan_compact(
        &self,
        compact: &mut CompactPatternFallback,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        let scan_start = ctx.core_range.start.min(ctx.text.len());
        let scan_end = ctx.core_range.end.min(ctx.text.len());
        if scan_start >= scan_end {
            return Ok(());
        }

        let rule_statuses = self.native_program.rule_statuses();
        let max_budget_bytes = compact.max_budget_bytes;

        for (rule_index, rule) in self.rules.iter().enumerate() {
            if rule_statuses[rule_index] == NativeEngineRuleStatus::Rejected {
                continue;
            }
            let out_bytes = out.len().saturating_mul(size_of::<CandidateSpan>());
            let remaining_for_ps = max_budget_bytes.saturating_sub(out_bytes);
            compact
                .pattern_scratch
                .prepare_for(&rule.pattern, remaining_for_ps)
                .map_err(map_pattern_budget_err)?;
            let ps_bytes = compact.pattern_scratch.total_bytes();

            let mut pos = align_utf8_right(ctx.text, scan_start);
            while pos < scan_end {
                if rule.boundary.check_left_boundary(ctx.text, pos, ctx.is_bof) {
                    let inner_res = rule
                        .pattern
                        .try_for_each_match_from_with_scratch(
                            ctx.text,
                            pos,
                            &mut compact.pattern_scratch,
                            |end| {
                                if !rule
                                    .boundary
                                    .check_right_boundary(ctx.text, end, ctx.is_eof)
                                {
                                    return Ok(());
                                }
                                push_candidate_checked(
                                    out,
                                    CandidateSpan {
                                        rule_index,
                                        start: pos,
                                        end,
                                    },
                                    0,
                                    ps_bytes,
                                    max_budget_bytes,
                                )
                            },
                        )
                        .map_err(map_pattern_budget_err)?;
                    inner_res?;
                }
                let Some(ch) = ctx.text[pos..].chars().next() else {
                    break;
                };
                pos += ch.len_utf8();
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn scan_normal(
        &self,
        native: &mut NativeEngineScratch,
        max_budget_bytes: usize,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        let (raw_matches, pattern_scratch, ps_limit) =
            native.scan_window_with_pattern_scratch(ctx.text.as_bytes(), max_budget_bytes)?;
        let base_bytes = max_budget_bytes.saturating_sub(ps_limit);
        let rule_statuses = self.native_program.rule_statuses();

        for m in raw_matches {
            if m.reserved != [0; 3] {
                return Err(DetectError::InvalidArgument(String::from(
                    "engine match has non-zero reserved bytes",
                )));
            }
            let rule_index = usize::try_from(m.rule_index).map_err(|_| {
                DetectError::InvalidArgument(format!("rule_index {} overflows usize", m.rule_index))
            })?;
            let Some(rule) = self.rules.get(rule_index) else {
                return Err(DetectError::InvalidArgument(format!(
                    "engine match rule_index {rule_index} out of bounds (len {})",
                    self.rules.len()
                )));
            };
            let status = rule_statuses[rule_index];
            if status == NativeEngineRuleStatus::Rejected {
                return Err(DetectError::InvalidArgument(format!(
                    "engine emitted match for rejected rule_index {rule_index}"
                )));
            }

            let end = m.end;
            if end > ctx.text.len() || !ctx.text.is_char_boundary(end) {
                return Err(DetectError::InvalidArgument(format!(
                    "engine match end {end} is out of bounds or not a UTF-8 boundary (len {})",
                    ctx.text.len()
                )));
            }

            if ctx.core_range.is_empty()
                || ctx
                    .core_range
                    .start
                    .checked_add(rule.min_match_bytes)
                    .is_none_or(|min_end| end < min_end)
            {
                continue;
            }

            // Precheck right boundary strictly BEFORE any start resolution.
            if !rule
                .boundary
                .check_right_boundary(ctx.text, end, ctx.is_eof)
            {
                continue;
            }

            let end_only_effective = status == NativeEngineRuleStatus::EndOnly
                || (m.match_flags & ADS_ENGINE_MATCH_END_ONLY) != 0;

            if end_only_effective {
                if rule.overlap_class == SuffixOverlapClass::FixedLength {
                    let Some(start) = end.checked_sub(rule.min_match_bytes) else {
                        continue;
                    };
                    if ctx.core_range.contains(&start)
                        && rule
                            .boundary
                            .check_left_boundary(ctx.text, start, ctx.is_bof)
                    {
                        push_candidate_checked(
                            out,
                            CandidateSpan {
                                rule_index,
                                start,
                                end,
                            },
                            base_bytes,
                            pattern_scratch.total_bytes(),
                            max_budget_bytes,
                        )?;
                    }
                } else {
                    let lo = align_utf8_right(ctx.text, end.saturating_sub(rule.max_match_bytes))
                        .max(ctx.core_range.start);
                    let Some(hi_raw) = end.checked_sub(rule.min_match_bytes) else {
                        continue;
                    };
                    let hi = hi_raw.min(ctx.core_range.end.saturating_sub(1));
                    if lo <= hi {
                        emit_nfa_verified_starts(
                            rule_index,
                            rule,
                            ctx,
                            lo,
                            hi,
                            end,
                            pattern_scratch,
                            base_bytes,
                            max_budget_bytes,
                            out,
                        )?;
                    }
                }
            } else {
                let som_start = m.start;
                if som_start > end
                    || !ctx.text.is_char_boundary(som_start)
                    || end
                        .checked_sub(som_start)
                        .is_none_or(|len| len < rule.min_match_bytes || len > rule.max_match_bytes)
                {
                    return Err(DetectError::InvalidArgument(format!(
                        "engine SOM match start {som_start} is invalid for end {end} (expected length {}..={})",
                        rule.min_match_bytes, rule.max_match_bytes
                    )));
                }

                if ctx.core_range.contains(&som_start)
                    && rule
                        .boundary
                        .check_left_boundary(ctx.text, som_start, ctx.is_bof)
                {
                    push_candidate_checked(
                        out,
                        CandidateSpan {
                            rule_index,
                            start: som_start,
                            end,
                        },
                        base_bytes,
                        pattern_scratch.total_bytes(),
                        max_budget_bytes,
                    )?;
                }

                if rule.overlap_class == SuffixOverlapClass::MayHaveLeftOkOverlap
                    && end - som_start > rule.min_match_bytes
                {
                    let lo = align_utf8_right(ctx.text, som_start.saturating_add(1))
                        .max(align_utf8_right(
                            ctx.text,
                            end.saturating_sub(rule.max_match_bytes),
                        ))
                        .max(ctx.core_range.start);
                    let Some(hi_raw) = end.checked_sub(rule.min_match_bytes) else {
                        continue;
                    };
                    let hi = hi_raw.min(ctx.core_range.end.saturating_sub(1));
                    if lo <= hi {
                        emit_nfa_verified_starts(
                            rule_index,
                            rule,
                            ctx,
                            lo,
                            hi,
                            end,
                            pattern_scratch,
                            base_bytes,
                            max_budget_bytes,
                            out,
                        )?;
                    }
                }
            }
        }

        Ok(())
    }
}

fn push_candidate_checked(
    out: &mut Vec<CandidateSpan>,
    span: CandidateSpan,
    base_bytes: usize,
    pattern_scratch_bytes: usize,
    max_budget_bytes: usize,
) -> Result<(), DetectError> {
    let projected_bytes = base_bytes
        .saturating_add(pattern_scratch_bytes)
        .saturating_add(
            out.len()
                .saturating_add(1)
                .saturating_mul(size_of::<CandidateSpan>()),
        );
    if projected_bytes > max_budget_bytes {
        return Err(DetectError::ScratchLimitExceeded {
            used_or_requested: projected_bytes,
            limit: max_budget_bytes,
        });
    }
    out.push(span);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_nfa_verified_starts(
    rule_index: usize,
    rule: &CompiledEngineRule,
    ctx: &ScanWindowContext<'_>,
    lo: usize,
    hi: usize,
    end: usize,
    pattern_scratch: &mut PatternScratch,
    base_bytes: usize,
    max_budget_bytes: usize,
    out: &mut Vec<CandidateSpan>,
) -> Result<(), DetectError> {
    let out_bytes = out.len().saturating_mul(size_of::<CandidateSpan>());
    let used_before_ps = base_bytes.saturating_add(out_bytes);
    if used_before_ps >= max_budget_bytes {
        return Err(DetectError::ScratchLimitExceeded {
            used_or_requested: used_before_ps.saturating_add(pattern_scratch.total_bytes()),
            limit: max_budget_bytes,
        });
    }
    let ps_limit = max_budget_bytes.saturating_sub(used_before_ps);
    pattern_scratch
        .prepare_for(&rule.pattern, ps_limit)
        .map_err(map_pattern_budget_err)?;
    let mut s = lo;
    while s <= hi {
        if rule.boundary.check_left_boundary(ctx.text, s, ctx.is_bof)
            && rule
                .pattern
                .is_anchored_match_with_scratch(&ctx.text[s..end], pattern_scratch)
                .map_err(map_pattern_budget_err)?
        {
            push_candidate_checked(
                out,
                CandidateSpan {
                    rule_index,
                    start: s,
                    end,
                },
                base_bytes,
                pattern_scratch.total_bytes(),
                max_budget_bytes,
            )?;
        }
        if s == hi {
            break;
        }
        let Some(ch) = ctx.text[s..].chars().next() else {
            break;
        };
        s += ch.len_utf8();
    }
    Ok(())
}

fn align_utf8_right(text: &str, offset: usize) -> usize {
    let mut i = offset.min(text.len());
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    i
}

const fn map_pattern_budget_err(err: ScratchBudgetExceeded) -> DetectError {
    DetectError::ScratchLimitExceeded {
        used_or_requested: err.required_bytes,
        limit: err.max_bytes,
    }
}

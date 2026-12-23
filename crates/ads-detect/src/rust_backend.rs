//! Default pure-Rust linear [`CandidateBackend`] backed by [`ads_engine_rust::EngineProgram`].

use std::any::Any;
use std::collections::BTreeMap;

use ads_engine_rust::{
    CandidateSpan, EngineProgram, EngineScratch, RuleInput, ScanWindowContext, UserDictionaryInput,
    UserSignatureInput,
};
use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::PatternSpec;
use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer};
use ads_validate::NoopDictionaryProvider;

use crate::contracts::{
    CandidateBackend, CandidateProgram, CandidateRule, CandidateScratch, CompiledUserRegex,
};
use crate::error::{DEFAULT_SCRATCH_MAX_BYTES, DetectError, ScratchBudget};

static NOOP_DICTIONARIES: NoopDictionaryProvider = NoopDictionaryProvider;

/// Default pure-Rust linear [`CandidateBackend`] backed by [`ads_engine_rust::EngineProgram`]
/// (`0 tokio`, `0 rayon`, `0 JIT`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCandidateBackend;

impl RustCandidateBackend {
    /// Creates a new [`RustCandidateBackend`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl CandidateBackend for RustCandidateBackend {
    fn backend_id(&self) -> &'static str {
        "rust"
    }

    fn supported_capabilities(&self) -> &[&str] {
        &[]
    }

    fn claim_rule(&self, rule: CandidateRule<'_>) -> bool {
        match rule {
            CandidateRule::Pack(resolved) => !resolved.detector.pattern.is_pcre2(),
            CandidateRule::UserRegex(_) => true,
        }
    }

    fn compile(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError> {
        let program = compile_engine_program(rules, &[], &[])?;
        let estimated_scratch_bytes = EngineScratch::new(&program, DEFAULT_SCRATCH_MAX_BYTES)
            .map_or(0, |s| s.current_used_bytes());
        Ok(Box::new(RustCandidateProgram {
            program,
            estimated_scratch_bytes,
        }))
    }
}

pub(crate) fn compile_engine_program(
    rules: &[CandidateRule<'_>],
    user_signatures: &[UserSignatureInput<'_>],
    user_dictionaries: &[UserDictionaryInput<'_>],
) -> Result<EngineProgram, DetectError> {
    let mut synthetic_detectors: Vec<Option<Detector>> = Vec::with_capacity(rules.len());
    for &rule in rules {
        match rule {
            CandidateRule::Pack(resolved) => {
                if resolved.detector.pattern.is_pcre2() {
                    return Err(DetectError::UnsupportedCapability(String::from("pcre2")));
                }
                synthetic_detectors.push(None);
            }
            CandidateRule::UserRegex(compiled) => {
                synthetic_detectors.push(Some(user_regex_to_detector(compiled)?));
            }
        }
    }

    let mut rule_inputs = Vec::with_capacity(rules.len());
    for (idx, &rule) in rules.iter().enumerate() {
        match rule {
            CandidateRule::Pack(resolved) => rule_inputs.push(RuleInput {
                detector: &resolved.detector,
                dictionaries: resolved.dictionaries(),
            }),
            CandidateRule::UserRegex(_) => {
                let det = synthetic_detectors[idx]
                    .as_ref()
                    .expect("synthetic detector populated for UserRegex");
                rule_inputs.push(RuleInput {
                    detector: det,
                    dictionaries: &NOOP_DICTIONARIES,
                });
            }
        }
    }

    Ok(EngineProgram::compile_with_dictionaries(
        &rule_inputs,
        user_signatures,
        user_dictionaries,
    )?)
}

#[derive(Debug)]
struct RustCandidateProgram {
    program: EngineProgram,
    estimated_scratch_bytes: usize,
}

impl CandidateProgram for RustCandidateProgram {
    fn new_scratch(&self, budget: ScratchBudget) -> Result<Box<dyn CandidateScratch>, DetectError> {
        let validated = ScratchBudget::new(budget.max_bytes)?;
        let scratch = EngineScratch::new(&self.program, validated.max_bytes)?;
        Ok(Box::new(RustCandidateScratch { inner: scratch }))
    }

    fn scratch_bytes(&self) -> usize {
        self.estimated_scratch_bytes
    }

    fn scan_window(
        &self,
        scratch: &mut dyn CandidateScratch,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError> {
        let Some(rust_scratch) = scratch
            .as_any_mut()
            .and_then(|any| any.downcast_mut::<RustCandidateScratch>())
        else {
            return Err(DetectError::InvalidArgument(String::from(
                "mismatched CandidateScratch type for RustCandidateBackend",
            )));
        };
        let spans = self.program.scan_window(&mut rust_scratch.inner, ctx)?;
        out.extend_from_slice(spans);
        Ok(())
    }
}

#[derive(Debug)]
struct RustCandidateScratch {
    inner: EngineScratch,
}

impl CandidateScratch for RustCandidateScratch {
    fn memory_bytes(&self) -> usize {
        self.inner.current_used_bytes()
    }

    fn reset(&mut self) {
        self.inner.reset();
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

fn user_regex_to_detector(compiled: &CompiledUserRegex) -> Result<Detector, DetectError> {
    let version = "0.0.0"
        .parse()
        .map_err(|_| DetectError::InvalidArgument(String::from("internal semver parse failed")))?;
    let normalizer = if compiled.rule.case_insensitive {
        Normalizer::AsciiLower
    } else {
        Normalizer::Raw
    };
    Ok(Detector {
        id: DetectorId(0),
        key: compiled.rule.key.clone(),
        version,
        severity: compiled.rule.severity,
        category: String::from("user_regex"),
        jurisdiction: String::new(),
        tags: Vec::new(),
        pattern: PatternSpec::Linear(compiled.pattern.clone()),
        capabilities_required: Vec::new(),
        boundary: compiled.boundary.clone(),
        normalizer,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: ScoringConfig {
            prior: 0.0,
            report_threshold: 0.5,
            pattern_llr: 1.0,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        },
        mask_default: compiled.rule.mask_default,
        external: None,
    })
}

//! Core synchronous detection contracts (`Engine`, `Program`, `Scratch`) and scan DTOs.

use std::any::Any;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

pub use ads_engine_rust::{
    CandidateSpan, DenseDfaStatus, EngineTier, RustEngineDiagnostics, ScanWindowContext,
    UserSigBoundary,
};
use ads_mask::MaskConfig;
use ads_pack::{OverlayDiagnostic, Pack, PackSourceKind, ResolvedDetector};
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternError};
use ads_types::{
    DetectorId, FindingFlags, Normalizer, PluginFaultSummary, Severity, StreamOverlapWindow,
};
use ads_validate::{CustomValidator, ValidatorStrength};
use serde::{Deserialize, Serialize};

use crate::error::{DetectError, ScratchBudget};
use crate::resolver::StreamCandidate;

/// Runtime scoring threshold profile switchable per scan call without plan recompilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ScanProfile {
    /// Standard precision/recall balance using `scoring.report_threshold`.
    #[default]
    Balanced,
    /// Higher recall profile using `scoring.high_recall_threshold` (or `report_threshold` if `None`).
    HighRecall,
}

/// Dynamic user-supplied literal signature compiled into a [`Program`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSignature {
    /// Unique canonical key (must be non-empty and not collide with pack or other user keys).
    pub key: String,
    /// Non-empty UTF-8 literal to match.
    pub literal: String,
    /// Finding severity level.
    pub severity: Severity,
    /// Word/substring boundary requirement around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Enables ASCII + Cyrillic case-folding during matching.
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this signature.
    pub mask_default: MaskConfig,
}

/// Dynamic user-supplied linear regex rule compiled into a [`Program`] without an `.adspack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRegexRule {
    /// Unique canonical key (must be non-empty and not collide with pack or other user keys).
    pub key: String,
    /// Linear `Pattern IR` source string to match.
    pub pattern: String,
    /// Finding severity level.
    pub severity: Severity,
    /// Word/substring boundary requirement around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Enables ASCII case-folding (`(?i:...)` + `Normalizer::AsciiLower`) during matching.
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this rule.
    pub mask_default: MaskConfig,
}

/// Compiled, validated representation of a [`UserRegexRule`] with parsed [`LinearPattern`] and [`BoundaryRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledUserRegex {
    /// Original user regex rule definition.
    pub rule: UserRegexRule,
    /// Parsed linear pattern IR/NFA.
    pub pattern: LinearPattern,
    /// Effective boundary rule derived from `rule.boundary_mode`.
    pub boundary: BoundaryRule,
}

impl CompiledUserRegex {
    /// Compiles a [`UserRegexRule`] via [`LinearPattern::parse`], wrapping with `(?i:...)`
    /// when `rule.case_insensitive` is `true`, and resolving `rule.boundary_mode`.
    pub fn compile(rule: UserRegexRule) -> Result<Self, PatternError> {
        let parsed = LinearPattern::parse(&rule.pattern)?;
        let pattern = if rule.case_insensitive {
            let wrapped = format!("(?i:{})", rule.pattern);
            LinearPattern::parse(&wrapped)?
        } else {
            parsed
        };
        let boundary = user_sig_boundary_rule(rule.boundary_mode);
        Ok(Self {
            rule,
            pattern,
            boundary,
        })
    }

    /// Returns the canonical [`Normalizer`] used for `value_hmac` and validation of this rule.
    #[must_use]
    pub const fn normalizer(&self) -> Normalizer {
        if self.rule.case_insensitive {
            Normalizer::AsciiLower
        } else {
            Normalizer::Raw
        }
    }
}

/// Maximum number of entries allowed in a single [`UserDictionaryRule`].
pub const MAX_USER_DICTIONARY_ENTRIES: usize = 100_000;

/// Maximum UTF-8 byte length allowed for a single [`UserDictionaryRule`] entry.
pub const MAX_USER_DICTIONARY_ENTRY_BYTES: usize = 4096;

/// Dynamic user-supplied dictionary rule compiled into a [`Program`] as a single [`DetectorId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDictionaryRule {
    /// Unique canonical key (must be non-empty and not collide with pack or other user keys).
    pub key: String,
    /// Non-empty list of non-empty UTF-8 dictionary entries (each `<= MAX_USER_DICTIONARY_ENTRY_BYTES`).
    pub entries: Vec<String>,
    /// Finding severity level.
    pub severity: Severity,
    /// Word/substring boundary requirement around matched spans.
    pub boundary_mode: UserSigBoundary,
    /// Enables ASCII + Cyrillic case-folding during matching.
    pub case_insensitive: bool,
    /// Default masking configuration for findings produced by this dictionary.
    pub mask_default: MaskConfig,
}

/// Compiled, validated representation of a [`UserDictionaryRule`] with its resolved [`BoundaryRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledUserDictionary {
    /// Original user dictionary rule definition.
    pub rule: UserDictionaryRule,
    /// Effective boundary rule derived from `rule.boundary_mode`.
    pub boundary: BoundaryRule,
}

impl CompiledUserDictionary {
    /// Wraps a [`UserDictionaryRule`] with its resolved [`BoundaryRule`].
    #[must_use]
    pub fn new(rule: UserDictionaryRule) -> Self {
        let boundary = user_sig_boundary_rule(rule.boundary_mode);
        Self { rule, boundary }
    }
}

#[must_use]
pub(crate) const fn user_sig_boundary_rule(mode: UserSigBoundary) -> BoundaryRule {
    match mode {
        UserSigBoundary::Substring => BoundaryRule::new(BoundarySpec::None, BoundarySpec::None),
        UserSigBoundary::WordPrefix => {
            BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::None)
        }
        UserSigBoundary::WholeWord => {
            BoundaryRule::new(BoundarySpec::WordUnicode, BoundarySpec::WordUnicode)
        }
    }
}

/// Rule descriptor passed to [`CandidateBackend::claim_rule`] and [`CandidateBackend::compile`].
#[derive(Debug, Clone, Copy)]
pub enum CandidateRule<'a> {
    /// Detector definition resolved from an `.adspack` catalog.
    Pack(&'a ResolvedDetector),
    /// In-app linear user regex rule without `.adspack` packaging.
    UserRegex(&'a CompiledUserRegex),
}

impl CandidateRule<'_> {
    /// Returns the canonical detector key for this rule.
    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Pack(resolved) => &resolved.detector.key,
            Self::UserRegex(compiled) => &compiled.rule.key,
        }
    }

    /// Returns the boundary rule enforced around matched candidate spans.
    #[must_use]
    pub fn boundary(&self) -> &BoundaryRule {
        match self {
            Self::Pack(resolved) => &resolved.detector.boundary,
            Self::UserRegex(compiled) => &compiled.boundary,
        }
    }
}

/// Per-worker mutable scratch buffers (`Send`) owned by a compiled [`CandidateProgram`].
pub trait CandidateScratch: Send {
    /// Returns the current or estimated working-buffer byte footprint for [`ScratchBudget`] accounting.
    fn memory_bytes(&self) -> usize;

    /// Clears transient per-scan buffers without releasing reusable scratch capacity.
    fn reset(&mut self) {}

    /// Safe downcast hook returning `Some(self)` as `&mut dyn Any` for concrete
    /// [`CandidateProgram::scan_window`] implementations under `#![forbid(unsafe_code)]`.
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        None
    }
}

/// Typed warning emitted when an external [`CandidateBackend`] skips compilation
/// or falls back to the pure-Rust engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum CandidateCompileWarning {
    /// External backend database exceeded the configured memory budget and was skipped.
    EngineSkippedMemoryBudget {
        /// Canonical backend identifier (e.g. `"vectorscan"`).
        backend_id: String,
        /// Plugin identifier from [`BackendEngineMeta`].
        plugin_id: String,
        /// Semantic version string from [`BackendEngineMeta`].
        version: String,
        /// Compiled database size in bytes.
        database_bytes: u64,
        /// Configured memory budget in bytes.
        budget_bytes: u64,
    },
    /// External backend does not support required program-info inspection and was skipped.
    EngineProgramInfoUnsupported {
        /// Canonical backend identifier.
        backend_id: String,
        /// Plugin identifier from [`BackendEngineMeta`].
        plugin_id: String,
        /// Semantic version string from [`BackendEngineMeta`].
        version: String,
    },
}

impl fmt::Display for CandidateCompileWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MIB: u64 = 1024 * 1024;
        match self {
            Self::EngineSkippedMemoryBudget {
                backend_id,
                plugin_id,
                version,
                database_bytes,
                budget_bytes,
            } => {
                let db_mib = database_bytes.div_ceil(MIB);
                let budget_mib = budget_bytes.div_ceil(MIB);
                write!(
                    f,
                    "backend '{backend_id}' (plugin '{plugin_id}' v{version}) skipped: database {db_mib} MiB exceeds memory budget {budget_mib} MiB; falling back to pure-Rust engine"
                )
            }
            Self::EngineProgramInfoUnsupported {
                backend_id,
                plugin_id,
                version,
            } => write!(
                f,
                "backend '{backend_id}' (plugin '{plugin_id}' v{version}) skipped: program info unsupported; falling back to pure-Rust engine"
            ),
        }
    }
}

/// Canonical identity metadata for an external [`CandidateBackend`] engine plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendEngineMeta {
    /// Canonical plugin identifier (e.g. `"ads-engine-vectorscan"`).
    pub plugin_id: String,
    /// Semantic version string of the engine plugin.
    pub version: String,
}

/// Execution placement of a compiled rule across pure-Rust lanes and external backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleEnginePlacement {
    /// Routed to pure-Rust `AnchorLane` via required literal prefixes.
    AnchorLanePrefix,
    /// Routed to pure-Rust `TokenLane` (dictionary / token recognizer).
    TokenLane,
    /// Routed to pure-Rust `RegexLane` Tier 0 immutable `dense::DFA`.
    RustDenseDfa,
    /// Routed to pure-Rust `RegexLane` Tier 1 `hybrid::dfa::DFA`.
    RustHybridDfa,
    /// Routed to pure-Rust `RegexLane` Tier 2 `CompactFallback`.
    RustCompactFallback,
    /// Executed by an external backend in exact start-of-match (SOM) mode.
    ExternalEngineSom,
    /// Executed by an external backend in SOM mode with inner left-boundary verification.
    ExternalEngineSomInnerCheck,
    /// Executed by an external backend in end-only mode with reverse NFA start resolution.
    ExternalEngineEndOnly,
    /// Claimed by an external backend but rejected back to the pure-Rust engine.
    RustFallbackFromBackend,
}

/// Diagnostic summary for a single dynamic [`UserRegexRule`] compiled into a [`crate::DetectionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRuleDiagnostic {
    /// Canonical detector key of the user regex rule.
    pub key: String,
    /// Source pattern length in UTF-8 bytes.
    pub pattern_bytes: usize,
    /// Upper bound on matched byte length computed by `ads-pattern`.
    pub max_match_bytes: usize,
    /// Effective execution placement of this rule.
    pub placement: RuleEnginePlacement,
    /// `true` iff this rule is executed in pure-Rust `RegexLane` and `dense_dfa_status` is not `Built`.
    pub triggers_dense_dfa_fallback: bool,
}

/// Compilation and runtime diagnostics for an active external [`CandidateBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendDiagnostics {
    /// Canonical backend identifier.
    pub backend_id: String,
    /// Compiled database memory footprint in bytes.
    pub database_bytes: u64,
    /// Estimated per-worker scratch memory footprint in bytes.
    pub scratch_bytes: u64,
    /// Total rules originally claimed by this backend before per-rule rejection.
    pub claimed_rule_count: usize,
    /// Claimed rules compiled in SOM (or SOM inner-check) mode.
    pub som_rule_count: usize,
    /// Claimed rules compiled in end-only mode.
    pub end_only_rule_count: usize,
    /// Claimed rules rejected back to the pure-Rust engine (`rejected_indices.len()`).
    pub fallback_rule_count: usize,
    /// `true` when this backend is running in a compact memory-saving fallback mode.
    pub compact_fallback_active: bool,
}

/// Complete compilation and tier diagnostics snapshot for a [`crate::DetectionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionPlanDiagnostics {
    /// Active pure-Rust `RegexLane` execution tier for the requested [`ScratchBudget`].
    pub rust_tier: EngineTier,
    /// Compilation status of Tier 0 immutable `dense::DFA` in pure-Rust `RegexLane`.
    pub dense_dfa_status: DenseDfaStatus,
    /// Number of rules routed to pure-Rust `RegexLane`.
    pub regex_lane_rule_count: usize,
    /// Number of rules routed to pure-Rust `AnchorLane`.
    pub anchor_lane_rule_count: usize,
    /// Number of rules routed to pure-Rust `TokenLane`.
    pub token_lane_rule_count: usize,
    /// Diagnostics for each active external backend attached to this plan.
    pub active_backends: Vec<BackendDiagnostics>,
    /// Total active detectors in this plan (pack + user signatures + user regexes).
    pub total_rules: usize,
    /// Per-rule diagnostics for all dynamic [`UserRegexRule`]s in this plan.
    pub user_regex_diagnostics: Vec<UserRuleDiagnostic>,
    /// Total number of rules rejected by external backends back to pure-Rust (including skipped backends).
    pub estimated_rust_fallback_rules: usize,
    /// Human-readable compilation and tier fallback warnings.
    pub warnings: Vec<String>,
}

/// Result of compiling claimed rules in [`CandidateBackend::compile_with_fallback`].
pub struct CandidateCompileOutput {
    /// Compiled program, or `None` if the backend declined all claimed rules and fell back.
    pub program: Option<Box<dyn CandidateProgram>>,
    /// Zero-based indices into the `rules` slice rejected by this backend for pure-Rust fallback.
    pub rejected_indices: Vec<usize>,
    /// Structured compilation warnings recorded during compilation.
    pub warnings: Vec<CandidateCompileWarning>,
}

impl fmt::Debug for CandidateCompileOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateCompileOutput")
            .field("has_program", &self.program.is_some())
            .field("rejected_indices", &self.rejected_indices)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Compiled, immutable, thread-safe linear candidate matcher program (`Send + Sync`).
pub trait CandidateProgram: Send + Sync {
    /// Allocates a per-worker mutable [`CandidateScratch`] constrained by `budget`.
    fn new_scratch(&self, budget: ScratchBudget) -> Result<Box<dyn CandidateScratch>, DetectError>;

    /// Returns the estimated per-worker scratch footprint in bytes.
    fn scratch_bytes(&self) -> usize;

    /// Scans `ctx` and appends `(rule_index, start, end)` candidate spans into `out`.
    ///
    /// `rule_index` MUST index into the `rules` slice passed to [`CandidateBackend::compile`].
    fn scan_window(
        &self,
        scratch: &mut dyn CandidateScratch,
        ctx: &ScanWindowContext<'_>,
        out: &mut Vec<CandidateSpan>,
    ) -> Result<(), DetectError>;

    /// Returns optional backend-specific compilation and scratch diagnostics for `budget`.
    fn program_diagnostics(&self, _budget: ScratchBudget) -> Option<BackendDiagnostics> {
        None
    }

    /// Returns optional per-rule execution placement for `rule_index` in the claimed `rules` slice.
    fn rule_placement(&self, _rule_index: usize) -> Option<RuleEnginePlacement> {
        None
    }
}

/// Pluggable synchronous linear candidate detection backend (`Send + Sync`, `0 tokio`, `0 rayon`, `0 JIT`).
pub trait CandidateBackend: Send + Sync {
    /// Canonical identifier for this backend (e.g. `"rust"`, `"vectorscan"`).
    fn backend_id(&self) -> &str;

    /// Capability tags advertised by this backend (never `"pcre2"` for linear backends).
    fn supported_capabilities(&self) -> &[&str];

    /// Returns `true` if this backend claims ownership of `rule` during hybrid plan partitioning.
    fn claim_rule(&self, rule: CandidateRule<'_>) -> bool;

    /// Compiles the claimed `rules` slice into a thread-safe [`CandidateProgram`].
    fn compile(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<Box<dyn CandidateProgram>, DetectError>;

    /// Compiles claimed `rules`, optionally rejecting individual rules or declining the entire
    /// batch (`program: None`) so the coordinator falls back to `RustCandidateBackend`.
    fn compile_with_fallback(
        &self,
        rules: &[CandidateRule<'_>],
    ) -> Result<CandidateCompileOutput, DetectError> {
        let program = self.compile(rules)?;
        Ok(CandidateCompileOutput {
            program: Some(program),
            rejected_indices: Vec::new(),
            warnings: Vec::new(),
        })
    }

    /// Returns optional plugin identity metadata for this backend.
    fn engine_meta(&self) -> Option<BackendEngineMeta> {
        None
    }
}

/// External span-level signal emitted by an [`AnalyzerBackend`] (e.g., NER or ML analyzer).
#[derive(Debug, Clone, PartialEq)]
pub struct ExternalSpanSignal {
    /// Canonical detector key targeted by this signal.
    pub detector_key: String,
    /// Inclusive UTF-8 start byte offset inside the scanned text or field value.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset inside the scanned text or field value.
    pub end: usize,
    /// Zero-based field index for `scan_record`, or `None` for plain text scans.
    pub field_index: Option<u32>,
    /// Confidence in basis points (`0..=10_000`) reported by the analyzer.
    pub confidence_bp: u16,
    /// External log-likelihood ratio evidence scaled by `scoring.external_llr_weight`.
    pub external_llr: f64,
    /// When `true` (`ADS_SPAN_SIGNAL_BOOST_ONLY`), this signal can only boost an existing
    /// regex/recognizer candidate and MUST NOT create a standalone ML finding.
    pub boost_only: bool,
}

/// Output returned by [`AnalyzerBackend::analyze_text`] or [`AnalyzerBackend::analyze_record`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AnalyzerOutput {
    /// External span-level signals produced during analysis.
    pub signals: Vec<ExternalSpanSignal>,
    /// Optional plugin fault summary observed during analysis.
    pub fault: Option<PluginFaultSummary>,
}

/// Canonical metadata describing an active [`AnalyzerBackend`] for `plan_fingerprint` and `ScanMeta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnalyzerFingerprintMeta {
    /// Canonical plugin identifier (e.g. `"ads-analyzer-onnx-ner"`).
    pub plugin_id: String,
    /// Semantic version string of the analyzer plugin.
    pub version: String,
    /// Hex-encoded SHA-256 digest of the canonical analyzer JSON configuration.
    pub config_sha256: String,
    /// Hex-encoded SHA-256 digest over verified bundle artifact and companion digests.
    pub companion_digest_sha256: String,
}

/// Pluggable synchronous external span/NER analyzer backend (`Send + Sync`, `0 tokio`, `0 rayon`).
pub trait AnalyzerBackend: Send + Sync {
    /// Canonical identifier for this analyzer backend (used for diagnostics and logging).
    #[allow(clippy::unnecessary_literal_bound)]
    fn backend_id(&self) -> &str {
        "analyzer"
    }

    /// Returns deterministic fingerprint metadata for this analyzer, when available.
    fn fingerprint_meta(&self) -> Option<AnalyzerFingerprintMeta> {
        None
    }

    /// Ensures the analyzer backend is verified, loaded, and initialized before scanning starts.
    fn ensure_initialized(&self) -> Result<(), String> {
        Ok(())
    }

    /// Analyzes a UTF-8 text buffer or window and returns span signals plus optional fault summary.
    fn analyze_text(&self, text: &str) -> AnalyzerOutput;

    /// Analyzes a slice of named record fields and returns span signals plus optional fault summary.
    ///
    /// Default implementation evaluates [`Self::analyze_text`] per field, assigning `field_index`
    /// when `None` and aggregating faults if present.
    fn analyze_record(&self, fields: &[RecordField<'_>]) -> AnalyzerOutput {
        let mut signals = Vec::new();
        let mut merged_fault: Option<PluginFaultSummary> = None;
        for (idx, field) in fields.iter().enumerate() {
            let field_idx = u32::try_from(idx).unwrap_or(u32::MAX);
            let out = self.analyze_text(field.value);
            for mut sig in out.signals {
                if sig.field_index.is_none() {
                    sig.field_index = Some(field_idx);
                }
                signals.push(sig);
            }
            if let Some(fault) = out.fault {
                match &mut merged_fault {
                    Some(existing) if existing.plugin_id == fault.plugin_id => {
                        existing.fault_count =
                            existing.fault_count.saturating_add(fault.fault_count);
                        existing.disabled_faulted |= fault.disabled_faulted;
                        if fault.last_error.is_some() {
                            existing.last_error = fault.last_error;
                        }
                    }
                    _ => merged_fault = Some(fault),
                }
            }
        }
        AnalyzerOutput {
            signals,
            fault: merged_fault,
        }
    }
}

/// Filtering and dynamic signature options applied during plan compilation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlanOptions {
    /// If non-empty, only pack detectors whose `key` is in this list are included.
    pub include_keys: Vec<String>,
    /// Pack detectors whose `key` is in this list are excluded.
    pub exclude_keys: Vec<String>,
    /// If non-empty, only pack detectors whose `category` is in this list are included.
    pub include_categories: Vec<String>,
    /// If non-empty, only pack detectors whose `jurisdiction` is in this list are included.
    pub include_jurisdictions: Vec<String>,
    /// Dynamic literal signatures appended to the plan.
    pub user_signatures: Vec<UserSignature>,
    /// Dynamic linear user regex matchers appended to the plan without `.adspack`.
    pub user_regexes: Vec<UserRegexRule>,
    /// Dynamic user dictionaries appended to the plan (1 [`DetectorId`] per dictionary).
    pub user_dictionaries: Vec<UserDictionaryRule>,
}

/// Named field/column input passed to record-level scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordField<'a> {
    /// Column or field name (matched case-insensitively against `field_weights` / `field_token_weights`).
    pub name: &'a str,
    /// UTF-8 field value to scan.
    pub value: &'a str,
}

/// Verified, scored, conflict-resolved detection finding.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// Dense 16-bit detector identifier in the active `Program`.
    pub detector_id: DetectorId,
    /// Canonical detector key string.
    pub detector_key: String,
    /// Detector severity level.
    pub severity: Severity,
    /// Zero-based field index for `scan_record`, or `None` for plain text scans.
    pub field_index: Option<u32>,
    /// Per-finding flags (e.g. `FindingFlags::UNVERIFIED_PLUGIN_ERROR`).
    pub flags: FindingFlags,
    /// Maximum confirmed validator strength for this finding.
    pub validator_strength: ValidatorStrength,
    /// Inclusive UTF-8 start byte offset inside the scanned text or field value.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset inside the scanned text or field value.
    pub end: usize,
    /// Calibrated confidence score in `0.0..=1.0`.
    pub confidence: f64,
    /// Confidence in basis points (`0..=10_000`) for C-ABI `ads_finding_view_t`.
    pub confidence_bp: u16,
}

/// Finite upper-bound logit assigned to unconditionally matched `UserSignature` and
/// `UserRegexRule` candidates (`sigmoid(20.0)` rounds to `10_000` bp and stays JSON-safe).
pub const USER_RULE_RAW_LOGIT: f64 = 20.0;

/// Diagnostic candidate record emitted for sub-threshold calibration and arbitration analysis.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CalibrationCandidate {
    /// Canonical detector key string.
    pub detector_key: String,
    /// Dense 16-bit detector identifier in the active `Program`.
    pub detector_id: DetectorId,
    /// Detector severity level.
    pub severity: Severity,
    /// Zero-based field index for `scan_record`, or `None` for plain text scans.
    pub field_index: Option<u32>,
    /// Per-finding flags (e.g. `FindingFlags::UNVERIFIED_PLUGIN_ERROR`).
    pub flags: FindingFlags,
    /// Maximum confirmed validator strength for this candidate.
    pub validator_strength: ValidatorStrength,
    /// Inclusive UTF-8 start byte offset inside the scanned text or field value.
    pub start: usize,
    /// Exclusive UTF-8 end byte offset inside the scanned text or field value.
    pub end: usize,
    /// Confidence in basis points (`0..=10_000`) corresponding to `raw_logit`.
    pub confidence_bp: u16,
    /// Finite calibrated log-likelihood-ratio logit (`20.0` for `UserSignature`/`UserRegex`).
    pub raw_logit: f64,
    /// Whether `sigmoid(raw_logit) >= active_threshold` (always `true` for user rules).
    pub passed_threshold: bool,
    /// Whether this candidate survived conflict resolution (`false` whenever `!passed_threshold`).
    pub survived_arbitration: bool,
}

/// Complete diagnostic scan result including conflict-resolved findings, all validated
/// candidates (including sub-threshold ones), and aggregated plugin faults.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CandidateScanOutput {
    /// Conflict-resolved findings in deterministic order.
    pub findings: Vec<Finding>,
    /// Validated candidates (both above-threshold and sub-threshold) in deterministic order.
    pub candidates: Vec<CalibrationCandidate>,
    /// Aggregated fault summaries for external `CustomValidator` invocations.
    pub plugin_faults: Vec<PluginFaultSummary>,
}

/// Complete synchronous scan result including findings and aggregated plugin faults.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ScanOutput {
    /// Conflict-resolved findings in deterministic order.
    pub findings: Vec<Finding>,
    /// Aggregated fault summaries for external `CustomValidator` invocations.
    pub plugin_faults: Vec<PluginFaultSummary>,
}

/// UTF-8 window slice paired with its [`StreamOverlapWindow`] metadata for single-window scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSlice<'a> {
    /// UTF-8 text covering `[window.window_start, window.window_end)`.
    pub bytes: &'a str,
    /// `u64` core ownership and overlap window bounds in the source stream.
    pub window: StreamOverlapWindow,
}

/// Verified, scored, conflict-resolved detection finding with `u64` stream offsets.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamFinding {
    /// Dense 16-bit detector identifier in the active `Program`.
    pub detector_id: DetectorId,
    /// Canonical detector key string.
    pub detector_key: String,
    /// Detector severity level.
    pub severity: Severity,
    /// Zero-based field index for record scans, or `None` for plain text scans.
    pub field_index: Option<u32>,
    /// Per-finding flags (e.g. `FindingFlags::UNVERIFIED_PLUGIN_ERROR`).
    pub flags: FindingFlags,
    /// Maximum confirmed validator strength for this finding.
    pub validator_strength: ValidatorStrength,
    /// Inclusive UTF-8 start byte offset in the source stream.
    pub start: u64,
    /// Exclusive UTF-8 end byte offset in the source stream.
    pub end: u64,
    /// Calibrated confidence score in `0.0..=1.0`.
    pub confidence: f64,
    /// Confidence in basis points (`0..=10_000`).
    pub confidence_bp: u16,
}

/// Result of scanning a single [`WindowSlice`] prior to cross-window conflict resolution.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WindowScanOutput {
    /// Scored and validated `u64`-offset candidates owned by this window's core range.
    pub candidates: Vec<StreamCandidate>,
    /// Aggregated fault summaries for external `CustomValidator` invocations in this window.
    pub plugin_faults: Vec<PluginFaultSummary>,
}

/// Result of incrementally flushing closed conflict components from a stream candidate buffer.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FlushedStreamComponents {
    /// Conflict-resolved findings in deterministic `(field_index, start, end, detector_id)` order.
    pub findings: Vec<StreamFinding>,
}

/// Compiled, immutable, thread-safe detection program (`Send + Sync`).
pub trait Program: Send + Sync {
    /// Returns the unique runtime identifier of this compiled plan.
    fn plan_id(&self) -> u64;

    /// Returns the number of active detectors in this plan (`<= MAX_DETECTORS`).
    fn detector_count(&self) -> usize;

    /// Looks up an active detector's dense [`DetectorId`] by canonical `key`.
    fn find_detector(&self, key: &str) -> Option<DetectorId>;

    /// Looks up the canonical detector key for an active [`DetectorId`].
    fn detector_key(&self, id: DetectorId) -> Option<&str>;

    /// Returns diagnostics recorded during overlay/capability resolution.
    fn diagnostics(&self) -> &[OverlayDiagnostic];
}

/// Per-worker mutable scratch buffers (`!Sync`), bound to a single [`Program::plan_id`].
pub trait Scratch {
    /// Returns the `plan_id` this scratch is bound to.
    fn plan_id(&self) -> u64;

    /// Returns the configured [`ScratchBudget`].
    fn budget(&self) -> ScratchBudget;

    /// Returns the peak observed working-buffer byte usage across scans.
    fn peak_bytes(&self) -> usize;

    /// Clears transient candidate buffers without releasing capacity.
    fn reset(&mut self);
}

/// Synchronous, embeddable L1 detection engine contract.
pub trait Engine {
    /// Compiled immutable detection program.
    type Program: Program;
    /// Per-worker mutable scratch space.
    type Scratch: Scratch;

    /// Compiles a detection program from a single [`Pack`] under `host_capabilities`.
    fn compile_pack(
        &self,
        pack: Arc<Pack>,
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self::Program, DetectError>;

    /// Compiles a detection program by resolving `SemVer` overlays across `sources`.
    fn compile_sources(
        &self,
        sources: &[(PackSourceKind, Arc<Pack>)],
        host_capabilities: &BTreeSet<String>,
    ) -> Result<Self::Program, DetectError>;

    /// Compiles a detection program across `sources` with [`PlanOptions`] filtering and `UserSignature`s.
    fn compile_sources_with_options(
        &self,
        sources: &[(PackSourceKind, Arc<Pack>)],
        host_capabilities: &BTreeSet<String>,
        options: &PlanOptions,
    ) -> Result<Self::Program, DetectError>;

    /// Allocates a [`Scratch`] bound to `program` with the given [`ScratchBudget`].
    fn new_scratch(
        &self,
        program: &Self::Program,
        budget: ScratchBudget,
    ) -> Result<Self::Scratch, DetectError>;

    /// Scans a contiguous UTF-8 text buffer using [`ScanProfile::Balanced`].
    fn scan_text(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans a contiguous UTF-8 text buffer under the given [`ScanProfile`].
    fn scan_text_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans a slice of named record fields using [`ScanProfile::Balanced`].
    fn scan_record(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans a slice of named record fields under the given [`ScanProfile`].
    fn scan_record_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans `text` using overlapping UTF-8 `core_range` stripes with [`ScanProfile::Balanced`].
    fn scan_text_striped(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        stripe_size: usize,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans `text` using overlapping UTF-8 `core_range` stripes under the given [`ScanProfile`].
    fn scan_text_striped_with_profile(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        stripe_size: usize,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans a contiguous UTF-8 text buffer under [`ScanProfile`] and collects all validated
    /// candidates (including sub-threshold ones) for calibration diagnostics.
    fn scan_text_with_candidates(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<CandidateScanOutput, DetectError>;

    /// Scans named record fields under [`ScanProfile`] and collects all validated candidates
    /// (including sub-threshold ones) for calibration diagnostics.
    fn scan_record_with_candidates(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        profile: ScanProfile,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<CandidateScanOutput, DetectError>;
}

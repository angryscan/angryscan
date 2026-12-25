//! Synchronous embeddable detection core, LLR scorer, and span conflict resolver.

#![forbid(unsafe_code)]

pub mod contracts;
pub mod error;
mod plan;
mod plan_common;
pub mod reference;
pub mod resolver;
mod rust_backend;
pub mod scorer;
mod text;

pub use ads_types::RecordField;
pub use ads_validate::CustomValidator;
pub use contracts::{
    AnalyzerBackend, AnalyzerFingerprintMeta, AnalyzerOutput, BackendDiagnostics,
    BackendEngineMeta, CalibrationCandidate, CandidateBackend, CandidateCompileOutput,
    CandidateCompileWarning, CandidateProgram, CandidateRule, CandidateScanOutput,
    CandidateScratch, CandidateSpan, CompiledUserDictionary, CompiledUserRegex, DenseDfaStatus,
    DetectionPlanDiagnostics, Engine, EngineTier, ExternalSpanSignal, Finding,
    FlushedStreamComponents, MAX_USER_DICTIONARY_ENTRIES, MAX_USER_DICTIONARY_ENTRY_BYTES,
    PlanOptions, Program, RuleEnginePlacement, RustEngineDiagnostics, ScanOutput, ScanProfile,
    ScanWindowContext, Scratch, StreamFinding, USER_RULE_RAW_LOGIT, UserDictionaryRule,
    UserRegexRule, UserRuleDiagnostic, UserSigBoundary, UserSignature, WindowScanOutput,
    WindowSlice,
};
pub use error::{ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, ScratchBudget};
pub use plan::{
    DetectionPlan, DetectionScratch, RustEngine, scan_record,
    scan_record_candidates_with_analyzers, scan_record_candidates_with_signals,
    scan_record_with_analyzers, scan_record_with_candidates, scan_record_with_profile,
    scan_record_with_signals, scan_text, scan_text_candidates_with_analyzers,
    scan_text_candidates_with_signals, scan_text_striped, scan_text_striped_with_analyzers,
    scan_text_striped_with_profile, scan_text_with_analyzers, scan_text_with_candidates,
    scan_text_with_profile, scan_text_with_signals, scan_window_candidates,
    scan_window_candidates_with_analyzers, scan_window_candidates_with_analyzers_and_core,
};
pub use plan_common::filter_pure_rust_capabilities;
pub use reference::{ReferenceEngine, ReferencePlan, ReferenceScratch};
pub use resolver::{StreamCandidate, resolve_closed_stream_components_before};
pub use rust_backend::RustCandidateBackend;

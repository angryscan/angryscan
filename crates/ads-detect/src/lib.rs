//! Synchronous embeddable detection core, LLR scorer, and span conflict resolver.

#![forbid(unsafe_code)]

pub mod contracts;
pub mod error;
mod plan;
mod plan_common;
pub mod reference;
pub mod resolver;
pub mod scorer;
mod text;

pub use contracts::{
    Engine, Finding, PlanOptions, Program, RecordField, ScanOutput, ScanProfile, Scratch,
    UserSigBoundary, UserSignature,
};
pub use error::{ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, ScratchBudget};
pub use plan::{
    DetectionPlan, DetectionScratch, RustEngine, scan_record, scan_record_with_profile, scan_text,
    scan_text_striped, scan_text_striped_with_profile, scan_text_with_profile,
};
pub use reference::{ReferenceEngine, ReferencePlan, ReferenceScratch};

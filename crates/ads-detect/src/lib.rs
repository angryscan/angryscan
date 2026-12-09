//! Synchronous embeddable detection core, LLR scorer, and span conflict resolver.

#![forbid(unsafe_code)]

pub mod contracts;
pub mod error;
pub mod reference;
pub mod resolver;
pub mod scorer;

pub use contracts::{Engine, Finding, Program, RecordField, ScanOutput, Scratch};
pub use error::{ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, ScratchBudget};
pub use reference::{
    DetectionPlan, DetectionScratch, ReferenceEngine, scan_record, scan_text, scan_text_striped,
};

//! Core synchronous detection contracts (`Engine`, `Program`, `Scratch`) and scan DTOs.

use std::collections::BTreeSet;
use std::sync::Arc;

pub use ads_engine_rust::UserSigBoundary;
use ads_mask::MaskConfig;
use ads_pack::{OverlayDiagnostic, Pack, PackSourceKind};
use ads_types::{DetectorId, FindingFlags, PluginFaultSummary, Severity, StreamOverlapWindow};
use ads_validate::{CustomValidator, ValidatorStrength};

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
}

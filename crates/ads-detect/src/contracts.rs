//! Core synchronous detection contracts (`Engine`, `Program`, `Scratch`) and scan DTOs.

use std::collections::BTreeSet;
use std::sync::Arc;

use ads_pack::{OverlayDiagnostic, Pack, PackSourceKind};
use ads_types::{DetectorId, FindingFlags, PluginFaultSummary, Severity};
use ads_validate::{CustomValidator, ValidatorStrength};

use crate::error::{DetectError, ScratchBudget};

/// Named field/column input passed to record-level scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordField<'a> {
    /// Column or field name (matched ASCII case-insensitively against `field_weights`).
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

    /// Allocates a [`Scratch`] bound to `program` with the given [`ScratchBudget`].
    fn new_scratch(
        &self,
        program: &Self::Program,
        budget: ScratchBudget,
    ) -> Result<Self::Scratch, DetectError>;

    /// Scans a contiguous UTF-8 text buffer.
    fn scan_text(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans a slice of named record fields, resolving span conflicts per field.
    fn scan_record(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        fields: &[RecordField<'_>],
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;

    /// Scans `text` using overlapping UTF-8 `core_range` stripes with global post-merge resolution.
    fn scan_text_striped(
        &self,
        program: &Self::Program,
        scratch: &mut Self::Scratch,
        text: &str,
        stripe_size: usize,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> Result<ScanOutput, DetectError>;
}

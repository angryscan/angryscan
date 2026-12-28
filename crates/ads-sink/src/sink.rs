//! Multi-threaded `ResultSink` / `WorkerResultWriter` contracts and `FindingsStream` backpressure.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::mem::size_of;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{BufferLease, MemoryGovernor, PoolError, PoolKind};
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, Normalizer,
    ObjectFlags, PluginFaultSummary, Severity, SourceFingerprint,
};
use serde::{Deserialize, Serialize};

use crate::telemetry::{
    ObjectScanSummary, ObjectStatus, ScanProgressSnapshot, ScanSummary, SkipReason,
    TelemetryTracker, merge_plugin_fault,
};

/// Checkpoint for a giant file paused cleanly or periodically tracked during striped scanning.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GiantFileCheckpoint {
    /// Dense runtime identifier of the giant object.
    pub object_id: u64,
    /// Canonical URI of the giant object.
    pub source_uri: String,
    /// Source fingerprint observed when the giant file was opened.
    #[serde(default)]
    pub source_fingerprint: Option<SourceFingerprint>,
    /// Contiguous byte offset up to which all preceding stripes have been flushed.
    pub watermark_byte: u64,
    /// Total expected byte size of the object.
    pub total_bytes: u64,
    /// Cumulative findings count recorded up to `watermark_byte`.
    #[serde(default)]
    pub findings_count: u64,
    /// Store epoch in which this checkpoint was written.
    #[serde(default)]
    pub epoch: u32,
    /// Whether any finding emitted up to `watermark_byte` had `UNVERIFIED_PLUGIN_ERROR`.
    #[serde(default)]
    pub has_unverified_findings: bool,
}

/// Origin trigger that initiated a scan run.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ScanTrigger {
    /// Manually triggered via library, UI, or API call.
    #[default]
    Manual,
    /// Triggered via the `angryscan` CLI.
    Cli,
    /// Triggered by a scheduled job.
    Scheduled {
        /// Identifier of the schedule that triggered the scan.
        schedule_id: String,
    },
    /// Triggered by resuming a previous scan.
    Resume,
}

/// Connector or data-source cursor checkpoint persisted for crash-safe resume.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SourceCheckpoint {
    /// Dense runtime identifier of the source object or stream.
    #[serde(default)]
    pub object_id: u64,
    /// Canonical URI of the source or stream.
    pub source_uri: String,
    /// Store epoch in which this checkpoint was recorded.
    #[serde(default)]
    pub epoch: u32,
    /// Opaque UTF-8 resume cursor supplied by the data source or connector.
    #[serde(default)]
    pub cursor: String,
    /// Cumulative scanned bytes recorded up to `cursor`.
    #[serde(default)]
    pub scanned_bytes: u64,
    /// Cumulative rows processed up to `cursor`.
    #[serde(default)]
    pub row_count: u64,
    /// Cumulative findings count recorded up to `cursor`.
    #[serde(default)]
    pub occurrence_count: u64,
    /// Distinct detector identifiers observed up to `cursor`.
    #[serde(default)]
    pub detector_ids: Vec<DetectorId>,
    /// Highest finding severity observed up to `cursor`.
    #[serde(default)]
    pub max_severity: Option<Severity>,
    /// Whether any finding emitted up to `cursor` had `UNVERIFIED_PLUGIN_ERROR`.
    #[serde(default)]
    pub has_unverified_findings: bool,
}

/// Lifecycle state transitions persisted or emitted across a scan run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ScanLifecycleState {
    /// Scan is actively running.
    Running,
    /// Scan was cleanly paused at the end of `epoch`.
    Paused {
        /// Epoch that reached a clean pause boundary.
        epoch: u32,
    },
    /// Scan was unexpectedly interrupted before reaching a clean pause or terminal boundary.
    Interrupted {
        /// Epoch that was interrupted.
        epoch: u32,
    },
    /// Scan resumed under a newly incremented `epoch`.
    Resumed {
        /// Newly opened resume epoch.
        epoch: u32,
    },
    /// Scan completed normally.
    Completed,
    /// Scan was cancelled before completion.
    Cancelled,
    /// Scan terminated due to an unrecoverable failure.
    Failed,
}

/// Crash-safe resume state handed from a store to `ads-flow` without coupling crates.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResumeState {
    /// Current active epoch for the resumed run.
    #[serde(default)]
    pub epoch: u32,
    /// Fingerprint of the detection plan and scan profile.
    #[serde(default)]
    pub plan_fingerprint: [u8; 32],
    /// Terminal statuses for URIs already processed in prior epochs.
    #[serde(default)]
    pub completed_uris: BTreeMap<String, ObjectStatus>,
    /// Cleanly paused giant-file checkpoints keyed by `source_uri`.
    #[serde(default)]
    pub giant_checkpoints: BTreeMap<String, GiantFileCheckpoint>,
    /// Latest data-source cursor checkpoints keyed by `source_uri`.
    #[serde(default)]
    pub source_checkpoints: BTreeMap<String, SourceCheckpoint>,
    /// Next unused `object_id` to avoid collisions across epochs.
    #[serde(default)]
    pub next_object_id: u64,
}

/// Baseline metadata for a single object from a previous completed scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineObjectEntry {
    /// Source fingerprint captured during the baseline scan.
    pub source_fingerprint: SourceFingerprint,
    /// Object flags from the baseline scan (e.g. [`ObjectFlags::FAST_SCANNED`]).
    #[serde(default)]
    pub object_flags: ObjectFlags,
    /// Terminal disposition recorded in the baseline scan.
    pub status: ObjectStatus,
}

/// Incremental baseline snapshot passed to `ads-flow` for unchanged-file skipping.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IncrementalBaseline {
    /// Fingerprint of the detection plan and scan profile used by the baseline.
    #[serde(default)]
    pub plan_fingerprint: [u8; 32],
    /// Baseline scan start timestamp in nanoseconds (used for 2-second racy-clean checks).
    #[serde(default)]
    pub baseline_started_at_ns: u64,
    /// Known baseline object entries keyed by `source_uri`.
    #[serde(default)]
    pub entries: BTreeMap<String, BaselineObjectEntry>,
}

/// Errors returned by [`ResultSink`] and [`WorkerResultWriter`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinkError {
    /// A single batch exceeds the total byte capacity of the `FindingsStream` pool.
    BatchExceedsPoolCapacity {
        /// Byte size of the rejected batch.
        batch_bytes: u64,
        /// Total byte capacity configured for `FindingsStream`.
        pool_capacity_bytes: u64,
    },
    /// Non-blocking submission failed because the `FindingsStream` pool currently lacks free quota.
    BackpressureFull {
        /// Byte size of the batch that could not fit.
        batch_bytes: u64,
        /// Bytes currently available in `FindingsStream`.
        available_bytes: u64,
    },
    /// The sink or its `FindingsStream` pool has been closed.
    Closed,
    /// Another active process or store handle already holds `scan.lock` for `scan_ulid`.
    ScanAlreadyActive {
        /// Identifier of the active scan whose lock is held.
        scan_ulid: String,
    },
    /// Requested scan lifecycle state transition is invalid for the current state.
    InvalidStateTransition {
        /// Current persisted lifecycle state.
        from: ScanLifecycleState,
        /// Target lifecycle state that was rejected.
        to: ScanLifecycleState,
    },
    /// Underlying I/O error encountered while persisting results or checkpoints.
    Io(String),
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatchExceedsPoolCapacity {
                batch_bytes,
                pool_capacity_bytes,
            } => write!(
                f,
                "batch of {batch_bytes} bytes exceeds FindingsStream pool capacity of {pool_capacity_bytes} bytes"
            ),
            Self::BackpressureFull {
                batch_bytes,
                available_bytes,
            } => write!(
                f,
                "FindingsStream backpressure full: batch requires {batch_bytes} bytes, {available_bytes} available"
            ),
            Self::Closed => f.write_str("result sink is closed"),
            Self::ScanAlreadyActive { scan_ulid } => {
                write!(f, "scan '{scan_ulid}' is already active")
            }
            Self::InvalidStateTransition { from, to } => write!(
                f,
                "invalid scan lifecycle state transition from {from:?} to {to:?}"
            ),
            Self::Io(msg) => write!(f, "sink I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SinkError {}

impl From<std::io::Error> for SinkError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Individual normalized finding record emitted by a scan worker.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRecord {
    /// Dense runtime identifier of the scanned object.
    pub object_id: u64,
    /// Active detector identifier from the scan plan.
    pub detector_id: DetectorId,
    /// Calibrated severity of the finding.
    pub severity: Severity,
    /// Per-finding flags (such as `UNVERIFIED_PLUGIN_ERROR`).
    pub flags: FindingFlags,
    /// Keyed HMAC-SHA256 digest of the normalized value.
    pub value_hmac: Hmac256,
    /// Redacted preview suitable for user-facing display.
    pub masked_preview: MaskedPreview,
    /// Compact `Locator` path pointing to the finding.
    pub locator: Locator,
    /// Calibrated confidence score in basis points (`0..=10_000`).
    #[serde(default)]
    pub confidence_bp: u16,
    /// Canonical detector key string.
    #[serde(default)]
    pub detector_key: String,
    /// Normalizer applied before computing `value_hmac`.
    #[serde(default)]
    pub normalizer: Normalizer,
    /// Normalizer schema version.
    #[serde(default)]
    pub normalizer_version: u16,
    /// Optional raw matched value (redacted in `Debug` output).
    #[serde(default)]
    pub raw_value: Option<String>,
    /// Optional sanitized surrounding context (redacted in `Debug` output).
    #[serde(default)]
    pub sanitized_context: Option<String>,
}

impl fmt::Debug for FindingRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw_value = self.raw_value.as_ref().map(|_| "[REDACTED]");
        let sanitized_context = self.sanitized_context.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("FindingRecord")
            .field("object_id", &self.object_id)
            .field("detector_id", &self.detector_id)
            .field("severity", &self.severity)
            .field("flags", &self.flags)
            .field("value_hmac", &self.value_hmac)
            .field("masked_preview", &self.masked_preview)
            .field("locator", &self.locator)
            .field("confidence_bp", &self.confidence_bp)
            .field("detector_key", &self.detector_key)
            .field("normalizer", &self.normalizer)
            .field("normalizer_version", &self.normalizer_version)
            .field("raw_value", &raw_value)
            .field("sanitized_context", &sanitized_context)
            .finish()
    }
}

impl FindingRecord {
    fn estimated_bytes(&self) -> u64 {
        let segment_bytes: u64 = self
            .locator
            .segments
            .iter()
            .map(locator_segment_bytes)
            .fold(0u64, u64::saturating_add);
        (size_of::<Self>() as u64)
            .saturating_add(self.masked_preview.as_str().len() as u64)
            .saturating_add(self.locator.source_uri.len() as u64)
            .saturating_add(segment_bytes)
            .saturating_add(self.detector_key.len() as u64)
            .saturating_add(self.raw_value.as_ref().map_or(0, |s| s.len() as u64))
            .saturating_add(
                self.sanitized_context
                    .as_ref()
                    .map_or(0, |s| s.len() as u64),
            )
    }
}

fn locator_segment_bytes(segment: &LocatorSegment) -> u64 {
    let base = size_of::<LocatorSegment>() as u64;
    let extra = match segment {
        LocatorSegment::FileByteRange { .. }
        | LocatorSegment::DocumentPage { .. }
        | LocatorSegment::Utf8Span { .. } => 0,
        LocatorSegment::ArchiveEntry { path } | LocatorSegment::JsonPath { path } => {
            path.len() as u64
        }
        LocatorSegment::SpreadsheetCell { sheet, .. } => sheet.len() as u64,
        LocatorSegment::DbCell { table, column, .. } => {
            (table.len() as u64).saturating_add(column.len() as u64)
        }
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            ..
        } => schema
            .as_ref()
            .map_or(0, |s| s.len() as u64)
            .saturating_add(table.len() as u64)
            .saturating_add(row_locator.len() as u64)
            .saturating_add(column.len() as u64),
    };
    base.saturating_add(extra)
}

fn skip_reason_bytes(reason: &SkipReason) -> u64 {
    match reason {
        SkipReason::EscalationUnavailable {
            format,
            reason,
            suggested_plugin,
        } => (format.len() as u64)
            .saturating_add(reason.len() as u64)
            .saturating_add(suggested_plugin.as_ref().map_or(0, |s| s.len() as u64)),
        SkipReason::Encrypted
        | SkipReason::BinaryUnsupported
        | SkipReason::PreScanFiltered
        | SkipReason::UnchangedIncremental => 0,
    }
}

fn object_summary_bytes(summary: &ObjectScanSummary) -> u64 {
    (size_of::<ObjectScanSummary>() as u64)
        .saturating_add(summary.uri.len() as u64)
        .saturating_add((summary.detector_ids.len() * size_of::<DetectorId>()) as u64)
        .saturating_add(summary.error_message.as_ref().map_or(0, |s| s.len() as u64))
        .saturating_add(summary.format.as_ref().map_or(0, |s| s.len() as u64))
        .saturating_add(summary.source_id.as_ref().map_or(0, |s| s.len() as u64))
        .saturating_add(
            summary
                .source_fingerprint
                .as_ref()
                .and_then(|fp| fp.etag_or_inode.as_ref())
                .map_or(0, |s| s.len() as u64),
        )
        .saturating_add(summary.encoding.as_ref().map_or(0, |s| s.len() as u64))
        .saturating_add(summary.skip_reason.as_ref().map_or(0, skip_reason_bytes))
}

fn plugin_fault_bytes(fault: &PluginFaultSummary) -> u64 {
    (size_of::<PluginFaultSummary>() as u64)
        .saturating_add(fault.plugin_id.len() as u64)
        .saturating_add(fault.last_error.as_ref().map_or(0, |s| s.len() as u64))
}

/// Batch of findings, object summaries, and plugin faults submitted by a worker.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FindingBatch {
    /// Finding records produced in this batch.
    pub findings: Vec<FindingRecord>,
    /// Terminal object summaries completed in this batch.
    pub object_summaries: Vec<ObjectScanSummary>,
    /// Plugin fault summaries reported in this batch.
    pub plugin_faults: Vec<PluginFaultSummary>,
    /// Optional explicit accounted byte size for pool quota accounting and backpressure.
    pub batch_bytes: Option<u64>,
}

impl FindingBatch {
    /// Constructs a [`FindingBatch`] whose accounted byte size is derived from its contents.
    #[must_use]
    pub fn new(
        findings: Vec<FindingRecord>,
        object_summaries: Vec<ObjectScanSummary>,
        plugin_faults: Vec<PluginFaultSummary>,
    ) -> Self {
        Self {
            findings,
            object_summaries,
            plugin_faults,
            batch_bytes: None,
        }
    }

    /// Overrides the accounted byte size used against `FindingsStream` pool quota.
    #[must_use]
    pub const fn with_batch_bytes(mut self, batch_bytes: u64) -> Self {
        self.batch_bytes = Some(batch_bytes);
        self
    }

    /// Returns `true` if the batch carries no findings, object summaries, or plugin faults.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.findings.is_empty()
            && self.object_summaries.is_empty()
            && self.plugin_faults.is_empty()
    }

    /// Returns the accounted byte size for `FindingsStream` quota enforcement.
    ///
    /// Returns explicit `batch_bytes` when set; otherwise returns `0` for empty batches
    /// and a strictly positive (`>= 1`) byte estimate for non-empty batches.
    #[must_use]
    pub fn byte_size(&self) -> u64 {
        if let Some(explicit) = self.batch_bytes {
            return explicit;
        }
        if self.is_empty() {
            return 0;
        }
        let findings_bytes = self
            .findings
            .iter()
            .map(FindingRecord::estimated_bytes)
            .fold(0u64, u64::saturating_add);
        let summaries_bytes = self
            .object_summaries
            .iter()
            .map(object_summary_bytes)
            .fold(0u64, u64::saturating_add);
        let faults_bytes = self
            .plugin_faults
            .iter()
            .map(plugin_fault_bytes)
            .fold(0u64, u64::saturating_add);
        findings_bytes
            .saturating_add(summaries_bytes)
            .saturating_add(faults_bytes)
            .max(1)
    }
}

/// Multi-threaded database-free result sink contract.
pub trait ResultSink: Send + Sync {
    /// Opens a per-worker writer handle bound to this sink.
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError>;

    /// Reports a plugin fault diagnostic into the sink.
    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError>;

    /// Returns a point-in-time progress snapshot across discovery and active workers.
    fn progress_snapshot(&self) -> ScanProgressSnapshot;

    /// Flushes remaining work and produces the final [`ScanSummary`].
    fn finalize(&self) -> Result<ScanSummary, SinkError>;

    /// Closes the sink, waking blocked writers with [`SinkError::Closed`] and releasing resources.
    fn close(&self);

    /// Persists a checkpoint for a giant file paused cleanly or tracked during striped scanning.
    fn record_giant_file_checkpoint(
        &self,
        _checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        Ok(())
    }

    /// Persists a data-source cursor checkpoint for crash-safe connector or stream resume.
    fn record_source_checkpoint(&self, _checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        Ok(())
    }

    /// Discards uncommitted staged data for `object_id` (e.g. upon mid-stream escalation).
    fn discard_staged_object(&self, _object_id: u64) -> Result<(), SinkError> {
        Ok(())
    }

    /// Records a scan lifecycle state transition (e.g. `Paused`, `Resumed`, `Completed`).
    fn record_state_transition(&self, _state: ScanLifecycleState) -> Result<(), SinkError> {
        Ok(())
    }

    /// Records an incremental count of pure-Rust `HybridDfa` `GaveUp` fallbacks observed by workers.
    fn report_hybrid_gave_up(&self, _delta: u64) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Per-worker batch writer handle obtained from [`ResultSink::open_worker_writer`].
pub trait WorkerResultWriter: Send {
    /// Attempts to submit a batch without blocking on `FindingsStream` backpressure.
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError>;

    /// Submits a batch, blocking until `FindingsStream` quota is available or the sink closes.
    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError>;

    /// Ensures previously emitted batches from this worker are visible to the sink.
    fn flush(&mut self) -> Result<(), SinkError>;
}

#[derive(Debug, Default)]
struct SinkState {
    closed: bool,
    queue: VecDeque<(FindingBatch, BufferLease)>,
    indexed_objects: BTreeMap<u64, ObjectScanSummary>,
    clean_objects: u64,
    findings_by_object: BTreeMap<u64, Vec<FindingRecord>>,
    plugin_faults: BTreeMap<String, PluginFaultSummary>,
    hybrid_gave_up_count: u64,
}

impl SinkState {
    fn apply_batch(&mut self, batch: &FindingBatch) {
        for finding in &batch.findings {
            self.findings_by_object
                .entry(finding.object_id)
                .or_default()
                .push(finding.clone());
        }

        for summary in &batch.object_summaries {
            if summary.status.is_indexed() {
                self.indexed_objects
                    .insert(summary.object_id, summary.clone());
            } else {
                self.indexed_objects.remove(&summary.object_id);
                self.findings_by_object.remove(&summary.object_id);
                self.clean_objects = self.clean_objects.saturating_add(1);
            }
        }

        for fault in &batch.plugin_faults {
            merge_plugin_fault(&mut self.plugin_faults, fault);
        }
    }

    fn build_summary(&self, snapshot: &ScanProgressSnapshot) -> ScanSummary {
        let mut affected_objects = 0u64;
        let mut skipped_objects = 0u64;
        let mut skipped_by_reason: BTreeMap<String, u64> = BTreeMap::new();
        let mut errored_objects = 0u64;
        let mut total_occurrences = 0u64;

        for (object_id, summary) in &self.indexed_objects {
            match summary.status {
                ObjectStatus::Affected => affected_objects = affected_objects.saturating_add(1),
                ObjectStatus::Skipped => {
                    skipped_objects = skipped_objects.saturating_add(1);
                    let code = summary
                        .skip_reason
                        .as_ref()
                        .map_or_else(|| String::from("unknown"), SkipReason::reason_code);
                    let entry = skipped_by_reason.entry(code).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                ObjectStatus::Errored => errored_objects = errored_objects.saturating_add(1),
                ObjectStatus::Clean => {}
            }
            let streamed = self
                .findings_by_object
                .get(object_id)
                .map_or(0, |records| records.len() as u64);
            total_occurrences =
                total_occurrences.saturating_add(summary.occurrence_count.max(streamed));
        }

        for (object_id, records) in &self.findings_by_object {
            if !self.indexed_objects.contains_key(object_id) {
                total_occurrences = total_occurrences.saturating_add(records.len() as u64);
            }
        }

        ScanSummary {
            stats: snapshot.stats,
            affected_objects,
            clean_objects: self.clean_objects,
            skipped_objects,
            skipped_by_reason,
            errored_objects,
            total_occurrences,
            plugin_faults: self.plugin_faults.values().cloned().collect(),
            byte_progress_ratio: snapshot.byte_progress_ratio,
            hybrid_gave_up_count: self.hybrid_gave_up_count,
        }
    }
}

fn map_pool_error(err: &PoolError) -> SinkError {
    match *err {
        PoolError::ExceedsPoolCapacity {
            requested_bytes,
            capacity_bytes,
        } => SinkError::BatchExceedsPoolCapacity {
            batch_bytes: requested_bytes,
            pool_capacity_bytes: capacity_bytes,
        },
        PoolError::PoolExhausted {
            requested_bytes,
            available_bytes,
            ..
        } => SinkError::BackpressureFull {
            batch_bytes: requested_bytes,
            available_bytes,
        },
        PoolError::Closed
        | PoolError::InvalidAlignment { .. }
        | PoolError::TimedOut { .. }
        | PoolError::AllocationFailed { .. } => SinkError::Closed,
    }
}

#[derive(Debug)]
struct SinkCore {
    governor: Arc<MemoryGovernor>,
    telemetry: Arc<TelemetryTracker>,
    state: Mutex<SinkState>,
}

impl SinkCore {
    fn is_closed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
    }

    fn enqueue_with_lease(&self, batch: FindingBatch, lease: BufferLease) -> Result<(), SinkError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            drop(state);
            drop(lease);
            return Err(SinkError::Closed);
        }
        state.queue.push_back((batch, lease));
        Ok(())
    }

    fn try_emit_batch(&self, batch: FindingBatch) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        let bytes = batch.byte_size();
        let lease = self
            .governor
            .try_acquire_lease(PoolKind::FindingsStream, bytes)
            .map_err(|e| map_pool_error(&e))?;
        self.enqueue_with_lease(batch, lease)
    }

    fn emit_batch(&self, batch: FindingBatch) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        let bytes = batch.byte_size();
        let lease = self
            .governor
            .acquire_lease(PoolKind::FindingsStream, bytes)
            .map_err(|e| map_pool_error(&e))?;
        self.enqueue_with_lease(batch, lease)
    }
}

/// Thread-safe reference [`ResultSink`] backed by [`MemoryGovernor`] (`PoolKind::FindingsStream`).
#[derive(Debug, Clone)]
pub struct MemoryBackedResultSink {
    core: Arc<SinkCore>,
}

impl MemoryBackedResultSink {
    /// Creates a new [`MemoryBackedResultSink`] using a fresh [`TelemetryTracker`].
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>) -> Self {
        Self::with_telemetry(governor, Arc::new(TelemetryTracker::new()))
    }

    /// Creates a new [`MemoryBackedResultSink`] sharing an existing [`TelemetryTracker`].
    #[must_use]
    pub fn with_telemetry(governor: Arc<MemoryGovernor>, telemetry: Arc<TelemetryTracker>) -> Self {
        Self {
            core: Arc::new(SinkCore {
                governor,
                telemetry,
                state: Mutex::new(SinkState::default()),
            }),
        }
    }

    /// Returns a reference to the backing [`MemoryGovernor`].
    #[must_use]
    pub fn governor(&self) -> &Arc<MemoryGovernor> {
        &self.core.governor
    }

    /// Returns a reference to the shared [`TelemetryTracker`].
    #[must_use]
    pub fn telemetry(&self) -> &Arc<TelemetryTracker> {
        &self.core.telemetry
    }

    /// Returns `true` if [`ResultSink::close`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    /// Returns the number of batches currently buffered awaiting consumer drain.
    #[must_use]
    pub fn queued_batches(&self) -> usize {
        self.core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .len()
    }

    /// Returns the sum of leased bytes currently held by buffered batches.
    #[must_use]
    pub fn queued_bytes(&self) -> u64 {
        self.core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue
            .iter()
            .map(|(_, lease)| lease.bytes())
            .fold(0u64, u64::saturating_add)
    }

    /// Pops one buffered batch, applies it to the index and fault aggregator, releases its
    /// [`BufferLease`] to unblock waiting workers, and returns the drained [`FindingBatch`].
    #[must_use]
    pub fn drain_one(&self) -> Option<FindingBatch> {
        let (batch, lease) = {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let item = state.queue.pop_front()?;
            state.apply_batch(&item.0);
            item
        };
        drop(lease);
        Some(batch)
    }

    /// Drains all currently queued batches, applying them and releasing their [`BufferLease`]s.
    ///
    /// Returns the number of batches drained.
    pub fn drain_all(&self) -> usize {
        let drained: Vec<(FindingBatch, BufferLease)> = {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut items = Vec::with_capacity(state.queue.len());
            while let Some(item) = state.queue.pop_front() {
                state.apply_batch(&item.0);
                items.push(item);
            }
            items
        };
        let count = drained.len();
        drop(drained);
        count
    }

    /// Returns all indexed object summaries (`Affected | Skipped | Errored`; strictly excludes `Clean`).
    #[must_use]
    pub fn indexed_objects(&self) -> Vec<ObjectScanSummary> {
        let state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.indexed_objects.values().cloned().collect()
    }

    /// Looks up an indexed [`ObjectScanSummary`] by `object_id` (`None` for `Clean` or absent objects).
    #[must_use]
    pub fn indexed_object(&self, object_id: u64) -> Option<ObjectScanSummary> {
        let state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.indexed_objects.get(&object_id).cloned()
    }

    /// Returns all retained finding records for non-`Clean` objects.
    #[must_use]
    pub fn indexed_findings(&self) -> Vec<FindingRecord> {
        let state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state
            .findings_by_object
            .values()
            .flat_map(|records| records.iter().cloned())
            .collect()
    }

    /// Returns deterministically aggregated plugin faults sorted by `plugin_id`.
    #[must_use]
    pub fn plugin_faults(&self) -> Vec<PluginFaultSummary> {
        let state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.plugin_faults.values().cloned().collect()
    }
}

impl ResultSink for MemoryBackedResultSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(Box::new(MemoryBackedWorkerWriter {
            worker_id,
            core: Arc::clone(&self.core),
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        let mut state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }
        merge_plugin_fault(&mut state.plugin_faults, &fault);
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.core.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        let drained: Vec<(FindingBatch, BufferLease)> = {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(SinkError::Closed);
            }
            let mut items = Vec::with_capacity(state.queue.len());
            while let Some(item) = state.queue.pop_front() {
                state.apply_batch(&item.0);
                items.push(item);
            }
            items
        };
        drop(drained);

        let snapshot = self.core.telemetry.snapshot();
        let state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }
        Ok(state.build_summary(&snapshot))
    }

    fn close(&self) {
        let dropped: Vec<(FindingBatch, BufferLease)> = {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.queue.drain(..).collect()
        };
        // Close the pool before dropping queued leases so blocked acquirers
        // wake with `PoolError::Closed` rather than re-acquiring freed quota.
        self.core.governor.close_pool(PoolKind::FindingsStream);
        drop(dropped);
    }

    fn record_giant_file_checkpoint(
        &self,
        _checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn record_source_checkpoint(&self, _checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
        let dropped: Vec<(FindingBatch, BufferLease)> = {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.closed {
                return Err(SinkError::Closed);
            }
            state.findings_by_object.remove(&object_id);
            state.indexed_objects.remove(&object_id);

            let mut dropped = Vec::new();
            let mut remaining = VecDeque::with_capacity(state.queue.len());
            while let Some((mut batch, lease)) = state.queue.pop_front() {
                batch.findings.retain(|f| f.object_id != object_id);
                batch.object_summaries.retain(|s| s.object_id != object_id);
                if batch.is_empty() {
                    dropped.push((batch, lease));
                } else {
                    remaining.push_back((batch, lease));
                }
            }
            state.queue = remaining;
            dropped
        };
        drop(dropped);
        Ok(())
    }

    fn record_state_transition(&self, _state: ScanLifecycleState) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn report_hybrid_gave_up(&self, delta: u64) -> Result<(), SinkError> {
        let mut state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }
        if delta > 0 {
            state.hybrid_gave_up_count = state.hybrid_gave_up_count.saturating_add(delta);
        }
        Ok(())
    }
}

/// Worker writer handle bound to [`MemoryBackedResultSink`].
#[derive(Debug)]
pub struct MemoryBackedWorkerWriter {
    worker_id: usize,
    core: Arc<SinkCore>,
}

impl MemoryBackedWorkerWriter {
    /// Returns the logical worker ID associated with this writer.
    #[must_use]
    pub const fn worker_id(&self) -> usize {
        self.worker_id
    }
}

impl WorkerResultWriter for MemoryBackedWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.core.try_emit_batch(batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.core.emit_batch(batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        if self.core.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }
}

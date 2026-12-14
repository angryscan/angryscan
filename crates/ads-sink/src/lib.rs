//! Database-free `ResultSink` traits, byte-weighted progress, and discovery telemetry.

#![forbid(unsafe_code)]

pub mod sink;
pub mod telemetry;

pub use sink::{
    BaselineObjectEntry, FindingBatch, FindingRecord, GiantFileCheckpoint, IncrementalBaseline,
    MemoryBackedResultSink, MemoryBackedWorkerWriter, ResultSink, ResumeState, ScanLifecycleState,
    ScanTrigger, SinkError, SourceCheckpoint, WorkerResultWriter,
};
pub use telemetry::{
    ActiveObjectAtomics, ActiveObjectHandle, ActiveObjectProgress, AtomicCountBytes, CountBytes,
    DiscoveryStats, ErrorKind, ObjectScanSummary, ObjectStatus, ScanProgressSnapshot, ScanSummary,
    SkipReason, StructuralProgress, StructuralUnit, TelemetryTracker, aggregate_plugin_faults,
    compute_byte_progress_ratio,
};

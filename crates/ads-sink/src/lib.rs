//! Database-free `ResultSink` traits, byte-weighted progress, and discovery telemetry.

#![forbid(unsafe_code)]

pub mod sink;
pub mod telemetry;

pub use sink::{
    FindingBatch, FindingRecord, MemoryBackedResultSink, MemoryBackedWorkerWriter, ResultSink,
    SinkError, WorkerResultWriter,
};
pub use telemetry::{
    ActiveObjectProgress, CountBytes, DiscoveryStats, ObjectScanSummary, ObjectStatus,
    ScanProgressSnapshot, ScanSummary, StructuralProgress, TelemetryTracker,
    aggregate_plugin_faults, compute_byte_progress_ratio,
};

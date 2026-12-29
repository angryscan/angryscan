//! Zero-SQLite lock-free native scan store (`scans/<scan_ulid>/`, CRC32C WAL, epochal `zstd` segments).

#![forbid(unsafe_code)]

pub mod analytics;
pub mod distinct;
pub mod index;
pub mod meta;
pub mod occ;
mod state;
pub mod store;
pub mod triage;
pub mod wal;
mod worker;

pub use ads_sink::{ScanTrigger, SourceCheckpoint};
pub use analytics::{
    CooccurrenceMatrix, CooccurrencePair, DEFAULT_INTERSECTION_SAMPLE_LIMIT, DetectorFormatHeatmap,
    DiffOptions, FacetCounts, HeatmapCell, IntersectionResult, ObjectFilter, ObjectPageRequest,
    ObjectPageResponse, ObjectRow, ObjectSort, PathDiff, PathDiffItem, PersistingLeakEntry,
    PersistingPathDiff, ScanDiff, TreemapNode, TreemapResult, ValueDiff, ValueDiffStatus,
    ValueLeakEntry, diff_scans, diff_scans_with_options,
};

pub use distinct::{
    DISTINCT_PARTITIONS, DistinctIndexSummary, DistinctPartitionMeta, DistinctStreamError,
    DistinctValueStream, StoredDistinctValue, distinct_partition,
};
pub use index::{
    DirCounters, DirNode, DirRegistry, FrozenSegment, INDEX_MANIFEST_SCHEMA_VERSION, IndexManifest,
    IndexSnapshot, IndexedRowRef, LIVE_PUBLISH_INTERVAL, PersistedStoreSummary, SEGMENT_CAPACITY,
    StringDict, UNSET_DICT_ID,
};
pub use meta::{
    ActiveAnalyzerMeta, ActiveEngineMeta, DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
    DetectorManifestEntry, SCAN_META_SCHEMA_VERSION, ScanMeta, ScanStoreConfig, generate_scan_ulid,
};
pub use occ::{
    OCC_TARGET_FRAME_BYTES, OccFrameRef, OccReadSession, OccSegmentReader, OccSegmentWriter,
};
pub use store::{ScanStore, StoreWorkerWriter};
pub use triage::{
    MAX_TRIAGE_FILE_BYTES, MAX_TRIAGE_NOTE_BYTES, ScanTriageData, ScanTriageStore,
    TRIAGE_SCHEMA_VERSION, TriageEntry, TriageLoadResult, TriageLoadWarning, TriageStatus,
};
pub use wal::{
    MAX_WAL_FRAME_BYTES, RemediationEvent, WAL_MAGIC, WalReader, WalRecord, WalRecordRef,
    WalReplay, WalStreamSummary, WalWriter, read_wal_record_at, replay_wal_and_truncate,
    replay_wal_readonly, stream_wal_readonly,
};

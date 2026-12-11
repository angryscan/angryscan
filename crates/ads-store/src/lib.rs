//! Zero-SQLite lock-free native scan store (`scans/<scan_ulid>/`, CRC32C WAL, epochal `zstd` segments).

#![forbid(unsafe_code)]

pub mod meta;
pub mod occ;
mod state;
pub mod store;
pub mod wal;
mod worker;

pub use meta::{
    DetectorManifestEntry, SCAN_META_SCHEMA_VERSION, ScanMeta, ScanStoreConfig,
    generate_scan_ulid,
};
pub use occ::{OCC_TARGET_FRAME_BYTES, OccFrameRef, OccSegmentReader, OccSegmentWriter};
pub use store::{ScanStore, StoreWorkerWriter};
pub use wal::{
    MAX_WAL_FRAME_BYTES, RemediationEvent, WAL_MAGIC, WalReader, WalRecord, WalReplay, WalWriter,
    replay_wal_and_truncate, replay_wal_readonly,
};

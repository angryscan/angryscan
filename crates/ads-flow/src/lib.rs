//! Streaming data source contracts, safe filesystem discovery, and stdin reader (`ads-flow`).

#![forbid(unsafe_code)]

pub mod distinct;
pub mod fs;
pub mod pipeline;
pub mod source;
pub mod stdin;
pub mod watchdog;

pub use distinct::BoundedDistinctCounter;

pub use fs::{
    FS_SOURCE_ID, FsDataSource, FsDiscoveryConfig, FsFileReader, MAX_DIR_DEPTH,
    WINDOWS_MAX_PATH_THRESHOLD, normalize_windows_long_path,
};
pub use pipeline::{
    ContextStorePolicy, DEFAULT_ACTIVE_TELEMETRY_THRESHOLD_BYTES, DEFAULT_IO_THREADS,
    DEFAULT_QUEUE_CAPACITY, DEFAULT_STRIPE_SIZE_BYTES, DEFAULT_STRIPE_SPLIT_THRESHOLD_BYTES,
    MAX_STORED_CONTEXT_BYTES, PipelineConfig, PipelineError, PipelineRunReport, ScanPipeline,
};
pub use source::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenObjectOptions, OpenedObject,
    RandomAccessReader, RandomAccessSource, RecordBatchReader, SequentialReader,
    classify_io_error_kind,
};
pub use stdin::{
    PrefixLimitedReader, ReplaySequentialReader, STDIN_SOURCE_ID, STDIN_SOURCE_URI,
    StdinDataSource, StdinSequentialReader,
};
pub use watchdog::{CoarseClock, ObjectStallWatchdog};

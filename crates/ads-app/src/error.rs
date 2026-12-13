//! Error types for the `ads-app` L2 application facade.

use std::path::PathBuf;

use thiserror::Error;

/// Unified error type returned by `ads-app` facade services.
#[derive(Debug, Error)]
pub enum AppError {
    /// Configuration, workspace layout, pack discovery, or scan index error.
    #[error(transparent)]
    Config(#[from] ads_config::ConfigError),

    /// Scan store or result sink error.
    #[error(transparent)]
    Sink(#[from] ads_sink::SinkError),

    /// Detection plan compilation or execution error.
    #[error(transparent)]
    Detect(#[from] ads_detect::DetectError),

    /// Streaming pipeline execution error.
    #[error(transparent)]
    Pipeline(#[from] ads_flow::PipelineError),

    /// Data source discovery or open error.
    #[error(transparent)]
    DataSource(#[from] ads_flow::DataSourceError),

    /// Master key provider or OS keystore error.
    #[error(transparent)]
    Key(#[from] ads_reveal::KeyProviderError),

    /// Post-scan or streaming export error.
    #[error(transparent)]
    Export(#[from] ads_export::ExportError),

    /// Filesystem I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Invalid or non-`file://` URI supplied where a local filesystem path was expected.
    #[error("invalid file URI '{uri}': {reason}")]
    InvalidFileUri {
        /// Original URI string.
        uri: String,
        /// Reason URI could not be converted to a local filesystem path.
        reason: String,
    },

    /// Requested scan ULID does not exist in the workspace.
    #[error("scan '{scan_ulid}' not found")]
    ScanNotFound {
        /// Requested scan ULID.
        scan_ulid: String,
    },

    /// Requested object ID does not exist in the scan store.
    #[error("object {object_id} not found in scan '{scan_ulid}'")]
    ObjectNotFound {
        /// Scan ULID.
        scan_ulid: String,
        /// Runtime object ID.
        object_id: u64,
    },

    /// Invalid caller input or unsupported operation state.
    #[error("{0}")]
    InvalidInput(String),

    /// Two or more planned `--out` masking destination paths collide case-insensitively.
    #[error(
        "batch masking output collision ('{normalized_key}'): '{}' conflicts with '{}'",
        first.display(),
        second.display()
    )]
    MaskOutputCollision {
        /// First planned output path.
        first: PathBuf,
        /// Conflicting second planned output path.
        second: PathBuf,
        /// Case-folded relative key that collided.
        normalized_key: String,
    },

    /// Relative masking output path attempted to escape the `--out` target directory.
    #[error("masking output path '{}' rejected: {reason}", path.display())]
    MaskPathTraversal {
        /// Offending path.
        path: PathBuf,
        /// Reason path was rejected.
        reason: String,
    },

    /// Background scan coordinator thread panicked.
    #[error("scan coordinator thread panicked")]
    CoordinatorPanicked,
}

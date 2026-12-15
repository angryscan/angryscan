//! Export format identifiers, stream format conversion, and error types.

use std::fmt;
use std::io;
use std::str::FromStr;

use ads_config::Localizer;
use ads_sink::SinkError;
use ads_store::DistinctStreamError;
use serde::{Deserialize, Serialize};

/// Supported report export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    /// Line-delimited JSON objects.
    Jsonl,
    /// RFC 4180 CSV with formula-injection escaping.
    Csv,
    /// SARIF 2.1.0 JSON report.
    Sarif,
    /// Single-file offline HTML report.
    Html,
    /// Streaming multi-sheet Excel XLSX workbook.
    Xlsx,
}

impl ExportFormat {
    /// Returns the canonical lowercase string identifier for this format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Sarif => "sarif",
            Self::Html => "html",
            Self::Xlsx => "xlsx",
        }
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExportFormat {
    type Err = ExportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("jsonl") {
            Ok(Self::Jsonl)
        } else if trimmed.eq_ignore_ascii_case("csv") {
            Ok(Self::Csv)
        } else if trimmed.eq_ignore_ascii_case("sarif") {
            Ok(Self::Sarif)
        } else if trimmed.eq_ignore_ascii_case("html") {
            Ok(Self::Html)
        } else if trimmed.eq_ignore_ascii_case("xlsx") {
            Ok(Self::Xlsx)
        } else {
            Err(ExportError::InvalidFormat(trimmed.to_owned()))
        }
    }
}

/// Selector for built-in or plugin-provided post-scan export formats.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExportFormatSelector {
    /// One of the 5 built-in post-scan formats (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    Builtin(ExportFormat),
    /// External or plugin-registered format identifier (for example `"parquet"`).
    Plugin(String),
}

impl ExportFormatSelector {
    /// Returns the canonical or requested format identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Builtin(format) => format.as_str(),
            Self::Plugin(format_id) => format_id.as_str(),
        }
    }

    /// Parses `raw` into [`Self::Builtin`] when it matches a built-in format
    /// (case-insensitively), or [`Self::Plugin`] otherwise.
    #[must_use]
    pub fn parse_or_plugin(raw: &str) -> Self {
        let trimmed = raw.trim();
        if let Ok(builtin) = ExportFormat::from_str(trimmed) {
            Self::Builtin(builtin)
        } else {
            Self::Plugin(trimmed.to_owned())
        }
    }
}

impl From<ExportFormat> for ExportFormatSelector {
    fn from(format: ExportFormat) -> Self {
        Self::Builtin(format)
    }
}

impl fmt::Display for ExportFormatSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExportFormatSelector {
    type Err = ExportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ExportError::InvalidFormat(String::new()));
        }
        Ok(Self::parse_or_plugin(trimmed))
    }
}

/// Export formats supported in O(1)-RAM streaming mode (`--stream-out`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamExportFormat {
    /// Line-delimited JSON objects.
    Jsonl,
    /// RFC 4180 CSV with formula-injection escaping.
    Csv,
    /// SARIF 2.1.0 JSON report.
    Sarif,
}

impl StreamExportFormat {
    /// Returns the canonical lowercase string identifier for this streaming format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
            Self::Sarif => "sarif",
        }
    }

    /// Converts an [`ExportFormat`] to [`StreamExportFormat`], formatting any hint with `localizer`.
    pub fn try_from_with_localizer(
        format: ExportFormat,
        localizer: &Localizer,
    ) -> Result<Self, ExportError> {
        match format {
            ExportFormat::Jsonl => Ok(Self::Jsonl),
            ExportFormat::Csv => Ok(Self::Csv),
            ExportFormat::Sarif => Ok(Self::Sarif),
            ExportFormat::Html | ExportFormat::Xlsx => Err(ExportError::UnsupportedStreamFormat {
                format,
                message: localizer.t("cli-hint-stream-export-post-scan"),
            }),
        }
    }
}

impl fmt::Display for StreamExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<ExportFormat> for StreamExportFormat {
    type Error = ExportError;

    fn try_from(format: ExportFormat) -> Result<Self, Self::Error> {
        Self::try_from_with_localizer(format, &Localizer::default())
    }
}

impl FromStr for StreamExportFormat {
    type Err = ExportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let format = ExportFormat::from_str(s)?;
        Self::try_from(format)
    }
}

impl From<StreamExportFormat> for ExportFormat {
    fn from(format: StreamExportFormat) -> Self {
        match format {
            StreamExportFormat::Jsonl => Self::Jsonl,
            StreamExportFormat::Csv => Self::Csv,
            StreamExportFormat::Sarif => Self::Sarif,
        }
    }
}

/// Errors returned by streaming and post-scan exporters.
#[derive(Debug)]
pub enum ExportError {
    /// Streaming export requested for a format that requires post-scan materialization (`html`/`xlsx`).
    UnsupportedStreamFormat {
        /// Requested format.
        format: ExportFormat,
        /// Localized hint explaining post-scan export usage.
        message: String,
    },
    /// Unrecognized export format string.
    InvalidFormat(String),
    /// Requested post-scan export format is not registered in [`crate::ExporterRegistry`].
    UnsupportedExportFormat {
        /// Requested format identifier.
        format: String,
        /// Registered format identifiers available in the registry.
        available: Vec<String>,
    },
    /// `--include-raw-values` requested when raw values were not persisted during scan.
    RawValuesNotPersisted(String),
    /// Master key required for `--reveal-on-export` is unavailable.
    KeyUnavailable(String),
    /// Underlying I/O error.
    Io(io::Error),
    /// JSON serialization error.
    Serialize(serde_json::Error),
    /// Sink backpressure or lifecycle error.
    Sink(SinkError),
    /// Distinct value streaming is unavailable because the scan is paused / not finalized.
    PausedDistinctUnavailable(DistinctStreamError),
    /// XLSX workbook generation error.
    Xlsx(rust_xlsxwriter::XlsxError),
}

impl ExportError {
    /// Returns an optional localized CLI hint associated with this error.
    #[must_use]
    pub fn localized_hint(&self, localizer: &Localizer) -> Option<String> {
        match self {
            Self::UnsupportedStreamFormat { .. } => {
                Some(localizer.t("cli-hint-stream-export-post-scan"))
            }
            Self::RawValuesNotPersisted(_) => Some(localizer.t("cli-hint-reveal-on-export")),
            Self::PausedDistinctUnavailable(DistinctStreamError::NotFinalized) => {
                Some(localizer.t("cli-hint-resume-scan"))
            }
            _ => None,
        }
    }
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedStreamFormat { format, message } => {
                write!(f, "streaming export does not support '{format}': {message}")
            }
            Self::InvalidFormat(raw) => write!(f, "unsupported export format '{raw}'"),
            Self::UnsupportedExportFormat { format, available } => {
                if available.is_empty() {
                    write!(
                        f,
                        "unsupported export format '{format}' (no exporters registered)"
                    )
                } else {
                    write!(
                        f,
                        "unsupported export format '{format}' (available: {})",
                        available.join(", ")
                    )
                }
            }
            Self::RawValuesNotPersisted(msg) => f.write_str(msg),
            Self::KeyUnavailable(msg) => write!(f, "master key unavailable: {msg}"),
            Self::Io(err) => write!(f, "export I/O error: {err}"),
            Self::Serialize(err) => write!(f, "export serialization error: {err}"),
            Self::Sink(err) => write!(f, "export sink error: {err}"),
            Self::PausedDistinctUnavailable(err) => write!(f, "distinct values unavailable: {err}"),
            Self::Xlsx(err) => write!(f, "export XLSX error: {err}"),
        }
    }
}

impl std::error::Error for ExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Serialize(err) => Some(err),
            Self::Sink(err) => Some(err),
            Self::PausedDistinctUnavailable(err) => Some(err),
            Self::Xlsx(err) => Some(err),
            Self::UnsupportedStreamFormat { .. }
            | Self::InvalidFormat(_)
            | Self::UnsupportedExportFormat { .. }
            | Self::RawValuesNotPersisted(_)
            | Self::KeyUnavailable(_) => None,
        }
    }
}

impl From<io::Error> for ExportError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for ExportError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialize(err)
    }
}

impl From<SinkError> for ExportError {
    fn from(err: SinkError) -> Self {
        Self::Sink(err)
    }
}

impl From<DistinctStreamError> for ExportError {
    fn from(err: DistinctStreamError) -> Self {
        match err {
            DistinctStreamError::NotFinalized => Self::PausedDistinctUnavailable(err),
            DistinctStreamError::Sink(sink_err) => Self::Sink(sink_err),
        }
    }
}

impl From<rust_xlsxwriter::XlsxError> for ExportError {
    fn from(err: rust_xlsxwriter::XlsxError) -> Self {
        Self::Xlsx(err)
    }
}

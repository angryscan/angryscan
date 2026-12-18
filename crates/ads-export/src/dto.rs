//! External serializable export DTOs with default-off `value_hmac` (`None` unless enabled).

use std::fmt;

use ads_types::Severity;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Machine-readable status of on-demand value reveal during `--reveal-on-export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevealExportStatus {
    /// Raw value was successfully re-extracted and verified against `value_hmac`.
    Revealed,
    /// Source bytes changed since the scan (digest mismatch).
    ValueChanged,
    /// Live boundary check failed around the locator span.
    BoundaryBroken,
    /// Locator byte span is out of bounds for the current source file.
    OutOfBounds,
    /// Source file no longer exists on disk.
    SourceMissing,
    /// Locator type is unsupported by live reveal.
    UnsupportedLocator,
    /// Detector key is unknown or cannot be re-verified.
    UnsupportedDetector,
    /// Workspace master key is unavailable.
    KeyUnavailable,
    /// I/O failure occurred while reading the source file.
    IoError,
    /// External-analyzer finding cannot be verified offline (missing exact span, `LOCATORS_TRUNCATED`,
    /// out-of-bounds offset, or invalid UTF-8 boundary).
    Unverifiable,
    /// Reveal was not requested for this export.
    NotRequested,
}

impl fmt::Display for RevealExportStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Revealed => "revealed",
            Self::ValueChanged => "value_changed",
            Self::BoundaryBroken => "boundary_broken",
            Self::OutOfBounds => "out_of_bounds",
            Self::SourceMissing => "source_missing",
            Self::UnsupportedLocator => "unsupported_locator",
            Self::UnsupportedDetector => "unsupported_detector",
            Self::KeyUnavailable => "key_unavailable",
            Self::IoError => "io_error",
            Self::Unverifiable => "unverifiable",
            Self::NotRequested => "not_requested",
        };
        f.write_str(label)
    }
}

/// External occurrence finding DTO.
///
/// Omits `value_hmac` by default (`None` unless `include_value_hmac == true`), and keeps
/// `raw_value` as `None` unless explicitly requested.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportFindingDto {
    /// Dense runtime identifier of the scanned object.
    pub object_id: u64,
    /// Canonical URI of the source object.
    pub source_uri: String,
    /// Detected object format, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Canonical detector key.
    pub detector_key: String,
    /// Localized display name of the detector.
    pub detector_name: String,
    /// Logical detector category.
    pub category: String,
    /// Jurisdiction tag, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
    /// Finding severity.
    pub severity: Severity,
    /// Confidence score in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Redacted preview suitable for user-facing display.
    pub masked_preview: String,
    /// Human-readable locator description.
    pub locator: String,
    /// Optional sanitized surrounding context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitized_context: Option<String>,
    /// Optional raw matched value (always `None` unless `include_raw_values == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<String>,
    /// Optional reveal status for `--reveal-on-export`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reveal_status: Option<RevealExportStatus>,
    /// Optional 64-character hex HMAC-SHA256 digest (`None` unless `include_value_hmac == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_hmac: Option<String>,
}

impl fmt::Debug for ExportFindingDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw_value = self.raw_value.as_ref().map(|_| "[REDACTED]");
        let sanitized_context = self.sanitized_context.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ExportFindingDto")
            .field("object_id", &self.object_id)
            .field("source_uri", &self.source_uri)
            .field("format", &self.format)
            .field("detector_key", &self.detector_key)
            .field("detector_name", &self.detector_name)
            .field("category", &self.category)
            .field("jurisdiction", &self.jurisdiction)
            .field("severity", &self.severity)
            .field("confidence_bp", &self.confidence_bp)
            .field("masked_preview", &self.masked_preview)
            .field("locator", &self.locator)
            .field("sanitized_context", &sanitized_context)
            .field("raw_value", &raw_value)
            .field("reveal_status", &self.reveal_status)
            .field("value_hmac", &self.value_hmac)
            .finish()
    }
}

impl Drop for ExportFindingDto {
    fn drop(&mut self) {
        if let Some(raw) = self.raw_value.as_mut() {
            raw.zeroize();
        }
    }
}

/// External distinct-value DTO for `--group-by value` exports.
///
/// Omits `value_hmac` by default (`None` unless `include_value_hmac == true`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportDistinctValueDto {
    /// Canonical detector key.
    pub detector_key: String,
    /// Localized display name of the detector.
    pub detector_name: String,
    /// Logical detector category.
    pub category: String,
    /// Highest observed severity for this distinct value.
    pub severity: Severity,
    /// Redacted preview suitable for user-facing display.
    pub masked_preview: String,
    /// Total number of occurrences across the scan.
    pub total_count: u64,
    /// Number of affected objects containing this value.
    pub affected_object_count: u64,
    /// Optional raw matched value (always `None` unless `include_raw_values == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<String>,
    /// Optional reveal status for `--reveal-on-export`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reveal_status: Option<RevealExportStatus>,
    /// Optional 64-character hex HMAC-SHA256 digest (`None` unless `include_value_hmac == true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_hmac: Option<String>,
}

impl fmt::Debug for ExportDistinctValueDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let raw_value = self.raw_value.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ExportDistinctValueDto")
            .field("detector_key", &self.detector_key)
            .field("detector_name", &self.detector_name)
            .field("category", &self.category)
            .field("severity", &self.severity)
            .field("masked_preview", &self.masked_preview)
            .field("total_count", &self.total_count)
            .field("affected_object_count", &self.affected_object_count)
            .field("raw_value", &raw_value)
            .field("reveal_status", &self.reveal_status)
            .field("value_hmac", &self.value_hmac)
            .finish()
    }
}

impl Drop for ExportDistinctValueDto {
    fn drop(&mut self) {
        if let Some(raw) = self.raw_value.as_mut() {
            raw.zeroize();
        }
    }
}

//! Core extractor trait, capability metadata, streaming events, and escalation outcomes.

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::sync::Arc;

use ads_detect::RecordField;
use ads_mem::{PoolError, QuotaError};
use ads_sink::{ErrorKind, SinkError, SkipReason, StructuralUnit};
use ads_types::LocatorSegment;

use crate::context::ExtractContext;
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, RandomAccessSource};
use crate::text::OffsetMap;

/// Ordered implementation tier used for deterministic routing and escalation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ExtractorTier {
    /// Fast pure-Rust built-in Tier-1 extractor with strict fail-fast preflight.
    BuiltinFast = 10,
    /// Standard pure-Rust built-in extractor.
    BuiltinStandard = 50,
    /// Sandboxed WebAssembly Component Model extractor plugin (M3).
    PluginWasm = 100,
    /// Supervised out-of-process / native extractor plugin (M3).
    PluginNative = 150,
}

/// Static capability descriptor advertised by a [`FormatExtractor`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExtractorCapabilities {
    /// Unique canonical extractor identifier (e.g. `"builtin.pdf.fast"`).
    pub id: String,
    /// Canonical format identifier (e.g. `"pdf"`, `"zip"`, `"xlsx"`, `"csv"`, `"text"`).
    pub format_name: String,
    /// Execution tier determining escalation order within a format.
    pub tier: ExtractorTier,
    /// Tie-breaker priority within the same `(probe_match, tier)` (smaller runs first).
    pub priority: u16,
    /// Whether this extractor can parallelize over random-access byte stripes.
    pub supports_random_access_striping: bool,
    /// Whether this extractor implements bounded `ReadPlan::FastScan` pushdown.
    pub supports_fast_scan: bool,
    /// Whether this extractor emits nested [`ExtractEvent::ChildStream`] entries.
    pub is_container: bool,
    /// Whether this extractor emits structured [`ExtractEvent::RecordBatch`] fields.
    pub supports_structured_records: bool,
    /// Whether this extractor requires random-access (`read_at`) input, triggering
    /// bounded `Sequential` -> `RandomAccess` promotion before attempts run.
    pub requires_random_access: bool,
    /// Whether this extractor performs optical character recognition (OCR).
    pub supports_ocr: bool,
    /// Additional canonical format identifiers handled by this extractor (e.g. `libarchive`
    /// handling `"cab"`, `"iso"`, `"cpio"`, `"7z"` in addition to `"rar"`).
    pub additional_formats: Vec<String>,
    /// Recognized lowercase file extensions (without leading dot).
    pub extensions: Vec<String>,
    /// Recognized MIME types.
    pub mime_types: Vec<String>,
}

impl ExtractorCapabilities {
    /// Creates an [`ExtractorCapabilities`] with default flags and priority `100`.
    #[must_use]
    pub fn new(id: impl Into<String>, format_name: impl Into<String>, tier: ExtractorTier) -> Self {
        Self {
            id: id.into(),
            format_name: format_name.into(),
            tier,
            priority: 100,
            supports_random_access_striping: false,
            supports_fast_scan: false,
            is_container: false,
            supports_structured_records: false,
            requires_random_access: false,
            supports_ocr: false,
            additional_formats: Vec::new(),
            extensions: Vec::new(),
            mime_types: Vec::new(),
        }
    }

    /// Sets the tie-breaker `priority` (lower values sort first).
    #[must_use]
    pub const fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }

    /// Sets `supports_random_access_striping`.
    #[must_use]
    pub const fn with_random_access_striping(mut self, supported: bool) -> Self {
        self.supports_random_access_striping = supported;
        self
    }

    /// Sets `supports_fast_scan`.
    #[must_use]
    pub const fn with_fast_scan(mut self, supported: bool) -> Self {
        self.supports_fast_scan = supported;
        self
    }

    /// Sets `is_container`.
    #[must_use]
    pub const fn with_container(mut self, is_container: bool) -> Self {
        self.is_container = is_container;
        self
    }

    /// Sets `supports_structured_records`.
    #[must_use]
    pub const fn with_structured_records(mut self, supported: bool) -> Self {
        self.supports_structured_records = supported;
        self
    }

    /// Sets `requires_random_access`.
    #[must_use]
    pub const fn with_requires_random_access(mut self, required: bool) -> Self {
        self.requires_random_access = required;
        self
    }

    /// Sets `supports_ocr`.
    #[must_use]
    pub const fn with_supports_ocr(mut self, supported: bool) -> Self {
        self.supports_ocr = supported;
        self
    }

    /// Sets additional canonical format identifiers handled by this extractor.
    #[must_use]
    pub fn with_additional_formats<I, S>(mut self, formats: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.additional_formats = formats.into_iter().map(Into::into).collect();
        self
    }

    /// Returns `true` if `format` matches `format_name` or any entry in `additional_formats`
    /// (case-insensitive ASCII comparison).
    #[must_use]
    pub fn supports_format(&self, format: &str) -> bool {
        self.format_name.eq_ignore_ascii_case(format)
            || self
                .additional_formats
                .iter()
                .any(|f| f.eq_ignore_ascii_case(format))
    }

    /// Sets recognized file extensions.
    #[must_use]
    pub fn with_extensions<I, S>(mut self, extensions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extensions = extensions.into_iter().map(Into::into).collect();
        self
    }

    /// Sets recognized MIME types.
    #[must_use]
    pub fn with_mime_types<I, S>(mut self, mime_types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.mime_types = mime_types.into_iter().map(Into::into).collect();
        self
    }
}

/// Strength of format probe match, ordered from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum ProbeMatch {
    /// Format did not match.
    #[default]
    None = 0,
    /// Matched solely via filename extension or MIME hint.
    ExtensionOnly = 1,
    /// Matched via magic signature within header/footer bytes.
    Magic = 2,
    /// Specialized container match (e.g. ZIP container verified as XLSX/DOCX/PPTX/ODS/ODT/ODP).
    ContainerSpecialized = 3,
}

impl ProbeMatch {
    /// Returns `true` when the probe matched (`!= ProbeMatch::None`).
    #[must_use]
    pub const fn is_match(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Owned named field/value pair emitted inside [`ExtractEvent::RecordBatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRecordField {
    /// Column or field name passed to `ads_detect::scan_record`.
    pub name: String,
    /// UTF-8 field text to scan.
    pub value: String,
    /// Relative locator segments addressing this field inside the object.
    pub locator_segments: Vec<LocatorSegment>,
    /// Optional reverse byte-offset map from decoded UTF-8 `value` offsets back to raw file bytes.
    pub offset_map: Option<OffsetMap>,
}

impl OwnedRecordField {
    /// Creates an [`OwnedRecordField`].
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        value: impl Into<String>,
        locator_segments: Vec<LocatorSegment>,
    ) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            locator_segments,
            offset_map: None,
        }
    }

    /// Attaches an optional [`OffsetMap`] to this [`OwnedRecordField`].
    #[must_use]
    pub fn with_offset_map(mut self, offset_map: Option<OffsetMap>) -> Self {
        self.offset_map = offset_map;
        self
    }

    /// Borrows this field as an [`ads_detect::RecordField`] for `scan_record`.
    #[must_use]
    pub fn as_detect_field(&self) -> RecordField<'_> {
        RecordField {
            name: &self.name,
            value: &self.value,
        }
    }
}

/// Backing payload for a nested [`ExtractEvent::ChildStream`].
pub enum ChildStreamData {
    /// In-memory byte buffer (for small entries or bounded buffered children).
    Bytes(Vec<u8>),
    /// Thread-safe random-access source (e.g. spilled file or slice-backed sub-container).
    RandomAccess(Arc<dyn RandomAccessSource>),
    /// Streaming forward-only reader for large uncompressed/decompressed container entries.
    Reader(Box<dyn io::Read + Send>),
}

impl fmt::Debug for ChildStreamData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => f
                .debug_tuple("ChildStreamData::Bytes")
                .field(&bytes.len())
                .finish(),
            Self::RandomAccess(source) => f
                .debug_tuple("ChildStreamData::RandomAccess")
                .field(&source.len())
                .finish(),
            Self::Reader(_) => f.write_str("ChildStreamData::Reader(..)"),
        }
    }
}

/// Streaming extraction event emitted through [`AttemptEmitter`].
#[derive(Debug)]
pub enum ExtractEvent<'a> {
    /// Extracted UTF-8 text chunk with relative locator segments and optional raw byte offset.
    TextChunk {
        /// Extracted UTF-8 text.
        text: Cow<'a, str>,
        /// Locator segments scoping this chunk within the object.
        locator_segments: Vec<LocatorSegment>,
        /// Optional starting raw byte offset in the current stream.
        base_offset: Option<u64>,
        /// Optional detected character encoding name.
        encoding: Option<String>,
        /// Optional reverse byte-offset map from decoded UTF-8 `text` back to raw stream bytes.
        offset_map: Option<OffsetMap>,
    },
    /// Batch of named record fields preserving column/key context for LLR scoring.
    RecordBatch {
        /// Fields belonging to this record.
        fields: Vec<OwnedRecordField>,
    },
    /// Nested child object stream extracted from a container format.
    ChildStream {
        /// Relative entry path inside the enclosing container.
        entry_path: String,
        /// Child byte payload or stream reader.
        data: ChildStreamData,
        /// Known uncompressed length if declared or precomputed.
        known_len: Option<u64>,
        /// Locator segment identifying this entry (typically `LocatorSegment::ArchiveEntry`).
        locator_segment: LocatorSegment,
    },
    /// Incremental byte and structural progress delta.
    Progress {
        /// Newly processed raw/logical byte delta.
        scanned_bytes_delta: u64,
        /// Optional updated structural progress `(unit, current, total)`.
        structural: Option<(StructuralUnit, u64, Option<u64>)>,
    },
}

impl ExtractEvent<'_> {
    /// Converts borrowed text payloads into `'static` owned form for pre-commit buffering.
    #[must_use]
    pub fn into_owned(self) -> ExtractEvent<'static> {
        match self {
            Self::TextChunk {
                text,
                locator_segments,
                base_offset,
                encoding,
                offset_map,
            } => ExtractEvent::TextChunk {
                text: Cow::Owned(text.into_owned()),
                locator_segments,
                base_offset,
                encoding,
                offset_map,
            },
            Self::RecordBatch { fields } => ExtractEvent::RecordBatch { fields },
            Self::ChildStream {
                entry_path,
                data,
                known_len,
                locator_segment,
            } => ExtractEvent::ChildStream {
                entry_path,
                data,
                known_len,
                locator_segment,
            },
            Self::Progress {
                scanned_bytes_delta,
                structural,
            } => ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            },
        }
    }
}

/// Structured reason a lower-tier extractor requested escalation to a higher-tier implementation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EscalateReason {
    /// Document/stream uses encryption requiring a higher-tier engine or credentials.
    Encrypted,
    /// Stream/object uses a filter or compression method unsupported by this tier.
    UnsupportedFilter(String),
    /// Font or glyph encoding lacks an unambiguous Unicode mapping in this tier.
    UnmappableFont(String),
    /// Document contains raster/image pages without extractable text (candidate for OCR/Tier-2).
    ScannedImageOnly,
    /// PDF contains dynamic XFA form data unsupported by Tier-1.
    XfaForm,
    /// Document uses rotated/skewed text matrices or complex layout unsupported by Tier-1.
    ComplexLayout(String),
    /// Malformed or non-standard structure that a more tolerant Tier-2 parser may recover.
    CorruptStructure(String),
    /// Escape hatch for format-specific escalation causes.
    FormatSpecific {
        /// Stable machine-readable reason code.
        code: String,
        /// Human-readable diagnostic detail.
        detail: String,
    },
}

impl EscalateReason {
    /// Returns a concise, stable diagnostic label describing the escalation reason.
    #[must_use]
    pub fn reason_label(&self) -> String {
        match self {
            Self::Encrypted => String::from("encrypted"),
            Self::UnsupportedFilter(filter) => {
                if filter.is_empty() {
                    String::from("unsupported_filter")
                } else {
                    format!("unsupported_filter:{filter}")
                }
            }
            Self::UnmappableFont(font) => {
                if font.is_empty() {
                    String::from("unmappable_font")
                } else {
                    format!("unmappable_font:{font}")
                }
            }
            Self::ScannedImageOnly => String::from("scanned_image_only"),
            Self::XfaForm => String::from("xfa_form"),
            Self::ComplexLayout(detail) => {
                if detail.is_empty() {
                    String::from("complex_layout")
                } else {
                    format!("complex_layout:{detail}")
                }
            }
            Self::CorruptStructure(detail) => {
                if detail.is_empty() {
                    String::from("corrupt_structure")
                } else {
                    format!("corrupt_structure:{detail}")
                }
            }
            Self::FormatSpecific { code, detail } => {
                if detail.is_empty() {
                    code.clone()
                } else {
                    format!("{code}:{detail}")
                }
            }
        }
    }

    /// Suggests the canonical M3 plugin identifier capable of handling `format` after escalation.
    #[must_use]
    pub fn suggested_plugin(&self, format: &str) -> Option<String> {
        if matches!(self, Self::ScannedImageOnly) {
            return Some(String::from("ads-extractor-ocr"));
        }
        let lower = format.to_ascii_lowercase();
        match lower.as_str() {
            "pdf" => Some(String::from("ads-extractor-pdfium")),
            "rar" | "7z" | "cab" | "iso" | "lzh" | "arj" | "cpio" => {
                Some(String::from("ads-extractor-libarchive"))
            }
            "doc" | "xls" | "ppt" | "msg" | "ole2" | "legacy_office" => {
                Some(String::from("ads-extractor-legacy-office"))
            }
            _ => None,
        }
    }
}

impl fmt::Display for EscalateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason_label())
    }
}

/// Terminal or escalation outcome returned by a single [`FormatExtractor::extract`] attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractOutcome {
    /// Extraction completed cleanly.
    Completed {
        /// `true` when sampling skipped portions of the input (`FastScan`).
        estimated: bool,
        /// Optional detected character encoding.
        encoding: Option<String>,
        /// Optional canonical format detected by a multi-format extractor (e.g. `"cab"`, `"doc"`).
        detected_format: Option<String>,
    },
    /// Object was intentionally skipped (no further tier escalation should run).
    Skipped(SkipReason),
    /// Current tier cannot guarantee faithful extraction; roll back and try the next tier.
    Escalate(EscalateReason),
}

/// Final routing outcome produced by [`crate::ExtractorRegistry::extract_with_escalation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractRouteOutcome {
    /// An extractor completed the object cleanly.
    Completed {
        /// Identifier of the extractor that completed the object.
        extractor_id: String,
        /// Canonical format name matched for the object.
        format: String,
        /// Tier of the completing extractor.
        tier: ExtractorTier,
        /// `true` when sampling skipped portions of the input (`FastScan`).
        estimated: bool,
        /// Optional detected character encoding.
        encoding: Option<String>,
    },
    /// Object was skipped (either directly by an extractor or due to `EscalationUnavailable`).
    Skipped(SkipReason),
}

impl ExtractRouteOutcome {
    /// Returns `true` if extraction completed cleanly.
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        matches!(self, Self::Completed { .. })
    }

    /// Returns `true` if the object was skipped.
    #[must_use]
    pub const fn is_skipped(&self) -> bool {
        matches!(self, Self::Skipped(_))
    }

    /// Returns the [`SkipReason`] if the outcome is [`ExtractRouteOutcome::Skipped`].
    #[must_use]
    pub const fn skip_reason(&self) -> Option<&SkipReason> {
        match self {
            Self::Skipped(reason) => Some(reason),
            Self::Completed { .. } => None,
        }
    }
}

/// Hard extraction failure (distinct from cooperative [`ExtractOutcome::Escalate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractError {
    /// Underlying I/O error reading source or spilling temporary data.
    Io(String),
    /// Container anti-bomb or depth quota violation.
    Quota(QuotaError),
    /// `MemoryGovernor` pool lease or timeout failure.
    Pool(PoolError),
    /// Unrecoverable format corruption reported as a hard error.
    Corrupt(String),
    /// Cooperative cancellation was triggered.
    Cancelled,
    /// Execution aborted with an explicit [`ErrorKind`] (e.g. `StallTimeout`).
    Aborted(ErrorKind),
    /// Downstream [`SinkError`] encountered while emitting or rolling back results.
    Sink(SinkError),
}

impl ExtractError {
    /// Maps this error to a canonical [`ErrorKind`] for terminal object reporting, if applicable.
    #[must_use]
    pub const fn to_error_kind(&self) -> Option<ErrorKind> {
        match self {
            Self::Io(_) => Some(ErrorKind::Io),
            Self::Quota(_) | Self::Pool(_) => Some(ErrorKind::QuotaExceeded),
            Self::Corrupt(_) => Some(ErrorKind::CorruptFormat),
            Self::Cancelled => None,
            Self::Aborted(kind) => Some(*kind),
            Self::Sink(err) => match err {
                SinkError::Closed
                | SinkError::ScanAlreadyActive { .. }
                | SinkError::InvalidStateTransition { .. } => None,
                SinkError::Io(_) => Some(ErrorKind::Io),
                SinkError::BatchExceedsPoolCapacity { .. } | SinkError::BackpressureFull { .. } => {
                    Some(ErrorKind::QuotaExceeded)
                }
            },
        }
    }
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "extraction I/O error: {msg}"),
            Self::Quota(err) => write!(f, "extraction quota error: {err}"),
            Self::Pool(err) => write!(f, "extraction pool error: {err}"),
            Self::Corrupt(msg) => write!(f, "corrupt format: {msg}"),
            Self::Cancelled => f.write_str("extraction cancelled"),
            Self::Aborted(kind) => write!(f, "extraction aborted: {kind}"),
            Self::Sink(err) => write!(f, "sink error: {err}"),
        }
    }
}

impl std::error::Error for ExtractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Quota(err) => Some(err),
            Self::Pool(err) => Some(err),
            Self::Sink(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ExtractError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::PermissionDenied {
            Self::Aborted(ErrorKind::PermissionDenied)
        } else {
            Self::Io(err.to_string())
        }
    }
}

impl From<QuotaError> for ExtractError {
    fn from(err: QuotaError) -> Self {
        Self::Quota(err)
    }
}

impl From<PoolError> for ExtractError {
    fn from(err: PoolError) -> Self {
        Self::Pool(err)
    }
}

impl From<SinkError> for ExtractError {
    fn from(err: SinkError) -> Self {
        Self::Sink(err)
    }
}

/// Unified format extractor contract implemented by all built-in and plugin extractors.
pub trait FormatExtractor: Send + Sync {
    /// Returns static capability and routing metadata for this extractor.
    fn capabilities(&self) -> ExtractorCapabilities;

    /// Returns `true` when this extractor is currently available for execution
    /// (for example, not tripped into `DisabledFaulted`).
    fn is_available(&self) -> bool {
        true
    }

    /// Evaluates how strongly this extractor matches [`ProbeInfo`].
    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch;

    /// Extracts text chunks, structured records, or child streams into `emitter`.
    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extractor_capabilities_supports_ocr_defaults_false_and_builder_sets_it() {
        let default_caps =
            ExtractorCapabilities::new("test.extractor", "pdf", ExtractorTier::PluginNative);
        assert!(!default_caps.supports_ocr);

        let ocr_caps = default_caps.with_supports_ocr(true);
        assert!(ocr_caps.supports_ocr);
    }
}

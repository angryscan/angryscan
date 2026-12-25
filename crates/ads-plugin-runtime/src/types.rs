//! Shared runtime data-transfer objects and host callback traits used uniformly across
//! `NativeInProcess`, `NativeOutOfProcess`, and `WasmSandbox`.

use std::fmt;

use ads_plugin::{
    ADS_EXPORT_OBJECT_STATUS_AFFECTED, ADS_EXPORT_OBJECT_STATUS_CLEAN,
    ADS_EXPORT_OBJECT_STATUS_ERRORED, ADS_EXPORT_OBJECT_STATUS_SKIPPED,
    ADS_PROBE_MATCH_CONTAINER_SPECIALIZED, ADS_PROBE_MATCH_EXTENSION_ONLY, ADS_PROBE_MATCH_MAGIC,
    ADS_PROBE_MATCH_NONE, PluginError,
};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Static capability descriptor advertised by an extractor plugin (v1.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct RuntimeExtractorCapabilities {
    /// Primary canonical format name (e.g. `"pdf"`, `"sqlite"`, `"rar"`).
    pub format_name: String,
    /// Full list of supported format names (for multi-format extractors like `libarchive`).
    pub supported_formats: Vec<String>,
    /// Whether this extractor emits nested child streams.
    pub is_container: bool,
    /// Whether `ReadPlan::FastScan` sampling is supported.
    pub supports_fast_scan: bool,
    /// Whether structured record batches are emitted.
    pub supports_structured_records: bool,
    /// Whether random-access byte striping is supported.
    pub supports_random_access_striping: bool,
    /// Whether sequential inputs must be materialized to random-access first.
    pub requires_random_access: bool,
    /// Whether on-demand Reveal (`resolve_locator_text` / `resolve_archive_entry`) is supported.
    pub supports_reveal_resolve: bool,
    /// Whether this extractor performs optical character recognition (OCR).
    #[serde(default)]
    pub supports_ocr: bool,
}

/// Format detection metadata supplied to `probe`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuntimeProbeInfo {
    /// Leading object bytes.
    #[serde(with = "crate::oop::protocol::cbor_bytes")]
    pub head: Vec<u8>,
    /// Optional trailing object bytes.
    #[serde(with = "crate::oop::protocol::cbor_bytes::option")]
    pub tail: Option<Vec<u8>>,
    /// Optional filename.
    pub file_name: Option<String>,
    /// Optional lowercase extension without leading dot.
    pub extension: Option<String>,
    /// Optional MIME hint.
    pub mime_hint: Option<String>,
    /// Optional known total byte length.
    pub total_len: Option<u64>,
}

/// Strength of format probe match aligned with `ADS_PROBE_MATCH_*`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[repr(u8)]
pub enum RuntimeProbeMatch {
    /// Format did not match (`0`).
    #[default]
    None = ADS_PROBE_MATCH_NONE,
    /// Matched via filename extension or MIME hint (`1`).
    ExtensionOnly = ADS_PROBE_MATCH_EXTENSION_ONLY,
    /// Matched via magic bytes (`2`).
    Magic = ADS_PROBE_MATCH_MAGIC,
    /// Specialized container match (`3`).
    ContainerSpecialized = ADS_PROBE_MATCH_CONTAINER_SPECIALIZED,
}

impl RuntimeProbeMatch {
    /// Converts a raw `ADS_PROBE_MATCH_*` byte.
    #[must_use]
    pub const fn from_u8(val: u8) -> Self {
        match val {
            ADS_PROBE_MATCH_EXTENSION_ONLY => Self::ExtensionOnly,
            ADS_PROBE_MATCH_MAGIC => Self::Magic,
            ADS_PROBE_MATCH_CONTAINER_SPECIALIZED => Self::ContainerSpecialized,
            _ => Self::None,
        }
    }
}

/// Probe score returned by an extractor plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExtractorTierScore {
    /// Whether this extractor supports the probed object.
    pub supported: bool,
    /// Strength of the match.
    pub probe_match: RuntimeProbeMatch,
    /// Confidence in `0..=100`.
    pub confidence: u8,
    /// Extractor tier rank (e.g. `150` for `PluginNative`, `140` for `PluginWasm`).
    pub tier: u8,
    /// Tie-breaker priority (smaller runs first).
    pub priority: u16,
}

/// Sampling/reading strategy passed to `extract_stream_v2` / `open-stream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RuntimeReadPlan {
    /// Read the full stream.
    #[default]
    Full,
    /// Deterministic stratified sampling.
    FastScan {
        /// `SplitMix64` PRNG seed.
        seed: u64,
        /// Number of sampled strata windows.
        num_windows: u64,
        /// Byte size of each sampled window.
        window_size: u64,
    },
}

/// Recursive container anti-bomb limits passed into plugin extractors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeAntiBombLimits {
    /// Maximum allowed inclusive container nesting depth.
    pub max_depth: u32,
    /// Current container nesting depth (`0` for root object).
    pub current_depth: u32,
    /// Maximum allowed container entries.
    pub max_entries: u64,
    /// Maximum allowed cumulative expanded bytes.
    pub max_expanded_bytes: u64,
    /// Minimum expanded byte volume before ratio checks trigger.
    pub min_ratio_check_bytes: u64,
    /// Maximum allowed integer expansion ratio `expanded / compressed`.
    pub max_expansion_ratio: u64,
}

impl Default for RuntimeAntiBombLimits {
    fn default() -> Self {
        Self {
            max_depth: 8,
            current_depth: 0,
            max_entries: 10_000,
            max_expanded_bytes: 512 * 1024 * 1024,
            min_ratio_check_bytes: 10 * 1024 * 1024,
            max_expansion_ratio: 100,
        }
    }
}

/// Execution context passed to `extract_stream_v2` / WASM `open-stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExtractContext {
    /// Optional filename.
    pub file_name: Option<String>,
    /// Optional lowercase extension without leading dot.
    pub extension: Option<String>,
    /// Optional MIME hint.
    pub mime_hint: Option<String>,
    /// Read plan (`Full` or `FastScan`).
    pub read_plan: RuntimeReadPlan,
    /// Anti-bomb limits and current depth.
    pub limits: RuntimeAntiBombLimits,
    /// Maximum nested CPU threads permitted.
    pub max_cpu_threads: u32,
    /// Whether an OCR-capable extractor is available in the active host registry.
    #[serde(default)]
    pub ocr_available: bool,
}

impl Default for RuntimeExtractContext {
    fn default() -> Self {
        Self {
            file_name: None,
            extension: None,
            mime_hint: None,
            read_plan: RuntimeReadPlan::Full,
            limits: RuntimeAntiBombLimits::default(),
            max_cpu_threads: 1,
            ocr_available: false,
        }
    }
}

/// Piecewise-linear run inside [`RuntimeOffsetMap::Runs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeOffsetRun {
    /// Inclusive UTF-8 byte start offset in the decoded text chunk.
    pub utf8_start: u64,
    /// Exclusive UTF-8 byte end offset in the decoded text chunk.
    pub utf8_end: u64,
    /// Inclusive raw byte start offset in the source object.
    pub raw_start: u64,
    /// Raw bytes consumed per character in this run.
    pub raw_unit_len: u8,
    /// UTF-8 bytes emitted per character in this run.
    pub utf8_unit_len: u8,
}

/// Reverse UTF-8-to-raw byte offset map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeOffsetMap {
    /// Strict 1:1 mapping (`raw = raw_start + utf8_offset`).
    Identity {
        /// Inclusive raw byte start offset.
        raw_start: u64,
        /// Byte length of both UTF-8 text and raw input slice.
        len: u64,
    },
    /// Compressed run-length mapping for transcoded encodings.
    Runs {
        /// Inclusive raw byte start offset.
        raw_start: u64,
        /// Exclusive raw byte end offset.
        raw_end: u64,
        /// Total decoded UTF-8 byte length.
        utf8_len: u64,
        /// Contiguous runs covering `[0, utf8_len)`.
        runs: Vec<RuntimeOffsetRun>,
    },
}

/// Terminal or escalation outcome returned by `extract_stream_v2` / WASM `extractor-event.completed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeExtractOutcome {
    /// Extraction completed cleanly.
    Completed {
        /// `true` when sampling skipped portions of the input (`FastScan`).
        estimated: bool,
        /// Optional detected character encoding.
        encoding: Option<String>,
        /// Optional detected canonical format (for multi-format extractors).
        detected_format: Option<String>,
    },
    /// Object was intentionally skipped (`ADS_SKIP_REASON_*`).
    Skipped {
        /// Skip reason code.
        reason_code: u32,
    },
    /// Cooperative escalation requested (`ADS_ESCALATE_REASON_*`).
    Escalate {
        /// Escalation reason code.
        reason_code: u32,
        /// Optional diagnostic detail.
        detail: String,
    },
}

/// Owned named record field emitted inside a record batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRecordField {
    /// Column or field name.
    pub name: String,
    /// UTF-8 field text.
    pub value: String,
    /// Relative locator segments for this field.
    pub locator_segments: Vec<LocatorSegment>,
    /// Optional reverse UTF-8-to-raw offset map.
    pub offset_map: Option<RuntimeOffsetMap>,
}

/// Incremental byte and structural progress delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeProgressInfo {
    /// Delta of scanned raw bytes since previous progress callback.
    pub scanned_bytes_delta: u64,
    /// Optional structural unit name (e.g. `"pages"`, `"rows"`, `"entries"`).
    pub structural_unit: Option<String>,
    /// Current structural count.
    pub current: u64,
    /// Optional known total structural count.
    pub total: Option<u64>,
}

/// Leaf text and structural metadata returned by `resolve_locator_text`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeResolvedLocatorText {
    /// Resolved UTF-8 text content.
    pub text: String,
    /// Optional logical format name.
    pub format: Option<String>,
    /// Optional database schema/catalog name.
    pub schema: Option<String>,
    /// Optional table name.
    pub table: Option<String>,
    /// Optional 64-bit/string row locator.
    pub row_locator: Option<String>,
    /// Optional column name.
    pub column_name: Option<String>,
    /// Optional tabular header line.
    pub header_line: Option<String>,
}

/// Input chunk passed to `analyze_batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeChunkInput {
    /// Monotonic chunk identifier.
    pub chunk_id: u64,
    /// Chunk bytes.
    #[serde(with = "crate::oop::protocol::cbor_bytes")]
    pub data: Vec<u8>,
    /// Optional structured record field name.
    pub field_name: Option<String>,
}

/// Span finding emitted by `analyze_batch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSpanFinding {
    /// Chunk identifier matching input [`RuntimeChunkInput`].
    pub chunk_id: u64,
    /// Canonical detector key.
    pub detector_key: String,
    /// Inclusive UTF-8 byte start offset.
    pub start: u32,
    /// Exclusive UTF-8 byte end offset.
    pub end: u32,
    /// Confidence score in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Optional external log-likelihood ratio.
    pub external_llr: Option<f64>,
    /// Bitflags controlling how the host interprets this span signal (`ADS_SPAN_SIGNAL_*`).
    #[serde(default)]
    pub signal_flags: u8,
}

/// Terminal object status for Stage B export (`ADS_EXPORT_OBJECT_STATUS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum RuntimeExportObjectStatus {
    /// Object contains one or more findings (`1`).
    Affected = ADS_EXPORT_OBJECT_STATUS_AFFECTED,
    /// Object was scanned cleanly with zero findings (`2`).
    Clean = ADS_EXPORT_OBJECT_STATUS_CLEAN,
    /// Object was skipped (`3`).
    Skipped = ADS_EXPORT_OBJECT_STATUS_SKIPPED,
    /// Object failed extraction or scanning (`4`).
    Errored = ADS_EXPORT_OBJECT_STATUS_ERRORED,
}

/// Scanned object summary passed to `write_object` / `write_object_v2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExportObject {
    /// Terminal object status.
    pub status: RuntimeExportObjectStatus,
    /// Dense object ID.
    pub object_id: u64,
    /// Canonical source URI.
    pub source_uri: String,
    /// Optional detected format.
    pub format: Option<String>,
    /// Total object bytes.
    pub total_bytes: u64,
    /// Total findings emitted for this object.
    pub finding_count: u64,
    /// Bytes actually scanned.
    pub scanned_bytes: u64,
    /// Distinct normalized values found in this object.
    pub distinct_value_count: u64,
    /// Optional skip reason string (`status == Skipped`).
    pub skip_reason: Option<String>,
    /// Optional error message (`status == Errored`).
    pub error_message: Option<String>,
}

/// Finding record DTO passed to `write_finding` / `write_finding_v2`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExportFinding {
    /// Severity code (`ADS_SEVERITY_*`).
    pub severity: u16,
    /// Confidence in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Dense object ID.
    pub object_id: u64,
    /// Canonical source URI.
    pub source_uri: String,
    /// Optional format.
    pub format: Option<String>,
    /// Canonical detector key.
    pub detector_key: String,
    /// Localized detector display name.
    pub detector_name: String,
    /// Detector category.
    pub category: String,
    /// Optional jurisdiction.
    pub jurisdiction: Option<String>,
    /// Masked preview.
    pub masked_preview: String,
    /// Human-readable locator.
    pub locator: String,
    /// Optional sanitized context.
    pub sanitized_context: Option<String>,
    /// Optional raw matched value (`None` when redacted).
    pub raw_value: Option<String>,
    /// Reveal status code.
    pub reveal_status: u32,
    /// Optional normalized value HMAC hex (`None` unless `include_value_hmac = true`).
    pub value_hmac: Option<String>,
}

impl fmt::Debug for RuntimeExportFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeExportFinding")
            .field("severity", &self.severity)
            .field("confidence_bp", &self.confidence_bp)
            .field("object_id", &self.object_id)
            .field("source_uri", &self.source_uri)
            .field("format", &self.format)
            .field("detector_key", &self.detector_key)
            .field("detector_name", &self.detector_name)
            .field("category", &self.category)
            .field("jurisdiction", &self.jurisdiction)
            .field("masked_preview", &"<redacted>")
            .field("locator", &self.locator)
            .field(
                "sanitized_context",
                &self.sanitized_context.as_ref().map(|_| "<redacted>"),
            )
            .field("raw_value", &self.raw_value.as_ref().map(|_| "<redacted>"))
            .field("reveal_status", &self.reveal_status)
            .field("value_hmac", &self.value_hmac)
            .finish()
    }
}

impl Drop for RuntimeExportFinding {
    fn drop(&mut self) {
        self.masked_preview.zeroize();
        if let Some(ctx) = &mut self.sanitized_context {
            ctx.zeroize();
        }
        if let Some(raw) = &mut self.raw_value {
            raw.zeroize();
        }
    }
}

/// Distinct-value summary DTO passed to `write_distinct` / `write_distinct_v2`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeExportDistinct {
    /// Highest observed severity (`ADS_SEVERITY_*`).
    pub severity: u16,
    /// Total occurrences across the scan.
    pub total_count: u64,
    /// Number of affected objects containing this value.
    pub affected_object_count: u64,
    /// Canonical detector key.
    pub detector_key: String,
    /// Localized detector display name.
    pub detector_name: String,
    /// Detector category.
    pub category: String,
    /// Masked preview.
    pub masked_preview: String,
    /// Optional raw matched value (`None` when redacted).
    pub raw_value: Option<String>,
    /// Reveal status code.
    pub reveal_status: u32,
    /// Optional normalized value HMAC hex (`None` unless `include_value_hmac = true`).
    pub value_hmac: Option<String>,
}

impl fmt::Debug for RuntimeExportDistinct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeExportDistinct")
            .field("severity", &self.severity)
            .field("total_count", &self.total_count)
            .field("affected_object_count", &self.affected_object_count)
            .field("detector_key", &self.detector_key)
            .field("detector_name", &self.detector_name)
            .field("category", &self.category)
            .field("masked_preview", &"<redacted>")
            .field("raw_value", &self.raw_value.as_ref().map(|_| "<redacted>"))
            .field("reveal_status", &self.reveal_status)
            .field("value_hmac", &self.value_hmac)
            .finish()
    }
}

impl Drop for RuntimeExportDistinct {
    fn drop(&mut self) {
        self.masked_preview.zeroize();
        if let Some(raw) = &mut self.raw_value {
            raw.zeroize();
        }
    }
}

/// Host-provided sequential and random-access source stream for plugin extractors.
pub trait RuntimeExtractorSource {
    /// Returns known total byte length, if available.
    fn total_len(&self) -> Option<u64>;
    /// Returns `true` when [`Self::read_at`] is supported.
    fn is_random_access(&self) -> bool;
    /// Reads up to `buf.len()` bytes sequentially (`0` indicates EOF).
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PluginError>;
    /// Reads up to `buf.len()` bytes starting at `offset` (`0` indicates EOF).
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, PluginError>;
}

/// Host-provided streaming child entry writer opened by an extractor container plugin.
pub trait RuntimeChildStream: Send {
    /// Appends raw bytes to the child stream.
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError>;
    /// Commits and finalizes the child stream for recursive scanning.
    fn finish(self: Box<Self>) -> Result<(), PluginError>;
    /// Aborts and discards the child stream.
    fn abort(self: Box<Self>);
}

/// Host-provided extractor event sink receiving chunks, locators, child streams, and progress.
pub trait RuntimeExtractorSink<'a> {
    /// Receives an extracted UTF-8 text chunk with optional offset map.
    fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError>;
    /// Pushes a locator segment onto the active stack.
    fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError>;
    /// Pops the top locator segment.
    fn pop_locator(&mut self);
    /// Opens a streaming child entry inside a container.
    fn open_child_stream(
        &mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment>,
        mime_hint: Option<&str>,
    ) -> Result<Box<dyn RuntimeChildStream + 'a>, PluginError>;
    /// Receives a structured record batch.
    fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError>;
    /// Receives incremental byte and structural progress.
    fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError>;
    /// Receives a cooperative escalation signal.
    fn escalate(&mut self, reason_code: u32, detail: &str) -> Result<(), PluginError>;
    /// Receives an intentional skip signal.
    fn skip(&mut self, reason_code: u32) -> Result<(), PluginError>;
    /// Returns `true` if extraction has been cooperatively cancelled.
    fn is_cancelled(&self) -> bool;
}

/// Host-provided byte sink for native exporter plugins.
pub trait RuntimeExportSink {
    /// Writes encoded export bytes to the host output stream.
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError>;
    /// Flushes buffered output on the host stream.
    fn flush(&mut self) -> Result<(), PluginError>;
    /// Returns `true` if export has been cancelled by the host.
    fn is_cancelled(&self) -> bool;
}

/// Internal cooperative cancellation signal supporting both `&AtomicBool` and live predicates
/// (such as `ads_extract::CancelToken::Callback` used for `Pause`/`Cancel`/watchdog).
#[derive(Clone, Copy)]
pub(crate) enum CancelSignal<'a> {
    Flag(&'a std::sync::atomic::AtomicBool),
    Callback(&'a (dyn Fn() -> bool + Send + Sync)),
}

impl CancelSignal<'_> {
    #[must_use]
    pub(crate) fn is_cancelled(self) -> bool {
        match self {
            Self::Flag(flag) => flag.load(std::sync::atomic::Ordering::Relaxed),
            Self::Callback(cb) => cb(),
        }
    }
}

impl<'a> From<ads_extract::CancelToken<'a>> for CancelSignal<'a> {
    fn from(token: ads_extract::CancelToken<'a>) -> Self {
        match token {
            ads_extract::CancelToken::Flag(flag) => Self::Flag(flag),
            ads_extract::CancelToken::Callback(cb) => Self::Callback(cb),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_export_dtos_redact_sensitive_fields_in_debug() {
        let finding = RuntimeExportFinding {
            severity: 3,
            confidence_bp: 9500,
            object_id: 7,
            source_uri: String::from("file:///secret.txt"),
            format: Some(String::from("text")),
            detector_key: String::from("global.payment.card"),
            detector_name: String::from("Card"),
            category: String::from("financial"),
            jurisdiction: Some(String::from("global")),
            masked_preview: String::from("4276****5679"),
            locator: String::from("bytes:0..16"),
            sanitized_context: Some(String::from("ctx-SENSITIVE-CTX-123")),
            raw_value: Some(String::from("4276-3800-1234-5679")),
            reveal_status: 1,
            value_hmac: None,
        };
        let finding_dbg = format!("{finding:?}");
        assert!(
            !finding_dbg.contains("4276-3800-1234-5679"),
            "raw_value must not leak in Debug: {finding_dbg}"
        );
        assert!(
            !finding_dbg.contains("ctx-SENSITIVE-CTX-123"),
            "sanitized_context must not leak in Debug: {finding_dbg}"
        );
        assert!(
            !finding_dbg.contains("4276****5679"),
            "masked_preview must not leak in Debug: {finding_dbg}"
        );
        assert!(
            finding_dbg.contains("<redacted>"),
            "expected <redacted> in Debug output: {finding_dbg}"
        );

        let distinct = RuntimeExportDistinct {
            severity: 3,
            total_count: 2,
            affected_object_count: 1,
            detector_key: String::from("global.payment.card"),
            detector_name: String::from("Card"),
            category: String::from("financial"),
            masked_preview: String::from("4276****5679"),
            raw_value: Some(String::from("4276-3800-1234-5679")),
            reveal_status: 1,
            value_hmac: None,
        };
        let distinct_dbg = format!("{distinct:?}");
        assert!(
            !distinct_dbg.contains("4276-3800-1234-5679"),
            "raw_value must not leak in Distinct Debug: {distinct_dbg}"
        );
        assert!(
            !distinct_dbg.contains("4276****5679"),
            "masked_preview must not leak in Distinct Debug: {distinct_dbg}"
        );
        assert!(
            distinct_dbg.contains("<redacted>"),
            "expected <redacted> in Distinct Debug output: {distinct_dbg}"
        );
    }
}

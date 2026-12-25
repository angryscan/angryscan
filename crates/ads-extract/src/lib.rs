//! Extensible pure-Rust format extractor registry, event contracts, and
//! zero-double-count tiered escalation protocol for Angry Data Scanner (`ads-extract`).

#![forbid(unsafe_code)]

pub mod archive;
pub mod context;
pub mod contracts;
pub mod csv;
pub mod email;
pub mod emitter;
pub mod html;
pub mod json;
pub mod locate;
pub mod odf;
pub mod office;
pub mod ole2;
pub mod ooxml;
pub mod pdf;
pub mod registry;
pub mod resolver;
pub mod rewriter;
pub mod rtf;
pub mod sevenz;
pub mod source;
mod structured;
pub mod text;
pub mod xml;
pub mod yaml;
pub mod zip;

pub use ads_types::RecordField;
pub use archive::{
    BoundedChildSpillWriter, Bzip2Extractor, ContainerQuotaState, GzipExtractor,
    MAX_IN_MEMORY_CHILD_BYTES, QuotaLimitedReader, QuotaTripwire, SpilledTempFileSource,
    TarExtractor, ZipExtractor, ZstdExtractor, acquire_root_admission_if_needed, extract_recursive,
    extract_recursive_with_chain, extract_recursive_with_observer, materialize_bounded_stream,
    materialize_sequential_for_random_access, sanitize_mime_attachment_name,
    validate_safe_archive_entry_path,
};
pub use context::{CancelToken, CpuThreadLimiter, CpuThreadPermit, ExtractContext};
pub use contracts::{
    ChildStreamData, EscalateReason, ExtractError, ExtractEvent, ExtractOutcome,
    ExtractRouteOutcome, ExtractorCapabilities, ExtractorTier, FormatExtractor, OwnedRecordField,
    ProbeMatch,
};
pub use csv::{
    CsvExtractor, MAX_QUOTED_FIELD_BYTES, ParsedCsvRow, SPECULATIVE_STRIPE_THRESHOLD, STRIPE_SIZE,
    SpeculativeStripeScan, StripeQuoteState,
};
pub use email::{EmlExtractor, MAX_MIME_DEPTH, MAX_MIME_PARTS, MboxExtractor};
pub use emitter::{AttemptEmitter, ExtractSink};
pub use html::HtmlExtractor;
pub use json::JsonExtractor;
pub use odf::{OdpExtractor, OdsExtractor, OdtExtractor};
pub use ole2::Ole2Extractor;
pub use ooxml::{DocxExtractor, PptxExtractor, SharedStringTable, XlsxExtractor};
pub use pdf::{
    PdfFastExtractor, has_raster_magic, has_safe_pdf_header, has_safe_pdf_header_with_hints,
};
pub use registry::{
    AttemptObserver, CandidateMatch, ExtractorRegistry, NoopAttemptObserver,
    SharedSupervisorAttemptObserver, SupervisorAttemptObserver,
};
pub use resolver::{
    DEFAULT_MAX_REVEAL_STAGE_BYTES, FormatLocatorResolver, LocatorResolverDelegate,
    ResolvedPluginLeafText, SourceByteReader,
};
pub use rewriter::{
    CsvFormatRewriter, DocxFormatRewriter, XlsxFormatRewriter, default_mask_dispatcher,
    default_mask_dispatcher_with_governor, register_format_rewriters,
    register_format_rewriters_with_governor,
};
pub use rtf::{MAX_RTF_DEPTH, RtfExtractor};
pub use sevenz::SevenzExtractor;
pub use source::{
    DEFAULT_SEQUENTIAL_REPLAY_CAP, ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo,
    RandomAccessReader, RandomAccessSource,
};
pub use structured::looks_like_header_row;
pub use text::{
    DecodedTextChunk, DetectedSample, OffsetMap, TEXT_CHUNK_BYTES, TextEncoding, TextExtractor,
    UTF8_BAD_BYTE_MARKER, decode_chunk_with_map, decode_slice_with_map, detect_text_encoding,
    is_binary_sample, sanitize_utf8_with_sub,
};
pub use xml::XmlExtractor;
pub use yaml::YamlExtractor;
pub use zip::{
    ZIP_METHOD_DEFLATE, ZIP_METHOD_STORE, ZipArchive, ZipEntryMeta, ZipEntryReader, ZipWriter,
};

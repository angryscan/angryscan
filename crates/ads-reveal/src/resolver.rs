//! Format-agnostic `LocatorResolver` trait and flat `[FileByteRange]` implementation.

use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ads_types::{FindingFlags, Hmac256, Locator};
use ads_validate::CustomValidator;
use zeroize::Zeroizing;

use crate::key::KeyLookup;
use crate::source_provider::{
    SourceLocatorProvider, SourceProviderError, SourceSlice, enrich_metadata_from_locator,
    is_non_file_uri, parse_file_uri_to_path, resolve_span_bounds_in_slice,
};
use crate::verify::{
    DetectorCatalog, SpanVerifyStatus, TextCodec, WindowVerifyError, effective_max_match_bytes,
    extract_flat_file_range, is_external_analyzer_locator, lookup_catalog_rule, resolve_file_codec,
    resolve_slice_codec, verify_file_span_window, verify_slice_span_window,
};

/// Default context window radius in Unicode scalar values (`64` characters on each side).
pub const DEFAULT_CONTEXT_RADIUS_CHARS: usize = 64;

/// Deterministic error message used when a batch reveal or locator resolution is cancelled.
pub const REVEAL_CANCELLED_MESSAGE: &str = "reveal cancelled";

const MAX_CONTEXT_RADIUS_CHARS: usize = 65_536;

/// Request passed to [`LocatorResolver::resolve`].
#[derive(Clone)]
pub struct ResolveLocatorRequest<'a> {
    /// Source file path on disk.
    pub file_path: &'a Path,
    /// Optional canonical source URI (used to route non-`file://` schemes via `source_provider`).
    pub source_uri: Option<&'a str>,
    /// Finding locator to resolve.
    pub locator: &'a Locator,
    /// Canonical detector or user-signature key.
    pub detector_key: &'a str,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
    /// Finding flags recorded at scan time (e.g. [`FindingFlags::EXTERNAL_ANALYZER`]).
    pub finding_flags: FindingFlags,
    /// Optional explicit text encoding label (`None` auto-detects BOM or defaults to UTF-8).
    pub encoding: Option<String>,
    /// Requested context radius in characters around the matched span.
    pub context_radius_chars: usize,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional URI-agnostic [`SourceLocatorProvider`] for non-`file://` sources.
    pub source_provider: Option<Arc<dyn SourceLocatorProvider>>,
    /// When `true`, format resolvers MUST NOT expand `context_window` beyond the leaf segment
    /// text (e.g. adjacent CSV columns or surrounding raw JSONL fields) so `leaf_window_byte_offset`
    /// remains aligned with leaf-scoped sibling ML findings.
    pub restrict_context_to_leaf: bool,
}

impl<'a> ResolveLocatorRequest<'a> {
    /// Constructs a [`ResolveLocatorRequest`] with [`DEFAULT_CONTEXT_RADIUS_CHARS`].
    #[must_use]
    pub fn new(
        file_path: &'a Path,
        locator: &'a Locator,
        detector_key: &'a str,
        key_id: [u8; 32],
        expected_value_hmac: Hmac256,
    ) -> Self {
        Self {
            file_path,
            source_uri: None,
            locator,
            detector_key,
            key_id,
            expected_value_hmac,
            finding_flags: FindingFlags::EMPTY,
            encoding: None,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
            custom_validator: None,
            source_provider: None,
            restrict_context_to_leaf: false,
        }
    }
}

impl fmt::Debug for ResolveLocatorRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolveLocatorRequest")
            .field("file_path", &self.file_path)
            .field("source_uri", &self.source_uri)
            .field("locator", &self.locator)
            .field("detector_key", &self.detector_key)
            .field("key_id", &hex::encode(self.key_id))
            .field("finding_flags", &self.finding_flags)
            .field("encoding", &self.encoding)
            .field("context_radius_chars", &self.context_radius_chars)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_source_provider", &self.source_provider.is_some())
            .field("restrict_context_to_leaf", &self.restrict_context_to_leaf)
            .finish()
    }
}

/// Optional structural metadata describing where a resolved span lives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedContextMeta {
    /// Logical format name (e.g. `"csv"`, `"xlsx"`, `"docx"`).
    pub format: Option<String>,
    /// Column or field header name.
    pub column_name: Option<String>,
    /// Spreadsheet worksheet name.
    pub sheet_name: Option<String>,
    /// Row index (format-native: 0-based for CSV/HTML, 1-based for XLSX/ODS).
    pub row: Option<u32>,
    /// Column index (format-native: 0-based for CSV/HTML, 1-based for XLSX/ODS).
    pub col: Option<u32>,
    /// Archive entry path if located inside an archive container.
    pub archive_path: Option<String>,
    /// Inner container part path (e.g. `"word/document.xml"`).
    pub part_path: Option<String>,
    /// Line number within text/CSV/JSONL sources.
    pub line_number: Option<u64>,
    /// Header line associated with a tabular record.
    pub header_line: Option<String>,
    /// Database or structured container schema/catalog name (e.g. `"main"`, `"eml"`).
    pub schema: Option<String>,
    /// Database or columnar table name (e.g. `"users"`, `"parquet"`).
    pub table: Option<String>,
    /// Row locator string preserving 64-bit / composite coordinates (e.g. `"rg=0:row=5000000000"`).
    pub row_locator: Option<String>,
}

/// Verified live span together with its surrounding UTF-8 context window.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedLocatorSpan {
    /// Matched live text (zeroized on drop, redacted in `Debug`).
    pub matched_value: Zeroizing<String>,
    /// 4-step verification status.
    pub status: SpanVerifyStatus,
    /// Decoded UTF-8 window containing the matched span (redacted in `Debug`).
    pub context_window: Zeroizing<String>,
    /// Valid UTF-8 byte range of `matched_value` inside `context_window`.
    pub match_range_in_window: Range<usize>,
    /// Byte offset of `context_window[0]` within the canonical UTF-8 text of the leaf segment.
    pub leaf_window_byte_offset: u64,
    /// `true` when raw source offsets (e.g. `CP1251`, `KOI8-R`, `UTF-16`) do not share the
    /// UTF-8 coordinate space of `context_window`, so sibling ML projection must fail-closed.
    pub leaf_coordinates_non_utf8: bool,
    /// Structural format metadata, if available.
    pub metadata: ResolvedContextMeta,
}

impl fmt::Debug for ResolvedLocatorSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedLocatorSpan")
            .field("matched_value", &"[REDACTED]")
            .field("status", &self.status)
            .field("context_window", &"[REDACTED]")
            .field("match_range_in_window", &self.match_range_in_window)
            .field("leaf_window_byte_offset", &self.leaf_window_byte_offset)
            .field("leaf_coordinates_non_utf8", &self.leaf_coordinates_non_utf8)
            .field("metadata", &self.metadata)
            .finish()
    }
}

/// Outcome of resolving a [`Locator`] via a [`LocatorResolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ResolveOutcome {
    /// Locator resolved and verified (see `status` for match/boundary/HMAC verdict).
    Resolved(ResolvedLocatorSpan),
    /// Resolver does not support this locator or file format.
    UnsupportedLocator,
    /// Detector requires `pcre2` (no linear L0 matcher).
    UnsupportedDetector,
    /// Master key for `key_id` is unavailable.
    KeyUnavailable,
    /// Detector key was not found in [`DetectorCatalog`].
    DetectorNotFound,
    /// Filesystem or format I/O failure.
    IoError(String),
}

/// Extracts a safe virtual filename/extension hint [`PathBuf`] from a URI for format detection.
///
/// Strips `?query` and `#fragment`, percent-decodes the final path segment, and rejects empty
/// segments, `.`/`..`, NUL bytes, or embedded path separators (`/` or `\`).
#[must_use]
pub fn uri_name_hint_path(uri: &str) -> PathBuf {
    let without_qf = uri.split(['?', '#']).next().unwrap_or("");
    let path_part = if let Some((_, after_scheme)) = without_qf.split_once("://") {
        after_scheme
            .find('/')
            .map_or("", |idx| &after_scheme[idx + 1..])
    } else {
        without_qf
    };
    let raw_seg = path_part.rsplit('/').next().unwrap_or("");
    if raw_seg.is_empty() {
        return PathBuf::new();
    }
    let decoded = percent_decode_segment(raw_seg);
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains(['/', '\\', '\0'])
    {
        return PathBuf::new();
    }
    let candidate = Path::new(&decoded);
    let mut comps = candidate.components();
    if matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(_)), None)
    ) {
        PathBuf::from(decoded)
    } else {
        PathBuf::new()
    }
}

fn percent_decode_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Read-only format-aware locator resolution and verification contract.
pub trait LocatorResolver: Send + Sync {
    /// Human-readable resolver name for diagnostics and registry inspection.
    fn resolver_name(&self) -> &'static str;

    /// Returns `true` if this resolver handles `(file_path, locator)`.
    fn supports(&self, file_path: &Path, locator: &Locator) -> bool;

    /// Returns `true` if this resolver handles a non-`file://` `source_uri` with virtual
    /// filename hint `name_hint` and `locator`.
    fn supports_remote(&self, _source_uri: &str, name_hint: &Path, locator: &Locator) -> bool {
        self.supports(name_hint, locator)
    }

    /// Resolves, verifies, and extracts a UTF-8 context window around `req.locator`.
    fn resolve(
        &self,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome;

    /// Resolves a batch of locator requests, preserving 1-to-1 positional ordering with `requests`.
    ///
    /// Checks `cancel()` before each item; once cancelled, stops resolving remaining requests
    /// and fills remaining slots with [`ResolveOutcome::IoError`] containing
    /// [`REVEAL_CANCELLED_MESSAGE`].
    ///
    /// Implementations may override this method to amortize file/container opens strictly within
    /// the lifetime of a single batch call (no cross-call caching).
    fn resolve_batch(
        &self,
        requests: &[ResolveLocatorRequest<'_>],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        cancel: &dyn Fn() -> bool,
    ) -> Vec<ResolveOutcome> {
        let mut outcomes = Vec::with_capacity(requests.len());
        for req in requests {
            if cancel() {
                outcomes.resize_with(requests.len(), || {
                    ResolveOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE))
                });
                break;
            }
            outcomes.push(self.resolve(req, catalog, keys));
        }
        outcomes
    }
}

/// Default [`LocatorResolver`] for flat `[LocatorSegment::FileByteRange]` findings.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlatFileLocatorResolver;

impl LocatorResolver for FlatFileLocatorResolver {
    fn resolver_name(&self) -> &'static str {
        "flat-file"
    }

    fn supports(&self, _file_path: &Path, locator: &Locator) -> bool {
        extract_flat_file_range(locator).is_some()
    }

    fn resolve(
        &self,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        if let Some(uri) = req.source_uri
            && (is_non_file_uri(uri)
                || req
                    .source_provider
                    .as_deref()
                    .is_some_and(|p| p.supports(uri, req.locator)))
        {
            return resolve_with_source_provider(
                req.source_provider.as_deref(),
                uri,
                req,
                catalog,
                keys,
            );
        }

        let Some((raw_start, raw_end)) = extract_flat_file_range(req.locator) else {
            return ResolveOutcome::UnsupportedLocator;
        };

        let Some(rule) = lookup_catalog_rule(catalog, req.detector_key) else {
            return ResolveOutcome::DetectorNotFound;
        };

        if rule.is_pcre2() {
            return ResolveOutcome::UnsupportedDetector;
        }

        let Some(master_key) = keys.lookup_key(&req.key_id) else {
            return ResolveOutcome::KeyUnavailable;
        };

        let fallback_path;
        let target_path = if req.file_path.as_os_str().is_empty() {
            let Some(parsed) = req.source_uri.and_then(parse_file_uri_to_path) else {
                return ResolveOutcome::UnsupportedLocator;
            };
            fallback_path = parsed;
            fallback_path.as_path()
        } else {
            req.file_path
        };

        resolve_local_file_span(target_path, raw_start, raw_end, req, rule, &master_key)
    }
}

fn resolve_local_file_span(
    target_path: &Path,
    raw_start: u64,
    raw_end: u64,
    req: &ResolveLocatorRequest<'_>,
    rule: crate::verify::ResolvedCatalogRule<'_>,
    master_key: &crate::key::LedgerMasterKey,
) -> ResolveOutcome {
    let resolved_path = match fs::canonicalize(target_path) {
        Ok(p) => p,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let mut file = match File::open(&resolved_path) {
        Ok(f) => f,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let codec = match resolve_file_codec(req.encoding.as_deref(), &mut file) {
        Ok(Ok(c)) => c,
        Ok(Err(msg)) => return ResolveOutcome::IoError(msg),
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let (matched_value, status) = match verify_file_span_window(
        &mut file,
        file_len,
        raw_start,
        raw_end,
        codec,
        rule,
        is_ext,
        req.custom_validator,
        master_key,
        req.expected_value_hmac,
    ) {
        Ok(res) => res,
        Err(WindowVerifyError::UnsupportedDetector) => {
            return ResolveOutcome::UnsupportedDetector;
        }
        Err(WindowVerifyError::Io(e)) => return ResolveOutcome::IoError(e.to_string()),
    };

    let max_match_bytes = match effective_max_match_bytes(rule, is_ext) {
        Ok(n) => n,
        Err(WindowVerifyError::UnsupportedDetector) => {
            return ResolveOutcome::UnsupportedDetector;
        }
        Err(WindowVerifyError::Io(e)) => return ResolveOutcome::IoError(e.to_string()),
    };
    let max_raw_span_bytes = if codec.is_utf16() {
        max_match_bytes.saturating_mul(2)
    } else {
        max_match_bytes
    };

    if raw_start > raw_end
        || raw_end > file_len
        || (raw_end - raw_start) > max_raw_span_bytes as u64
    {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value,
            status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: !matches!(codec, TextCodec::Utf8),
            metadata: ResolvedContextMeta::default(),
        });
    }

    let radius_chars = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let (context_window, match_range_in_window) = match read_flat_context_window(
        &mut file,
        file_len,
        raw_start,
        raw_end,
        codec,
        &matched_value,
        radius_chars,
    ) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };
    let leaf_coordinates_non_utf8 = !matches!(codec, TextCodec::Utf8);
    let leaf_window_byte_offset =
        raw_start.saturating_sub(u64::try_from(match_range_in_window.start).unwrap_or(0));

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8,
        metadata: ResolvedContextMeta::default(),
    })
}

/// Resolves, verifies, and extracts a context window for `req` against `uri` via
/// [`SourceLocatorProvider`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn resolve_with_source_provider(
    provider: Option<&dyn SourceLocatorProvider>,
    uri: &str,
    req: &ResolveLocatorRequest<'_>,
    catalog: &dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> ResolveOutcome {
    let Some(provider) = provider else {
        return ResolveOutcome::UnsupportedLocator;
    };
    if !provider.supports(uri, req.locator) {
        return ResolveOutcome::UnsupportedLocator;
    }

    let Some(rule) = lookup_catalog_rule(catalog, req.detector_key) else {
        return ResolveOutcome::DetectorNotFound;
    };
    if rule.is_pcre2() {
        return ResolveOutcome::UnsupportedDetector;
    }
    let Some(master_key) = keys.lookup_key(&req.key_id) else {
        return ResolveOutcome::KeyUnavailable;
    };

    let radius_chars = req.context_radius_chars.min(MAX_CONTEXT_RADIUS_CHARS);
    let context_bytes = radius_chars.saturating_mul(4).saturating_add(16);
    let mut slice = match provider.read_locator_slice(uri, req.locator, context_bytes) {
        Ok(s) => s,
        Err(SourceProviderError::UnsupportedLocator) => return ResolveOutcome::UnsupportedLocator,
        Err(SourceProviderError::Io(msg)) => return ResolveOutcome::IoError(msg),
    };

    let is_ext = is_external_analyzer_locator(req.finding_flags, req.locator);
    let Some((raw_start, raw_end)) = resolve_span_bounds_in_slice(req.locator, &slice) else {
        return ResolveOutcome::UnsupportedLocator;
    };

    if is_ext && !crate::source_provider::has_explicit_slice_span(req.locator, &slice) {
        enrich_metadata_from_locator(&mut slice.metadata, req.locator);
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value: Zeroizing::new(String::new()),
            status: SpanVerifyStatus::Unverifiable,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8: false,
            metadata: slice.metadata,
        });
    }

    let codec = match resolve_slice_codec(provider, uri, req.encoding.as_deref(), &slice) {
        Ok(c) => c,
        Err(msg) => return ResolveOutcome::IoError(msg),
    };

    let (matched_value, status) = match verify_slice_span_window(
        &slice,
        raw_start,
        raw_end,
        codec,
        rule,
        is_ext,
        req.custom_validator,
        &master_key,
        req.expected_value_hmac,
    ) {
        Ok(res) => res,
        Err(WindowVerifyError::UnsupportedDetector) => return ResolveOutcome::UnsupportedDetector,
        Err(WindowVerifyError::Io(e)) => return ResolveOutcome::IoError(e.to_string()),
    };

    let max_match_bytes = match effective_max_match_bytes(rule, is_ext) {
        Ok(n) => n,
        Err(WindowVerifyError::UnsupportedDetector) => return ResolveOutcome::UnsupportedDetector,
        Err(WindowVerifyError::Io(e)) => return ResolveOutcome::IoError(e.to_string()),
    };
    let max_raw_span_bytes = if codec.is_utf16() {
        max_match_bytes.saturating_mul(2)
    } else {
        max_match_bytes
    };

    enrich_metadata_from_locator(&mut slice.metadata, req.locator);

    let slice_end = slice.base_offset.saturating_add(slice.bytes.len() as u64);
    let total_len = slice.total_len.unwrap_or(slice_end).max(slice_end);
    let leaf_coordinates_non_utf8 = !matches!(codec, TextCodec::Utf8);
    if raw_start < slice.base_offset
        || raw_start > raw_end
        || raw_end > slice_end
        || (raw_end - raw_start) > max_raw_span_bytes as u64
    {
        return ResolveOutcome::Resolved(ResolvedLocatorSpan {
            matched_value,
            status,
            context_window: Zeroizing::new(String::new()),
            match_range_in_window: 0..0,
            leaf_window_byte_offset: 0,
            leaf_coordinates_non_utf8,
            metadata: slice.metadata,
        });
    }

    let (context_window, match_range_in_window) = extract_context_window_from_slice(
        &slice,
        total_len,
        raw_start,
        raw_end,
        codec,
        &matched_value,
        radius_chars,
    );
    let leaf_window_byte_offset =
        raw_start.saturating_sub(u64::try_from(match_range_in_window.start).unwrap_or(0));

    ResolveOutcome::Resolved(ResolvedLocatorSpan {
        matched_value,
        status,
        context_window,
        match_range_in_window,
        leaf_window_byte_offset,
        leaf_coordinates_non_utf8,
        metadata: slice.metadata,
    })
}

fn extract_context_window_from_slice(
    slice: &SourceSlice,
    total_len: u64,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    matched_value: &str,
    radius_chars: usize,
) -> (Zeroizing<String>, Range<usize>) {
    let ctx_start = slice.base_offset;
    let ctx_end = slice.base_offset.saturating_add(slice.bytes.len() as u64);
    decode_context_window(
        &slice.bytes,
        ctx_start,
        ctx_end,
        total_len,
        raw_start,
        raw_end,
        codec,
        matched_value,
        radius_chars,
    )
}

fn read_flat_context_window(
    file: &mut File,
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    matched_value: &str,
    radius_chars: usize,
) -> std::io::Result<(Zeroizing<String>, Range<usize>)> {
    let bytes_per_char: u64 = if codec == TextCodec::Utf8 || codec.is_utf16() {
        4
    } else {
        1
    };
    let raw_pad = (radius_chars as u64)
        .saturating_mul(bytes_per_char)
        .saturating_add(4);

    let (ctx_start, ctx_end) = if codec.is_utf16() {
        let start = (raw_start.saturating_sub(raw_pad) & !1).min(raw_start);
        let raw_ctx_end = raw_end.saturating_add(raw_pad);
        let end = if raw_ctx_end >= file_len {
            file_len
        } else {
            (raw_ctx_end & !1).max(raw_end)
        };
        (start, end)
    } else {
        (
            raw_start.saturating_sub(raw_pad),
            raw_end.saturating_add(raw_pad).min(file_len),
        )
    };

    let win_len = usize::try_from(ctx_end - ctx_start).unwrap_or(0);
    file.seek(SeekFrom::Start(ctx_start))?;
    let mut win_bytes = Zeroizing::new(Vec::with_capacity(win_len));
    file.by_ref()
        .take(ctx_end - ctx_start)
        .read_to_end(&mut win_bytes)?;

    Ok(decode_context_window(
        &win_bytes,
        ctx_start,
        ctx_end,
        file_len,
        raw_start,
        raw_end,
        codec,
        matched_value,
        radius_chars,
    ))
}

#[allow(clippy::too_many_arguments)]
fn decode_context_window(
    win_bytes: &[u8],
    ctx_start: u64,
    ctx_end: u64,
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    codec: TextCodec,
    matched_value: &str,
    radius_chars: usize,
) -> (Zeroizing<String>, Range<usize>) {
    let rel_start = usize::try_from(raw_start - ctx_start)
        .unwrap_or(0)
        .min(win_bytes.len());
    let rel_end = usize::try_from(raw_end - ctx_start)
        .unwrap_or(win_bytes.len())
        .min(win_bytes.len())
        .max(rel_start);

    let mut prefix_bytes = &win_bytes[..rel_start];
    let mut suffix_bytes = &win_bytes[rel_end..];

    let bom = codec.bom();
    if ctx_start == 0 && !bom.is_empty() && prefix_bytes.starts_with(bom) {
        prefix_bytes = &prefix_bytes[bom.len()..];
    }

    if codec == TextCodec::Utf8 {
        if ctx_start > 0 {
            prefix_bytes = skip_leading_utf8_continuations(prefix_bytes);
        }
        if ctx_end < file_len {
            suffix_bytes = trim_trailing_incomplete_utf8(suffix_bytes);
        }
    } else if codec.is_utf16() {
        let big_endian = codec == TextCodec::Utf16Be;
        if ctx_start > 0 {
            if prefix_bytes.len() % 2 == 1 {
                prefix_bytes = &prefix_bytes[1..];
            }
            prefix_bytes = skip_leading_utf16_low_surrogate(prefix_bytes, big_endian);
        }
        if ctx_end < file_len {
            suffix_bytes = trim_trailing_incomplete_utf16(suffix_bytes, big_endian);
        }
    }

    let prefix_str = Zeroizing::new(codec.decode_without_bom(prefix_bytes));
    let suffix_str = Zeroizing::new(codec.decode_without_bom(suffix_bytes));
    let trimmed_prefix = tail_chars(&prefix_str, radius_chars);
    let trimmed_suffix = head_chars(&suffix_str, radius_chars);

    let mut context_window = Zeroizing::new(String::with_capacity(
        trimmed_prefix.len() + matched_value.len() + trimmed_suffix.len(),
    ));
    context_window.push_str(trimmed_prefix);
    let match_start = context_window.len();
    context_window.push_str(matched_value);
    let match_end = context_window.len();
    context_window.push_str(trimmed_suffix);

    (context_window, match_start..match_end)
}

pub(crate) fn tail_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    let mut count = 0usize;
    for (idx, _) in s.char_indices().rev() {
        count += 1;
        if count == max_chars {
            return &s[idx..];
        }
    }
    s
}

pub(crate) fn head_chars(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn skip_leading_utf8_continuations(bytes: &[u8]) -> &[u8] {
    let mut skip = 0usize;
    while skip < 3 && skip < bytes.len() && (bytes[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    &bytes[skip..]
}

fn trim_trailing_incomplete_utf8(bytes: &[u8]) -> &[u8] {
    let len = bytes.len();
    let search_start = len.saturating_sub(4);
    for idx in (search_start..len).rev() {
        if (bytes[idx] & 0xC0) != 0x80 {
            let expected = match bytes[idx].leading_ones() {
                2 => 2,
                3 => 3,
                4 => 4,
                _ => 1,
            };
            if idx + expected > len {
                return &bytes[..idx];
            }
            return bytes;
        }
    }
    bytes
}

fn skip_leading_utf16_low_surrogate(bytes: &[u8], big_endian: bool) -> &[u8] {
    if bytes.len() >= 2 {
        let unit = if big_endian {
            u16::from_be_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_le_bytes([bytes[0], bytes[1]])
        };
        if matches!(unit, 0xDC00..=0xDFFF) {
            return &bytes[2..];
        }
    }
    bytes
}

fn trim_trailing_incomplete_utf16(bytes: &[u8], big_endian: bool) -> &[u8] {
    let even_len = bytes.len() & !1;
    if even_len >= 2 {
        let unit = if big_endian {
            u16::from_be_bytes([bytes[even_len - 2], bytes[even_len - 1]])
        } else {
            u16::from_le_bytes([bytes[even_len - 2], bytes[even_len - 1]])
        };
        if matches!(unit, 0xD800..=0xDBFF) {
            return &bytes[..even_len - 2];
        }
    }
    &bytes[..even_len]
}

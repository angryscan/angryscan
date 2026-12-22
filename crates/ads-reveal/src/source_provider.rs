//! URI-agnostic [`SourceLocatorProvider`] trait and built-in [`LocalFileSourceProvider`] /
//! [`CompositeSourceLocatorProvider`] implementations for non-`file://` Reveal and Export.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

use ads_types::{Locator, LocatorSegment};
use zeroize::Zeroizing;

use crate::resolver::ResolvedContextMeta;
use crate::verify::extract_flat_file_range;

/// Error returned by [`SourceLocatorProvider`] implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceProviderError {
    /// This provider does not support the given URI scheme or locator structure.
    UnsupportedLocator,
    /// Underlying storage, connector, or I/O failure.
    Io(String),
}

impl fmt::Display for SourceProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedLocator => f.write_str("unsupported source URI or locator"),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SourceProviderError {}

/// Byte/UTF-8 slice returned by [`SourceLocatorProvider::read_locator_slice`].
#[derive(Clone, PartialEq, Eq)]
pub struct SourceSlice {
    /// Raw bytes of the cell, field, or source window (zeroized on drop, redacted in `Debug`).
    pub bytes: Zeroizing<Vec<u8>>,
    /// Logical byte offset of `bytes[0]` within the enclosing field or source object.
    pub base_offset: u64,
    /// Total byte length of the enclosing field or source object (`None` defaults to `base_offset + bytes.len()`).
    pub total_len: Option<u64>,
    /// Optional explicit byte range `[start, end)` within `bytes` when the locator carries no byte offsets.
    pub span_range: Option<Range<usize>>,
    /// Optional structural metadata for [`ResolvedContextMeta`].
    pub metadata: ResolvedContextMeta,
}

impl SourceSlice {
    /// Creates a [`SourceSlice`] from raw bytes starting at `base_offset = 0`.
    #[must_use]
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes.into()),
            base_offset: 0,
            total_len: None,
            span_range: None,
            metadata: ResolvedContextMeta::default(),
        }
    }

    /// Creates a [`SourceSlice`] from a UTF-8 string starting at `base_offset = 0`.
    #[must_use]
    pub fn from_text(text: impl Into<String>) -> Self {
        Self::from_bytes(text.into().into_bytes())
    }

    /// Sets `base_offset` on this slice.
    #[must_use]
    pub const fn with_base_offset(mut self, base_offset: u64) -> Self {
        self.base_offset = base_offset;
        self
    }

    /// Sets `total_len` on this slice.
    #[must_use]
    pub const fn with_total_len(mut self, total_len: u64) -> Self {
        self.total_len = Some(total_len);
        self
    }

    /// Sets an explicit `span_range` inside `self.bytes`.
    #[must_use]
    pub const fn with_span_range(mut self, span_range: Range<usize>) -> Self {
        self.span_range = Some(span_range);
        self
    }

    /// Attaches structural [`ResolvedContextMeta`] to this slice.
    #[must_use]
    pub fn with_metadata(mut self, metadata: ResolvedContextMeta) -> Self {
        self.metadata = metadata;
        self
    }
}

impl fmt::Debug for SourceSlice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceSlice")
            .field("bytes_len", &self.bytes.len())
            .field("bytes", &"[REDACTED]")
            .field("base_offset", &self.base_offset)
            .field("total_len", &self.total_len)
            .field("span_range", &self.span_range)
            .field("metadata", &self.metadata)
            .finish()
    }
}

/// URI-agnostic source reader used by Reveal and `--reveal-on-export` to fetch byte or
/// UTF-8 slices for `s3://`, `postgres://`, `sqlite://`, `mongodb://`, `hive://`, and `file://`
/// URIs without assuming a local filesystem path.
pub trait SourceLocatorProvider: Send + Sync {
    /// Human-readable provider identifier for diagnostics.
    fn provider_name(&self) -> &str;

    /// Returns `true` if this provider can resolve `(uri, locator)`.
    fn supports(&self, uri: &str, locator: &Locator) -> bool;

    /// Reads a byte/UTF-8 slice for `(uri, locator)` with up to `context_bytes` of surrounding
    /// context on either side when applicable.
    fn read_locator_slice(
        &self,
        uri: &str,
        locator: &Locator,
        context_bytes: usize,
    ) -> Result<SourceSlice, SourceProviderError>;

    /// Optional random-access byte read for streaming passes (`LOCATORS_TRUNCATED`) or container
    /// format resolution over remote byte objects (e.g. `s3://`).
    fn read_at(
        &self,
        _uri: &str,
        _offset: u64,
        _len: usize,
    ) -> Result<Option<Vec<u8>>, SourceProviderError> {
        Ok(None)
    }

    /// Optional total byte length of the source object at `uri` for streaming/random-access sources.
    fn content_len(&self, _uri: &str) -> Result<Option<u64>, SourceProviderError> {
        Ok(None)
    }

    /// Optional forward-only sequential byte reader for remote/streaming sources without random access.
    fn open_sequential(
        &self,
        _uri: &str,
    ) -> Result<Option<Box<dyn Read + Send>>, SourceProviderError> {
        Ok(None)
    }
}

/// Returns `true` when `uri` has a syntactically valid URI scheme other than `file://`.
#[must_use]
pub fn is_non_file_uri(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once("://") else {
        return false;
    };
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    !scheme.eq_ignore_ascii_case("file")
}

/// Parses a canonical `file://` URI into a local [`PathBuf`] without URL percent-decoding.
///
/// Returns `None` for non-`file://` URIs, empty paths, NUL bytes, or malformed UNC authorities.
#[must_use]
pub fn parse_file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let mut rest = uri.strip_prefix("file://")?;
    if rest == "localhost" {
        return None;
    }
    if rest.starts_with("localhost/") {
        rest = &rest["localhost".len()..];
    }
    if rest.is_empty() || rest.contains('\0') {
        return None;
    }

    let bytes = rest.as_bytes();
    if bytes[0] == b'/' {
        if is_windows_drive_path(&rest[1..]) {
            let drive_path = &rest[1..];
            #[cfg(windows)]
            return Some(PathBuf::from(drive_path.replace('/', r"\")));
            #[cfg(not(windows))]
            return Some(PathBuf::from(drive_path));
        }
        return Some(PathBuf::from(rest));
    }

    if is_windows_drive_path(rest) {
        #[cfg(windows)]
        return Some(PathBuf::from(rest.replace('/', r"\")));
        #[cfg(not(windows))]
        return Some(PathBuf::from(rest));
    }

    if !rest.contains('/') {
        return None;
    }

    #[cfg(windows)]
    return Some(PathBuf::from(format!(r"\\{}", rest.replace('/', r"\"))));
    #[cfg(not(windows))]
    return Some(PathBuf::from(format!("//{rest}")));
}

fn is_windows_drive_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
}

/// Built-in [`SourceLocatorProvider`] serving canonical `file://` URIs with flat
/// `[LocatorSegment::FileByteRange]` locators from the local filesystem.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalFileSourceProvider;

const MAX_LOCAL_CONTEXT_BYTES: usize = 65_536 * 4 + 16;
const MAX_LOCAL_SLICE_SPAN_BYTES: u64 = 1024 * 1024;

impl SourceLocatorProvider for LocalFileSourceProvider {
    #[allow(clippy::unnecessary_literal_bound)]
    fn provider_name(&self) -> &str {
        "local-file"
    }

    fn supports(&self, uri: &str, locator: &Locator) -> bool {
        parse_file_uri_to_path(uri).is_some() && extract_flat_file_range(locator).is_some()
    }

    fn read_locator_slice(
        &self,
        uri: &str,
        locator: &Locator,
        context_bytes: usize,
    ) -> Result<SourceSlice, SourceProviderError> {
        let Some(path) = parse_file_uri_to_path(uri) else {
            return Err(SourceProviderError::UnsupportedLocator);
        };
        let Some((raw_start, raw_end)) = extract_flat_file_range(locator) else {
            return Err(SourceProviderError::UnsupportedLocator);
        };

        let canonical =
            fs::canonicalize(&path).map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let mut file =
            File::open(&canonical).map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let file_len = file
            .metadata()
            .map_err(|e| SourceProviderError::Io(e.to_string()))?
            .len();

        if raw_start > raw_end
            || raw_start > file_len
            || (raw_end - raw_start) > MAX_LOCAL_SLICE_SPAN_BYTES
        {
            return Ok(SourceSlice {
                bytes: Zeroizing::new(Vec::new()),
                base_offset: 0,
                total_len: Some(file_len),
                span_range: None,
                metadata: ResolvedContextMeta::default(),
            });
        }

        let bounded_ctx = context_bytes.min(MAX_LOCAL_CONTEXT_BYTES);
        let pad = u64::try_from(bounded_ctx).unwrap_or(MAX_LOCAL_CONTEXT_BYTES as u64);
        let win_start = raw_start.saturating_sub(pad).min(file_len);
        let win_end = raw_end.saturating_add(pad).min(file_len);
        let read_len = win_end.saturating_sub(win_start);
        let cap = usize::try_from(read_len).unwrap_or(0);

        file.seek(SeekFrom::Start(win_start))
            .map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(cap));
        file.take(read_len)
            .read_to_end(&mut bytes)
            .map_err(|e| SourceProviderError::Io(e.to_string()))?;

        Ok(SourceSlice {
            bytes,
            base_offset: win_start,
            total_len: Some(file_len),
            span_range: None,
            metadata: ResolvedContextMeta::default(),
        })
    }

    fn read_at(
        &self,
        uri: &str,
        offset: u64,
        len: usize,
    ) -> Result<Option<Vec<u8>>, SourceProviderError> {
        let Some(path) = parse_file_uri_to_path(uri) else {
            return Ok(None);
        };
        let canonical =
            fs::canonicalize(&path).map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let mut file =
            File::open(&canonical).map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let file_len = file
            .metadata()
            .map_err(|e| SourceProviderError::Io(e.to_string()))?
            .len();
        if offset >= file_len || len == 0 {
            return Ok(Some(Vec::new()));
        }
        let max_len = (file_len - offset).min(u64::try_from(len).unwrap_or(u64::MAX));
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let mut buf = Vec::with_capacity(usize::try_from(max_len).unwrap_or(0));
        file.take(max_len)
            .read_to_end(&mut buf)
            .map_err(|e| SourceProviderError::Io(e.to_string()))?;
        Ok(Some(buf))
    }

    fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
        let Some(path) = parse_file_uri_to_path(uri) else {
            return Ok(None);
        };
        let canonical =
            fs::canonicalize(&path).map_err(|e| SourceProviderError::Io(e.to_string()))?;
        let meta = fs::metadata(&canonical).map_err(|e| SourceProviderError::Io(e.to_string()))?;
        Ok(Some(meta.len()))
    }
}

/// Composite [`SourceLocatorProvider`] dispatching requests across an ordered list of
/// scheme/connector providers.
#[derive(Clone, Default)]
pub struct CompositeSourceLocatorProvider {
    providers: Vec<Arc<dyn SourceLocatorProvider>>,
}

impl fmt::Debug for CompositeSourceLocatorProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.providers.iter().map(|p| p.provider_name()).collect();
        f.debug_struct("CompositeSourceLocatorProvider")
            .field("providers", &names)
            .finish()
    }
}

impl CompositeSourceLocatorProvider {
    /// Creates an empty [`CompositeSourceLocatorProvider`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`CompositeSourceLocatorProvider`] seeded with [`LocalFileSourceProvider`].
    #[must_use]
    pub fn with_local_file_provider() -> Self {
        Self {
            providers: vec![Arc::new(LocalFileSourceProvider)],
        }
    }

    /// Creates a [`CompositeSourceLocatorProvider`] from an explicit provider list.
    #[must_use]
    pub fn from_providers(providers: Vec<Arc<dyn SourceLocatorProvider>>) -> Self {
        Self { providers }
    }

    /// Registers an additional [`SourceLocatorProvider`].
    pub fn register(&mut self, provider: Arc<dyn SourceLocatorProvider>) {
        self.providers.push(provider);
    }

    /// Builder-style helper registering an additional [`SourceLocatorProvider`].
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<dyn SourceLocatorProvider>) -> Self {
        self.register(provider);
        self
    }

    /// Returns the registered providers in priority order.
    #[must_use]
    pub fn providers(&self) -> &[Arc<dyn SourceLocatorProvider>] {
        &self.providers
    }
}

impl SourceLocatorProvider for CompositeSourceLocatorProvider {
    #[allow(clippy::unnecessary_literal_bound)]
    fn provider_name(&self) -> &str {
        "composite-source-provider"
    }

    fn supports(&self, uri: &str, locator: &Locator) -> bool {
        self.providers.iter().any(|p| p.supports(uri, locator))
    }

    fn read_locator_slice(
        &self,
        uri: &str,
        locator: &Locator,
        context_bytes: usize,
    ) -> Result<SourceSlice, SourceProviderError> {
        let Some(provider) = self.providers.iter().find(|p| p.supports(uri, locator)) else {
            return Err(SourceProviderError::UnsupportedLocator);
        };
        provider.read_locator_slice(uri, locator, context_bytes)
    }

    fn read_at(
        &self,
        uri: &str,
        offset: u64,
        len: usize,
    ) -> Result<Option<Vec<u8>>, SourceProviderError> {
        for provider in &self.providers {
            match provider.read_at(uri, offset, len) {
                Ok(Some(bytes)) => return Ok(Some(bytes)),
                Ok(None) | Err(SourceProviderError::UnsupportedLocator) => {}
                Err(err @ SourceProviderError::Io(_)) => return Err(err),
            }
        }
        Ok(None)
    }

    fn content_len(&self, uri: &str) -> Result<Option<u64>, SourceProviderError> {
        for provider in &self.providers {
            match provider.content_len(uri) {
                Ok(Some(len)) => return Ok(Some(len)),
                Ok(None) | Err(SourceProviderError::UnsupportedLocator) => {}
                Err(err @ SourceProviderError::Io(_)) => return Err(err),
            }
        }
        Ok(None)
    }

    fn open_sequential(
        &self,
        uri: &str,
    ) -> Result<Option<Box<dyn Read + Send>>, SourceProviderError> {
        for provider in &self.providers {
            match provider.open_sequential(uri) {
                Ok(Some(reader)) => return Ok(Some(reader)),
                Ok(None) | Err(SourceProviderError::UnsupportedLocator) => {}
                Err(err @ SourceProviderError::Io(_)) => return Err(err),
            }
        }
        Ok(None)
    }
}

pub(crate) fn resolve_span_bounds_in_slice(
    locator: &Locator,
    slice: &SourceSlice,
) -> Option<(u64, u64)> {
    let slice_end = slice.base_offset.saturating_add(slice.bytes.len() as u64);
    if let Some(range) = &slice.span_range {
        let start = slice.base_offset.saturating_add(range.start as u64);
        let end = slice.base_offset.saturating_add(range.end as u64);
        return Some((start, end));
    }
    if let Some((start, end)) = extract_flat_file_range(locator) {
        return Some((start, end));
    }
    match locator.segments.last() {
        Some(
            LocatorSegment::Utf8Span { start, end }
            | LocatorSegment::DbRecord {
                byte_range: Some((start, end)),
                ..
            },
        ) => Some((*start, *end)),
        Some(
            LocatorSegment::DbRecord {
                byte_range: None, ..
            }
            | LocatorSegment::DbCell { .. },
        ) => Some((slice.base_offset, slice_end)),
        _ => None,
    }
}

pub(crate) fn has_explicit_slice_span(locator: &Locator, slice: &SourceSlice) -> bool {
    if slice.span_range.is_some() || extract_flat_file_range(locator).is_some() {
        return true;
    }
    matches!(
        locator.segments.last(),
        Some(
            LocatorSegment::Utf8Span { .. }
                | LocatorSegment::DbRecord {
                    byte_range: Some(_),
                    ..
                }
        )
    )
}

pub(crate) fn enrich_metadata_from_locator(meta: &mut ResolvedContextMeta, locator: &Locator) {
    let (base_segments, _) = crate::verify::strip_trailing_utf8_span(&locator.segments);
    match base_segments.last() {
        Some(LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            ..
        }) => {
            if meta.schema.is_none() {
                meta.schema.clone_from(schema);
            }
            if meta.table.is_none() {
                meta.table = Some(table.clone());
            }
            if meta.row_locator.is_none() {
                meta.row_locator = Some(row_locator.clone());
            }
            if meta.column_name.is_none() {
                meta.column_name = Some(column.clone());
            }
        }
        Some(LocatorSegment::DbCell { table, column, .. }) => {
            if meta.table.is_none() {
                meta.table = Some(table.clone());
            }
            if meta.column_name.is_none() {
                meta.column_name = Some(column.clone());
            }
        }
        _ => {}
    }
}

/// Sequential [`Read`] adapter over [`SourceLocatorProvider::read_at`] for streaming passes.
pub(crate) struct SourceProviderReader<'a> {
    provider: &'a dyn SourceLocatorProvider,
    uri: &'a str,
    offset: u64,
    total_len: u64,
    buf: Zeroizing<Vec<u8>>,
    buf_pos: usize,
}

impl<'a> SourceProviderReader<'a> {
    pub(crate) fn new(
        provider: &'a dyn SourceLocatorProvider,
        uri: &'a str,
        total_len: u64,
    ) -> Self {
        Self {
            provider,
            uri,
            offset: 0,
            total_len,
            buf: Zeroizing::new(Vec::new()),
            buf_pos: 0,
        }
    }
}

impl Read for SourceProviderReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf_pos >= self.buf.len() {
            if self.offset >= self.total_len {
                return Ok(0);
            }
            let remaining =
                usize::try_from(self.total_len.saturating_sub(self.offset)).unwrap_or(usize::MAX);
            let to_read = out.len().max(64 * 1024).min(remaining);
            if to_read == 0 {
                return Ok(0);
            }
            let chunk = self
                .provider
                .read_at(self.uri, self.offset, to_read)
                .map_err(|e| io::Error::other(e.to_string()))?
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "source provider returned None for read_at",
                    )
                })?;
            if chunk.is_empty() {
                return Ok(0);
            }
            self.offset = self.offset.saturating_add(chunk.len() as u64);
            self.buf = Zeroizing::new(chunk);
            self.buf_pos = 0;
        }
        let avail = self.buf.len() - self.buf_pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
        self.buf_pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct SeqStubProvider {
        prefix: &'static str,
        payload: &'static [u8],
    }

    impl SourceLocatorProvider for SeqStubProvider {
        #[allow(clippy::unnecessary_literal_bound)]
        fn provider_name(&self) -> &str {
            "seq-stub"
        }

        fn supports(&self, uri: &str, _locator: &Locator) -> bool {
            uri.starts_with(self.prefix)
        }

        fn read_locator_slice(
            &self,
            _uri: &str,
            _locator: &Locator,
            _context_bytes: usize,
        ) -> Result<SourceSlice, SourceProviderError> {
            Err(SourceProviderError::UnsupportedLocator)
        }

        fn open_sequential(
            &self,
            uri: &str,
        ) -> Result<Option<Box<dyn Read + Send>>, SourceProviderError> {
            if uri.starts_with(self.prefix) {
                Ok(Some(Box::new(Cursor::new(self.payload.to_vec()))))
            } else {
                Ok(None)
            }
        }
    }

    #[test]
    fn composite_forwards_open_sequential() {
        let composite = CompositeSourceLocatorProvider::with_local_file_provider().with_provider(
            Arc::new(SeqStubProvider {
                prefix: "s3://",
                payload: b"hello sequential",
            }),
        );

        assert!(
            composite
                .open_sequential("unknown://x")
                .expect("ok")
                .is_none()
        );

        let mut reader = composite
            .open_sequential("s3://bucket/key")
            .expect("ok")
            .expect("some reader");
        let mut out = Vec::new();
        reader.read_to_end(&mut out).expect("read");
        assert_eq!(out, b"hello sequential");
    }
}

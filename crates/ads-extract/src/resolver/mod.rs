//! Format-aware read-only [`ads_reveal::LocatorResolver`] for all M2a formats.

mod container_resolver;
mod csv_resolver;
mod office_pdf_resolver;
mod structured;
mod verify_util;

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt;

use ads_mem::{
    AntiBombLimits, ContainerQuotaGuard, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities,
};
use ads_reveal::{
    DetectorCatalog, KeyLookup, LocatorResolver, ResolveLocatorRequest, ResolveOutcome,
    ResolvedContextMeta,
};
use ads_types::{Locator, LocatorSegment};

use crate::context::ExtractContext;
use crate::contracts::ExtractError;
use crate::source::RandomAccessSource;

pub(crate) use container_resolver::is_docx_text_part;
use container_resolver::{ResolveEnv, resolve_segments_recursive};
pub(crate) use csv_resolver::resolve_csv_encoding;
pub(crate) use structured::SourceReader;
pub(crate) use verify_util::{
    CatalogRule, decode_without_bom, lookup_rule, verify_raw_slice_in_window,
    verify_utf8_span_window,
};

/// Leaf UTF-8 text and structural metadata returned by a [`LocatorResolverDelegate`] for
/// host-side 4-step HMAC verification and `MaskAllFindings` sanitization (without ever
/// exposing `LedgerMasterKey` or `DetectionPlan` to plugins).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedPluginLeafText {
    /// Decoded UTF-8 text of the addressed leaf (`DocumentPage`, `DbRecord`, `DbCell`, `SpreadsheetCell`).
    pub text: String,
    /// Optional structural context metadata (`format`, `schema`, `table`, `row_locator`, `column_name`, `header_line`).
    pub metadata: ResolvedContextMeta,
}

/// Delegate extending [`FormatLocatorResolver`] for plugin-backed formats and containers
/// (for example M3 `PDFium` for `DocumentPage` or `libarchive` for `ArchiveEntry`).
pub trait LocatorResolverDelegate: Send + Sync {
    /// Human-readable delegate identifier for diagnostics.
    fn delegate_name(&self) -> &str;

    /// Returns `true` if this delegate handles `(file_path, locator)` beyond built-in patterns.
    fn supports(&self, _file_path: &Path, _locator: &Locator) -> bool {
        false
    }

    /// Attempts to extract a child stream for `ArchiveEntry { path }` from `source`.
    ///
    /// Returns `Ok(Some(child))` when extracted, `Ok(None)` if this delegate does not handle
    /// the container format, or `Err(ExtractError)` on failure.
    fn resolve_archive_entry(
        &self,
        _source: &Arc<dyn RandomAccessSource>,
        _name_hint: Option<&str>,
        _entry_path: &str,
        _ctx: &ExtractContext<'_>,
    ) -> Result<Option<Arc<dyn RandomAccessSource>>, ExtractError> {
        Ok(None)
    }

    /// Attempts to extract UTF-8 text for a `DocumentPage { page }` segment from `source`.
    ///
    /// Returns `Ok(Some(text))` when handled, `Ok(None)` to fall back to built-in resolution
    /// or subsequent delegates, or `Err(ExtractError)` on failure.
    fn resolve_document_page_text(
        &self,
        _source: &Arc<dyn RandomAccessSource>,
        _name_hint: Option<&str>,
        _page: u32,
        _ctx: &ExtractContext<'_>,
    ) -> Result<Option<String>, ExtractError> {
        Ok(None)
    }

    /// Attempts to extract UTF-8 leaf text and structural metadata for plugin-backed leaf
    /// segments (`DocumentPage`, `DbRecord`, `DbCell`, `SpreadsheetCell`) without receiving
    /// `LedgerMasterKey` or `DetectionPlan`.
    ///
    /// Returns `Ok(Some(leaf))` when handled, `Ok(None)` when this delegate does not handle
    /// the format/segments, or `Err(ExtractError)` on failure.
    fn resolve_locator_text_leaf(
        &self,
        _source: &mut dyn RandomAccessSource,
        _name_hint: &str,
        _segments: &[LocatorSegment],
        _ctx: &ExtractContext<'_>,
    ) -> Result<Option<ResolvedPluginLeafText>, ExtractError> {
        Ok(None)
    }

    /// Optional full resolution hook for custom/plugin locator segments.
    ///
    /// Returning `Some(outcome)` short-circuits built-in resolution for the active segment slice.
    #[allow(clippy::too_many_arguments)]
    fn resolve_custom(
        &self,
        _source: &Arc<dyn RandomAccessSource>,
        _name_hint: Option<&str>,
        _segments: &[LocatorSegment],
        _archive_path: Option<&str>,
        _ctx: &ExtractContext<'_>,
        _req: &ResolveLocatorRequest<'_>,
        _catalog: &dyn DetectorCatalog,
        _keys: &dyn KeyLookup,
    ) -> Option<ResolveOutcome> {
        None
    }
}

/// Read-only format-aware [`LocatorResolver`] supporting all M2a formats (`CSV`/`TSV`, `JSONL`,
/// `JSON`, `YAML`, `XML`, `HTML`, `XLSX`, `ODS`, `DOCX`, `ODT`, `PPTX`, `ODP`, `PDF`, and
/// archives) plus registered [`LocatorResolverDelegate`] plugins.
#[derive(Clone)]
pub struct FormatLocatorResolver {
    governor: Arc<MemoryGovernor>,
    limits: AntiBombLimits,
    delegates: Vec<Arc<dyn LocatorResolverDelegate>>,
}

impl fmt::Debug for FormatLocatorResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let delegate_names: Vec<&str> = self.delegates.iter().map(|d| d.delegate_name()).collect();
        f.debug_struct("FormatLocatorResolver")
            .field("limits", &self.limits)
            .field("delegates", &delegate_names)
            .finish_non_exhaustive()
    }
}

impl Default for FormatLocatorResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl FormatLocatorResolver {
    /// Creates a [`FormatLocatorResolver`] with default [`AntiBombLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(AntiBombLimits::default())
    }

    /// Creates a [`FormatLocatorResolver`] with explicit container [`AntiBombLimits`].
    #[must_use]
    pub fn with_limits(limits: AntiBombLimits) -> Self {
        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 64 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 64 * 1024 * 1024,
            total_budget_bytes: 16 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 2 * 1024 * 1024,
                chunk_slab_arena: 4 * 1024 * 1024,
                container_state: 32 * 1024 * 1024,
                findings_stream: 2 * 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 8,
        };
        let governor = Arc::new(MemoryGovernor::from_plan(plan).with_anti_bomb_limits(limits));
        Self {
            governor,
            limits,
            delegates: Vec::new(),
        }
    }

    /// Registers a [`LocatorResolverDelegate`] for plugin-backed locators.
    pub fn register_delegate(&mut self, delegate: Arc<dyn LocatorResolverDelegate>) {
        self.delegates.push(delegate);
    }

    /// Builder-style helper registering a single [`LocatorResolverDelegate`].
    #[must_use]
    pub fn with_delegate(mut self, delegate: Arc<dyn LocatorResolverDelegate>) -> Self {
        self.register_delegate(delegate);
        self
    }

    /// Builder-style helper registering multiple [`LocatorResolverDelegate`] instances.
    #[must_use]
    pub fn with_delegates<I>(mut self, delegates: I) -> Self
    where
        I: IntoIterator<Item = Arc<dyn LocatorResolverDelegate>>,
    {
        self.delegates.extend(delegates);
        self
    }

    /// Returns the registered [`LocatorResolverDelegate`]s in registration order.
    #[must_use]
    pub fn delegates(&self) -> &[Arc<dyn LocatorResolverDelegate>] {
        &self.delegates
    }

    /// Returns the configured [`AntiBombLimits`].
    #[must_use]
    pub const fn limits(&self) -> AntiBombLimits {
        self.limits
    }

    fn make_resolve_context(&self) -> ExtractContext<'_> {
        let session = Arc::new(Mutex::new(ContainerQuotaGuard::new(self.limits).session()));
        ExtractContext::new(Arc::clone(&self.governor))
            .with_container_limits(self.limits)
            .with_quota_session(session)
    }

    /// Resolves a locator against an explicit [`RandomAccessSource`] (for example a read-counting
    /// test wrapper verifying O(1) CSV behavior) without opening `req.file_path` directly.
    #[allow(clippy::needless_pass_by_value)]
    pub fn resolve_with_source(
        &self,
        source: Arc<dyn RandomAccessSource>,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        if !self.supports(req.file_path, req.locator) {
            return ResolveOutcome::UnsupportedLocator;
        }
        let (rule, master_key) = match verify_util::preflight_rule_and_key(req, catalog, keys) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };
        let ctx = self.make_resolve_context();
        let name_hint = req.file_path.file_name().and_then(|n| n.to_str());
        let env = ResolveEnv {
            req,
            rule,
            master_key: &master_key,
            delegates: &self.delegates,
            catalog,
            keys,
        };
        resolve_segments_recursive(
            &source,
            name_hint,
            &req.locator.segments,
            Vec::new(),
            &ctx,
            env,
        )
    }
}

impl LocatorResolver for FormatLocatorResolver {
    fn resolver_name(&self) -> &'static str {
        "ads-extract-format-resolver"
    }

    fn supports(&self, file_path: &Path, locator: &Locator) -> bool {
        supports_segments(&locator.segments, Some(file_path))
            || self
                .delegates
                .iter()
                .any(|d| d.supports(file_path, locator))
    }

    fn resolve(
        &self,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        if let Some(uri) = req.source_uri.filter(|u| ads_reveal::is_non_file_uri(u)) {
            return ads_reveal::resolve_with_source_provider(
                req.source_provider,
                uri,
                req,
                catalog,
                keys,
            );
        }

        let parsed_fallback;
        let effective_path = if req.file_path.as_os_str().is_empty() {
            parsed_fallback = req
                .source_uri
                .and_then(ads_reveal::parse_file_uri_to_path)
                .unwrap_or_default();
            parsed_fallback.as_path()
        } else {
            req.file_path
        };

        if !self.supports(effective_path, req.locator) {
            if let Some(uri) = req.source_uri
                && req
                    .source_provider
                    .is_some_and(|p| p.supports(uri, req.locator))
            {
                return ads_reveal::resolve_with_source_provider(
                    req.source_provider,
                    uri,
                    req,
                    catalog,
                    keys,
                );
            }
            return ResolveOutcome::UnsupportedLocator;
        }
        if effective_path.as_os_str().is_empty() {
            return ResolveOutcome::UnsupportedLocator;
        }
        let (rule, master_key) = match verify_util::preflight_rule_and_key(req, catalog, keys) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };

        let source: Arc<dyn RandomAccessSource> = match FileRandomAccessSource::open(effective_path)
        {
            Ok(src) => Arc::new(src),
            Err(err) => return ResolveOutcome::IoError(err.to_string()),
        };

        let ctx = self.make_resolve_context();
        let name_hint = effective_path.file_name().and_then(|n| n.to_str());
        let env = ResolveEnv {
            req,
            rule,
            master_key: &master_key,
            delegates: &self.delegates,
            catalog,
            keys,
        };
        resolve_segments_recursive(
            &source,
            name_hint,
            &req.locator.segments,
            Vec::new(),
            &ctx,
            env,
        )
    }
}

fn supports_segments(segments: &[LocatorSegment], file_path: Option<&Path>) -> bool {
    let mut archive_depth = 0usize;
    for seg in segments {
        if matches!(seg, LocatorSegment::ArchiveEntry { .. }) {
            archive_depth += 1;
        } else {
            break;
        }
    }

    let raw_tail = &segments[archive_depth..];
    let (tail, utf8_span) = ads_reveal::strip_trailing_utf8_span(raw_tail);
    if archive_depth == 0 {
        match tail {
            [LocatorSegment::FileByteRange { .. }] => {
                let Some(path) = file_path else {
                    return false;
                };
                is_top_level_byte_range_format(path) || file_has_rtf_magic(path)
            }
            [
                LocatorSegment::SpreadsheetCell { sheet, .. },
                LocatorSegment::FileByteRange { .. },
            ] => sheet == "csv",
            [
                LocatorSegment::FileByteRange { .. },
                LocatorSegment::JsonPath { .. },
            ]
            | [
                LocatorSegment::JsonPath { .. }
                | LocatorSegment::SpreadsheetCell { .. }
                | LocatorSegment::DocumentPage { .. },
            ]
            | [
                LocatorSegment::JsonPath { .. } | LocatorSegment::DocumentPage { .. },
                LocatorSegment::FileByteRange { .. },
            ] => true,
            [LocatorSegment::DbRecord { schema, table, .. }] => {
                schema.as_deref() == Some("eml") && table == "headers"
            }
            _ => false,
        }
    } else {
        (tail.is_empty() && utf8_span.is_some())
            || matches!(tail, [LocatorSegment::FileByteRange { .. }])
            || matches!(
                tail,
                [
                    LocatorSegment::SpreadsheetCell { sheet, .. },
                    LocatorSegment::FileByteRange { .. },
                ] if sheet == "csv"
            )
            || matches!(
                tail,
                [
                    LocatorSegment::FileByteRange { .. },
                    LocatorSegment::JsonPath { .. },
                ] | [LocatorSegment::JsonPath { .. }
                    | LocatorSegment::SpreadsheetCell { .. }
                    | LocatorSegment::DocumentPage { .. },]
                    | [
                        LocatorSegment::JsonPath { .. } | LocatorSegment::DocumentPage { .. },
                        LocatorSegment::FileByteRange { .. },
                    ]
            )
            || matches!(
                tail,
                [LocatorSegment::DbRecord { schema, table, .. }]
                    if schema.as_deref() == Some("eml") && table == "headers"
            )
    }
}

fn is_top_level_byte_range_format(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "csv" | "tsv" | "tab" | "html" | "htm" | "xhtml" | "rtf"
    )
}

fn file_has_rtf_magic(path: &Path) -> bool {
    if !fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut head = [0u8; 64];
    let mut filled = 0usize;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    crate::rtf::is_rtf_magic(&head[..filled])
}

#[derive(Debug)]
pub(crate) struct FileRandomAccessSource {
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: Mutex<File>,
    len: u64,
}

impl FileRandomAccessSource {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let canonical = fs::canonicalize(path)?;
        let file = File::open(&canonical)?;
        let len = file.metadata()?.len();
        Ok(Self {
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
            len,
        })
    }
}

impl RandomAccessSource for FileRandomAccessSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max_len = usize::try_from((self.len - offset).min(buf.len() as u64)).unwrap_or(0);
        if max_len == 0 {
            return Ok(0);
        }
        #[cfg(unix)]
        {
            self.file.read_at(&mut buf[..max_len], offset)
        }
        #[cfg(not(unix))]
        {
            let mut guard = self
                .file
                .lock()
                .map_err(|_| io::Error::other("file mutex poisoned"))?;
            guard.seek(SeekFrom::Start(offset))?;
            guard.read(&mut buf[..max_len])
        }
    }
}

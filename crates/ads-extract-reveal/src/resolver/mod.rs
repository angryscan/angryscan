//! Format-aware read-only [`ads_reveal::LocatorResolver`] for all M2a formats.

mod container_resolver;
mod csv_resolver;
mod office_pdf_resolver;
mod structured;
mod verify_util;

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt};

use ads_mem::{
    AntiBombLimits, ContainerQuotaGuard, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities,
};
use ads_reveal::{
    DetectorCatalog, KeyLookup, LocatorResolver, REVEAL_CANCELLED_MESSAGE, ResolveLocatorRequest,
    ResolveOutcome, ResolvedContextMeta, SourceLocatorProvider, SourceProviderError,
};
use ads_types::{Locator, LocatorSegment};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

/// Default maximum bytes buffered into a private temporary file when staging sequential
/// non-`file://` sources for format-aware reveal (`256 MiB`).
pub const DEFAULT_MAX_REVEAL_STAGE_BYTES: u64 = 256 * 1024 * 1024;

const SOURCE_BYTE_READER_BLOCK_SIZE: usize = 64 * 1024;
const SOURCE_BYTE_READER_MAX_BLOCKS: usize = 64; // 64 * 64 KiB = 4 MiB max per reader

use ads_extract::context::ExtractContext;
use ads_extract::contracts::ExtractError;
use ads_extract::source::RandomAccessSource;

pub(crate) use container_resolver::is_docx_text_part;
use container_resolver::{
    BatchResolveContext, BatchZipCache, ResolveEnv, resolve_segments_recursive,
    resolve_segments_recursive_with_batch,
};
pub(crate) use csv_resolver::resolve_csv_encoding;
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
    max_reveal_stage_bytes: u64,
    stage_dir: Option<PathBuf>,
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
            max_reveal_stage_bytes: DEFAULT_MAX_REVEAL_STAGE_BYTES,
            stage_dir: None,
        }
    }

    /// Overrides the maximum bytes permitted for bounded sequential temp staging during remote reveal.
    #[must_use]
    pub const fn with_max_reveal_stage_bytes(mut self, max_bytes: u64) -> Self {
        self.max_reveal_stage_bytes = max_bytes;
        self
    }

    /// Overrides the [`MemoryGovernor`] used for container quotas and batch SST leases.
    #[must_use]
    pub fn with_governor(mut self, governor: Arc<MemoryGovernor>) -> Self {
        self.governor = governor;
        self
    }

    /// Configures a private directory (e.g. `<data_dir>/tmp`) for sequential remote reveal staging
    /// files, enforcing `0700` directory / `0600` file permissions on Unix and restricted owner
    /// DACL on Windows.
    #[must_use]
    pub fn with_stage_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.stage_dir = Some(dir.into());
        self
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

    fn supports_remote(&self, _source_uri: &str, name_hint: &Path, locator: &Locator) -> bool {
        supports_segments_remote(&locator.segments)
            || self
                .delegates
                .iter()
                .any(|d| d.supports(name_hint, locator))
    }

    fn resolve(
        &self,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        if let Some(uri) = req.source_uri.filter(|u| ads_reveal::is_non_file_uri(u)) {
            return self.resolve_remote_uri(uri, req, catalog, keys);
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
                    .as_deref()
                    .is_some_and(|p| p.supports(uri, req.locator))
            {
                return ads_reveal::resolve_with_source_provider(
                    req.source_provider.as_deref(),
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

    #[allow(clippy::too_many_lines)]
    fn resolve_batch(
        &self,
        requests: &[ResolveLocatorRequest<'_>],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        cancel: &dyn Fn() -> bool,
    ) -> Vec<ResolveOutcome> {
        if requests.is_empty() {
            return Vec::new();
        }
        if cancel() {
            return vec![
                ResolveOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE));
                requests.len()
            ];
        }

        let mut group_map: HashMap<BatchGroupKey, usize> = HashMap::new();
        let mut groups: Vec<(BatchGroupKey, Vec<usize>)> = Vec::new();
        for (idx, req) in requests.iter().enumerate() {
            let key = batch_group_key(req);
            if let Some(&group_idx) = group_map.get(&key) {
                groups[group_idx].1.push(idx);
            } else {
                let group_idx = groups.len();
                group_map.insert(key.clone(), group_idx);
                groups.push((key, vec![idx]));
            }
        }

        let mut outcomes: Vec<Option<ResolveOutcome>> = vec![None; requests.len()];

        'groups: for (group_key, indices) in groups {
            if cancel() {
                break;
            }

            // Strictly group-scoped state: opened source + ZIP/XLSX SST cache live only for
            // this loop iteration and are zeroized + dropped immediately on exit or cancel.
            // `cancel` is checked between groups, between items, during sequential staging, and
            // inside batch XLSX SST/worksheet XML parsing (`ExtractContext::cancel` remains `None`
            // because `LocatorResolver::resolve_batch` accepts non-`Send + Sync` `&dyn Fn() -> bool`).
            let group_has_structured = indices
                .iter()
                .any(|&i| !is_top_level_file_byte_range(&requests[i].locator.segments));
            let mut opened_source: Option<OpenedBatchSource> = None;
            let mut batch_zip: Option<BatchZipCache> = None;

            for idx in indices {
                if cancel() {
                    break 'groups;
                }
                let req = &requests[idx];
                let outcome = match &group_key {
                    BatchGroupKey::Remote { uri, .. } => self.resolve_remote_in_batch(
                        uri,
                        req,
                        group_has_structured,
                        catalog,
                        keys,
                        cancel,
                        &mut opened_source,
                        &mut batch_zip,
                    ),
                    BatchGroupKey::Local(local_path) => self.resolve_local_in_batch(
                        local_path,
                        req,
                        catalog,
                        keys,
                        cancel,
                        &mut opened_source,
                        &mut batch_zip,
                    ),
                };
                outcomes[idx] = Some(outcome);
            }

            drop(batch_zip);
            drop(opened_source);
        }

        outcomes
            .into_iter()
            .map(|opt| {
                opt.unwrap_or_else(|| {
                    ResolveOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE))
                })
            })
            .collect()
    }
}

/// Grouping key for [`FormatLocatorResolver::resolve_batch`].
///
/// Note: [`ResolveLocatorRequest`] intentionally does not carry `source_fingerprint`; because
/// `resolve_batch` is strictly single-call with zero cross-call caching, grouping by
/// `(uri, provider_ptr)` or canonical local path is safe within a single batch invocation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BatchGroupKey {
    Remote {
        uri: String,
        provider_ptr: Option<usize>,
    },
    Local(PathBuf),
}

fn batch_group_key(req: &ResolveLocatorRequest<'_>) -> BatchGroupKey {
    if let Some(uri) = req.source_uri.filter(|u| ads_reveal::is_non_file_uri(u)) {
        let provider_ptr = req
            .source_provider
            .as_ref()
            .map(|p| Arc::as_ptr(p).cast::<()>() as usize);
        return BatchGroupKey::Remote {
            uri: uri.to_owned(),
            provider_ptr,
        };
    }

    let raw_path = if req.file_path.as_os_str().is_empty() {
        req.source_uri
            .and_then(ads_reveal::parse_file_uri_to_path)
            .unwrap_or_default()
    } else {
        req.file_path.to_path_buf()
    };
    let canonical = if raw_path.as_os_str().is_empty() {
        raw_path
    } else {
        fs::canonicalize(&raw_path).unwrap_or(raw_path)
    };
    BatchGroupKey::Local(canonical)
}

enum OpenedBatchSource {
    RandomAccess {
        source: Arc<dyn RandomAccessSource>,
        head: [u8; 64],
        head_len: usize,
    },
    SliceOnly,
    IoError {
        message: String,
        allow_slice_fallback: bool,
    },
}

impl FormatLocatorResolver {
    fn resolve_with_remote_source(
        &self,
        source: &Arc<dyn RandomAccessSource>,
        name_hint: Option<&str>,
        env: ResolveEnv<'_>,
    ) -> ResolveOutcome {
        let ctx = self.make_resolve_context();
        resolve_segments_recursive(
            source,
            name_hint,
            &env.req.locator.segments,
            Vec::new(),
            &ctx,
            env,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_remote_uri(
        &self,
        uri: &str,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        let Some(provider) = req.source_provider.as_ref() else {
            return ResolveOutcome::UnsupportedLocator;
        };
        let virtual_path = ads_reveal::uri_name_hint_path(uri);
        if !self.supports_remote(uri, &virtual_path, req.locator) {
            return ads_reveal::resolve_with_source_provider(
                req.source_provider.as_deref(),
                uri,
                req,
                catalog,
                keys,
            );
        }

        // Preflight rule and master key before any remote I/O or temp staging.
        let (rule, master_key) = match verify_util::preflight_rule_and_key(req, catalog, keys) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };

        let env = ResolveEnv {
            req,
            rule,
            master_key: &master_key,
            delegates: &self.delegates,
            catalog,
            keys,
        };
        let name_hint = virtual_path.file_name().and_then(|n| n.to_str());
        let is_top_level_byte_range = is_top_level_file_byte_range(&req.locator.segments);
        let has_format_ext = is_top_level_byte_range_format(&virtual_path);

        // 1. Prefer random-access SourceByteReader when content_len + read_at are available.
        match provider.content_len(uri) {
            Ok(Some(total_len)) => {
                let source = Arc::new(SourceByteReader::new(
                    Arc::clone(provider),
                    uri.to_owned(),
                    total_len,
                ));
                let probe_result: io::Result<([u8; 64], usize)> = if total_len == 0 {
                    match provider.read_at(uri, 0, 0) {
                        Ok(Some(_)) => Ok(([0u8; 64], 0)),
                        Ok(None) | Err(SourceProviderError::UnsupportedLocator) => Err(
                            io::Error::new(io::ErrorKind::Unsupported, "read_at unsupported"),
                        ),
                        Err(SourceProviderError::Io(msg)) => Err(io::Error::other(msg)),
                    }
                } else {
                    let mut head = [0u8; 64];
                    read_head_from_source(&*source, &mut head).map(|filled| (head, filled))
                };

                match probe_result {
                    Ok((head, filled)) => {
                        if is_top_level_byte_range
                            && !has_format_ext
                            && !ads_extract::rtf::is_rtf_magic(&head[..filled])
                        {
                            return ads_reveal::resolve_with_source_provider(
                                req.source_provider.as_deref(),
                                uri,
                                req,
                                catalog,
                                keys,
                            );
                        }
                        let ra_source: Arc<dyn RandomAccessSource> = source;
                        return self.resolve_with_remote_source(&ra_source, name_hint, env);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Unsupported => {}
                    Err(_) if is_top_level_byte_range && !has_format_ext => {
                        return ads_reveal::resolve_with_source_provider(
                            req.source_provider.as_deref(),
                            uri,
                            req,
                            catalog,
                            keys,
                        );
                    }
                    Err(err) => return ResolveOutcome::IoError(err.to_string()),
                }
            }
            Ok(None) | Err(SourceProviderError::UnsupportedLocator) => {}
            Err(SourceProviderError::Io(_)) if is_top_level_byte_range && !has_format_ext => {
                return ads_reveal::resolve_with_source_provider(
                    req.source_provider.as_deref(),
                    uri,
                    req,
                    catalog,
                    keys,
                );
            }
            Err(SourceProviderError::Io(msg)) => return ResolveOutcome::IoError(msg),
        }

        // 2. Fallback to bounded sequential temp staging when open_sequential is available.
        match provider.open_sequential(uri) {
            Ok(Some(mut reader)) => {
                let staged = if is_top_level_byte_range && !has_format_ext {
                    // Probe first 64 bytes directly from stream before staging to disk.
                    let mut head = [0u8; 64];
                    let Ok(filled) = read_head_from_reader(&mut *reader, &mut head) else {
                        drop(reader);
                        return ads_reveal::resolve_with_source_provider(
                            req.source_provider.as_deref(),
                            uri,
                            req,
                            catalog,
                            keys,
                        );
                    };
                    if !ads_extract::rtf::is_rtf_magic(&head[..filled]) {
                        drop(reader);
                        return ads_reveal::resolve_with_source_provider(
                            req.source_provider.as_deref(),
                            uri,
                            req,
                            catalog,
                            keys,
                        );
                    }
                    let mut chained = io::Cursor::new(&head[..filled]).chain(reader);
                    match stage_sequential_to_temp(
                        &mut chained,
                        self.max_reveal_stage_bytes,
                        self.stage_dir.as_deref(),
                        &|| false,
                    ) {
                        Ok(s) => s,
                        Err(msg) => return ResolveOutcome::IoError(msg),
                    }
                } else {
                    match stage_sequential_to_temp(
                        &mut *reader,
                        self.max_reveal_stage_bytes,
                        self.stage_dir.as_deref(),
                        &|| false,
                    ) {
                        Ok(s) => s,
                        Err(msg) => return ResolveOutcome::IoError(msg),
                    }
                };
                let source: Arc<dyn RandomAccessSource> = Arc::new(staged);
                return self.resolve_with_remote_source(&source, name_hint, env);
            }
            Ok(None) | Err(SourceProviderError::UnsupportedLocator) => {}
            Err(SourceProviderError::Io(_)) if is_top_level_byte_range && !has_format_ext => {
                return ads_reveal::resolve_with_source_provider(
                    req.source_provider.as_deref(),
                    uri,
                    req,
                    catalog,
                    keys,
                );
            }
            Err(SourceProviderError::Io(msg)) => return ResolveOutcome::IoError(msg),
        }

        // 3. Fast path for DbRecord / slice-only providers.
        ads_reveal::resolve_with_source_provider(
            req.source_provider.as_deref(),
            uri,
            req,
            catalog,
            keys,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_local_in_batch(
        &self,
        local_path: &Path,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        cancel: &dyn Fn() -> bool,
        opened_source: &mut Option<OpenedBatchSource>,
        batch_zip: &mut Option<BatchZipCache>,
    ) -> ResolveOutcome {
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
                    .as_deref()
                    .is_some_and(|p| p.supports(uri, req.locator))
            {
                return ads_reveal::resolve_with_source_provider(
                    req.source_provider.as_deref(),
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

        if opened_source.is_none() {
            let open_path = if local_path.as_os_str().is_empty() {
                effective_path
            } else {
                local_path
            };
            *opened_source = Some(match FileRandomAccessSource::open(open_path) {
                Ok(src) => {
                    let source: Arc<dyn RandomAccessSource> = Arc::new(src);
                    OpenedBatchSource::RandomAccess {
                        source,
                        head: [0u8; 64],
                        head_len: 0,
                    }
                }
                Err(err) => OpenedBatchSource::IoError {
                    message: err.to_string(),
                    allow_slice_fallback: false,
                },
            });
        }

        let source = match opened_source.as_ref().expect("initialized above") {
            OpenedBatchSource::RandomAccess { source, .. } => source,
            OpenedBatchSource::IoError { message, .. } => {
                return ResolveOutcome::IoError(message.clone());
            }
            OpenedBatchSource::SliceOnly => return ResolveOutcome::UnsupportedLocator,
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
        resolve_segments_recursive_with_batch(
            source,
            name_hint,
            &req.locator.segments,
            Vec::new(),
            &ctx,
            env,
            BatchResolveContext {
                zip_slot: batch_zip,
                stage_dir: self.stage_dir.as_deref(),
                cancel,
            },
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn resolve_remote_in_batch(
        &self,
        uri: &str,
        req: &ResolveLocatorRequest<'_>,
        group_has_structured: bool,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        cancel: &dyn Fn() -> bool,
        opened_source: &mut Option<OpenedBatchSource>,
        batch_zip: &mut Option<BatchZipCache>,
    ) -> ResolveOutcome {
        let Some(provider) = req.source_provider.as_ref() else {
            return ResolveOutcome::UnsupportedLocator;
        };
        let virtual_path = ads_reveal::uri_name_hint_path(uri);
        if !self.supports_remote(uri, &virtual_path, req.locator) {
            return ads_reveal::resolve_with_source_provider(
                req.source_provider.as_deref(),
                uri,
                req,
                catalog,
                keys,
            );
        }

        let (rule, master_key) = match verify_util::preflight_rule_and_key(req, catalog, keys) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };

        let is_top_level_byte_range = is_top_level_file_byte_range(&req.locator.segments);
        let has_format_ext = is_top_level_byte_range_format(&virtual_path);

        if opened_source.is_none() {
            *opened_source = Some(self.open_remote_batch_source(
                provider,
                uri,
                group_has_structured,
                has_format_ext,
                cancel,
            ));
        }

        match opened_source.as_ref().expect("initialized above") {
            OpenedBatchSource::RandomAccess {
                source,
                head,
                head_len,
            } => {
                if is_top_level_byte_range
                    && !has_format_ext
                    && !ads_extract::rtf::is_rtf_magic(&head[..*head_len])
                {
                    return ads_reveal::resolve_with_source_provider(
                        req.source_provider.as_deref(),
                        uri,
                        req,
                        catalog,
                        keys,
                    );
                }
                let ctx = self.make_resolve_context();
                let name_hint = virtual_path.file_name().and_then(|n| n.to_str());
                let env = ResolveEnv {
                    req,
                    rule,
                    master_key: &master_key,
                    delegates: &self.delegates,
                    catalog,
                    keys,
                };
                resolve_segments_recursive_with_batch(
                    source,
                    name_hint,
                    &req.locator.segments,
                    Vec::new(),
                    &ctx,
                    env,
                    BatchResolveContext {
                        zip_slot: batch_zip,
                        stage_dir: self.stage_dir.as_deref(),
                        cancel,
                    },
                )
            }
            OpenedBatchSource::SliceOnly => ads_reveal::resolve_with_source_provider(
                req.source_provider.as_deref(),
                uri,
                req,
                catalog,
                keys,
            ),
            OpenedBatchSource::IoError {
                message,
                allow_slice_fallback,
            } => {
                if *allow_slice_fallback && is_top_level_byte_range && !has_format_ext {
                    return ads_reveal::resolve_with_source_provider(
                        req.source_provider.as_deref(),
                        uri,
                        req,
                        catalog,
                        keys,
                    );
                }
                ResolveOutcome::IoError(message.clone())
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn open_remote_batch_source(
        &self,
        provider: &Arc<dyn SourceLocatorProvider>,
        uri: &str,
        group_has_structured: bool,
        has_format_ext: bool,
        cancel: &dyn Fn() -> bool,
    ) -> OpenedBatchSource {
        if cancel() {
            return OpenedBatchSource::IoError {
                message: String::from(REVEAL_CANCELLED_MESSAGE),
                allow_slice_fallback: false,
            };
        }

        // 1. Prefer random-access SourceByteReader when content_len + read_at are available.
        match provider.content_len(uri) {
            Ok(Some(total_len)) => {
                let source = Arc::new(SourceByteReader::new(
                    Arc::clone(provider),
                    uri.to_owned(),
                    total_len,
                ));
                let probe_result: io::Result<([u8; 64], usize)> = if total_len == 0 {
                    match provider.read_at(uri, 0, 0) {
                        Ok(Some(_)) => Ok(([0u8; 64], 0)),
                        Ok(None) | Err(SourceProviderError::UnsupportedLocator) => Err(
                            io::Error::new(io::ErrorKind::Unsupported, "read_at unsupported"),
                        ),
                        Err(SourceProviderError::Io(msg)) => Err(io::Error::other(msg)),
                    }
                } else {
                    let mut head = [0u8; 64];
                    read_head_from_source(&*source, &mut head).map(|filled| (head, filled))
                };

                match probe_result {
                    Ok((head, head_len)) => {
                        return OpenedBatchSource::RandomAccess {
                            source,
                            head,
                            head_len,
                        };
                    }
                    Err(err) if err.kind() == io::ErrorKind::Unsupported => {}
                    Err(err) => {
                        return OpenedBatchSource::IoError {
                            message: err.to_string(),
                            allow_slice_fallback: true,
                        };
                    }
                }
            }
            Ok(None) | Err(SourceProviderError::UnsupportedLocator) => {}
            Err(SourceProviderError::Io(msg)) => {
                return OpenedBatchSource::IoError {
                    message: msg,
                    allow_slice_fallback: true,
                };
            }
        }

        if cancel() {
            return OpenedBatchSource::IoError {
                message: String::from(REVEAL_CANCELLED_MESSAGE),
                allow_slice_fallback: false,
            };
        }

        // 2. Fallback to bounded sequential temp staging into private stage_dir.
        match provider.open_sequential(uri) {
            Ok(Some(mut reader)) => {
                let mut head = [0u8; 64];
                let head_len = match read_head_from_reader(&mut *reader, &mut head) {
                    Ok(filled) => filled,
                    Err(err) => {
                        drop(reader);
                        if !group_has_structured && !has_format_ext {
                            return OpenedBatchSource::SliceOnly;
                        }
                        return OpenedBatchSource::IoError {
                            message: err.to_string(),
                            allow_slice_fallback: true,
                        };
                    }
                };

                if !group_has_structured
                    && !has_format_ext
                    && !ads_extract::rtf::is_rtf_magic(&head[..head_len])
                {
                    drop(reader);
                    return OpenedBatchSource::SliceOnly;
                }

                let mut chained = io::Cursor::new(&head[..head_len]).chain(reader);
                let staged_res = stage_sequential_to_temp(
                    &mut chained,
                    self.max_reveal_stage_bytes,
                    self.stage_dir.as_deref(),
                    cancel,
                );

                match staged_res {
                    Ok(staged) => OpenedBatchSource::RandomAccess {
                        source: Arc::new(staged),
                        head,
                        head_len,
                    },
                    Err(msg) => OpenedBatchSource::IoError {
                        message: msg,
                        allow_slice_fallback: false,
                    },
                }
            }
            Ok(None) | Err(SourceProviderError::UnsupportedLocator) => OpenedBatchSource::SliceOnly,
            Err(SourceProviderError::Io(msg)) => OpenedBatchSource::IoError {
                message: msg,
                allow_slice_fallback: true,
            },
        }
    }
}

fn is_top_level_file_byte_range(segments: &[LocatorSegment]) -> bool {
    if matches!(segments.first(), Some(LocatorSegment::ArchiveEntry { .. })) {
        return false;
    }
    let (tail, _) = ads_reveal::strip_trailing_utf8_span(segments);
    matches!(tail, [LocatorSegment::FileByteRange { .. }])
}

fn supports_segments_remote(segments: &[LocatorSegment]) -> bool {
    if is_top_level_file_byte_range(segments) {
        return true;
    }
    supports_segments(segments, None)
}

fn read_head_from_source(source: &dyn RandomAccessSource, head: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < head.len() {
        match source.read_at(filled as u64, &mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
}

fn read_head_from_reader(reader: &mut dyn Read, head: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while filled < head.len() {
        match reader.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(filled)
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
    ads_extract::rtf::is_rtf_magic(&head[..filled])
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
        Ok(Self::from_file(file, len))
    }

    pub(crate) fn from_file(file: File, len: u64) -> Self {
        Self {
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: Mutex::new(file),
            len,
        }
    }
}

struct BlockLruEntry {
    last_used: u64,
    data: Arc<Zeroizing<Vec<u8>>>,
}

struct BlockLruState {
    tick: u64,
    blocks: HashMap<u64, BlockLruEntry>,
}

impl BlockLruState {
    fn new() -> Self {
        Self {
            tick: 0,
            blocks: HashMap::new(),
        }
    }

    fn get(&mut self, block_index: u64) -> Option<Arc<Zeroizing<Vec<u8>>>> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let entry = self.blocks.get_mut(&block_index)?;
        entry.last_used = tick;
        Some(Arc::clone(&entry.data))
    }

    fn insert(&mut self, block_index: u64, data: Arc<Zeroizing<Vec<u8>>>) {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if !self.blocks.contains_key(&block_index)
            && self.blocks.len() >= SOURCE_BYTE_READER_MAX_BLOCKS
        {
            if let Some((&evict_key, _)) = self.blocks.iter().min_by_key(|(_, e)| e.last_used) {
                self.blocks.remove(&evict_key);
            }
        }
        self.blocks.insert(
            block_index,
            BlockLruEntry {
                last_used: tick,
                data,
            },
        );
    }
}

/// Thread-safe [`RandomAccessSource`] backed by a remote [`SourceLocatorProvider::read_at`]
/// with a 64 KiB read-ahead LRU block cache (bounded to `<= 4 MiB` per object).
pub struct SourceByteReader {
    provider: Arc<dyn SourceLocatorProvider>,
    uri: String,
    total_len: u64,
    cache: Mutex<BlockLruState>,
}

impl fmt::Debug for SourceByteReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceByteReader")
            .field("provider", &self.provider.provider_name())
            .field("uri", &self.uri)
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

impl SourceByteReader {
    /// Creates a [`SourceByteReader`] over `provider` for `uri` with known `total_len`.
    #[must_use]
    pub fn new(provider: Arc<dyn SourceLocatorProvider>, uri: String, total_len: u64) -> Self {
        Self {
            provider,
            uri,
            total_len,
            cache: Mutex::new(BlockLruState::new()),
        }
    }

    fn load_block(&self, block_index: u64) -> io::Result<Arc<Zeroizing<Vec<u8>>>> {
        {
            let mut guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = guard.get(block_index) {
                return Ok(hit);
            }
        }

        let block_start = block_index.saturating_mul(SOURCE_BYTE_READER_BLOCK_SIZE as u64);
        if block_start >= self.total_len {
            return Ok(Arc::new(Zeroizing::new(Vec::new())));
        }
        let want = usize::try_from(
            (self.total_len - block_start).min(SOURCE_BYTE_READER_BLOCK_SIZE as u64),
        )
        .unwrap_or(SOURCE_BYTE_READER_BLOCK_SIZE);

        let mut block = Zeroizing::new(Vec::with_capacity(want));
        while block.len() < want {
            let cur_off = block_start.saturating_add(block.len() as u64);
            let rem = want - block.len();
            let chunk = self
                .provider
                .read_at(&self.uri, cur_off, rem)
                .map_err(|e| match e {
                    SourceProviderError::UnsupportedLocator => {
                        io::Error::new(io::ErrorKind::Unsupported, e.to_string())
                    }
                    SourceProviderError::Io(msg) => io::Error::other(msg),
                })?
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "source provider does not support read_at",
                    )
                })?;
            if chunk.is_empty() {
                break;
            }
            let take = chunk.len().min(rem);
            block.extend_from_slice(&chunk[..take]);
        }

        let arc = Arc::new(block);
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(block_index, Arc::clone(&arc));
        Ok(arc)
    }
}

impl RandomAccessSource for SourceByteReader {
    fn len(&self) -> u64 {
        self.total_len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.total_len || buf.is_empty() {
            return Ok(0);
        }
        let max_total =
            usize::try_from((self.total_len - offset).min(buf.len() as u64)).unwrap_or(0);
        if max_total == 0 {
            return Ok(0);
        }

        let mut written = 0usize;
        while written < max_total {
            let cur_off = offset.saturating_add(written as u64);
            let block_index = cur_off / (SOURCE_BYTE_READER_BLOCK_SIZE as u64);
            let block_offset =
                usize::try_from(cur_off % (SOURCE_BYTE_READER_BLOCK_SIZE as u64)).unwrap_or(0);
            let block = self.load_block(block_index)?;
            let slice: &[u8] = &block;
            if block_offset >= slice.len() {
                break;
            }
            let avail = slice.len() - block_offset;
            let to_copy = avail.min(max_total - written);
            buf[written..written + to_copy]
                .copy_from_slice(&slice[block_offset..block_offset + to_copy]);
            written += to_copy;
        }
        Ok(written)
    }
}

#[derive(Debug)]
struct StagedTempFileSource {
    inner: FileRandomAccessSource,
    _temp: NamedTempFile,
}

impl RandomAccessSource for StagedTempFileSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
}

pub(crate) fn ensure_private_stage_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "private reveal stage dir '{}' must be a real directory (not a symlink)",
                    dir.display()
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|e| format!("failed to create private reveal stage dir: {e}"))?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)
                    .map_err(|e| format!("failed to create private reveal stage dir: {e}"))?;
            }
            let created_meta = fs::symlink_metadata(dir)
                .map_err(|e| format!("failed to stat private reveal stage dir: {e}"))?;
            if created_meta.file_type().is_symlink() || !created_meta.file_type().is_dir() {
                return Err(format!(
                    "private reveal stage dir '{}' must be a real directory (not a symlink)",
                    dir.display()
                ));
            }
        }
        Err(err) => {
            return Err(format!("failed to inspect private reveal stage dir: {err}"));
        }
    }

    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed to set 0700 permissions on reveal stage dir: {e}"))?;

    #[cfg(windows)]
    ads_reveal::set_restricted_file_dacl(dir)
        .map_err(|e| format!("failed to restrict Windows DACL on reveal stage dir: {e}"))?;

    Ok(())
}

pub(crate) fn create_private_stage_file(
    stage_dir: Option<&Path>,
    prefix: &str,
) -> Result<NamedTempFile, String> {
    let tmp = if let Some(dir) = stage_dir {
        ensure_private_stage_dir(dir)?;
        tempfile::Builder::new()
            .prefix(prefix)
            .tempfile_in(dir)
            .map_err(|e| format!("failed to create private reveal stage file: {e}"))?
    } else {
        tempfile::Builder::new()
            .prefix(prefix)
            .tempfile()
            .map_err(|e| format!("failed to create private reveal stage file: {e}"))?
    };

    #[cfg(unix)]
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to set 0600 permissions on reveal stage file: {e}"))?;

    #[cfg(windows)]
    ads_reveal::set_restricted_file_dacl(tmp.path())
        .map_err(|e| format!("failed to restrict Windows DACL on reveal stage file: {e}"))?;

    Ok(tmp)
}

fn stage_sequential_to_temp(
    reader: &mut dyn Read,
    max_bytes: u64,
    stage_dir: Option<&Path>,
    cancel: &dyn Fn() -> bool,
) -> Result<StagedTempFileSource, String> {
    let mut tmp = create_private_stage_file(stage_dir, "ads-reveal-stage-")?;

    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut total_written = 0u64;
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        if cancel() {
            return Err(String::from(REVEAL_CANCELLED_MESSAGE));
        }
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("sequential reveal read failed: {err}")),
        };
        total_written = total_written.saturating_add(n as u64);
        if total_written > max_bytes {
            return Err(format!(
                "sequential reveal staging exceeded limit of {max_bytes} bytes"
            ));
        }
        tmp.as_file_mut()
            .write_all(&buf[..n])
            .map_err(|e| format!("sequential reveal stage write failed: {e}"))?;
    }
    tmp.as_file_mut()
        .flush()
        .map_err(|e| format!("sequential reveal stage flush failed: {e}"))?;
    let read_file = tmp
        .reopen()
        .map_err(|e| format!("failed to reopen sequential reveal stage file: {e}"))?;
    Ok(StagedTempFileSource {
        inner: FileRandomAccessSource::from_file(read_file, total_written),
        _temp: tmp,
    })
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

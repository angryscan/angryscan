//! Format-aware read-only [`ads_reveal::LocatorResolver`] for all M2a formats.

mod container_resolver;
mod csv_resolver;
mod office_pdf_resolver;
mod structured;
mod verify_util;

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::FileExt;

use ads_mem::{
    AntiBombLimits, ContainerQuotaGuard, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities,
};
use ads_reveal::{
    DetectorCatalog, KeyLookup, LocatorResolver, ResolveLocatorRequest, ResolveOutcome,
};
use ads_types::{Locator, LocatorSegment};

use crate::context::ExtractContext;
use crate::source::RandomAccessSource;

use container_resolver::resolve_segments_recursive;
pub(crate) use container_resolver::is_docx_text_part;
pub(crate) use csv_resolver::resolve_csv_encoding;
pub(crate) use verify_util::{
    CatalogRule, decode_without_bom, lookup_rule, verify_raw_slice_in_window,
    verify_utf8_span_window,
};

/// Read-only format-aware [`LocatorResolver`] supporting all M2a formats (`CSV`/`TSV`, `JSONL`,
/// `JSON`, `YAML`, `XML`, `HTML`, `XLSX`, `ODS`, `DOCX`, `ODT`, `PPTX`, `ODP`, `PDF`, and
/// archives).
#[derive(Debug, Clone)]
pub struct FormatLocatorResolver {
    governor: Arc<MemoryGovernor>,
    limits: AntiBombLimits,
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
        Self { governor, limits }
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
    pub fn resolve_with_source(
        &self,
        source: Arc<dyn RandomAccessSource>,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        if !supports_segments(&req.locator.segments, Some(req.file_path)) {
            return ResolveOutcome::UnsupportedLocator;
        }
        let (rule, master_key) = match verify_util::preflight_rule_and_key(req, catalog, keys) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };
        let ctx = self.make_resolve_context();
        let name_hint = req.file_path.file_name().and_then(|n| n.to_str());
        resolve_segments_recursive(
            source,
            name_hint,
            &req.locator.segments,
            Vec::new(),
            &ctx,
            req,
            rule,
            &master_key,
        )
    }
}

impl LocatorResolver for FormatLocatorResolver {
    fn resolver_name(&self) -> &'static str {
        "ads-extract-format-resolver"
    }

    fn supports(&self, file_path: &Path, locator: &Locator) -> bool {
        supports_segments(&locator.segments, Some(file_path))
    }

    fn resolve(
        &self,
        req: &ResolveLocatorRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
    ) -> ResolveOutcome {
        if !supports_segments(&req.locator.segments, Some(req.file_path)) {
            return ResolveOutcome::UnsupportedLocator;
        }
        let (rule, master_key) = match verify_util::preflight_rule_and_key(req, catalog, keys) {
            Ok(v) => v,
            Err(outcome) => return *outcome,
        };

        let source = match FileRandomAccessSource::open(req.file_path) {
            Ok(src) => Arc::new(src),
            Err(err) => return ResolveOutcome::IoError(err.to_string()),
        };

        let ctx = self.make_resolve_context();
        let name_hint = req.file_path.file_name().and_then(|n| n.to_str());
        resolve_segments_recursive(
            source,
            name_hint,
            &req.locator.segments,
            Vec::new(),
            &ctx,
            req,
            rule,
            &master_key,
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

    let tail = &segments[archive_depth..];
    if archive_depth == 0 {
        match tail {
            [LocatorSegment::FileByteRange { .. }] => {
                let Some(path) = file_path else {
                    return false;
                };
                is_top_level_byte_range_format(path)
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
            _ => false,
        }
    } else {
        matches!(tail, [LocatorSegment::FileByteRange { .. }])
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
                ] | [
                    LocatorSegment::JsonPath { .. }
                    | LocatorSegment::SpreadsheetCell { .. }
                    | LocatorSegment::DocumentPage { .. },
                ] | [
                    LocatorSegment::JsonPath { .. } | LocatorSegment::DocumentPage { .. },
                    LocatorSegment::FileByteRange { .. },
                ]
            )
    }
}

fn is_top_level_byte_range_format(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "csv" | "tsv" | "html" | "htm" | "xhtml"
    )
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

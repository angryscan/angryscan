//! Streaming `XLSX` extractor (`builtin.xlsx`) with bounded `SharedStringTable` (`SpillToDisk`),
//! parallel `&self` `ZipArchive` sheet reading bounded by `cpu_threads`, and `FastScan` pushdown.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};

use ads_mem::{BufferLease, LeaseOutcome, MemoryProfile};
use ads_sink::{SkipReason, StructuralUnit};
use ads_types::LocatorSegment;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use super::{classify_quota_xml_error, has_xml_ext};
use crate::archive::{CONTAINER_PROBE_PRIORITY, ContainerQuotaState};
use crate::context::{CpuThreadPermit, ExtractContext};
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::office::{
    ByteCountingReader, CanonicalTextSink, CanonicalTextStreamEmitter, FastScanConfig,
    MAX_XML_DEPTH, OoxmlKind, decode_attr_value, emit_zip_embeddings, emit_zip_raster_media,
    find_zip_entry, is_supported_zip_entry, map_xml_error, natural_entry_cmp, open_office_zip,
    probe_ooxml_kind, resolve_xml_text_event, select_fast_scan_indices,
};
use crate::source::{ExtractInput, ProbeInfo};
use crate::structured::looks_like_header_row;
use crate::zip::{ZipArchive, ZipEntryMeta};

const XLSX_EXTENSIONS: &[&str] = &["xlsx", "xlsm", "xltx", "xltm"];
const XLSX_MIMES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-excel.sheet.macroenabled.12",
];

const INITIAL_SST_LEASE_BYTES: u64 = 4096;
const SST_LRU_MAX_ENTRIES: usize = 256;
const SST_LRU_MAX_BYTES: usize = 64 * 1024;
const SST_MAX_CACHED_ITEM_BYTES: usize = 8 * 1024;
const MAX_PARALLEL_XLSX_WORKERS: usize = 4;

enum SstLoadError {
    Extract(ExtractError),
    Xml(quick_xml::Error),
}

impl From<ExtractError> for SstLoadError {
    fn from(err: ExtractError) -> Self {
        Self::Extract(err)
    }
}

impl From<io::Error> for SstLoadError {
    fn from(err: io::Error) -> Self {
        Self::Extract(ExtractError::from(err))
    }
}

impl From<ads_mem::PoolError> for SstLoadError {
    fn from(err: ads_mem::PoolError) -> Self {
        Self::Extract(ExtractError::from(err))
    }
}

/// Compact offset table supporting `u32` (4 bytes/entry) up to 4 GiB and `u64` above.
#[derive(Debug)]
enum OffsetIndex {
    U32(Vec<u32>),
    U64(Vec<u64>),
}

impl OffsetIndex {
    fn new() -> Self {
        Self::U32(vec![0])
    }

    fn count(&self) -> usize {
        match self {
            Self::U32(v) => v.len().saturating_sub(1),
            Self::U64(v) => v.len().saturating_sub(1),
        }
    }

    fn byte_size(&self) -> usize {
        match self {
            Self::U32(v) => v.len().saturating_mul(std::mem::size_of::<u32>()),
            Self::U64(v) => v.len().saturating_mul(std::mem::size_of::<u64>()),
        }
    }

    fn total_bytes(&self) -> u64 {
        match self {
            Self::U32(v) => u64::from(*v.last().unwrap_or(&0)),
            Self::U64(v) => *v.last().unwrap_or(&0),
        }
    }

    fn push_end(&mut self, next_end: u64) {
        match self {
            Self::U32(v) => {
                if let Ok(val) = u32::try_from(next_end) {
                    v.push(val);
                } else {
                    let mut upgraded: Vec<u64> = v.iter().map(|&x| u64::from(x)).collect();
                    upgraded.push(next_end);
                    *self = Self::U64(upgraded);
                }
            }
            Self::U64(v) => v.push(next_end),
        }
    }

    fn range(&self, idx: usize) -> Option<(u64, u64)> {
        match self {
            Self::U32(v) => {
                let s = *v.get(idx)?;
                let e = *v.get(idx + 1)?;
                Some((u64::from(s), u64::from(e)))
            }
            Self::U64(v) => {
                let s = *v.get(idx)?;
                let e = *v.get(idx + 1)?;
                Some((s, e))
            }
        }
    }
}

#[derive(Debug, Default)]
struct LruStringCache {
    map: HashMap<usize, String>,
    order: VecDeque<usize>,
    total_bytes: usize,
}

impl LruStringCache {
    fn get(&mut self, idx: usize) -> Option<String> {
        let val = self.map.get(&idx)?.clone();
        self.order.retain(|&k| k != idx);
        self.order.push_back(idx);
        Some(val)
    }

    fn insert(&mut self, idx: usize, val: &str) {
        if val.len() > SST_MAX_CACHED_ITEM_BYTES {
            return;
        }
        if let Some(old) = self.map.insert(idx, val.to_owned()) {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
            self.order.retain(|&k| k != idx);
        }
        self.total_bytes = self.total_bytes.saturating_add(val.len());
        self.order.push_back(idx);

        while self.map.len() > SST_LRU_MAX_ENTRIES || self.total_bytes > SST_LRU_MAX_BYTES {
            let Some(evict_idx) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&evict_idx) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.len());
            }
        }
    }
}

enum SstBacking {
    InMemory {
        arena: String,
        lease: Option<BufferLease>,
    },
    SpilledWriting {
        writer: BufWriter<File>,
    },
    SpilledReady {
        #[cfg(unix)]
        file: File,
        #[cfg(not(unix))]
        file: Mutex<File>,
        cache: Mutex<LruStringCache>,
    },
}

/// Bounded `xl/sharedStrings.xml` table backed by `PoolKind::ContainerState` (`ChildBudget`)
/// with transparent `SpillToDisk` into an anonymous temp file and a small LRU cache.
pub struct SharedStringTable {
    offsets: OffsetIndex,
    backing: SstBacking,
}

impl std::fmt::Debug for SharedStringTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedStringTable")
            .field("len", &self.len())
            .field("is_spilled", &self.is_spilled())
            .field("total_string_bytes", &self.offsets.total_bytes())
            .finish_non_exhaustive()
    }
}

impl SharedStringTable {
    /// Creates an empty [`SharedStringTable`].
    #[must_use]
    pub fn empty() -> Self {
        Self {
            offsets: OffsetIndex::new(),
            backing: SstBacking::InMemory {
                arena: String::new(),
                lease: None,
            },
        }
    }

    /// Streams `xl/sharedStrings.xml` from `reader` under `ctx`'s `ChildBudget`,
    /// spilling transparently to an anonymous temp file if `ContainerState` quota is exceeded.
    pub fn from_xml_reader<R: Read>(
        reader: &mut R,
        ctx: &ExtractContext<'_>,
    ) -> Result<Self, ExtractError> {
        Self::from_xml_reader_inner(reader, ctx).map_err(|err| match err {
            SstLoadError::Extract(e) => e,
            SstLoadError::Xml(e) => map_xml_error(e),
        })
    }

    fn from_xml_reader_inner<R: Read>(
        reader: &mut R,
        ctx: &ExtractContext<'_>,
    ) -> Result<Self, SstLoadError> {
        let initial_lease = match ctx
            .governor
            .try_acquire_child_budget(ctx.depth, INITIAL_SST_LEASE_BYTES)?
            .into_outcome()
        {
            LeaseOutcome::InMemory(lease) => Some(lease),
            LeaseOutcome::SpillToDisk => None,
        };

        let mut table = if let Some(lease) = initial_lease {
            Self {
                offsets: OffsetIndex::new(),
                backing: SstBacking::InMemory {
                    arena: String::new(),
                    lease: Some(lease),
                },
            }
        } else {
            let file = tempfile::tempfile()?;
            Self {
                offsets: OffsetIndex::new(),
                backing: SstBacking::SpilledWriting {
                    writer: BufWriter::new(file),
                },
            }
        };

        let buf_reader = BufReader::with_capacity(64 * 1024, reader);
        let mut xml = Reader::from_reader(buf_reader);
        xml.config_mut().check_end_names = true;

        let mut buf = Vec::with_capacity(4096);
        let mut parser = SstXmlParser::default();
        let mut event_count = 0usize;

        loop {
            if event_count % 256 == 0 {
                ctx.check_cancelled()?;
            }
            event_count = event_count.wrapping_add(1);
            buf.clear();
            match xml.read_event_into(&mut buf) {
                Ok(Event::Eof) => break,
                Ok(ev) => parser.handle_event(&ev, xml.decoder(), &mut table, ctx)?,
                Err(err) => {
                    ctx.check_cancelled()?;
                    return Err(SstLoadError::Xml(err));
                }
            }
        }

        table.finish()?;
        Ok(table)
    }

    /// Returns `true` if string storage spilled to an anonymous temp file.
    #[must_use]
    pub const fn is_spilled(&self) -> bool {
        matches!(
            self.backing,
            SstBacking::SpilledWriting { .. } | SstBacking::SpilledReady { .. }
        )
    }

    /// Returns the number of shared strings in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.offsets.count()
    }

    /// Returns `true` if the table contains zero strings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Retrieves shared string at 0-based `idx`.
    pub fn get(&self, idx: usize) -> Result<Option<Cow<'_, str>>, ExtractError> {
        let Some((start, end)) = self.offsets.range(idx) else {
            return Ok(None);
        };
        if start == end {
            return Ok(Some(Cow::Borrowed("")));
        }

        match &self.backing {
            SstBacking::InMemory { arena, .. } => {
                let s = usize::try_from(start).map_err(|_| {
                    ExtractError::Corrupt(String::from("shared string offset overflow"))
                })?;
                let e = usize::try_from(end).map_err(|_| {
                    ExtractError::Corrupt(String::from("shared string offset overflow"))
                })?;
                let slice = arena.get(s..e).ok_or_else(|| {
                    ExtractError::Corrupt(String::from("shared string offset out of bounds"))
                })?;
                Ok(Some(Cow::Borrowed(slice)))
            }
            SstBacking::SpilledReady { file, cache } => {
                if let Some(hit) = cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(idx)
                {
                    return Ok(Some(Cow::Owned(hit)));
                }
                let len = usize::try_from(end - start).map_err(|_| {
                    ExtractError::Corrupt(String::from("shared string length exceeds usize"))
                })?;
                let mut raw = vec![0u8; len];
                read_exact_file_at(file, start, &mut raw)?;
                let text = String::from_utf8(raw).map_err(|e| {
                    ExtractError::Corrupt(format!("invalid UTF-8 in spilled SST: {e}"))
                })?;
                cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(idx, &text);
                Ok(Some(Cow::Owned(text)))
            }
            SstBacking::SpilledWriting { .. } => Err(ExtractError::Corrupt(String::from(
                "SharedStringTable queried before finish()",
            ))),
        }
    }

    fn push_str(&mut self, value: &str, ctx: &ExtractContext<'_>) -> Result<(), ExtractError> {
        let next_end = self
            .offsets
            .total_bytes()
            .saturating_add(u64::try_from(value.len()).unwrap_or(u64::MAX));

        match &mut self.backing {
            SstBacking::InMemory { arena, lease } => {
                let needed_ram = u64::try_from(
                    arena
                        .len()
                        .saturating_add(value.len())
                        .saturating_add(self.offsets.byte_size())
                        .saturating_add(16),
                )
                .unwrap_or(u64::MAX);
                let leased_bytes = lease.as_ref().map_or(0, BufferLease::bytes);
                if needed_ram > leased_bytes {
                    drop(lease.take());
                    let request = needed_ram.saturating_mul(2).max(INITIAL_SST_LEASE_BYTES);
                    match ctx
                        .governor
                        .try_acquire_child_budget(ctx.depth, request)?
                        .into_outcome()
                    {
                        LeaseOutcome::InMemory(new_lease) => {
                            *lease = Some(new_lease);
                            arena.push_str(value);
                        }
                        LeaseOutcome::SpillToDisk => {
                            let temp = tempfile::tempfile()?;
                            let mut writer = BufWriter::new(temp);
                            if !arena.is_empty() {
                                writer.write_all(arena.as_bytes())?;
                            }
                            *arena = String::new();
                            if !value.is_empty() {
                                writer.write_all(value.as_bytes())?;
                            }
                            self.backing = SstBacking::SpilledWriting { writer };
                        }
                    }
                } else {
                    arena.push_str(value);
                }
            }
            SstBacking::SpilledWriting { writer } => {
                if !value.is_empty() {
                    writer.write_all(value.as_bytes())?;
                }
            }
            SstBacking::SpilledReady { .. } => {
                return Err(ExtractError::Corrupt(String::from(
                    "SharedStringTable pushed after finish()",
                )));
            }
        }

        self.offsets.push_end(next_end);
        Ok(())
    }

    fn finish(&mut self) -> Result<(), ExtractError> {
        if let SstBacking::SpilledWriting { writer } = &mut self.backing {
            writer.flush()?;
        }
        let prev = std::mem::replace(
            &mut self.backing,
            SstBacking::InMemory {
                arena: String::new(),
                lease: None,
            },
        );
        self.backing = match prev {
            SstBacking::SpilledWriting { writer } => {
                let file = writer
                    .into_inner()
                    .map_err(|e| ExtractError::Io(e.to_string()))?;
                SstBacking::SpilledReady {
                    #[cfg(unix)]
                    file,
                    #[cfg(not(unix))]
                    file: Mutex::new(file),
                    cache: Mutex::new(LruStringCache::default()),
                }
            }
            other => other,
        };
        Ok(())
    }
}

#[derive(Default)]
struct SstXmlParser {
    in_si: bool,
    in_t: bool,
    phonetic_depth: usize,
    xml_depth: usize,
    current_si: String,
}

impl SstXmlParser {
    fn handle_event(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        table: &mut SharedStringTable,
        ctx: &ExtractContext<'_>,
    ) -> Result<(), ExtractError> {
        match event {
            Event::Start(start) => {
                self.xml_depth += 1;
                if self.xml_depth > MAX_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "XLSX sharedStrings.xml nesting depth exceeds limit",
                    )));
                }
                match start.local_name().as_ref() {
                    b"si" => {
                        self.in_si = true;
                        self.in_t = false;
                        self.phonetic_depth = 0;
                        self.current_si.clear();
                    }
                    b"rPh" if self.in_si => self.phonetic_depth += 1,
                    b"t" if self.in_si && self.phonetic_depth == 0 => self.in_t = true,
                    _ => {}
                }
            }
            Event::Empty(empty) if empty.local_name().as_ref() == b"si" => {
                table.push_str("", ctx)?;
            }
            Event::End(end) => {
                self.xml_depth = self.xml_depth.saturating_sub(1);
                match end.local_name().as_ref() {
                    b"si" if self.in_si => {
                        table.push_str(&self.current_si, ctx)?;
                        self.current_si.clear();
                        self.in_si = false;
                        self.in_t = false;
                        self.phonetic_depth = 0;
                    }
                    b"rPh" if self.in_si => {
                        self.phonetic_depth = self.phonetic_depth.saturating_sub(1);
                    }
                    b"t" if self.in_si && self.phonetic_depth == 0 => self.in_t = false,
                    _ => {}
                }
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                if self.in_si
                    && self.in_t
                    && self.phonetic_depth == 0
                    && let Some(piece) = resolve_xml_text_event(ev, decoder)?
                {
                    self.current_si.push_str(&piece);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(unix)]
fn read_exact_file_at(
    file: &File,
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<(), ExtractError> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(ExtractError::Corrupt(String::from(
                    "unexpected EOF reading spilled sharedStrings",
                )));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset = offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn read_exact_file_at(file: &Mutex<File>, offset: u64, buf: &mut [u8]) -> Result<(), ExtractError> {
    use std::io::{Seek, SeekFrom};
    let mut guard = file.lock().unwrap_or_else(PoisonError::into_inner);
    guard.seek(SeekFrom::Start(offset))?;
    guard.read_exact(buf)?;
    Ok(())
}

/// Pure-Rust streaming `XLSX` extractor (`builtin.xlsx`).
#[derive(Debug, Default, Clone, Copy)]
pub struct XlsxExtractor;

impl XlsxExtractor {
    /// Creates a new [`XlsxExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for XlsxExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.xlsx", "xlsx", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_fast_scan(true)
            .with_container(true)
            .with_structured_records(true)
            .with_extensions(XLSX_EXTENSIONS.iter().copied())
            .with_mime_types(XLSX_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        probe_ooxml_kind(info, OoxmlKind::Xlsx, XLSX_EXTENSIONS, XLSX_MIMES)
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let fast_scan = FastScanConfig::from_read_plan(ctx.read_plan)?;
        let Some(opened) = open_office_zip(input, ctx)? else {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        };
        let archive = &opened.archive;
        let quota = &opened.quota;

        if let Some(wb) = find_zip_entry(archive, "xl/workbook.xml")
            && wb.is_encrypted
        {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }

        let sst = load_xlsx_shared_strings(archive, quota, ctx)?;
        let sheets = resolve_xlsx_sheets(archive, quota, ctx)?;

        emitter.mark_committed()?;

        let total_sheets = sheets.len();
        let (selected_indices, mut estimated) = if let Some(fs) = fast_scan {
            select_fast_scan_indices(total_sheets, fs.num_windows, fs.seed)
        } else {
            ((0..total_sheets).collect(), false)
        };

        let selected_sheets: Vec<SheetTarget> = selected_indices
            .into_iter()
            .filter_map(|idx| sheets.get(idx).cloned())
            .collect();

        let total_u64 = u64::try_from(selected_sheets.len()).unwrap_or(u64::MAX);
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 0,
            structural: Some((StructuralUnit::Sheets, 0, Some(total_u64))),
        })?;

        let per_sheet_cap = fast_scan.map(|fs| {
            let denom = u64::try_from(selected_sheets.len().max(1)).unwrap_or(1);
            (fs.total_budget / denom).max(fs.window_size)
        });

        let effective_max_threads = if matches!(
            ctx.governor.plan().profile,
            MemoryProfile::Quiet | MemoryProfile::EmbeddedUdf { .. }
        ) {
            0
        } else {
            ctx.max_cpu_threads
        };

        let permits = if selected_sheets.len() >= 2 && effective_max_threads >= 2 {
            let wanted = selected_sheets
                .len()
                .min(effective_max_threads)
                .min(MAX_PARALLEL_XLSX_WORKERS);
            ctx.cpu_thread_limiter
                .as_ref()
                .map(|limiter| limiter.try_acquire_up_to_capped(wanted, effective_max_threads))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        if permits.is_empty() {
            let seq_truncated = extract_xlsx_sheets_sequential(
                archive,
                &selected_sheets,
                &sst,
                quota,
                ctx,
                per_sheet_cap,
                total_u64,
                emitter,
            )?;
            estimated |= seq_truncated;
        } else {
            let parallel_truncated = extract_xlsx_sheets_parallel(
                archive,
                &selected_sheets,
                &sst,
                quota,
                ctx,
                per_sheet_cap,
                permits,
                emitter,
            )?;
            estimated |= parallel_truncated;
        }

        if !estimated {
            extract_xlsx_aux_parts(archive, quota, ctx, emitter)?;
            emit_zip_embeddings(archive, "xl/embeddings/", quota, ctx, emitter, None)?;
            estimated |= emit_zip_raster_media(archive, "xl/media/", quota, ctx, emitter)?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: None,
            detected_format: None,
        })
    }
}

/// Auxiliary XML part categories scanned in `XLSX` containers alongside worksheets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum XlsxAuxPartKind {
    /// `xl/revisions/revisionLog*.xml`
    RevisionLog,
    /// `xl/comments*.xml`
    Comments,
    /// `xl/threadedComments/threadedComment*.xml`
    ThreadedComments,
    /// `xl/pivotCache/pivotCacheDefinition*.xml`
    PivotCacheDefinition,
    /// `xl/pivotCache/pivotCacheRecords*.xml`
    PivotCacheRecords,
}

impl XlsxAuxPartKind {
    const fn sort_rank(self) -> u8 {
        match self {
            Self::RevisionLog => 0,
            Self::Comments => 1,
            Self::ThreadedComments => 2,
            Self::PivotCacheDefinition => 3,
            Self::PivotCacheRecords => 4,
        }
    }
}

fn matches_single_level_prefix_xml(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| !rest.contains('/'))
        && has_xml_ext(name)
}

/// Classifies an `XLSX` archive entry path into an [`XlsxAuxPartKind`], if it is a supported
/// auxiliary XML part (`revisions`, `comments`, `threadedComments`, or `pivotCache`).
#[must_use]
pub fn classify_xlsx_aux_part(name: &str) -> Option<XlsxAuxPartKind> {
    if matches_single_level_prefix_xml(name, "xl/revisions/revisionLog") {
        Some(XlsxAuxPartKind::RevisionLog)
    } else if matches_single_level_prefix_xml(name, "xl/comments") {
        Some(XlsxAuxPartKind::Comments)
    } else if matches_single_level_prefix_xml(name, "xl/threadedComments/threadedComment") {
        Some(XlsxAuxPartKind::ThreadedComments)
    } else if matches_single_level_prefix_xml(name, "xl/pivotCache/pivotCacheDefinition") {
        Some(XlsxAuxPartKind::PivotCacheDefinition)
    } else if matches_single_level_prefix_xml(name, "xl/pivotCache/pivotCacheRecords") {
        Some(XlsxAuxPartKind::PivotCacheRecords)
    } else {
        None
    }
}

pub(crate) fn collect_xlsx_aux_parts(
    archive: &ZipArchive,
) -> Vec<(&ZipEntryMeta, XlsxAuxPartKind)> {
    let mut parts: Vec<(&ZipEntryMeta, XlsxAuxPartKind)> = archive
        .entries()
        .iter()
        .filter(|entry| is_supported_zip_entry(entry))
        .filter_map(|entry| classify_xlsx_aux_part(&entry.name).map(|kind| (entry, kind)))
        .collect();
    parts.sort_by(|(a, ka), (b, kb)| {
        ka.sort_rank()
            .cmp(&kb.sort_rank())
            .then_with(|| natural_entry_cmp(&a.name, &b.name))
    });
    parts
}

fn extract_xlsx_aux_parts(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let parts = collect_xlsx_aux_parts(archive);
    for (entry, kind) in parts {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        extract_xlsx_aux_part_to_sink(archive, entry, kind, quota, ctx, emitter)?;
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: entry.compressed_size,
            structural: None,
        })?;
    }
    Ok(())
}

pub(crate) fn extract_xlsx_aux_part_to_sink<S: CanonicalTextSink + ?Sized>(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    kind: XlsxAuxPartKind,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    sink: &mut S,
) -> Result<(), ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, quota_reader));
    xml.config_mut().check_end_names = true;

    let mut stream_emitter = CanonicalTextStreamEmitter::new(entry.name.clone(), sink);
    let mut parser = XlsxAuxXmlParser::new(kind);
    let mut buf = Vec::with_capacity(4096);

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => parser.handle_event(&ev, xml.decoder(), &mut stream_emitter)?,
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                let inner = xml.get_ref().get_ref();
                return Err(classify_quota_xml_error(err, inner, ctx));
            }
        }
    }

    stream_emitter.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentParseStage {
    Outside,
    CommentList,
    Comment,
    Text,
    TextRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThreadedCommentStage {
    Outside,
    ThreadedComment,
    Text,
}

enum XlsxAuxModeState {
    RevisionLog { in_is: bool, in_v: bool, in_t: bool },
    Comments(CommentParseStage),
    ThreadedComments(ThreadedCommentStage),
    PivotCacheDefinition { shared_items_depth: usize },
    PivotCacheRecords { record_depth: usize },
}

pub(crate) struct XlsxAuxXmlParser {
    xml_depth: usize,
    phonetic_depth: usize,
    mode: XlsxAuxModeState,
}

impl XlsxAuxXmlParser {
    pub(crate) const fn new(kind: XlsxAuxPartKind) -> Self {
        let mode = match kind {
            XlsxAuxPartKind::RevisionLog => XlsxAuxModeState::RevisionLog {
                in_is: false,
                in_v: false,
                in_t: false,
            },
            XlsxAuxPartKind::Comments => XlsxAuxModeState::Comments(CommentParseStage::Outside),
            XlsxAuxPartKind::ThreadedComments => {
                XlsxAuxModeState::ThreadedComments(ThreadedCommentStage::Outside)
            }
            XlsxAuxPartKind::PivotCacheDefinition => XlsxAuxModeState::PivotCacheDefinition {
                shared_items_depth: 0,
            },
            XlsxAuxPartKind::PivotCacheRecords => {
                XlsxAuxModeState::PivotCacheRecords { record_depth: 0 }
            }
        };
        Self {
            xml_depth: 0,
            phonetic_depth: 0,
            mode,
        }
    }

    pub(crate) fn handle_event<S: CanonicalTextSink + ?Sized>(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        match event {
            Event::Start(start) => self.on_start(start, decoder, stream),
            Event::Empty(empty) => self.on_empty(empty, decoder, stream),
            Event::End(end) => self.on_end(end, stream),
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                self.on_text(ev, decoder, stream)
            }
            _ => Ok(()),
        }
    }

    fn on_start<S: CanonicalTextSink + ?Sized>(
        &mut self,
        start: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        self.xml_depth += 1;
        if self.xml_depth > MAX_XML_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "XLSX auxiliary XML nesting depth exceeds limit",
            )));
        }
        let local = start.local_name();
        match &mut self.mode {
            XlsxAuxModeState::RevisionLog { in_is, in_v, in_t } => match local.as_ref() {
                b"is" if !*in_is => {
                    *in_is = true;
                    stream.push_paragraph();
                }
                b"v" if !*in_is && !*in_v => {
                    *in_v = true;
                    stream.push_paragraph();
                }
                b"rPh" => self.phonetic_depth += 1,
                b"t" if self.phonetic_depth == 0 && !*in_t => {
                    *in_t = true;
                    if !*in_is {
                        stream.push_paragraph();
                    }
                }
                b"rsnm" => emit_named_attrs(start, &[b"oldName", b"newName"], decoder, stream)?,
                _ => {}
            },
            XlsxAuxModeState::Comments(stage) => match local.as_ref() {
                b"commentList" => *stage = CommentParseStage::CommentList,
                b"comment" if *stage == CommentParseStage::CommentList => {
                    *stage = CommentParseStage::Comment;
                }
                b"text" if *stage == CommentParseStage::Comment => {
                    *stage = CommentParseStage::Text;
                    stream.push_paragraph();
                }
                b"rPh" if matches!(stage, CommentParseStage::Text | CommentParseStage::TextRun) => {
                    self.phonetic_depth += 1;
                }
                b"t" if *stage == CommentParseStage::Text && self.phonetic_depth == 0 => {
                    *stage = CommentParseStage::TextRun;
                }
                _ => {}
            },
            XlsxAuxModeState::ThreadedComments(stage) => match local.as_ref() {
                b"threadedComment" => *stage = ThreadedCommentStage::ThreadedComment,
                b"text" if *stage == ThreadedCommentStage::ThreadedComment => {
                    *stage = ThreadedCommentStage::Text;
                    stream.push_paragraph();
                }
                _ => {}
            },
            XlsxAuxModeState::PivotCacheDefinition { shared_items_depth } => match local.as_ref() {
                b"cacheField" => emit_named_attrs(start, &[b"name"], decoder, stream)?,
                b"sharedItems" | b"groupItems" => *shared_items_depth += 1,
                b"s" if *shared_items_depth > 0 => {
                    emit_named_attrs(start, &[b"v"], decoder, stream)?;
                }
                _ => {}
            },
            XlsxAuxModeState::PivotCacheRecords { record_depth } => match local.as_ref() {
                b"r" => *record_depth += 1,
                b"s" if *record_depth > 0 => {
                    emit_named_attrs(start, &[b"v"], decoder, stream)?;
                }
                _ => {}
            },
        }
        Ok(())
    }

    fn on_empty<S: CanonicalTextSink + ?Sized>(
        &mut self,
        empty: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        let local = empty.local_name();
        match &self.mode {
            XlsxAuxModeState::RevisionLog { .. } if local.as_ref() == b"rsnm" => {
                emit_named_attrs(empty, &[b"oldName", b"newName"], decoder, stream)?;
            }
            XlsxAuxModeState::PivotCacheDefinition { shared_items_depth } => match local.as_ref() {
                b"cacheField" => emit_named_attrs(empty, &[b"name"], decoder, stream)?,
                b"s" if *shared_items_depth > 0 => {
                    emit_named_attrs(empty, &[b"v"], decoder, stream)?;
                }
                _ => {}
            },
            XlsxAuxModeState::PivotCacheRecords { record_depth }
                if local.as_ref() == b"s" && *record_depth > 0 =>
            {
                emit_named_attrs(empty, &[b"v"], decoder, stream)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn on_end<S: CanonicalTextSink + ?Sized>(
        &mut self,
        end: &quick_xml::events::BytesEnd<'_>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        self.xml_depth = self.xml_depth.saturating_sub(1);
        let local = end.local_name();
        match &mut self.mode {
            XlsxAuxModeState::RevisionLog { in_is, in_v, in_t } => match local.as_ref() {
                b"is" if *in_is => {
                    *in_is = false;
                    *in_t = false;
                    stream.pop_paragraph()?;
                }
                b"v" if *in_v => {
                    *in_v = false;
                    stream.pop_paragraph()?;
                }
                b"rPh" => self.phonetic_depth = self.phonetic_depth.saturating_sub(1),
                b"t" if *in_t && self.phonetic_depth == 0 => {
                    *in_t = false;
                    if !*in_is {
                        stream.pop_paragraph()?;
                    }
                }
                _ => {}
            },
            XlsxAuxModeState::Comments(stage) => match local.as_ref() {
                b"commentList" => *stage = CommentParseStage::Outside,
                b"comment" if *stage == CommentParseStage::Comment => {
                    *stage = CommentParseStage::CommentList;
                }
                b"text"
                    if matches!(stage, CommentParseStage::Text | CommentParseStage::TextRun) =>
                {
                    *stage = CommentParseStage::Comment;
                    self.phonetic_depth = 0;
                    stream.pop_paragraph()?;
                }
                b"rPh" if matches!(stage, CommentParseStage::Text | CommentParseStage::TextRun) => {
                    self.phonetic_depth = self.phonetic_depth.saturating_sub(1);
                }
                b"t" if *stage == CommentParseStage::TextRun && self.phonetic_depth == 0 => {
                    *stage = CommentParseStage::Text;
                }
                _ => {}
            },
            XlsxAuxModeState::ThreadedComments(stage) => match local.as_ref() {
                b"threadedComment" => *stage = ThreadedCommentStage::Outside,
                b"text" if *stage == ThreadedCommentStage::Text => {
                    *stage = ThreadedCommentStage::ThreadedComment;
                    stream.pop_paragraph()?;
                }
                _ => {}
            },
            XlsxAuxModeState::PivotCacheDefinition { shared_items_depth } => {
                if matches!(local.as_ref(), b"sharedItems" | b"groupItems") {
                    *shared_items_depth = shared_items_depth.saturating_sub(1);
                }
            }
            XlsxAuxModeState::PivotCacheRecords { record_depth } => {
                if local.as_ref() == b"r" {
                    *record_depth = record_depth.saturating_sub(1);
                }
            }
        }
        Ok(())
    }

    fn on_text<S: CanonicalTextSink + ?Sized>(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        let capture = match &self.mode {
            XlsxAuxModeState::RevisionLog { in_v, in_t, .. } => {
                *in_v || (*in_t && self.phonetic_depth == 0)
            }
            XlsxAuxModeState::Comments(stage) => {
                *stage == CommentParseStage::TextRun && self.phonetic_depth == 0
            }
            XlsxAuxModeState::ThreadedComments(stage) => *stage == ThreadedCommentStage::Text,
            XlsxAuxModeState::PivotCacheDefinition { .. }
            | XlsxAuxModeState::PivotCacheRecords { .. } => false,
        };
        if capture && let Some(piece) = resolve_xml_text_event(event, decoder)? {
            stream.push_str(&piece)?;
        }
        Ok(())
    }
}

fn emit_named_attrs<S: CanonicalTextSink + ?Sized>(
    tag: &BytesStart<'_>,
    attr_names: &[&[u8]],
    decoder: quick_xml::encoding::Decoder,
    stream: &mut CanonicalTextStreamEmitter<'_, S>,
) -> Result<(), ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        let local = attr.key.local_name();
        if attr_names.iter().any(|&wanted| local.as_ref() == wanted) {
            let val = decode_attr_value(&attr.value, decoder)?;
            if !val.is_empty() {
                stream.emit_standalone_segment(&val)?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct SheetTarget {
    sheet_name: String,
    zip_path: String,
    compressed_size: u64,
}

fn load_xlsx_shared_strings(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<SharedStringTable, ExtractError> {
    let Some(entry) = find_zip_entry(archive, "xl/sharedStrings.xml") else {
        return Ok(SharedStringTable::empty());
    };
    if !is_supported_zip_entry(entry) {
        return Err(ExtractError::Corrupt(String::from(
            "unsupported or encrypted xl/sharedStrings.xml",
        )));
    }
    let mut reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    match SharedStringTable::from_xml_reader_inner(&mut reader, ctx) {
        Ok(table) => Ok(table),
        Err(SstLoadError::Extract(err)) => {
            quota.tripwire.check()?;
            Err(err)
        }
        Err(SstLoadError::Xml(xml_err)) => {
            quota.tripwire.check()?;
            Err(classify_quota_xml_error(xml_err, &reader, ctx))
        }
    }
}

fn resolve_xlsx_sheets(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Vec<SheetTarget>, ExtractError> {
    let rels_map = parse_workbook_rels(archive, quota, ctx)?;
    let mut targets = Vec::new();

    if let Some(wb_entry) = find_zip_entry(archive, "xl/workbook.xml")
        && is_supported_zip_entry(wb_entry)
    {
        let reader = archive.open_quota_entry_reader(
            wb_entry,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
        )?;
        let mut xml = Reader::from_reader(BufReader::with_capacity(32 * 1024, reader));
        xml.config_mut().check_end_names = true;
        let mut buf = Vec::with_capacity(2048);
        let mut sheet_ordinal = 0usize;
        let mut xml_depth = 0usize;

        loop {
            ctx.check_cancelled()?;
            quota.tripwire.check()?;
            buf.clear();
            match xml.read_event_into(&mut buf) {
                Ok(Event::Eof) => break,
                Ok(Event::Start(ref s)) => {
                    xml_depth += 1;
                    if xml_depth > MAX_XML_DEPTH {
                        return Err(ExtractError::Corrupt(String::from(
                            "XLSX workbook.xml nesting depth exceeds limit",
                        )));
                    }
                    if s.local_name().as_ref() == b"sheet" {
                        push_xlsx_sheet_target(
                            s,
                            xml.decoder(),
                            archive,
                            &rels_map,
                            &mut sheet_ordinal,
                            &mut targets,
                        )?;
                    }
                }
                Ok(Event::Empty(ref s)) if s.local_name().as_ref() == b"sheet" => {
                    push_xlsx_sheet_target(
                        s,
                        xml.decoder(),
                        archive,
                        &rels_map,
                        &mut sheet_ordinal,
                        &mut targets,
                    )?;
                }
                Ok(Event::End(_)) => {
                    xml_depth = xml_depth.saturating_sub(1);
                }
                Ok(_) => {}
                Err(err) => {
                    quota.tripwire.check()?;
                    let inner = xml.get_ref().get_ref();
                    return Err(classify_quota_xml_error(err, inner, ctx));
                }
            }
        }
    }

    if !targets.is_empty() {
        return Ok(targets);
    }

    let mut fallback_entries: Vec<&ZipEntryMeta> = archive
        .entries()
        .iter()
        .filter(|e| {
            is_supported_zip_entry(e)
                && e.name.starts_with("xl/worksheets/")
                && has_xml_ext(&e.name)
        })
        .collect();
    fallback_entries.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));

    for (idx, entry) in fallback_entries.into_iter().enumerate() {
        targets.push(SheetTarget {
            sheet_name: format!("Sheet{}", idx + 1),
            zip_path: entry.name.clone(),
            compressed_size: entry.compressed_size,
        });
    }
    Ok(targets)
}

fn parse_workbook_rels(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<HashMap<String, String>, ExtractError> {
    let mut map = HashMap::new();
    let Some(rels_entry) = find_zip_entry(archive, "xl/_rels/workbook.xml.rels") else {
        return Ok(map);
    };
    if !is_supported_zip_entry(rels_entry) {
        return Ok(map);
    }
    let reader = archive.open_quota_entry_reader(
        rels_entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let mut xml = Reader::from_reader(BufReader::with_capacity(16 * 1024, reader));
    xml.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(1024);
    let mut xml_depth = 0usize;

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(ref s)) => {
                xml_depth += 1;
                if xml_depth > MAX_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "XLSX workbook.xml.rels nesting depth exceeds limit",
                    )));
                }
                if s.local_name().as_ref() == b"Relationship" {
                    insert_workbook_rel(s, xml.decoder(), &mut map)?;
                }
            }
            Ok(Event::Empty(ref s)) if s.local_name().as_ref() == b"Relationship" => {
                insert_workbook_rel(s, xml.decoder(), &mut map)?;
            }
            Ok(Event::End(_)) => {
                xml_depth = xml_depth.saturating_sub(1);
            }
            Ok(_) => {}
            Err(err) => {
                quota.tripwire.check()?;
                let inner = xml.get_ref().get_ref();
                return Err(classify_quota_xml_error(err, inner, ctx));
            }
        }
    }

    Ok(map)
}

fn push_xlsx_sheet_target(
    tag: &BytesStart<'_>,
    dec: quick_xml::encoding::Decoder,
    archive: &ZipArchive,
    rels_map: &HashMap<String, String>,
    sheet_ordinal: &mut usize,
    targets: &mut Vec<SheetTarget>,
) -> Result<(), ExtractError> {
    *sheet_ordinal += 1;
    let mut name = None;
    let mut rid = None;
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        let key_local = attr.key.local_name();
        if key_local.as_ref() == b"name" {
            name = Some(decode_attr_value(&attr.value, dec)?);
        } else if key_local.as_ref() == b"id" {
            rid = Some(decode_attr_value(&attr.value, dec)?);
        }
    }
    let sheet_name = name.unwrap_or_else(|| format!("Sheet{sheet_ordinal}"));
    let candidate_path = rid
        .as_deref()
        .and_then(|id| rels_map.get(id).cloned())
        .unwrap_or_else(|| format!("xl/worksheets/sheet{sheet_ordinal}.xml"));

    if let Some(entry) = find_zip_entry(archive, &candidate_path)
        && is_supported_zip_entry(entry)
    {
        targets.push(SheetTarget {
            sheet_name,
            zip_path: entry.name.clone(),
            compressed_size: entry.compressed_size,
        });
    }
    Ok(())
}

fn insert_workbook_rel(
    tag: &BytesStart<'_>,
    dec: quick_xml::encoding::Decoder,
    map: &mut HashMap<String, String>,
) -> Result<(), ExtractError> {
    let mut id = None;
    let mut target = None;
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        match attr.key.local_name().as_ref() {
            b"Id" => id = Some(decode_attr_value(&attr.value, dec)?),
            b"Target" => target = Some(decode_attr_value(&attr.value, dec)?),
            _ => {}
        }
    }
    if let (Some(rel_id), Some(raw_target)) = (id, target) {
        map.insert(rel_id, normalize_xl_target(&raw_target));
    }
    Ok(())
}

fn normalize_xl_target(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    if let Some(abs) = trimmed.strip_prefix('/') {
        abs.to_owned()
    } else {
        let rel = trimmed.strip_prefix("./").unwrap_or(&trimmed);
        if rel.starts_with("xl/") {
            rel.to_owned()
        } else {
            format!("xl/{rel}")
        }
    }
}

enum ParallelSheetMsg {
    Batch(Vec<OwnedRecordField>),
    SheetDone {
        compressed_size: u64,
        truncated: bool,
    },
}

enum SheetExtractOutcome {
    Done { truncated: bool },
    Aborted,
}

#[allow(clippy::too_many_arguments)]
fn extract_xlsx_sheets_sequential(
    archive: &ZipArchive,
    sheets: &[SheetTarget],
    sst: &SharedStringTable,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    per_sheet_cap: Option<u64>,
    total_u64: u64,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<bool, ExtractError> {
    let mut any_truncated = false;
    let abort = AtomicBool::new(false);
    for (idx, sheet) in sheets.iter().enumerate() {
        let SheetExtractOutcome::Done { truncated } = extract_single_xlsx_sheet(
            archive,
            sheet,
            sst,
            quota,
            ctx,
            per_sheet_cap,
            &abort,
            &mut |batch| emitter.emit(ExtractEvent::RecordBatch { fields: batch }),
        )?
        else {
            return Err(ExtractError::Cancelled);
        };
        any_truncated |= truncated;
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: sheet.compressed_size,
            structural: Some((
                StructuralUnit::Sheets,
                u64::try_from(idx + 1).unwrap_or(u64::MAX),
                Some(total_u64),
            )),
        })?;
    }
    Ok(any_truncated)
}

#[allow(clippy::too_many_arguments)]
fn extract_xlsx_sheets_parallel(
    archive: &ZipArchive,
    sheets: &[SheetTarget],
    sst: &SharedStringTable,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    per_sheet_cap: Option<u64>,
    permits: Vec<CpuThreadPermit<'_>>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<bool, ExtractError> {
    let next_idx = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let total_u64 = u64::try_from(sheets.len()).unwrap_or(u64::MAX);
    let (tx, rx) = mpsc::sync_channel::<Result<ParallelSheetMsg, ExtractError>>(32);

    let mut any_truncated = false;
    let mut done_sheets = 0u64;
    let mut first_err: Option<ExtractError> = None;

    std::thread::scope(|scope| {
        for permit in permits {
            let tx_w = tx.clone();
            let next_ref = &next_idx;
            let abort_ref = &abort;
            scope.spawn(move || {
                let _permit = permit;
                loop {
                    if abort_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(sheet) = sheets.get(idx) else {
                        break;
                    };
                    let res = extract_single_xlsx_sheet(
                        archive,
                        sheet,
                        sst,
                        quota,
                        ctx,
                        per_sheet_cap,
                        abort_ref,
                        &mut |batch| {
                            tx_w.send(Ok(ParallelSheetMsg::Batch(batch)))
                                .map_err(|_| ExtractError::Cancelled)
                        },
                    );
                    match res {
                        Ok(SheetExtractOutcome::Done { truncated }) => {
                            if tx_w
                                .send(Ok(ParallelSheetMsg::SheetDone {
                                    compressed_size: sheet.compressed_size,
                                    truncated,
                                }))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(SheetExtractOutcome::Aborted) => break,
                        Err(err) => {
                            abort_ref.store(true, Ordering::Relaxed);
                            let _ = tx_w.send(Err(err));
                            break;
                        }
                    }
                }
            });
        }
        drop(tx);

        for msg in rx {
            match msg {
                Ok(ParallelSheetMsg::Batch(fields)) => {
                    if let Err(err) = emitter.emit(ExtractEvent::RecordBatch { fields }) {
                        first_err.get_or_insert(err);
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(ParallelSheetMsg::SheetDone {
                    compressed_size,
                    truncated,
                }) => {
                    any_truncated |= truncated;
                    done_sheets = done_sheets.saturating_add(1);
                    if let Err(err) = emitter.emit(ExtractEvent::Progress {
                        scanned_bytes_delta: compressed_size,
                        structural: Some((StructuralUnit::Sheets, done_sheets, Some(total_u64))),
                    }) {
                        first_err.get_or_insert(err);
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                Err(err) => {
                    first_err.get_or_insert(err);
                    abort.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    });

    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(any_truncated)
}

/// Logical value storage representation of an `XLSX` `<c>` worksheet cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XlsxCellType {
    /// `t="s"`: shared string index into `xl/sharedStrings.xml`.
    SharedString,
    /// `t="inlineStr"`: inline `<is><t>...</t></is>` rich/plain text.
    InlineStr,
    /// Numeric, boolean, formula string (`t="str"`), error (`t="e"`), or untyped `<v>` value.
    StringOrNumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CellCapturePhase {
    None,
    Value,
    InlineStrOuter,
    InlineStrText,
}

#[allow(clippy::too_many_arguments)]
fn extract_single_xlsx_sheet<F>(
    archive: &ZipArchive,
    sheet: &SheetTarget,
    sst: &SharedStringTable,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    byte_cap: Option<u64>,
    abort: &AtomicBool,
    emit_batch: &mut F,
) -> Result<SheetExtractOutcome, ExtractError>
where
    F: FnMut(Vec<OwnedRecordField>) -> Result<(), ExtractError>,
{
    ctx.check_cancelled()?;
    if abort.load(Ordering::Relaxed) {
        return Ok(SheetExtractOutcome::Aborted);
    }
    quota.tripwire.check()?;

    let Some(entry) = find_zip_entry(archive, &sheet.zip_path) else {
        return Ok(SheetExtractOutcome::Done { truncated: false });
    };
    if !is_supported_zip_entry(entry) {
        return Err(ExtractError::Corrupt(format!(
            "unsupported or encrypted XLSX worksheet '{}'",
            sheet.zip_path
        )));
    }

    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let counting = ByteCountingReader::new(quota_reader, byte_cap);
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, counting));
    xml.config_mut().check_end_names = true;

    let mut buf = Vec::with_capacity(4096);
    let mut state = XlsxSheetState::new(sheet, sst);
    let mut truncated = false;

    loop {
        ctx.check_cancelled()?;
        if abort.load(Ordering::Relaxed) {
            return Ok(SheetExtractOutcome::Aborted);
        }
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => {
                if xml.get_ref().get_ref().hit_cap() {
                    truncated = true;
                }
                break;
            }
            Ok(ev) => {
                let pos = xml.buffer_position();
                if state.handle_event(&ev, xml.decoder(), pos, byte_cap, emit_batch)? {
                    truncated = true;
                    break;
                }
            }
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                let counting_ref = xml.get_ref().get_ref();
                if byte_cap.is_some() && counting_ref.hit_cap() {
                    truncated = true;
                    break;
                }
                return Err(classify_quota_xml_error(err, counting_ref.inner_ref(), ctx));
            }
        }
    }

    Ok(SheetExtractOutcome::Done { truncated })
}

enum HeaderRowStatus {
    Unchecked,
    HasHeaders,
    Headerless,
}

struct XlsxSheetState<'a> {
    sheet: &'a SheetTarget,
    sst: &'a SharedStringTable,
    xml_depth: usize,
    headers: HashMap<u32, String>,
    header_status: HeaderRowStatus,
    in_row: bool,
    cur_row: u32,
    row_cells: Vec<(u32, String)>,
    in_cell: bool,
    cur_col: u32,
    cell_row: u32,
    cell_col: u32,
    cell_type: XlsxCellType,
    capture_phase: CellCapturePhase,
    phonetic_depth: usize,
    cell_buf: String,
}

impl<'a> XlsxSheetState<'a> {
    fn new(sheet: &'a SheetTarget, sst: &'a SharedStringTable) -> Self {
        Self {
            sheet,
            sst,
            xml_depth: 0,
            headers: HashMap::new(),
            header_status: HeaderRowStatus::Unchecked,
            in_row: false,
            cur_row: 0,
            row_cells: Vec::new(),
            in_cell: false,
            cur_col: 0,
            cell_row: 0,
            cell_col: 0,
            cell_type: XlsxCellType::StringOrNumber,
            capture_phase: CellCapturePhase::None,
            phonetic_depth: 0,
            cell_buf: String::new(),
        }
    }

    fn handle_event<F>(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        emit_batch: &mut F,
    ) -> Result<bool, ExtractError>
    where
        F: FnMut(Vec<OwnedRecordField>) -> Result<(), ExtractError>,
    {
        match event {
            Event::Start(start) => self.on_start(start, decoder, pos, byte_cap),
            Event::Empty(empty) => self.on_empty(empty, decoder, pos, byte_cap),
            Event::End(end) => {
                self.on_end(end, emit_batch)?;
                Ok(false)
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                let capture = matches!(
                    (self.capture_phase, self.cell_type),
                    (CellCapturePhase::Value, ctype) if ctype != XlsxCellType::InlineStr
                ) || (self.capture_phase == CellCapturePhase::InlineStrText
                    && self.phonetic_depth == 0);
                if capture && let Some(piece) = resolve_xml_text_event(ev, decoder)? {
                    self.cell_buf.push_str(&piece);
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn on_start(
        &mut self,
        start: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
    ) -> Result<bool, ExtractError> {
        self.xml_depth += 1;
        if self.xml_depth > MAX_XML_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "XLSX worksheet XML nesting depth exceeds limit",
            )));
        }
        match start.local_name().as_ref() {
            b"row" => {
                if byte_cap.is_some_and(|cap| {
                    !matches!(self.header_status, HeaderRowStatus::Unchecked) && pos >= cap
                }) {
                    return Ok(true);
                }
                self.in_row = true;
                self.row_cells.clear();
                self.cur_col = 0;
                self.cur_row = parse_row_attr(start, decoder)?
                    .unwrap_or_else(|| self.cur_row.saturating_add(1));
            }
            b"c" if self.in_row => {
                self.in_cell = true;
                self.capture_phase = CellCapturePhase::None;
                self.phonetic_depth = 0;
                self.cell_buf.clear();
                let (parsed_col, parsed_row, ctype) = parse_cell_attrs(start, decoder)?;
                self.cell_col = parsed_col.unwrap_or_else(|| self.cur_col.saturating_add(1));
                self.cur_col = self.cell_col;
                self.cell_row = parsed_row.unwrap_or(self.cur_row);
                self.cell_type = ctype;
            }
            b"v" if self.in_cell => self.capture_phase = CellCapturePhase::Value,
            b"is" if self.in_cell && self.cell_type == XlsxCellType::InlineStr => {
                self.capture_phase = CellCapturePhase::InlineStrOuter;
            }
            b"rPh"
                if matches!(
                    self.capture_phase,
                    CellCapturePhase::InlineStrOuter | CellCapturePhase::InlineStrText
                ) =>
            {
                self.phonetic_depth += 1;
            }
            b"t" if self.capture_phase == CellCapturePhase::InlineStrOuter
                && self.phonetic_depth == 0 =>
            {
                self.capture_phase = CellCapturePhase::InlineStrText;
            }
            _ => {}
        }
        Ok(false)
    }

    fn on_empty(
        &mut self,
        empty: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
    ) -> Result<bool, ExtractError> {
        let local = empty.local_name();
        if local.as_ref() == b"row" {
            if byte_cap.is_some_and(|cap| {
                !matches!(self.header_status, HeaderRowStatus::Unchecked) && pos >= cap
            }) {
                return Ok(true);
            }
            self.cur_row =
                parse_row_attr(empty, decoder)?.unwrap_or_else(|| self.cur_row.saturating_add(1));
        } else if local.as_ref() == b"c" && self.in_row {
            let (parsed_col, _, _) = parse_cell_attrs(empty, decoder)?;
            self.cur_col = parsed_col.unwrap_or_else(|| self.cur_col.saturating_add(1));
        }
        Ok(false)
    }

    fn on_end<F>(
        &mut self,
        end: &quick_xml::events::BytesEnd<'_>,
        emit_batch: &mut F,
    ) -> Result<(), ExtractError>
    where
        F: FnMut(Vec<OwnedRecordField>) -> Result<(), ExtractError>,
    {
        self.xml_depth = self.xml_depth.saturating_sub(1);
        match end.local_name().as_ref() {
            b"v" if self.capture_phase == CellCapturePhase::Value => {
                self.capture_phase = CellCapturePhase::None;
            }
            b"t" if self.capture_phase == CellCapturePhase::InlineStrText
                && self.phonetic_depth == 0 =>
            {
                self.capture_phase = CellCapturePhase::InlineStrOuter;
            }
            b"rPh"
                if matches!(
                    self.capture_phase,
                    CellCapturePhase::InlineStrOuter | CellCapturePhase::InlineStrText
                ) =>
            {
                self.phonetic_depth = self.phonetic_depth.saturating_sub(1);
            }
            b"is"
                if matches!(
                    self.capture_phase,
                    CellCapturePhase::InlineStrOuter | CellCapturePhase::InlineStrText
                ) =>
            {
                self.capture_phase = CellCapturePhase::None;
            }
            b"c" if self.in_cell => {
                self.in_cell = false;
                self.capture_phase = CellCapturePhase::None;
                let resolved = resolve_xlsx_cell_value(self.cell_type, &self.cell_buf, self.sst)?;
                if !resolved.is_empty() {
                    self.row_cells.push((self.cell_col, resolved));
                }
                self.cell_buf.clear();
            }
            b"row" if self.in_row => {
                self.in_row = false;
                if self.row_cells.is_empty() {
                    return Ok(());
                }
                if matches!(self.header_status, HeaderRowStatus::Unchecked) {
                    let cell_strs: Vec<&str> =
                        self.row_cells.iter().map(|(_, v)| v.as_str()).collect();
                    if looks_like_header_row(&cell_strs) {
                        self.header_status = HeaderRowStatus::HasHeaders;
                        for (col, val) in self.row_cells.drain(..) {
                            self.headers.insert(col, val);
                        }
                        return Ok(());
                    }
                    self.header_status = HeaderRowStatus::Headerless;
                }
                let has_headers = matches!(self.header_status, HeaderRowStatus::HasHeaders);
                let mut fields = Vec::with_capacity(self.row_cells.len());
                let row_num = self.cell_row.max(self.cur_row);
                for (col, val) in self.row_cells.drain(..) {
                    let field_name = if has_headers {
                        self.headers
                            .get(&col)
                            .cloned()
                            .unwrap_or_else(|| format!("col_{col}"))
                    } else {
                        String::new()
                    };
                    fields.push(OwnedRecordField::new(
                        field_name,
                        val,
                        vec![
                            LocatorSegment::ArchiveEntry {
                                path: self.sheet.zip_path.clone(),
                            },
                            LocatorSegment::SpreadsheetCell {
                                sheet: self.sheet.sheet_name.clone(),
                                row: row_num,
                                col,
                            },
                        ],
                    ));
                }
                if !fields.is_empty() {
                    emit_batch(fields)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn resolve_xlsx_cell_value(
    cell_type: XlsxCellType,
    raw: &str,
    sst: &SharedStringTable,
) -> Result<String, ExtractError> {
    match cell_type {
        XlsxCellType::SharedString => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(String::new());
            }
            let idx = trimmed.parse::<usize>().map_err(|_| {
                ExtractError::Corrupt(format!("invalid XLSX shared string index '{trimmed}'"))
            })?;
            let Some(val) = sst.get(idx)? else {
                return Err(ExtractError::Corrupt(format!(
                    "XLSX shared string index {idx} out of bounds (len={})",
                    sst.len()
                )));
            };
            Ok(val.into_owned())
        }
        XlsxCellType::InlineStr | XlsxCellType::StringOrNumber => Ok(raw.to_owned()),
    }
}

/// Parses the optional 1-based `r="..."` row number attribute from an `XLSX` `<row>` start tag.
pub fn parse_row_attr(
    tag: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<Option<u32>, ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        if attr.key.local_name().as_ref() == b"r" {
            let val = decode_attr_value(&attr.value, decoder)?;
            return Ok(val.trim().parse::<u32>().ok());
        }
    }
    Ok(None)
}

/// Parses `(col_1_based, row_1_based, cell_type)` from an `XLSX` `<c>` cell start tag (`r="..."`, `t="..."`).
pub fn parse_cell_attrs(
    tag: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<(Option<u32>, Option<u32>, XlsxCellType), ExtractError> {
    let mut col = None;
    let mut row = None;
    let mut ctype = XlsxCellType::StringOrNumber;

    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        match attr.key.local_name().as_ref() {
            b"r" => {
                let ref_str = decode_attr_value(&attr.value, decoder)?;
                let (c, r) = parse_a1_cell_ref(&ref_str);
                col = c;
                row = r;
            }
            b"t" => {
                let t_str = decode_attr_value(&attr.value, decoder)?;
                ctype = match t_str.trim() {
                    "s" => XlsxCellType::SharedString,
                    "inlineStr" => XlsxCellType::InlineStr,
                    _ => XlsxCellType::StringOrNumber,
                };
            }
            _ => {}
        }
    }

    Ok((col, row, ctype))
}

fn parse_a1_cell_ref(cell_ref: &str) -> (Option<u32>, Option<u32>) {
    let bytes = cell_ref.trim().as_bytes();
    let mut idx = 0usize;
    let mut col: u32 = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
        let upper = bytes[idx].to_ascii_uppercase();
        let digit = u32::from(upper - b'A' + 1);
        col = col.saturating_mul(26).saturating_add(digit);
        idx += 1;
    }
    let col_opt = (idx > 0 && col > 0).then_some(col);
    let row_opt = if idx < bytes.len() {
        std::str::from_utf8(&bytes[idx..])
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
    } else {
        None
    };
    (col_opt, row_opt)
}

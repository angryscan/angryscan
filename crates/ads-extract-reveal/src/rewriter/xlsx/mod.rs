//! Surgical streaming transactional rewriter for `XLSX` (`XlsxFormatRewriter`).

mod aux_parts;
mod pivot_cache;
mod worksheet;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::Arc;

use ads_mem::MemoryGovernor;
use ads_reveal::{
    DetectorCatalog, FormatRewriter, KeyLookup, MaskItem, MaskOptions, MaskOutcome, MaskWarning,
    TransactionalMasker,
};
use ads_types::{LocatorSegment, ObjectFlags};

use ads_extract::office::{find_zip_entry, has_xml_ext};
use ads_extract::ooxml::{XlsxAuxPartKind, classify_xlsx_aux_part};
use ads_extract::zip::ZipEntryMeta;

use super::ooxml_util::{
    OoxmlPartSink, acquire_streaming_part_lease, maybe_rewrite_signature_entry,
    open_ooxml_for_rewrite, open_zip_entry_streaming_reader, read_zip_entry_bytes_governed,
};
use super::{
    PreparedTarget, RewriteResult, abort_rewrite, dedup_targets, default_rewriter_governor,
    has_overlapping_u64_ranges, prepare_targets,
};

use aux_parts::rewrite_xlsx_comments_or_revisions;
use pivot_cache::{
    process_single_pivot_cache_definition, process_single_pivot_cache_records,
    scan_pivot_cache_olap_flags,
};
use worksheet::{
    count_sheet_sst_refs, load_shared_string_values, rewrite_worksheet_xml_streaming,
    zero_shared_string_slots_streaming,
};

const XLSX_REWRITER_EXTENSIONS: &[&str] = &["xlsx", "xlsm", "xltx", "xltm"];

pub(super) type CellTargetsMap = BTreeMap<String, BTreeMap<(u32, u32), Vec<usize>>>;
pub(super) type AuxSpanList = Vec<(usize, u64, u64)>;
pub(super) type AuxTargetsMap = BTreeMap<String, AuxSpanList>;
pub(super) type AuxTargetsLowerMap = HashMap<String, AuxSpanList>;

pub(super) fn merge_aux_targets_by_lower(
    aux_targets: &AuxTargetsMap,
) -> RewriteResult<AuxTargetsLowerMap> {
    let mut aux_by_lower: AuxTargetsLowerMap = HashMap::with_capacity(aux_targets.len());
    for (k, v) in aux_targets {
        aux_by_lower
            .entry(k.to_ascii_lowercase())
            .or_default()
            .extend_from_slice(v);
    }
    for ranges in aux_by_lower.values() {
        if has_overlapping_u64_ranges(ranges.iter().map(|&(_, s, e)| (s, e))) {
            return abort_rewrite(MaskOutcome::AbortedOverlappingLocators);
        }
    }
    Ok(aux_by_lower)
}

/// Surgical streaming transactional rewriter for `XLSX` packages (`xl/`).
///
/// Rewrites targeted worksheet cells to `t="inlineStr"` preserving styles `s="..."`,
/// zeroes unreferenced `xl/sharedStrings.xml` slots in place without shifting indices,
/// handles 3-level `xl/pivotCache/*`, masks `xl/comments*` and `xl/revisions/*`, rejects
/// formulas (`<f>`), OLE2 `EncryptedPackage`, and `_xmlsignatures/` without opt-in, streams
/// parts sequentially under [`MemoryGovernor`] (`PoolKind::ContainerState`), and copies
/// all untouched ZIP entries via `raw_copy_entry`.
#[derive(Debug, Clone)]
pub struct XlsxFormatRewriter {
    governor: Arc<MemoryGovernor>,
}

impl Default for XlsxFormatRewriter {
    fn default() -> Self {
        Self::new()
    }
}

impl XlsxFormatRewriter {
    /// Creates a new [`XlsxFormatRewriter`] with a default [`MemoryGovernor`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            governor: default_rewriter_governor(),
        }
    }

    /// Creates a new [`XlsxFormatRewriter`] enforcing `PoolKind::ContainerState` quotas on `governor`.
    #[must_use]
    pub fn with_governor(governor: Arc<MemoryGovernor>) -> Self {
        Self { governor }
    }
}

enum XlsxLocatorKind<'a> {
    WorksheetCell {
        part_path: &'a str,
        row: u32,
        col: u32,
    },
    AuxByteRange {
        part_path: &'a str,
        start: u64,
        end: u64,
    },
}

fn classify_xlsx_locator(item: &MaskItem) -> Option<XlsxLocatorKind<'_>> {
    let (base, utf8_span) = ads_reveal::strip_trailing_utf8_span(&item.locator.segments);
    match (base, utf8_span) {
        (
            [
                LocatorSegment::ArchiveEntry { path },
                LocatorSegment::SpreadsheetCell { row, col, .. },
            ],
            _,
        ) if path.to_ascii_lowercase().starts_with("xl/")
            && !path.to_ascii_lowercase().starts_with("xl/embeddings/") =>
        {
            Some(XlsxLocatorKind::WorksheetCell {
                part_path: path.as_str(),
                row: *row,
                col: *col,
            })
        }
        (
            [
                LocatorSegment::ArchiveEntry { path },
                LocatorSegment::FileByteRange { start, end },
            ],
            _,
        ) => classify_xlsx_aux_part(path).map(|_| XlsxLocatorKind::AuxByteRange {
            part_path: path.as_str(),
            start: *start,
            end: *end,
        }),
        // Only independently-scanned comment parts accept `[ArchiveEntry, Utf8Span]`.
        // `RevisionLog` and `PivotCache*` may retain cached copies of worksheet cells and
        // therefore stay fail-closed (`AbortedUnverifiable`) under `EXTERNAL_ANALYZER`.
        ([LocatorSegment::ArchiveEntry { path }], Some((start, end))) => {
            classify_xlsx_aux_part(path).and_then(|kind| {
                matches!(
                    kind,
                    XlsxAuxPartKind::Comments | XlsxAuxPartKind::ThreadedComments
                )
                .then_some(XlsxLocatorKind::AuxByteRange {
                    part_path: path.as_str(),
                    start,
                    end,
                })
            })
        }
        _ => None,
    }
}

fn has_xlsx_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            XLSX_REWRITER_EXTENSIONS
                .iter()
                .any(|cand| ext.eq_ignore_ascii_case(cand))
        })
}

impl FormatRewriter for XlsxFormatRewriter {
    fn rewriter_name(&self) -> &'static str {
        "xlsx-format"
    }

    fn supports(&self, file_path: &Path, items: &[MaskItem], _options: &MaskOptions<'_>) -> bool {
        if items.is_empty() {
            return has_xlsx_extension(file_path);
        }
        if !items.iter().all(|i| classify_xlsx_locator(i).is_some()) {
            return false;
        }
        let has_xl_entry = items.iter().any(|i| {
            matches!(
                i.locator.segments.first(),
                Some(LocatorSegment::ArchiveEntry { path }) if path.to_ascii_lowercase().starts_with("xl/")
            )
        });
        has_xlsx_extension(file_path) || has_xl_entry
    }

    fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        if !items.iter().all(|i| classify_xlsx_locator(i).is_some()) {
            return MaskOutcome::UnsupportedLocator;
        }
        if options
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
        {
            if items
                .iter()
                .any(|i| ads_reveal::is_external_analyzer_locator(i.finding_flags, &i.locator))
            {
                return MaskOutcome::AbortedUnverifiable;
            }
            return MaskOutcome::UnsupportedLocator;
        }

        let prepared = match prepare_targets(items, catalog, keys) {
            Ok(p) => p,
            Err(outcome) => return *outcome,
        };

        let mut cell_targets: CellTargetsMap = BTreeMap::new();
        let mut aux_targets: AuxTargetsMap = BTreeMap::new();

        for (idx, item) in items.iter().enumerate() {
            match classify_xlsx_locator(item) {
                Some(XlsxLocatorKind::WorksheetCell {
                    part_path,
                    row,
                    col,
                }) => {
                    cell_targets
                        .entry(part_path.to_owned())
                        .or_default()
                        .entry((row, col))
                        .or_default()
                        .push(idx);
                }
                Some(XlsxLocatorKind::AuxByteRange {
                    part_path,
                    start,
                    end,
                }) => {
                    aux_targets
                        .entry(part_path.to_owned())
                        .or_default()
                        .push((idx, start, end));
                }
                None => return MaskOutcome::UnsupportedLocator,
            }
        }

        if let Err(outcome) = merge_aux_targets_by_lower(&aux_targets) {
            return *outcome;
        }

        TransactionalMasker::run_transactional_rewrite(
            file_path,
            options,
            |resolved_source, temp_file| {
                rewrite_xlsx_file(
                    resolved_source,
                    temp_file,
                    &prepared,
                    &cell_targets,
                    &aux_targets,
                    &self.governor,
                    options,
                )
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_xlsx_file(
    resolved_source: &Path,
    temp_file: Option<&mut File>,
    prepared: &[PreparedTarget<'_>],
    cell_targets: &CellTargetsMap,
    aux_targets: &AuxTargetsMap,
    governor: &MemoryGovernor,
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    if prepared.is_empty() && (temp_file.is_none() || options.output_path.is_none()) {
        return Ok((0, Vec::new()));
    }
    if prepared.is_empty() {
        if let Some(out_file) = temp_file {
            let mut src_file = File::open(resolved_source)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            io::copy(&mut src_file, out_file)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        }
        return Ok((0, Vec::new()));
    }

    let opened = open_ooxml_for_rewrite(
        resolved_source,
        "xl/workbook.xml",
        options.strip_digital_signatures,
    )?;

    let target_sheets_by_entry = resolve_xlsx_targets(&opened.archive, cell_targets, aux_targets)?;
    let aux_by_lower = merge_aux_targets_by_lower(aux_targets)?;
    let olap_by_def_lower = scan_pivot_cache_olap_flags(&opened.archive, governor)?;

    let (sst_strings, sst_lease) = if target_sheets_by_entry.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        load_shared_string_values(&opened.archive, governor)?
    };
    let sst_entry_name =
        find_zip_entry(&opened.archive, "xl/sharedStrings.xml").map(|e| e.name.clone());
    let unique_targets = dedup_targets(prepared);

    let mut warnings = opened.warnings.clone();
    let mut sink = OoxmlPartSink::new(temp_file);
    let mut replaced_count = 0usize;
    let mut affected_sst_indices: BTreeSet<usize> = BTreeSet::new();
    let mut remaining_sst_refs: HashMap<usize, usize> = HashMap::new();
    let mut modified_record_defs_lower: BTreeSet<String> = BTreeSet::new();
    let mut deferred_sst_entry: Option<&ZipEntryMeta> = None;
    let mut deferred_pivot_defs: Vec<&ZipEntryMeta> = Vec::new();

    {
        let mut ctx = XlsxStreamContext {
            opened: &opened,
            target_sheets_by_entry: &target_sheets_by_entry,
            aux_by_lower: &aux_by_lower,
            olap_by_def_lower: &olap_by_def_lower,
            prepared,
            unique_targets: &unique_targets,
            sst_strings: &sst_strings,
            sst_entry_name: sst_entry_name.as_deref(),
            governor,
            options,
            sink: &mut sink,
            warnings: &mut warnings,
            replaced_count: &mut replaced_count,
            affected_sst_indices: &mut affected_sst_indices,
            remaining_sst_refs: &mut remaining_sst_refs,
            modified_record_defs_lower: &mut modified_record_defs_lower,
            deferred_sst_entry: &mut deferred_sst_entry,
            deferred_pivot_defs: &mut deferred_pivot_defs,
        };

        for entry in opened.archive.entries() {
            process_xlsx_archive_entry(&mut ctx, entry)?;
        }
    }

    drop(sst_strings);
    drop(sst_lease);

    if let Some(sst_entry) = deferred_sst_entry {
        finalize_deferred_sst_entry(
            opened.source.as_ref(),
            &opened.archive,
            sst_entry,
            &affected_sst_indices,
            &remaining_sst_refs,
            governor,
            &mut sink,
            &mut warnings,
        )?;
    }

    for def_entry in deferred_pivot_defs {
        replaced_count += process_single_pivot_cache_definition(
            opened.source.as_ref(),
            &opened.archive,
            def_entry,
            &aux_by_lower,
            &olap_by_def_lower,
            &modified_record_defs_lower,
            prepared,
            &unique_targets,
            options,
            governor,
            &mut sink,
            &mut warnings,
        )?;
    }

    sink.finish()?;
    Ok((replaced_count, warnings))
}

struct XlsxStreamContext<'c, 'e, 'b> {
    opened: &'e super::ooxml_util::OpenedOoxmlArchive,
    target_sheets_by_entry: &'c SheetEntryTargetsMap,
    aux_by_lower: &'c AuxTargetsLowerMap,
    olap_by_def_lower: &'c HashMap<String, bool>,
    prepared: &'c [PreparedTarget<'c>],
    unique_targets: &'c [&'c PreparedTarget<'c>],
    sst_strings: &'c [String],
    sst_entry_name: Option<&'c str>,
    governor: &'c MemoryGovernor,
    options: &'c MaskOptions<'c>,
    sink: &'c mut OoxmlPartSink<'b>,
    warnings: &'c mut Vec<MaskWarning>,
    replaced_count: &'c mut usize,
    affected_sst_indices: &'c mut BTreeSet<usize>,
    remaining_sst_refs: &'c mut HashMap<usize, usize>,
    modified_record_defs_lower: &'c mut BTreeSet<String>,
    deferred_sst_entry: &'c mut Option<&'e ZipEntryMeta>,
    deferred_pivot_defs: &'c mut Vec<&'e ZipEntryMeta>,
}

fn process_xlsx_archive_entry<'e>(
    ctx: &mut XlsxStreamContext<'_, 'e, '_>,
    entry: &'e ZipEntryMeta,
) -> RewriteResult<()> {
    if maybe_rewrite_signature_entry(
        &ctx.opened.archive,
        entry,
        ctx.opened,
        ctx.sink,
        ctx.governor,
    )? {
        return Ok(());
    }
    if entry.is_dir {
        return ctx.sink.raw_copy_entry(ctx.opened.source.as_ref(), entry);
    }

    if let Some(sheet_cells) = ctx.target_sheets_by_entry.get(&entry.name) {
        let reader_in = open_zip_entry_streaming_reader(&ctx.opened.archive, entry)?;
        let _lease = acquire_streaming_part_lease(ctx.governor, entry)?;
        ctx.sink
            .write_deflated_with(&entry.name, Some(entry), |out| {
                *ctx.replaced_count += rewrite_worksheet_xml_streaming(
                    reader_in,
                    out,
                    sheet_cells,
                    ctx.prepared,
                    ctx.sst_strings,
                    ctx.options,
                    ctx.affected_sst_indices,
                    ctx.remaining_sst_refs,
                )?;
                Ok(())
            })?;
        return Ok(());
    }

    if !ctx.target_sheets_by_entry.is_empty() && ctx.sst_entry_name == Some(entry.name.as_str()) {
        *ctx.deferred_sst_entry = Some(entry);
        return Ok(());
    }

    let lower = entry.name.to_ascii_lowercase();
    if !ctx.target_sheets_by_entry.is_empty()
        && ctx.sst_entry_name.is_some()
        && lower.starts_with("xl/worksheets/")
        && has_xml_ext(&entry.name)
    {
        let reader_in = open_zip_entry_streaming_reader(&ctx.opened.archive, entry)?;
        let lease = acquire_streaming_part_lease(ctx.governor, entry)?;
        count_sheet_sst_refs(reader_in, ctx.remaining_sst_refs)?;
        drop(lease);
        return ctx.sink.raw_copy_entry(ctx.opened.source.as_ref(), entry);
    }

    if let Some(kind) = classify_xlsx_aux_part(&entry.name) {
        match kind {
            XlsxAuxPartKind::Comments
            | XlsxAuxPartKind::ThreadedComments
            | XlsxAuxPartKind::RevisionLog => {
                *ctx.replaced_count += process_comments_or_revisions_entry(
                    ctx.opened.source.as_ref(),
                    &ctx.opened.archive,
                    entry,
                    kind,
                    ctx.aux_by_lower.get(&lower).map_or(&[][..], Vec::as_slice),
                    ctx.prepared,
                    ctx.unique_targets,
                    ctx.options,
                    ctx.governor,
                    ctx.sink,
                    ctx.warnings,
                )?;
                return Ok(());
            }
            XlsxAuxPartKind::PivotCacheRecords => {
                *ctx.replaced_count += process_single_pivot_cache_records(
                    ctx.opened.source.as_ref(),
                    &ctx.opened.archive,
                    entry,
                    ctx.aux_by_lower,
                    ctx.olap_by_def_lower,
                    ctx.prepared,
                    ctx.unique_targets,
                    ctx.options,
                    ctx.governor,
                    ctx.sink,
                    ctx.modified_record_defs_lower,
                    ctx.warnings,
                )?;
                return Ok(());
            }
            XlsxAuxPartKind::PivotCacheDefinition => {
                ctx.deferred_pivot_defs.push(entry);
                return Ok(());
            }
        }
    }

    ctx.sink.raw_copy_entry(ctx.opened.source.as_ref(), entry)
}

type SheetEntryTargetsMap = HashMap<String, BTreeMap<(u32, u32), Vec<usize>>>;

fn resolve_xlsx_targets(
    archive: &ads_extract::zip::ZipArchive,
    cell_targets: &CellTargetsMap,
    aux_targets: &AuxTargetsMap,
) -> RewriteResult<SheetEntryTargetsMap> {
    for path in aux_targets.keys() {
        if find_zip_entry(archive, path).is_none() {
            return abort_rewrite(MaskOutcome::AbortedSourceModified);
        }
    }
    let mut target_sheets_by_entry: SheetEntryTargetsMap =
        HashMap::with_capacity(cell_targets.len());
    for (sheet_path, cells) in cell_targets {
        let entry = find_zip_entry(archive, sheet_path)
            .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;
        let slot = target_sheets_by_entry
            .entry(entry.name.clone())
            .or_default();
        for (&coord, indices) in cells {
            slot.entry(coord)
                .or_default()
                .extend(indices.iter().copied());
        }
    }
    Ok(target_sheets_by_entry)
}

#[allow(clippy::too_many_arguments)]
fn process_comments_or_revisions_entry(
    source: &dyn ads_extract::source::RandomAccessSource,
    archive: &ads_extract::zip::ZipArchive,
    entry: &ZipEntryMeta,
    kind: XlsxAuxPartKind,
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
    governor: &MemoryGovernor,
    sink: &mut OoxmlPartSink<'_>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<usize> {
    let xml_bytes = read_zip_entry_bytes_governed(archive, entry, governor)?;
    let (maybe_rewritten, aux_replaced) = rewrite_xlsx_comments_or_revisions(
        &entry.name,
        kind,
        &xml_bytes,
        explicit,
        prepared,
        unique_targets,
        options,
    )?;
    if let Some(new_bytes) = maybe_rewritten {
        sink.write_deflated_bytes(&entry.name, Some(entry), &new_bytes)?;
        if kind == XlsxAuxPartKind::RevisionLog {
            warnings.push(MaskWarning::TrackedChangesModified {
                part_path: entry.name.clone(),
            });
        }
    } else {
        sink.raw_copy_entry(source, entry)?;
    }
    Ok(aux_replaced)
}

#[allow(clippy::too_many_arguments)]
fn finalize_deferred_sst_entry(
    source: &dyn ads_extract::source::RandomAccessSource,
    archive: &ads_extract::zip::ZipArchive,
    sst_entry: &ZipEntryMeta,
    affected_sst_indices: &BTreeSet<usize>,
    remaining_sst_refs: &HashMap<usize, usize>,
    governor: &MemoryGovernor,
    sink: &mut OoxmlPartSink<'_>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<()> {
    let mut zero_ref_indices = BTreeSet::new();
    for &idx in affected_sst_indices {
        let rem = remaining_sst_refs.get(&idx).copied().unwrap_or(0);
        if rem == 0 {
            zero_ref_indices.insert(idx);
        } else {
            warnings.push(MaskWarning::SharedStringStillReferenced {
                shared_string_index: idx,
                remaining_refs: rem,
            });
        }
    }
    if zero_ref_indices.is_empty() {
        sink.raw_copy_entry(source, sst_entry)?;
    } else {
        let reader_in = open_zip_entry_streaming_reader(archive, sst_entry)?;
        let _lease = acquire_streaming_part_lease(governor, sst_entry)?;
        sink.write_deflated_with(&sst_entry.name, Some(sst_entry), |out| {
            zero_shared_string_slots_streaming(reader_in, out, &zero_ref_indices)
        })?;
    }
    Ok(())
}

//! Surgical streaming transactional rewriter for `XLSX` (`XlsxFormatRewriter`).

mod aux_parts;
mod pivot_cache;
mod worksheet;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use ads_reveal::{
    DetectorCatalog, FormatRewriter, KeyLookup, MaskItem, MaskOptions, MaskOutcome, MaskWarning,
    TransactionalMasker,
};
use ads_types::{LocatorSegment, ObjectFlags};

use crate::office::{find_zip_entry, has_xml_ext};
use crate::ooxml::{XlsxAuxPartKind, classify_xlsx_aux_part};
use crate::zip::ZipArchive;

use super::ooxml_util::{open_ooxml_for_rewrite, read_zip_entry_bytes, write_rewritten_zip};
use super::{
    PreparedTarget, RewriteResult, abort_rewrite, dedup_targets, has_overlapping_u64_ranges,
    prepare_targets,
};

use aux_parts::rewrite_xlsx_comments_or_revisions;
use pivot_cache::process_pivot_cache_parts;
use worksheet::{
    count_sheet_sst_refs, load_shared_string_values, rewrite_worksheet_xml,
    zero_shared_string_slots,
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
/// formulas (`<f>`), OLE2 `EncryptedPackage`, and `_xmlsignatures/` without opt-in, and copies
/// all untouched ZIP entries via `raw_copy_entry`.
#[derive(Debug, Clone, Copy, Default)]
pub struct XlsxFormatRewriter;

impl XlsxFormatRewriter {
    /// Creates a new [`XlsxFormatRewriter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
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
    match item.locator.segments.as_slice() {
        [
            LocatorSegment::ArchiveEntry { path },
            LocatorSegment::SpreadsheetCell { row, col, .. },
        ] if path.to_ascii_lowercase().starts_with("xl/")
            && !path.to_ascii_lowercase().starts_with("xl/embeddings/") =>
        {
            Some(XlsxLocatorKind::WorksheetCell {
                part_path: path.as_str(),
                row: *row,
                col: *col,
            })
        }
        [
            LocatorSegment::ArchiveEntry { path },
            LocatorSegment::FileByteRange { start, end },
        ] => classify_xlsx_aux_part(path).map(|_| XlsxLocatorKind::AuxByteRange {
            part_path: path.as_str(),
            start: *start,
            end: *end,
        }),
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
                    options,
                )
            },
        )
    }
}

fn rewrite_xlsx_file(
    resolved_source: &Path,
    temp_file: Option<&mut File>,
    prepared: &[PreparedTarget<'_>],
    cell_targets: &CellTargetsMap,
    aux_targets: &AuxTargetsMap,
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    if prepared.is_empty() && (temp_file.is_none() || options.output_path.is_none()) {
        return Ok((0, Vec::new()));
    }
    if prepared.is_empty() {
        if let Some(out_file) = temp_file {
            let bytes = fs::read(resolved_source)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            out_file
                .write_all(&bytes)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        }
        return Ok((0, Vec::new()));
    }

    let (source, archive, mut modified_parts, mut warnings, strip_sigs) = open_ooxml_for_rewrite(
        resolved_source,
        "xl/workbook.xml",
        options.strip_digital_signatures,
    )?;

    for path in cell_targets.keys().chain(aux_targets.keys()) {
        if find_zip_entry(&archive, path).is_none() {
            return abort_rewrite(MaskOutcome::AbortedSourceModified);
        }
    }

    let sst_strings = load_shared_string_values(&archive)?;
    let unique_targets = dedup_targets(prepared);

    let mut replaced_count = rewrite_worksheets_and_shared_strings(
        &archive,
        cell_targets,
        prepared,
        &sst_strings,
        options,
        &mut modified_parts,
        &mut warnings,
    )?;

    replaced_count += rewrite_comments_and_revisions_parts(
        &archive,
        aux_targets,
        prepared,
        &unique_targets,
        options,
        &mut modified_parts,
        &mut warnings,
    )?;

    replaced_count += process_pivot_cache_parts(
        &archive,
        aux_targets,
        prepared,
        &unique_targets,
        options,
        &mut modified_parts,
        &mut warnings,
    )?;

    if let Some(out_file) = temp_file {
        write_rewritten_zip(
            source.as_ref(),
            &archive,
            out_file,
            &modified_parts,
            strip_sigs,
        )?;
    }
    Ok((replaced_count, warnings))
}

fn rewrite_worksheets_and_shared_strings(
    archive: &ZipArchive,
    cell_targets: &CellTargetsMap,
    prepared: &[PreparedTarget<'_>],
    sst_strings: &[String],
    options: &MaskOptions<'_>,
    modified_parts: &mut BTreeMap<String, Vec<u8>>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<usize> {
    let mut replaced_count = 0usize;
    let mut affected_sst_indices: BTreeSet<usize> = BTreeSet::new();
    let mut remaining_sst_refs: HashMap<usize, usize> = HashMap::new();

    for (sheet_path, sheet_cells) in cell_targets {
        let entry = find_zip_entry(archive, sheet_path)
            .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;
        let sheet_bytes = read_zip_entry_bytes(archive, entry)?;
        let (rewritten, sheet_replaced) = rewrite_worksheet_xml(
            &sheet_bytes,
            sheet_cells,
            prepared,
            sst_strings,
            options,
            &mut affected_sst_indices,
            &mut remaining_sst_refs,
        )?;
        replaced_count += sheet_replaced;
        modified_parts.insert(entry.name.clone(), rewritten);
    }

    if !affected_sst_indices.is_empty() {
        for entry in archive.entries() {
            if entry.is_dir {
                continue;
            }
            let lower = entry.name.to_ascii_lowercase();
            if lower.starts_with("xl/worksheets/")
                && has_xml_ext(&entry.name)
                && !modified_parts.contains_key(&entry.name)
            {
                let ws_bytes = read_zip_entry_bytes(archive, entry)?;
                count_sheet_sst_refs(&ws_bytes, &mut remaining_sst_refs)?;
            }
        }

        if let Some(sst_entry) = find_zip_entry(archive, "xl/sharedStrings.xml") {
            let mut zero_ref_indices = BTreeSet::new();
            for &idx in &affected_sst_indices {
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
            if !zero_ref_indices.is_empty() {
                let sst_bytes = read_zip_entry_bytes(archive, sst_entry)?;
                let rewritten_sst = zero_shared_string_slots(&sst_bytes, &zero_ref_indices)?;
                modified_parts.insert(sst_entry.name.clone(), rewritten_sst);
            }
        }
    }

    Ok(replaced_count)
}

fn rewrite_comments_and_revisions_parts(
    archive: &ZipArchive,
    aux_targets: &AuxTargetsMap,
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
    modified_parts: &mut BTreeMap<String, Vec<u8>>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<usize> {
    let aux_by_lower = merge_aux_targets_by_lower(aux_targets)?;

    let mut replaced_count = 0usize;
    for entry in archive.entries() {
        if entry.is_dir {
            continue;
        }
        let Some(kind) = classify_xlsx_aux_part(&entry.name) else {
            continue;
        };
        if !matches!(
            kind,
            XlsxAuxPartKind::Comments
                | XlsxAuxPartKind::ThreadedComments
                | XlsxAuxPartKind::RevisionLog
        ) {
            continue;
        }
        let explicit = aux_by_lower
            .get(&entry.name.to_ascii_lowercase())
            .map_or(&[][..], Vec::as_slice);
        let xml_bytes = read_zip_entry_bytes(archive, entry)?;
        let (maybe_rewritten, aux_replaced) = rewrite_xlsx_comments_or_revisions(
            &entry.name,
            kind,
            &xml_bytes,
            explicit,
            prepared,
            unique_targets,
            options,
        )?;
        replaced_count += aux_replaced;
        if let Some(new_bytes) = maybe_rewritten {
            modified_parts.insert(entry.name.clone(), new_bytes);
            if kind == XlsxAuxPartKind::RevisionLog {
                warnings.push(MaskWarning::TrackedChangesModified {
                    part_path: entry.name.clone(),
                });
            }
        }
    }
    Ok(replaced_count)
}

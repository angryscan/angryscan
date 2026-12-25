//! Surgical streaming transactional rewriter for `DOCX` (`DocxFormatRewriter`).

mod fallback;
mod hyperlinks;
mod parser;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
use quick_xml::events::{BytesStart, Event};
use quick_xml::writer::Writer;

use crate::resolver::is_docx_text_part;
use ads_extract::office::find_zip_entry;

use super::ooxml_util::{
    OoxmlPartSink, clone_start_with_attrs, maybe_rewrite_signature_entry, open_ooxml_for_rewrite,
    push_rewritten_text_element, read_zip_entry_bytes_governed,
};
use super::{
    PreparedTarget, RewriteResult, VerifiedTextMatch, abort_rewrite, apply_local_string_edits,
    dedup_target_refs, default_rewriter_governor, find_all_verified_matches_in_text,
    has_overlapping_u64_ranges, prepare_targets, verify_utf8_span_for_mask,
};

use fallback::{FallbackRewriteResult, propagate_fallback_hyperlink_rids, rewrite_alt_fallbacks};
use hyperlinks::{HyperlinkRelContext, process_docx_hyperlinks_rels};
use parser::{DocxCanonicalPiece, ParsedDocxPart, PieceOrigin, parse_docx_xml_part};

const DOCX_REWRITER_EXTENSIONS: &[&str] = &["docx", "docm", "dotx", "dotm"];

/// Surgical streaming transactional rewriter for `DOCX` packages (`word/`).
///
/// Shares the exact canonical logical UTF-8 model with [`ads_extract::DocxExtractor`], stitches
/// split `<w:r><w:t>` and `<w:del><w:r><w:delText>` runs while preserving `<w:rPr>`,
/// masks `<w:delText>` (`TrackedChangesModified`), synchronously rewrites `<mc:Choice>` +
/// `<mc:Fallback>` with VML/duplicate safety (`AbortedUnsupportedAlternateContent`), updates
/// `mailto:` relationships in `word/_rels/*.xml.rels` (allocating new `rId`s when shared),
/// rejects OLE2 `EncryptedPackage` and `_xmlsignatures/` without opt-in, streams parts
/// sequentially under [`MemoryGovernor`] (`PoolKind::ContainerState`), and copies untouched
/// ZIP entries via `raw_copy_entry`.
#[derive(Debug, Clone)]
pub struct DocxFormatRewriter {
    governor: Arc<MemoryGovernor>,
}

impl Default for DocxFormatRewriter {
    fn default() -> Self {
        Self::new()
    }
}

impl DocxFormatRewriter {
    /// Creates a new [`DocxFormatRewriter`] with a default [`MemoryGovernor`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            governor: default_rewriter_governor(),
        }
    }

    /// Creates a new [`DocxFormatRewriter`] enforcing `PoolKind::ContainerState` quotas on `governor`.
    #[must_use]
    pub fn with_governor(governor: Arc<MemoryGovernor>) -> Self {
        Self { governor }
    }
}

pub(super) fn io_err(err: impl std::fmt::Display) -> Box<MaskOutcome> {
    Box::new(MaskOutcome::IoError(err.to_string()))
}

fn classify_docx_locator(item: &MaskItem) -> Option<(&str, u64, u64)> {
    let (base, utf8_span) = ads_reveal::strip_trailing_utf8_span(&item.locator.segments);
    match (base, utf8_span) {
        (
            [
                LocatorSegment::ArchiveEntry { path },
                LocatorSegment::FileByteRange { start, end },
            ],
            _,
        ) if is_docx_text_part(path) => Some((path.as_str(), *start, *end)),
        ([LocatorSegment::ArchiveEntry { path }], Some((start, end)))
            if is_docx_text_part(path) =>
        {
            Some((path.as_str(), start, end))
        }
        _ => None,
    }
}

fn has_docx_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            DOCX_REWRITER_EXTENSIONS
                .iter()
                .any(|cand| ext.eq_ignore_ascii_case(cand))
        })
}

impl FormatRewriter for DocxFormatRewriter {
    fn rewriter_name(&self) -> &'static str {
        "docx-format"
    }

    fn supports(&self, file_path: &Path, items: &[MaskItem], _options: &MaskOptions<'_>) -> bool {
        if items.is_empty() {
            return has_docx_extension(file_path);
        }
        items.iter().all(|i| classify_docx_locator(i).is_some())
    }

    fn mask_batch(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        if !items.iter().all(|i| classify_docx_locator(i).is_some()) {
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

        let mut part_targets: BTreeMap<String, Vec<(usize, u64, u64)>> = BTreeMap::new();
        for (idx, item) in items.iter().enumerate() {
            let Some((part_path, start, end)) = classify_docx_locator(item) else {
                return MaskOutcome::UnsupportedLocator;
            };
            part_targets
                .entry(part_path.to_owned())
                .or_default()
                .push((idx, start, end));
        }

        for ranges in part_targets.values() {
            if has_overlapping_u64_ranges(ranges.iter().map(|&(_, s, e)| (s, e))) {
                return MaskOutcome::AbortedOverlappingLocators;
            }
        }

        TransactionalMasker::run_transactional_rewrite(
            file_path,
            options,
            |resolved_source, temp_file| {
                rewrite_docx_file(
                    resolved_source,
                    temp_file,
                    &prepared,
                    &part_targets,
                    &self.governor,
                    options,
                )
            },
        )
    }
}

fn rewrite_docx_file(
    resolved_source: &Path,
    temp_file: Option<&mut File>,
    prepared: &[PreparedTarget<'_>],
    part_targets: &BTreeMap<String, Vec<(usize, u64, u64)>>,
    governor: &MemoryGovernor,
    options: &MaskOptions<'_>,
) -> RewriteResult<(usize, Vec<MaskWarning>)> {
    if prepared.is_empty() && (temp_file.is_none() || options.output_path.is_none()) {
        return Ok((0, Vec::new()));
    }
    if prepared.is_empty() {
        if let Some(out_file) = temp_file {
            let mut src_file = File::open(resolved_source).map_err(io_err)?;
            io::copy(&mut src_file, out_file).map_err(io_err)?;
        }
        return Ok((0, Vec::new()));
    }

    let mut opened = open_ooxml_for_rewrite(
        resolved_source,
        "word/document.xml",
        options.strip_digital_signatures,
    )?;

    let mut targets_by_entry: HashMap<String, Vec<(usize, u64, u64)>> =
        HashMap::with_capacity(part_targets.len());
    let mut deferred_rels: HashSet<String> = HashSet::new();

    for (part_path, explicit) in part_targets {
        let entry = find_zip_entry(&opened.archive, part_path)
            .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;
        targets_by_entry
            .entry(entry.name.clone())
            .or_default()
            .extend(explicit.iter().copied());
        let rels_path = rels_path_for_part(&entry.name);
        if let Some(re) = find_zip_entry(&opened.archive, &rels_path) {
            deferred_rels.insert(re.name.clone());
        }
    }

    let mut sink = OoxmlPartSink::new(temp_file);
    let mut replaced_count = 0usize;

    for entry in opened.archive.entries() {
        if maybe_rewrite_signature_entry(&opened.archive, entry, &opened, &mut sink, governor)? {
            continue;
        }
        if entry.is_dir {
            sink.raw_copy_entry(opened.source.as_ref(), entry)?;
            continue;
        }
        if deferred_rels.contains(&entry.name) {
            continue;
        }

        if let Some(explicit) = targets_by_entry.get(&entry.name) {
            let raw_targets: Vec<&PreparedTarget<'_>> =
                explicit.iter().map(|&(idx, _, _)| &prepared[idx]).collect();
            let part_unique_targets = dedup_target_refs(&raw_targets);

            let xml_bytes = read_zip_entry_bytes_governed(&opened.archive, entry, governor)?;

            let rels_path = rels_path_for_part(&entry.name);
            let rels_entry = find_zip_entry(&opened.archive, &rels_path);
            let rels_governed = rels_entry
                .map(|re| read_zip_entry_bytes_governed(&opened.archive, re, governor))
                .transpose()?;
            let rels_data = rels_governed
                .as_ref()
                .zip(rels_entry)
                .map(|(g, re)| (re.name.as_str(), &**g));

            let res = rewrite_docx_xml_part(
                &entry.name,
                &xml_bytes,
                explicit,
                prepared,
                &part_unique_targets,
                rels_data,
                options,
            )?;

            replaced_count += res.replaced_count;
            sink.write_deflated_bytes(&entry.name, Some(entry), &res.rewritten_xml)?;
            if let Some(re) = rels_entry {
                if let Some((r_path, new_rels)) = res.rewritten_rels {
                    sink.write_deflated_bytes(&r_path, Some(re), &new_rels)?;
                } else {
                    sink.raw_copy_entry(opened.source.as_ref(), re)?;
                }
            }
            opened.warnings.extend(res.warnings);
            continue;
        }

        sink.raw_copy_entry(opened.source.as_ref(), entry)?;
    }

    sink.finish()?;
    Ok((replaced_count, opened.warnings))
}

fn rels_path_for_part(part_path: &str) -> String {
    if let Some((dir, file)) = part_path.rsplit_once('/') {
        format!("{dir}/_rels/{file}.rels")
    } else {
        format!("_rels/{part_path}.rels")
    }
}

struct DocxPartRewriteResult {
    replaced_count: usize,
    rewritten_xml: Vec<u8>,
    rewritten_rels: Option<(String, Vec<u8>)>,
    warnings: Vec<MaskWarning>,
}

struct DocxEditCollection<'a> {
    elem_edits: HashMap<usize, Vec<(usize, usize, String)>>,
    modified_tracked_changes: bool,
    choice_masked_by_alt: HashMap<usize, Vec<&'a PreparedTarget<'a>>>,
    choice_hyperlink_alt: HashMap<usize, BTreeSet<usize>>,
    masked_hyperlink_occs: BTreeSet<usize>,
    masked_targets_by_hyperlink: HashMap<usize, Vec<&'a PreparedTarget<'a>>>,
    explicit_replaced_count: usize,
}

fn collect_deleted_segment_ranges(pieces: &[DocxCanonicalPiece]) -> Vec<(usize, usize)> {
    let mut del_ranges: Vec<(usize, usize)> = Vec::new();
    for piece in pieces {
        if matches!(
            piece.origin,
            PieceOrigin::TextElement {
                is_deleted: true,
                ..
            }
        ) {
            if let Some(last) = del_ranges.last_mut()
                && last.1 == piece.canonical_start
            {
                last.1 = piece.canonical_end;
            } else {
                del_ranges.push((piece.canonical_start, piece.canonical_end));
            }
        }
    }
    del_ranges
}

fn collect_explicit_and_del_edits<'a>(
    parsed: &ParsedDocxPart,
    explicit: &[(usize, u64, u64)],
    prepared: &'a [PreparedTarget<'a>],
    part_unique_targets: &[&'a PreparedTarget<'a>],
    options: &MaskOptions<'_>,
) -> RewriteResult<Vec<(VerifiedTextMatch, &'a PreparedTarget<'a>, bool)>> {
    let mut all_edits: Vec<(VerifiedTextMatch, &'a PreparedTarget<'a>, bool)> =
        Vec::with_capacity(explicit.len());
    let mut covered_ranges: Vec<(usize, usize)> = Vec::with_capacity(explicit.len());

    for &(item_idx, raw_start, raw_end) in explicit {
        let s =
            usize::try_from(raw_start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let e =
            usize::try_from(raw_end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let target = &prepared[item_idx];
        let live_value = verify_utf8_span_for_mask(
            &parsed.canonical,
            s..e,
            true,
            true,
            target,
            options.custom_validator,
        )?;
        let masked_value = ads_reveal::apply_mask_for_detector(
            &live_value,
            &target.mask_config,
            target.detector_key(),
        );
        all_edits.push((
            VerifiedTextMatch {
                start: s,
                end: e,
                masked_value,
                target_index: item_idx,
            },
            target,
            true,
        ));
        covered_ranges.push((s, e));
    }

    for (seg_s, seg_e) in collect_deleted_segment_ranges(&parsed.pieces) {
        let slice = &parsed.canonical[seg_s..seg_e];
        let (found, saw_unverified) = find_all_verified_matches_in_text(
            slice,
            false,
            part_unique_targets,
            options.custom_validator,
        )?;
        if saw_unverified {
            return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
        }
        for mut m in found {
            m.start += seg_s;
            m.end += seg_s;
            let overlaps = covered_ranges
                .iter()
                .any(|&(cs, ce)| m.start < ce && cs < m.end);
            if !overlaps {
                let target = part_unique_targets[m.target_index];
                all_edits.push((m, target, false));
            }
        }
    }

    all_edits.sort_by(|a, b| {
        a.0.start
            .cmp(&b.0.start)
            .then_with(|| a.0.end.cmp(&b.0.end))
    });
    Ok(all_edits)
}

fn project_docx_edit<'a>(
    part_path: &str,
    parsed: &ParsedDocxPart,
    edit: &VerifiedTextMatch,
    target: &'a PreparedTarget<'a>,
    collected: &mut DocxEditCollection<'a>,
) -> RewriteResult<()> {
    let mut touching: Vec<&DocxCanonicalPiece> = parsed
        .pieces
        .iter()
        .filter(|p| p.canonical_start < edit.end && edit.start < p.canonical_end)
        .collect();
    if touching.is_empty() {
        return abort_rewrite(MaskOutcome::AbortedSourceModified);
    }
    touching.sort_by_key(|p| p.canonical_start);

    let touches_deleted = touching.iter().any(|p| {
        matches!(
            p.origin,
            PieceOrigin::TextElement {
                is_deleted: true,
                ..
            }
        )
    });
    let has_gap_or_synth = touching
        .iter()
        .any(|p| matches!(p.origin, PieceOrigin::Synthetic))
        || touching
            .windows(2)
            .any(|w| w[0].canonical_end != w[1].canonical_start);
    if has_gap_or_synth {
        if touches_deleted {
            return abort_rewrite(MaskOutcome::AbortedTrackedChanges(format!(
                "unresolvable break in tracked-change span in {part_path}"
            )));
        }
        return abort_rewrite(MaskOutcome::AbortedSourceModified);
    }
    if touches_deleted {
        collected.modified_tracked_changes = true;
    }

    let mut edit_alt_ids = BTreeSet::new();
    let mut edit_hyperlink_occs = BTreeSet::new();
    for (pos_idx, piece) in touching.iter().enumerate() {
        let PieceOrigin::TextElement { elem_idx, .. } = piece.origin else {
            unreachable!();
        };
        let elem = &parsed.text_elems[elem_idx];
        for &alt_id in &elem.choice_alt_ids {
            edit_alt_ids.insert(alt_id);
        }
        if let Some(h_occ) = elem.hyperlink_occ {
            edit_hyperlink_occs.insert(h_occ);
            if !elem.choice_alt_ids.is_empty() {
                collected
                    .choice_hyperlink_alt
                    .entry(h_occ)
                    .or_default()
                    .extend(elem.choice_alt_ids.iter().copied());
            }
        }
        let local_s = edit.start.saturating_sub(piece.canonical_start);
        let local_e = edit
            .end
            .min(piece.canonical_end)
            .saturating_sub(piece.canonical_start);
        let rep = if pos_idx == 0 {
            edit.masked_value.to_string()
        } else {
            String::new()
        };
        collected
            .elem_edits
            .entry(elem_idx)
            .or_default()
            .push((local_s, local_e, rep));
    }

    for alt_id in edit_alt_ids {
        collected
            .choice_masked_by_alt
            .entry(alt_id)
            .or_default()
            .push(target);
    }
    for h_occ in edit_hyperlink_occs {
        collected.masked_hyperlink_occs.insert(h_occ);
        collected
            .masked_targets_by_hyperlink
            .entry(h_occ)
            .or_default()
            .push(target);
    }
    Ok(())
}

fn collect_all_docx_edits<'a>(
    part_path: &str,
    parsed: &ParsedDocxPart,
    explicit: &[(usize, u64, u64)],
    prepared: &'a [PreparedTarget<'a>],
    part_unique_targets: &[&'a PreparedTarget<'a>],
    options: &MaskOptions<'_>,
) -> RewriteResult<DocxEditCollection<'a>> {
    let all_edits =
        collect_explicit_and_del_edits(parsed, explicit, prepared, part_unique_targets, options)?;

    let mut collected = DocxEditCollection {
        elem_edits: HashMap::new(),
        modified_tracked_changes: false,
        choice_masked_by_alt: HashMap::new(),
        choice_hyperlink_alt: HashMap::new(),
        masked_hyperlink_occs: BTreeSet::new(),
        masked_targets_by_hyperlink: HashMap::new(),
        explicit_replaced_count: 0,
    };

    for &(ref edit, target, is_explicit) in &all_edits {
        if is_explicit {
            collected.explicit_replaced_count += 1;
        }
        project_docx_edit(part_path, parsed, edit, target, &mut collected)?;
    }

    Ok(collected)
}

fn build_final_docx_events(
    parsed: &ParsedDocxPart,
    elem_edits: &HashMap<usize, Vec<(usize, usize, String)>>,
    fallback_rewrites: &HashMap<usize, FallbackRewriteResult>,
    hyperlink_rid_updates: &HashMap<usize, String>,
) -> RewriteResult<Vec<Event<'static>>> {
    let mut skip_by_start: HashMap<usize, (usize, String)> = HashMap::new();
    for (&elem_idx, edits) in elem_edits {
        let elem = &parsed.text_elems[elem_idx];
        let mut local = edits.clone();
        let updated = apply_local_string_edits(&elem.raw_text, &mut local);
        skip_by_start.insert(elem.start_event_idx, (elem.end_event_idx, updated));
    }

    let mut final_events = Vec::with_capacity(parsed.events.len());
    let mut idx = 0usize;
    while idx < parsed.events.len() {
        if let Some(fb_res) = fallback_rewrites.get(&idx) {
            final_events.extend(fb_res.events.iter().cloned());
            idx = fb_res.end_event_idx + 1;
            continue;
        }
        if let Some((end_idx, new_text)) = skip_by_start.get(&idx) {
            let Event::Start(ref s) = parsed.events[idx] else {
                return abort_rewrite(MaskOutcome::IoError(String::from("unexpected XML event")));
            };
            push_rewritten_text_element(
                &mut final_events,
                s,
                parsed.events[*end_idx].clone(),
                new_text,
            )?;
            idx = *end_idx + 1;
            continue;
        }
        if let Some(h_info) = parsed.hyperlinks.iter().find(|h| h.start_event_idx == idx)
            && let Some(new_rid) = hyperlink_rid_updates.get(&h_info.occ_idx)
            && let Event::Start(ref s) = parsed.events[idx]
        {
            let attr_key = find_id_attr_key(s).unwrap_or_else(|| String::from("r:id"));
            let rebuilt = clone_start_with_attrs(s, &[], &[(&attr_key, new_rid)])?;
            final_events.push(Event::Start(rebuilt));
            idx += 1;
            continue;
        }
        final_events.push(parsed.events[idx].clone());
        idx += 1;
    }
    Ok(final_events)
}

fn verify_post_rewrite_del_text(
    part_path: &str,
    rewritten_xml: &[u8],
    part_unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<()> {
    let post_parsed = parse_docx_xml_part(rewritten_xml)?;
    for (seg_s, seg_e) in collect_deleted_segment_ranges(&post_parsed.pieces) {
        let (rem, saw_unverified) = find_all_verified_matches_in_text(
            &post_parsed.canonical[seg_s..seg_e],
            false,
            part_unique_targets,
            options.custom_validator,
        )?;
        if saw_unverified {
            return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
        }
        if !rem.is_empty() {
            return abort_rewrite(MaskOutcome::AbortedTrackedChanges(format!(
                "unmasked PII remained in <w:delText> of {part_path}"
            )));
        }
    }
    Ok(())
}

fn rewrite_docx_xml_part(
    part_path: &str,
    xml_bytes: &[u8],
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    part_unique_targets: &[&PreparedTarget<'_>],
    rels_data: Option<(&str, &[u8])>,
    options: &MaskOptions<'_>,
) -> RewriteResult<DocxPartRewriteResult> {
    let parsed = parse_docx_xml_part(xml_bytes)?;
    let mut warnings = Vec::new();

    let collected = collect_all_docx_edits(
        part_path,
        &parsed,
        explicit,
        prepared,
        part_unique_targets,
        options,
    )?;

    let mut fallback_rewrites =
        rewrite_alt_fallbacks(part_path, &parsed, &collected.choice_masked_by_alt, options)?;

    let mut hyperlink_rid_updates: HashMap<usize, String> = HashMap::new();
    let rewritten_rels = if let Some((rels_path, rels_bytes)) = rels_data {
        let ctx = HyperlinkRelContext {
            rels_path,
            rels_bytes,
            hyperlinks: &parsed.hyperlinks,
            masked_hyperlink_occs: &collected.masked_hyperlink_occs,
            masked_targets_by_hyperlink: &collected.masked_targets_by_hyperlink,
            part_unique_targets,
            options,
        };
        process_docx_hyperlinks_rels(&ctx, &mut hyperlink_rid_updates, &mut warnings)?
    } else {
        None
    };

    propagate_fallback_hyperlink_rids(
        part_path,
        &parsed.hyperlinks,
        &collected.choice_hyperlink_alt,
        &hyperlink_rid_updates,
        &mut fallback_rewrites,
    )?;

    if collected.modified_tracked_changes {
        warnings.push(MaskWarning::TrackedChangesModified {
            part_path: part_path.to_owned(),
        });
    }

    let final_events = build_final_docx_events(
        &parsed,
        &collected.elem_edits,
        &fallback_rewrites,
        &hyperlink_rid_updates,
    )?;
    let rewritten_xml = serialize_events(&final_events)?;

    if collected.modified_tracked_changes {
        verify_post_rewrite_del_text(part_path, &rewritten_xml, part_unique_targets, options)?;
    }

    Ok(DocxPartRewriteResult {
        replaced_count: collected.explicit_replaced_count,
        rewritten_xml,
        rewritten_rels,
        warnings,
    })
}

pub(super) fn find_id_attr_key(tag: &BytesStart<'_>) -> Option<String> {
    for attr in tag.attributes().with_checks(false).flatten() {
        if attr.key.local_name().as_ref() == b"id" {
            return std::str::from_utf8(attr.key.as_ref())
                .ok()
                .map(str::to_owned);
        }
    }
    None
}

pub(super) fn serialize_events(events: &[Event<'static>]) -> RewriteResult<Vec<u8>> {
    let mut writer = Writer::new(Vec::with_capacity(events.len() * 24));
    for ev in events {
        writer.write_event(ev.borrow()).map_err(io_err)?;
    }
    Ok(writer.into_inner())
}

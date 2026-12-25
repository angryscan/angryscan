//! Synchronized `<mc:Choice>` / `<mc:Fallback>` rewriting and VML safety guards.

use std::collections::{BTreeSet, HashMap};

use ads_reveal::{MaskOptions, MaskOutcome};
use quick_xml::Decoder;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use ads_extract::office::{decode_attr_value, resolve_xml_text_event};

use super::super::ooxml_util::{clone_start_with_attrs, push_rewritten_text_element};
use super::super::{
    PreparedTarget, RewriteResult, abort_rewrite, apply_local_string_edits, dedup_target_refs,
    find_all_verified_matches_in_text,
};
use super::find_id_attr_key;
use super::io_err;
use super::parser::{
    DocxCanonicalPiece, DocxTextElement, HyperlinkNodeInfo, ParsedDocxPart, PieceOrigin,
    is_deleted_text_tag, is_text_run_tag, parse_docx_events_canonical,
};

pub(super) struct FallbackRewriteResult {
    pub(super) alt_id: usize,
    pub(super) end_event_idx: usize,
    pub(super) events: Vec<Event<'static>>,
    pub(super) masked_hyperlinks: Vec<(usize, String)>,
}

type FallbackSliceOutput = (Vec<Event<'static>>, Vec<(usize, String)>);

fn build_rewritten_fallback_slice(
    events: &[Event<'static>],
    text_elems: &[DocxTextElement],
    elem_edits: &HashMap<usize, Vec<(usize, usize, String)>>,
    masked_h_old_indices: &HashMap<usize, String>,
) -> RewriteResult<FallbackSliceOutput> {
    let mut skip_by_start: HashMap<usize, (usize, String)> = HashMap::new();
    for (&elem_idx, edits) in elem_edits {
        let elem = &text_elems[elem_idx];
        let mut local = edits.clone();
        let updated = apply_local_string_edits(&elem.raw_text, &mut local);
        skip_by_start.insert(elem.start_event_idx, (elem.end_event_idx, updated));
    }

    let mut out = Vec::with_capacity(events.len());
    let mut remapped_hyperlinks = Vec::with_capacity(masked_h_old_indices.len());
    let mut i = 0usize;
    while i < events.len() {
        if let Some((end_idx, new_text)) = skip_by_start.get(&i) {
            let Event::Start(ref s) = events[i] else {
                return abort_rewrite(MaskOutcome::IoError(String::from("unexpected XML event")));
            };
            push_rewritten_text_element(&mut out, s, events[*end_idx].clone(), new_text)?;
            i = *end_idx + 1;
            continue;
        }
        if let Some(r_id) = masked_h_old_indices.get(&i) {
            remapped_hyperlinks.push((out.len(), r_id.clone()));
        }
        out.push(events[i].clone());
        i += 1;
    }
    if remapped_hyperlinks.len() != masked_h_old_indices.len() {
        return abort_rewrite(MaskOutcome::IoError(String::from(
            "failed to remap all masked hyperlink events in mc:Fallback",
        )));
    }
    Ok((out, remapped_hyperlinks))
}

fn check_attrs_no_raw_pii(
    part_path: &str,
    tag: &BytesStart<'_>,
    dec: Decoder,
    targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<()> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(io_err)?;
        let val = decode_attr_value(&attr.value, dec).map_err(io_err)?;
        if val.is_empty() {
            continue;
        }
        let (found, saw_unverified) =
            find_all_verified_matches_in_text(&val, true, targets, options.custom_validator)?;
        if saw_unverified {
            return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
        }
        if !found.is_empty() {
            return abort_rewrite(MaskOutcome::AbortedUnsupportedAlternateContent(format!(
                "unrewritable VML/attribute PII remained in mc:Fallback of {part_path}"
            )));
        }
    }
    Ok(())
}

fn verify_no_raw_pii_in_fallback(
    part_path: &str,
    sub_events: &[Event<'static>],
    in_paragraph: bool,
    in_deletion: bool,
    targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<()> {
    let dec = Reader::from_str("").decoder();
    let mut in_wt = 0usize;
    for ev in sub_events {
        match ev {
            Event::Start(s) => {
                let p = s.name().prefix();
                let pb = p.as_ref().map(AsRef::as_ref);
                if is_text_run_tag(pb, s.local_name().as_ref())
                    || is_deleted_text_tag(pb, s.local_name().as_ref())
                {
                    in_wt += 1;
                }
                check_attrs_no_raw_pii(part_path, s, dec, targets, options)?;
            }
            Event::Empty(e) => {
                check_attrs_no_raw_pii(part_path, e, dec, targets, options)?;
            }
            Event::End(e) => {
                let p = e.name().prefix();
                let pb = p.as_ref().map(AsRef::as_ref);
                if is_text_run_tag(pb, e.local_name().as_ref())
                    || is_deleted_text_tag(pb, e.local_name().as_ref())
                {
                    in_wt = in_wt.saturating_sub(1);
                }
            }
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) if in_wt == 0 => {
                if let Some(piece) = resolve_xml_text_event(ev, dec).map_err(io_err)? {
                    let (found, saw_unverified) = find_all_verified_matches_in_text(
                        &piece,
                        false,
                        targets,
                        options.custom_validator,
                    )?;
                    if saw_unverified {
                        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
                    }
                    if !found.is_empty() {
                        return abort_rewrite(MaskOutcome::AbortedUnsupportedAlternateContent(
                            format!(
                                "unrewritable raw text PII remained in mc:Fallback of {part_path}"
                            ),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let post_parsed = parse_docx_events_canonical(sub_events, true, in_paragraph, in_deletion)?;
    let (rem, saw_unverified) = find_all_verified_matches_in_text(
        &post_parsed.canonical,
        false,
        targets,
        options.custom_validator,
    )?;
    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }
    if !rem.is_empty() {
        return abort_rewrite(MaskOutcome::AbortedUnsupportedAlternateContent(format!(
            "unmasked PII remained in mc:Fallback of {part_path}"
        )));
    }
    Ok(())
}

fn rewrite_single_fallback(
    part_path: &str,
    sub_events: &[Event<'static>],
    in_paragraph: bool,
    in_deletion: bool,
    choice_hmac_counts: &HashMap<[u8; 32], usize>,
    unique_choice_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<FallbackSliceOutput> {
    let fb_parsed = parse_docx_events_canonical(sub_events, true, in_paragraph, in_deletion)?;
    let (fb_matches, saw_unverified) = find_all_verified_matches_in_text(
        &fb_parsed.canonical,
        false,
        unique_choice_targets,
        options.custom_validator,
    )?;
    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }

    let mut fb_hmac_counts: HashMap<[u8; 32], usize> = HashMap::new();
    for m in &fb_matches {
        let h = unique_choice_targets[m.target_index].expected_value_hmac.0;
        *fb_hmac_counts.entry(h).or_insert(0) += 1;
    }
    for (h, fb_cnt) in &fb_hmac_counts {
        let ch_cnt = choice_hmac_counts.get(h).copied().unwrap_or(0);
        if *fb_cnt > ch_cnt {
            return abort_rewrite(MaskOutcome::AbortedUnsupportedAlternateContent(format!(
                "ambiguous partial mask of duplicate values in mc:Fallback of {part_path}"
            )));
        }
    }

    let mut fb_elem_edits: HashMap<usize, Vec<(usize, usize, String)>> = HashMap::new();
    let mut masked_h_occs = BTreeSet::new();
    for m in &fb_matches {
        let mut touching: Vec<&DocxCanonicalPiece> = fb_parsed
            .pieces
            .iter()
            .filter(|p| p.canonical_start < m.end && m.start < p.canonical_end)
            .collect();
        touching.sort_by_key(|p| p.canonical_start);
        if touching.is_empty()
            || touching
                .iter()
                .any(|p| matches!(p.origin, PieceOrigin::Synthetic))
            || touching
                .windows(2)
                .any(|w| w[0].canonical_end != w[1].canonical_start)
        {
            return abort_rewrite(MaskOutcome::AbortedUnsupportedAlternateContent(format!(
                "unresolvable split span in mc:Fallback of {part_path}"
            )));
        }
        for (pos_idx, piece) in touching.iter().enumerate() {
            let PieceOrigin::TextElement { elem_idx, .. } = piece.origin else {
                unreachable!();
            };
            if let Some(h_occ) = fb_parsed.text_elems[elem_idx].hyperlink_occ {
                masked_h_occs.insert(h_occ);
            }
            let local_s = m.start.saturating_sub(piece.canonical_start);
            let local_e = m
                .end
                .min(piece.canonical_end)
                .saturating_sub(piece.canonical_start);
            let rep = if pos_idx == 0 {
                m.masked_value.to_string()
            } else {
                String::new()
            };
            fb_elem_edits
                .entry(elem_idx)
                .or_default()
                .push((local_s, local_e, rep));
        }
    }

    let masked_h_old_indices: HashMap<usize, String> = masked_h_occs
        .into_iter()
        .filter_map(|occ| {
            let h = &fb_parsed.hyperlinks[occ];
            (!h.r_id.is_empty()).then(|| (h.start_event_idx, h.r_id.clone()))
        })
        .collect();

    let (rewritten_sub, masked_hyperlinks) = build_rewritten_fallback_slice(
        sub_events,
        &fb_parsed.text_elems,
        &fb_elem_edits,
        &masked_h_old_indices,
    )?;
    verify_no_raw_pii_in_fallback(
        part_path,
        &rewritten_sub,
        in_paragraph,
        in_deletion,
        unique_choice_targets,
        options,
    )?;
    Ok((rewritten_sub, masked_hyperlinks))
}

pub(super) fn rewrite_alt_fallbacks(
    part_path: &str,
    parsed: &ParsedDocxPart,
    choice_masked_by_alt: &HashMap<usize, Vec<&PreparedTarget<'_>>>,
    options: &MaskOptions<'_>,
) -> RewriteResult<HashMap<usize, FallbackRewriteResult>> {
    let mut fallback_rewrites: HashMap<usize, FallbackRewriteResult> = HashMap::new();
    for (alt_id, choice_targets) in choice_masked_by_alt {
        let mut choice_hmac_counts: HashMap<[u8; 32], usize> = HashMap::new();
        for t in choice_targets {
            *choice_hmac_counts
                .entry(t.expected_value_hmac.0)
                .or_insert(0) += 1;
        }
        let unique_choice_targets = dedup_target_refs(choice_targets);

        for fb in parsed.fallbacks.iter().filter(|f| f.alt_id == *alt_id) {
            let sub_events = &parsed.events[fb.start_event_idx..=fb.end_event_idx];
            let (rewritten_sub, masked_hyperlinks) = rewrite_single_fallback(
                part_path,
                sub_events,
                fb.in_paragraph,
                fb.in_deletion,
                &choice_hmac_counts,
                &unique_choice_targets,
                options,
            )?;
            fallback_rewrites.insert(
                fb.start_event_idx,
                FallbackRewriteResult {
                    alt_id: fb.alt_id,
                    end_event_idx: fb.end_event_idx,
                    events: rewritten_sub,
                    masked_hyperlinks,
                },
            );
        }
    }
    Ok(fallback_rewrites)
}

pub(super) fn propagate_fallback_hyperlink_rids(
    part_path: &str,
    hyperlinks: &[HyperlinkNodeInfo],
    choice_hyperlink_alt: &HashMap<usize, BTreeSet<usize>>,
    hyperlink_rid_updates: &HashMap<usize, String>,
    fallback_rewrites: &mut HashMap<usize, FallbackRewriteResult>,
) -> RewriteResult<()> {
    if hyperlink_rid_updates.is_empty() || choice_hyperlink_alt.is_empty() {
        return Ok(());
    }

    let mut remaps_by_alt: HashMap<usize, HashMap<String, String>> = HashMap::new();
    for (&h_occ, new_rid) in hyperlink_rid_updates {
        if let Some(alt_ids) = choice_hyperlink_alt.get(&h_occ)
            && let Some(h_info) = hyperlinks.get(h_occ)
        {
            for &alt_id in alt_ids {
                let map = remaps_by_alt.entry(alt_id).or_default();
                if let Some(prev) = map.insert(h_info.r_id.clone(), new_rid.clone())
                    && prev != *new_rid
                {
                    return abort_rewrite(MaskOutcome::AbortedUnsupportedAlternateContent(
                        format!(
                            "conflicting shared hyperlink rId remaps in mc:AlternateContent of {part_path}"
                        ),
                    ));
                }
            }
        }
    }

    for fb_res in fallback_rewrites.values_mut() {
        let Some(alt_remaps) = remaps_by_alt.get(&fb_res.alt_id) else {
            continue;
        };
        for (rel_start_idx, old_rid) in &fb_res.masked_hyperlinks {
            if let Some(new_rid) = alt_remaps.get(old_rid) {
                let Some(Event::Start(s)) = fb_res.events.get(*rel_start_idx) else {
                    return abort_rewrite(MaskOutcome::IoError(format!(
                        "expected <w:hyperlink> start event at index {rel_start_idx} in {part_path}"
                    )));
                };
                if s.local_name().as_ref() != b"hyperlink" {
                    return abort_rewrite(MaskOutcome::IoError(format!(
                        "unexpected non-hyperlink start event at index {rel_start_idx} in {part_path}"
                    )));
                }
                let attr_key = find_id_attr_key(s).unwrap_or_else(|| String::from("r:id"));
                let rebuilt = clone_start_with_attrs(s, &[], &[(&attr_key, new_rid)])?;
                fb_res.events[*rel_start_idx] = Event::Start(rebuilt);
            }
        }
    }
    Ok(())
}

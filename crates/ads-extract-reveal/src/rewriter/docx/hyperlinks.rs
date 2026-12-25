//! `mailto:` hyperlink relationship rewriting for DOCX (`word/_rels/*.xml.rels`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::BufReader;

use ads_reveal::{MaskOptions, MaskOutcome, MaskWarning};
use quick_xml::Decoder;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use ads_extract::office::decode_attr_value;

use super::super::ooxml_util::clone_start_with_attrs;
use super::super::{
    PreparedTarget, RewriteResult, abort_rewrite, apply_text_edits, dedup_target_refs,
    find_all_verified_matches_in_text,
};
use super::parser::HyperlinkNodeInfo;
use super::{io_err, serialize_events};

pub(super) struct HyperlinkRelContext<'a> {
    pub(super) rels_path: &'a str,
    pub(super) rels_bytes: &'a [u8],
    pub(super) hyperlinks: &'a [HyperlinkNodeInfo],
    pub(super) masked_hyperlink_occs: &'a BTreeSet<usize>,
    pub(super) masked_targets_by_hyperlink: &'a HashMap<usize, Vec<&'a PreparedTarget<'a>>>,
    pub(super) part_unique_targets: &'a [&'a PreparedTarget<'a>],
    pub(super) options: &'a MaskOptions<'a>,
}

struct ParsedRels {
    events: Vec<Event<'static>>,
    existing_ids: HashSet<String>,
    max_rid_num: u64,
}

fn parse_rels_events(rels_bytes: &[u8], dec: Decoder) -> RewriteResult<ParsedRels> {
    let mut reader = Reader::from_reader(BufReader::new(rels_bytes));
    reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(2048);
    let mut events = Vec::new();
    let mut existing_ids = HashSet::new();
    let mut max_rid_num = 0u64;

    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if let Event::Start(ref s) | Event::Empty(ref s) = ev
                    && s.local_name().as_ref() == b"Relationship"
                {
                    for attr_res in s.attributes().with_checks(false) {
                        let attr = attr_res.map_err(io_err)?;
                        if attr.key.local_name().as_ref() == b"Id" {
                            let id = decode_attr_value(&attr.value, dec).map_err(io_err)?;
                            if let Some(num_str) = id.strip_prefix("rId")
                                && let Ok(num) = num_str.parse::<u64>()
                            {
                                max_rid_num = max_rid_num.max(num);
                            }
                            existing_ids.insert(id);
                        }
                    }
                }
                events.push(ev.into_owned());
            }
            Err(e) => return Err(io_err(e)),
        }
    }

    Ok(ParsedRels {
        events,
        existing_ids,
        max_rid_num,
    })
}

fn extract_rel_id_and_target(
    tag: &BytesStart<'_>,
    dec: Decoder,
) -> RewriteResult<(Option<String>, Option<String>)> {
    let mut rel_id = None;
    let mut target_val = None;
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(io_err)?;
        match attr.key.local_name().as_ref() {
            b"Id" => rel_id = Some(decode_attr_value(&attr.value, dec).map_err(io_err)?),
            b"Target" => target_val = Some(decode_attr_value(&attr.value, dec).map_err(io_err)?),
            _ => {}
        }
    }
    Ok((rel_id, target_val))
}

fn allocate_new_rid(existing_ids: &mut HashSet<String>, max_rid_num: &mut u64) -> String {
    loop {
        *max_rid_num += 1;
        let cand = format!("rId{max_rid_num}");
        if !existing_ids.contains(&cand) {
            existing_ids.insert(cand.clone());
            return cand;
        }
    }
}

struct HyperlinkRelRewriteState<'a> {
    existing_ids: &'a mut HashSet<String>,
    max_rid_num: &'a mut u64,
    cloned_relationships: &'a mut Vec<Event<'static>>,
    hyperlink_rid_updates: &'a mut HashMap<usize, String>,
    warnings: &'a mut Vec<MaskWarning>,
    modified: &'a mut bool,
}

fn rewrite_mailto_relationship_tag(
    ctx: &HyperlinkRelContext<'_>,
    tag: &BytesStart<'_>,
    id: String,
    target: &str,
    all_occs: &[usize],
    masked_occs: &[usize],
    state: &mut HyperlinkRelRewriteState<'_>,
) -> RewriteResult<Option<BytesStart<'static>>> {
    let mut targets_to_check: Vec<&PreparedTarget<'_>> = Vec::new();
    for &occ in masked_occs {
        if let Some(list) = ctx.masked_targets_by_hyperlink.get(&occ) {
            targets_to_check.extend(list.iter().copied());
        }
    }
    let check_list = if targets_to_check.is_empty() {
        ctx.part_unique_targets.to_vec()
    } else {
        dedup_target_refs(&targets_to_check)
    };
    let (found, saw_unverified) =
        find_all_verified_matches_in_text(target, true, &check_list, ctx.options.custom_validator)?;
    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }
    if found.is_empty() {
        return Ok(None);
    }

    let masked_target = apply_text_edits(target, &found);
    if !masked_occs.is_empty() && masked_occs.len() < all_occs.len() {
        let new_id = allocate_new_rid(state.existing_ids, state.max_rid_num);
        for &occ in masked_occs {
            state.hyperlink_rid_updates.insert(occ, new_id.clone());
        }
        let cloned_tag =
            clone_start_with_attrs(tag, &[], &[("Id", &new_id), ("Target", &masked_target)])?;
        state.cloned_relationships.push(Event::Empty(cloned_tag));
        state.warnings.push(MaskWarning::SharedHyperlinkRewritten {
            part_path: ctx.rels_path.to_owned(),
            old_rel_id: id,
            new_rel_id: new_id,
        });
        *state.modified = true;
        return Ok(None);
    }

    let rebuilt = clone_start_with_attrs(tag, &[], &[("Target", &masked_target)])?;
    *state.modified = true;
    Ok(Some(rebuilt))
}

pub(super) fn process_docx_hyperlinks_rels(
    ctx: &HyperlinkRelContext<'_>,
    hyperlink_rid_updates: &mut HashMap<usize, String>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<Option<(String, Vec<u8>)>> {
    let dec = Reader::from_str("").decoder();
    let mut parsed_rels = parse_rels_events(ctx.rels_bytes, dec)?;

    let mut all_occs_by_rid: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut masked_occs_by_rid: HashMap<&str, Vec<usize>> = HashMap::new();
    for h in ctx.hyperlinks {
        if !h.r_id.is_empty() {
            all_occs_by_rid.entry(&h.r_id).or_default().push(h.occ_idx);
            if ctx.masked_hyperlink_occs.contains(&h.occ_idx) {
                masked_occs_by_rid
                    .entry(&h.r_id)
                    .or_default()
                    .push(h.occ_idx);
            }
        }
    }

    let mut out_events: Vec<Event<'static>> = Vec::with_capacity(parsed_rels.events.len() + 4);
    let mut cloned_relationships: Vec<Event<'static>> = Vec::new();
    let mut modified = false;

    for ev in parsed_rels.events {
        match ev {
            Event::Start(ref s) | Event::Empty(ref s)
                if s.local_name().as_ref() == b"Relationship" =>
            {
                let is_empty = matches!(ev, Event::Empty(_));
                let (rel_id, target_val) = extract_rel_id_and_target(s, dec)?;
                if let (Some(id), Some(target)) = (rel_id, target_val)
                    && target
                        .as_bytes()
                        .get(..7)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b"mailto:"))
                {
                    let all_occs = all_occs_by_rid
                        .get(id.as_str())
                        .map_or(&[][..], Vec::as_slice);
                    let masked_occs = masked_occs_by_rid
                        .get(id.as_str())
                        .map_or(&[][..], Vec::as_slice);
                    let mut state = HyperlinkRelRewriteState {
                        existing_ids: &mut parsed_rels.existing_ids,
                        max_rid_num: &mut parsed_rels.max_rid_num,
                        cloned_relationships: &mut cloned_relationships,
                        hyperlink_rid_updates,
                        warnings,
                        modified: &mut modified,
                    };
                    if let Some(rebuilt) = rewrite_mailto_relationship_tag(
                        ctx,
                        s,
                        id,
                        &target,
                        all_occs,
                        masked_occs,
                        &mut state,
                    )? {
                        out_events.push(if is_empty {
                            Event::Empty(rebuilt)
                        } else {
                            Event::Start(rebuilt)
                        });
                        continue;
                    }
                }
                out_events.push(ev);
            }
            Event::End(ref e) if e.local_name().as_ref() == b"Relationships" => {
                out_events.append(&mut cloned_relationships);
                out_events.push(ev);
            }
            other => out_events.push(other),
        }
    }

    if !modified {
        return Ok(None);
    }

    let serialized = serialize_events(&out_events)?;
    Ok(Some((ctx.rels_path.to_owned(), serialized)))
}

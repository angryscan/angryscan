//! Rewriters for XLSX comments, threaded comments, revision logs, and canonical aux streams.

use std::collections::HashMap;
use std::io::BufReader;

use ads_reveal::{MaskOptions, MaskOutcome, apply_mask_for_detector};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;

use ads_extract::office::{decode_attr_value, resolve_xml_text_event};
use ads_extract::ooxml::XlsxAuxPartKind;

use super::super::ooxml_util::{clone_start_with_attrs, clone_with_space_preserve_if_needed};
use super::super::{
    PreparedTarget, RewriteResult, VerifiedTextMatch, abort_rewrite, apply_local_string_edits,
    find_all_verified_matches_in_text, verify_utf8_span_for_mask,
};

type LocalEdits = Vec<(usize, usize, String)>;
type AuxAttrEditsMap = HashMap<(usize, String), LocalEdits>;
type AuxEventAttrEdits = HashMap<usize, HashMap<String, LocalEdits>>;

pub(super) type ParsedAuxStream = (
    String,
    Vec<Event<'static>>,
    Vec<AuxTextElement>,
    Vec<CanonicalAuxPiece>,
);

#[derive(Debug, Clone)]
pub(super) enum AuxTextOrigin {
    TextElement { elem_idx: usize },
    Attr { event_idx: usize, attr_name: String },
}

#[derive(Debug, Clone)]
pub(super) struct CanonicalAuxPiece {
    pub(super) canonical_start: usize,
    pub(super) canonical_end: usize,
    pub(super) origin: AuxTextOrigin,
}

#[derive(Debug)]
pub(super) struct AuxTextElement {
    pub(super) start_event_idx: usize,
    pub(super) end_event_idx: usize,
    pub(super) raw_text: String,
}

struct AuxStreamBuilder {
    kind: XlsxAuxPartKind,
    text_elems: Vec<AuxTextElement>,
    pieces: Vec<CanonicalAuxPiece>,
    canonical: String,
    open_elem: Option<(usize, String)>,
    para_ids: Vec<u64>,
    active_para_pieces: Vec<Vec<(AuxTextOrigin, String)>>,
    last_emitted_para_id: Option<u64>,
    next_para_id: u64,
    phonetic_depth: usize,
    rev_in_is: bool,
    rev_in_v: bool,
    rev_in_t: bool,
    comment_stage: u8,
    tc_stage: u8,
    pc_shared_depth: usize,
    pc_rec_depth: usize,
}

impl AuxStreamBuilder {
    const fn new(kind: XlsxAuxPartKind) -> Self {
        Self {
            kind,
            text_elems: Vec::new(),
            pieces: Vec::new(),
            canonical: String::new(),
            open_elem: None,
            para_ids: Vec::new(),
            active_para_pieces: Vec::new(),
            last_emitted_para_id: None,
            next_para_id: 0,
            phonetic_depth: 0,
            rev_in_is: false,
            rev_in_v: false,
            rev_in_t: false,
            comment_stage: 0,
            tc_stage: 0,
            pc_shared_depth: 0,
            pc_rec_depth: 0,
        }
    }

    fn push_para(&mut self) {
        self.para_ids.push(self.next_para_id);
        self.next_para_id += 1;
        self.active_para_pieces.push(Vec::new());
    }

    fn pop_and_emit_para(&mut self) {
        let Some(para_id) = self.para_ids.pop() else {
            return;
        };
        let Some(items) = self.active_para_pieces.pop() else {
            return;
        };
        let non_empty: Vec<(AuxTextOrigin, String)> =
            items.into_iter().filter(|(_, s)| !s.is_empty()).collect();
        if non_empty.is_empty() {
            return;
        }
        if self.last_emitted_para_id.is_some_and(|p| p != para_id) {
            self.canonical.push('\n');
        }
        self.last_emitted_para_id = Some(para_id);
        for (origin, s) in non_empty {
            let start = self.canonical.len();
            self.canonical.push_str(&s);
            let end = self.canonical.len();
            self.pieces.push(CanonicalAuxPiece {
                canonical_start: start,
                canonical_end: end,
                origin,
            });
        }
    }

    fn close_text_elem(&mut self, end_ev_idx: usize) {
        if let Some((start_idx, raw_text)) = self.open_elem.take() {
            let elem_idx = self.text_elems.len();
            self.text_elems.push(AuxTextElement {
                start_event_idx: start_idx,
                end_event_idx: end_ev_idx,
                raw_text: raw_text.clone(),
            });
            if let Some(top) = self.active_para_pieces.last_mut() {
                top.push((AuxTextOrigin::TextElement { elem_idx }, raw_text));
            }
        }
    }

    fn emit_attrs(
        &mut self,
        tag: &BytesStart<'_>,
        event_idx: usize,
        attr_names: &[&[u8]],
        dec: quick_xml::encoding::Decoder,
    ) -> RewriteResult<()> {
        for attr_res in tag.attributes().with_checks(false) {
            let attr = attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            let local = attr.key.local_name();
            if attr_names.iter().any(|&w| local.as_ref() == w) {
                let val = decode_attr_value(&attr.value, dec)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                if !val.is_empty() {
                    let attr_name = std::str::from_utf8(attr.key.as_ref())
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
                        .to_owned();
                    let pid = self.next_para_id;
                    self.next_para_id += 1;
                    if self.last_emitted_para_id.is_some_and(|p| p != pid) {
                        self.canonical.push('\n');
                    }
                    self.last_emitted_para_id = Some(pid);
                    let start = self.canonical.len();
                    self.canonical.push_str(&val);
                    let end = self.canonical.len();
                    self.pieces.push(CanonicalAuxPiece {
                        canonical_start: start,
                        canonical_end: end,
                        origin: AuxTextOrigin::Attr {
                            event_idx,
                            attr_name,
                        },
                    });
                }
            }
        }
        Ok(())
    }

    fn handle_start(
        &mut self,
        s: &BytesStart<'_>,
        ev_idx: usize,
        dec: quick_xml::encoding::Decoder,
    ) -> RewriteResult<()> {
        let local = s.local_name();
        match self.kind {
            XlsxAuxPartKind::RevisionLog => match local.as_ref() {
                b"is" if !self.rev_in_is => {
                    self.rev_in_is = true;
                    self.push_para();
                }
                b"v" if !self.rev_in_is && !self.rev_in_v => {
                    self.rev_in_v = true;
                    self.push_para();
                    self.open_elem = Some((ev_idx, String::new()));
                }
                b"rPh" => self.phonetic_depth += 1,
                b"t" if self.phonetic_depth == 0 && !self.rev_in_t => {
                    self.rev_in_t = true;
                    if !self.rev_in_is {
                        self.push_para();
                    }
                    self.open_elem = Some((ev_idx, String::new()));
                }
                b"rsnm" => self.emit_attrs(s, ev_idx, &[b"oldName", b"newName"], dec)?,
                _ => {}
            },
            XlsxAuxPartKind::Comments => match local.as_ref() {
                b"commentList" => self.comment_stage = 1,
                b"comment" if self.comment_stage == 1 => self.comment_stage = 2,
                b"text" if self.comment_stage == 2 => {
                    self.comment_stage = 3;
                    self.push_para();
                }
                b"rPh" if matches!(self.comment_stage, 3 | 4) => self.phonetic_depth += 1,
                b"t" if self.comment_stage == 3 && self.phonetic_depth == 0 => {
                    self.comment_stage = 4;
                    self.open_elem = Some((ev_idx, String::new()));
                }
                _ => {}
            },
            XlsxAuxPartKind::ThreadedComments => match local.as_ref() {
                b"threadedComment" => self.tc_stage = 1,
                b"text" if self.tc_stage == 1 => {
                    self.tc_stage = 2;
                    self.push_para();
                    self.open_elem = Some((ev_idx, String::new()));
                }
                _ => {}
            },
            XlsxAuxPartKind::PivotCacheDefinition => match local.as_ref() {
                b"cacheField" => self.emit_attrs(s, ev_idx, &[b"name"], dec)?,
                b"sharedItems" | b"groupItems" => self.pc_shared_depth += 1,
                b"s" if self.pc_shared_depth > 0 => self.emit_attrs(s, ev_idx, &[b"v"], dec)?,
                _ => {}
            },
            XlsxAuxPartKind::PivotCacheRecords => match local.as_ref() {
                b"r" => self.pc_rec_depth += 1,
                b"s" if self.pc_rec_depth > 0 => self.emit_attrs(s, ev_idx, &[b"v"], dec)?,
                _ => {}
            },
        }
        Ok(())
    }

    fn handle_empty(
        &mut self,
        e: &BytesStart<'_>,
        ev_idx: usize,
        dec: quick_xml::encoding::Decoder,
    ) -> RewriteResult<()> {
        let local = e.local_name();
        match self.kind {
            XlsxAuxPartKind::RevisionLog if local.as_ref() == b"rsnm" => {
                self.emit_attrs(e, ev_idx, &[b"oldName", b"newName"], dec)?;
            }
            XlsxAuxPartKind::PivotCacheDefinition => match local.as_ref() {
                b"cacheField" => self.emit_attrs(e, ev_idx, &[b"name"], dec)?,
                b"s" if self.pc_shared_depth > 0 => self.emit_attrs(e, ev_idx, &[b"v"], dec)?,
                _ => {}
            },
            XlsxAuxPartKind::PivotCacheRecords
                if local.as_ref() == b"s" && self.pc_rec_depth > 0 =>
            {
                self.emit_attrs(e, ev_idx, &[b"v"], dec)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_end(&mut self, e: &BytesEnd<'_>, ev_idx: usize) {
        let local = e.local_name();
        match self.kind {
            XlsxAuxPartKind::RevisionLog => match local.as_ref() {
                b"is" if self.rev_in_is => {
                    self.rev_in_is = false;
                    self.rev_in_t = false;
                    self.pop_and_emit_para();
                }
                b"v" if self.rev_in_v => {
                    self.rev_in_v = false;
                    self.close_text_elem(ev_idx);
                    self.pop_and_emit_para();
                }
                b"rPh" => self.phonetic_depth = self.phonetic_depth.saturating_sub(1),
                b"t" if self.rev_in_t && self.phonetic_depth == 0 => {
                    self.rev_in_t = false;
                    self.close_text_elem(ev_idx);
                    if !self.rev_in_is {
                        self.pop_and_emit_para();
                    }
                }
                _ => {}
            },
            XlsxAuxPartKind::Comments => match local.as_ref() {
                b"commentList" => self.comment_stage = 0,
                b"comment" if self.comment_stage == 2 => self.comment_stage = 1,
                b"text" if matches!(self.comment_stage, 3 | 4) => {
                    self.comment_stage = 2;
                    self.phonetic_depth = 0;
                    self.pop_and_emit_para();
                }
                b"rPh" if matches!(self.comment_stage, 3 | 4) => {
                    self.phonetic_depth = self.phonetic_depth.saturating_sub(1);
                }
                b"t" if self.comment_stage == 4 && self.phonetic_depth == 0 => {
                    self.comment_stage = 3;
                    self.close_text_elem(ev_idx);
                }
                _ => {}
            },
            XlsxAuxPartKind::ThreadedComments => match local.as_ref() {
                b"threadedComment" => self.tc_stage = 0,
                b"text" if self.tc_stage == 2 => {
                    self.tc_stage = 1;
                    self.close_text_elem(ev_idx);
                    self.pop_and_emit_para();
                }
                _ => {}
            },
            XlsxAuxPartKind::PivotCacheDefinition => {
                if matches!(local.as_ref(), b"sharedItems" | b"groupItems") {
                    self.pc_shared_depth = self.pc_shared_depth.saturating_sub(1);
                }
            }
            XlsxAuxPartKind::PivotCacheRecords => {
                if local.as_ref() == b"r" {
                    self.pc_rec_depth = self.pc_rec_depth.saturating_sub(1);
                }
            }
        }
    }
}

pub(super) fn parse_xlsx_aux_canonical_stream(
    kind: XlsxAuxPartKind,
    xml_bytes: &[u8],
) -> RewriteResult<ParsedAuxStream> {
    let mut reader = Reader::from_reader(BufReader::new(xml_bytes));
    reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(4096);
    let mut events: Vec<Event<'static>> = Vec::new();
    let mut builder = AuxStreamBuilder::new(kind);

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev.into_owned(),
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = reader.decoder();
        let ev_idx = events.len();

        match &ev {
            Event::Start(s) => builder.handle_start(s, ev_idx, dec)?,
            Event::Empty(e) => builder.handle_empty(e, ev_idx, dec)?,
            Event::End(e) => builder.handle_end(e, ev_idx),
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
                if let Some((_, ref mut text_buf)) = builder.open_elem
                    && let Some(piece) = resolve_xml_text_event(&ev, dec)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
                {
                    text_buf.push_str(&piece);
                }
            }
            _ => {}
        }
        events.push(ev);
    }

    while !builder.para_ids.is_empty() {
        builder.pop_and_emit_para();
    }

    Ok((
        builder.canonical,
        events,
        builder.text_elems,
        builder.pieces,
    ))
}

pub(super) fn rewrite_xlsx_comments_or_revisions(
    part_path: &str,
    kind: XlsxAuxPartKind,
    xml_bytes: &[u8],
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<(Option<Vec<u8>>, usize)> {
    let (canonical, events, text_elems, pieces) = parse_xlsx_aux_canonical_stream(kind, xml_bytes)?;
    let all_edits = collect_aux_edits(
        kind,
        &canonical,
        explicit,
        prepared,
        unique_targets,
        options,
    )?;
    if all_edits.is_empty() {
        return Ok((None, 0));
    }

    let (elem_edits, attr_edits) = project_aux_edits(part_path, kind, &pieces, &all_edits)?;
    let rewritten = serialize_aux_edits(&events, &text_elems, &elem_edits, &attr_edits)?;

    if kind == XlsxAuxPartKind::RevisionLog {
        let (post_canon, _, _, _) = parse_xlsx_aux_canonical_stream(kind, &rewritten)?;
        let (remaining, saw_unverified) = find_all_verified_matches_in_text(
            &post_canon,
            false,
            unique_targets,
            options.custom_validator,
        )?;
        if saw_unverified {
            return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
        }
        if !remaining.is_empty() {
            return abort_rewrite(MaskOutcome::AbortedTrackedChanges(format!(
                "unmasked PII remained in {part_path} after rewrite"
            )));
        }
    }

    Ok((Some(rewritten), explicit.len()))
}

fn collect_aux_edits(
    kind: XlsxAuxPartKind,
    canonical: &str,
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<Vec<VerifiedTextMatch>> {
    let mut all_edits: Vec<VerifiedTextMatch> = Vec::new();
    let mut covered_ranges: Vec<(usize, usize)> = Vec::new();

    for &(item_idx, raw_start, raw_end) in explicit {
        let s =
            usize::try_from(raw_start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let e =
            usize::try_from(raw_end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let target = &prepared[item_idx];
        let live_value = verify_utf8_span_for_mask(
            canonical,
            s..e,
            true,
            true,
            target,
            options.custom_validator,
        )?;
        let masked_value =
            apply_mask_for_detector(&live_value, &target.mask_config, target.detector_key());
        all_edits.push(VerifiedTextMatch {
            start: s,
            end: e,
            masked_value,
            target_index: item_idx,
        });
        covered_ranges.push((s, e));
    }

    // Comments / threadedComments are scanned independently rather than caching worksheet
    // cell values, so opportunistic scanning skips `EXTERNAL_ANALYZER` worksheet targets
    // while preserving explicit (`Utf8Span`) masking inside the comment part itself.
    // `RevisionLog` retains cached cell copies and stays fail-closed (`AbortedUnverifiable`).
    let filtered_opp_targets: Vec<&PreparedTarget<'_>>;
    let opp_targets: &[&PreparedTarget<'_>] = if matches!(
        kind,
        XlsxAuxPartKind::Comments | XlsxAuxPartKind::ThreadedComments
    ) {
        filtered_opp_targets = unique_targets
            .iter()
            .copied()
            .filter(|t| !t.is_external_analyzer())
            .collect();
        &filtered_opp_targets
    } else {
        unique_targets
    };
    let (opp_matches, saw_unverified) =
        find_all_verified_matches_in_text(canonical, false, opp_targets, options.custom_validator)?;
    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }

    for m in opp_matches {
        if !covered_ranges
            .iter()
            .any(|&(cs, ce)| m.start < ce && cs < m.end)
        {
            all_edits.push(m);
        }
    }
    all_edits.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    Ok(all_edits)
}

fn project_aux_edits(
    part_path: &str,
    kind: XlsxAuxPartKind,
    pieces: &[CanonicalAuxPiece],
    all_edits: &[VerifiedTextMatch],
) -> RewriteResult<(HashMap<usize, LocalEdits>, AuxAttrEditsMap)> {
    let mut elem_edits: HashMap<usize, LocalEdits> = HashMap::new();
    let mut attr_edits: AuxAttrEditsMap = HashMap::new();
    let abort_aux = |msg: String| -> RewriteResult<()> {
        if kind == XlsxAuxPartKind::RevisionLog {
            abort_rewrite(MaskOutcome::AbortedTrackedChanges(msg))
        } else {
            abort_rewrite(MaskOutcome::AbortedSourceModified)
        }
    };

    for edit in all_edits {
        let mut touching: Vec<&CanonicalAuxPiece> = pieces
            .iter()
            .filter(|p| p.canonical_start < edit.end && edit.start < p.canonical_end)
            .collect();
        if touching.is_empty() {
            abort_aux(format!("unresolvable span in {part_path}"))?;
        }
        touching.sort_by_key(|p| p.canonical_start);
        if edit.start < touching[0].canonical_start
            || edit.end > touching.last().unwrap().canonical_end
        {
            abort_aux(format!("span crosses structural boundary in {part_path}"))?;
        }

        if touching.len() == 1
            && let AuxTextOrigin::Attr {
                event_idx,
                attr_name,
            } = &touching[0].origin
        {
            let rel_s = edit.start - touching[0].canonical_start;
            let rel_e = edit.end - touching[0].canonical_start;
            attr_edits
                .entry((*event_idx, attr_name.clone()))
                .or_default()
                .push((rel_s, rel_e, edit.masked_value.to_string()));
            continue;
        }

        if touching
            .iter()
            .any(|p| !matches!(p.origin, AuxTextOrigin::TextElement { .. }))
            || touching
                .windows(2)
                .any(|w| w[0].canonical_end != w[1].canonical_start)
        {
            abort_aux(format!("span crosses structural boundary in {part_path}"))?;
        }

        for (pos_idx, piece) in touching.iter().enumerate() {
            let AuxTextOrigin::TextElement { elem_idx } = piece.origin else {
                unreachable!();
            };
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
            elem_edits
                .entry(elem_idx)
                .or_default()
                .push((local_s, local_e, rep));
        }
    }
    Ok((elem_edits, attr_edits))
}

fn serialize_aux_edits(
    events: &[Event<'static>],
    text_elems: &[AuxTextElement],
    elem_edits: &HashMap<usize, LocalEdits>,
    attr_edits: &AuxAttrEditsMap,
) -> RewriteResult<Vec<u8>> {
    let mut skip_range_by_start: HashMap<usize, (usize, String)> = HashMap::new();
    for (&elem_idx, edits) in elem_edits {
        let elem = &text_elems[elem_idx];
        let mut local = edits.clone();
        let rewritten_val = apply_local_string_edits(&elem.raw_text, &mut local);
        skip_range_by_start.insert(elem.start_event_idx, (elem.end_event_idx, rewritten_val));
    }

    let mut attr_by_event: AuxEventAttrEdits = HashMap::new();
    for ((ev_idx, attr_name), edits) in attr_edits {
        attr_by_event
            .entry(*ev_idx)
            .or_default()
            .insert(attr_name.clone(), edits.clone());
    }

    let mut writer = Writer::new(Vec::with_capacity(events.len() * 24));
    let mut i = 0usize;
    let dec = Reader::from_str("").decoder();
    while i < events.len() {
        if let Some((end_idx, new_text)) = skip_range_by_start.get(&i) {
            let Event::Start(ref s) = events[i] else {
                return abort_rewrite(MaskOutcome::IoError(String::from("unexpected XML event")));
            };
            let rebuilt = clone_with_space_preserve_if_needed(s, new_text)?;
            for ev in [
                Event::Start(rebuilt),
                Event::Text(BytesText::new(new_text)),
                events[*end_idx].borrow(),
            ] {
                writer
                    .write_event(ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            i = *end_idx + 1;
            continue;
        }

        if let Some(attr_map) = attr_by_event.get(&i)
            && let Event::Start(s) | Event::Empty(s) = &events[i]
        {
            let is_empty = matches!(events[i], Event::Empty(_));
            let mut updates: Vec<(String, String)> = Vec::new();
            for (attr_name, edits) in attr_map {
                if let Some(attr) = s
                    .attributes()
                    .with_checks(false)
                    .filter_map(Result::ok)
                    .find(|a| a.key.as_ref() == attr_name.as_bytes())
                {
                    let orig = decode_attr_value(&attr.value, dec)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                    let mut local = edits.clone();
                    let rewritten_val = apply_local_string_edits(&orig, &mut local);
                    updates.push((attr_name.clone(), rewritten_val));
                }
            }
            let pairs: Vec<(&str, &str)> = updates
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let rebuilt = clone_start_with_attrs(s, &[], &pairs)?;
            let ev = if is_empty {
                Event::Empty(rebuilt)
            } else {
                Event::Start(rebuilt)
            };
            writer
                .write_event(ev)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            i += 1;
            continue;
        }

        writer
            .write_event(events[i].borrow())
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        i += 1;
    }
    Ok(writer.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn project_aux_edits_aborts_on_out_of_piece_bounds_without_panic() {
        let pieces_attr = vec![CanonicalAuxPiece {
            canonical_start: 5,
            canonical_end: 20,
            origin: AuxTextOrigin::Attr {
                event_idx: 1,
                attr_name: String::from("v"),
            },
        }];

        let edit_before = VerifiedTextMatch {
            start: 4,
            end: 20,
            masked_value: Zeroizing::new(String::from("****")),
            target_index: 0,
        };
        let err_before = project_aux_edits(
            "xl/comments1.xml",
            XlsxAuxPartKind::Comments,
            &pieces_attr,
            &[edit_before],
        )
        .unwrap_err();
        assert!(matches!(*err_before, MaskOutcome::AbortedSourceModified));

        let edit_after = VerifiedTextMatch {
            start: 5,
            end: 21,
            masked_value: Zeroizing::new(String::from("****")),
            target_index: 0,
        };
        let err_after = project_aux_edits(
            "xl/revisions/revisionLog1.xml",
            XlsxAuxPartKind::RevisionLog,
            &pieces_attr,
            &[edit_after],
        )
        .unwrap_err();
        assert!(matches!(*err_after, MaskOutcome::AbortedTrackedChanges(_)));
    }
}

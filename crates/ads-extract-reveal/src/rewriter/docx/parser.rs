//! Canonical XML event parser aligned with [`ads_extract::DocxExtractor`].

use std::io::BufReader;

use quick_xml::Decoder;
use quick_xml::events::{BytesEnd, BytesStart, Event};
use quick_xml::reader::Reader;

use ads_extract::office::{decode_attr_value, resolve_xml_text_event};

use super::super::RewriteResult;
use super::io_err;

pub(super) fn is_paragraph_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"p" && matches!(prefix, Some(b"w" | b"a") | None)
}

pub(super) fn is_text_run_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"t" && matches!(prefix, Some(b"w" | b"a" | b"m") | None)
}

pub(super) fn is_deletion_container_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"del" && matches!(prefix, Some(b"w") | None)
}

pub(super) fn is_deleted_text_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"delText" && matches!(prefix, Some(b"w") | None)
}

fn is_property_container_tag(local: &[u8]) -> bool {
    matches!(
        local,
        b"pPr" | b"rPr" | b"tabs" | b"tblPr" | b"trPr" | b"tcPr" | b"sectPr" | b"tblGrid"
    )
}

#[derive(Debug, Default)]
struct AltFrame {
    alt_id: usize,
    in_choice: bool,
    choice_had_text: bool,
    skipped_branches: usize,
}

#[derive(Debug, Clone)]
pub(super) struct HyperlinkNodeInfo {
    pub(super) occ_idx: usize,
    pub(super) start_event_idx: usize,
    pub(super) r_id: String,
}

#[derive(Debug, Clone)]
pub(super) struct DocxTextElement {
    pub(super) start_event_idx: usize,
    pub(super) end_event_idx: usize,
    pub(super) raw_text: String,
    pub(super) choice_alt_ids: Vec<usize>,
    pub(super) hyperlink_occ: Option<usize>,
}

#[derive(Debug, Clone)]
struct OpenTextElement {
    start_event_idx: usize,
    text_buf: String,
    choice_alt_ids: Vec<usize>,
    hyperlink_occ: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PieceOrigin {
    TextElement { elem_idx: usize, is_deleted: bool },
    Synthetic,
}

#[derive(Debug, Clone)]
pub(super) struct DocxCanonicalPiece {
    pub(super) canonical_start: usize,
    pub(super) canonical_end: usize,
    pub(super) origin: PieceOrigin,
}

#[derive(Debug, Clone)]
pub(super) struct FallbackSubtree {
    pub(super) alt_id: usize,
    pub(super) start_event_idx: usize,
    pub(super) end_event_idx: usize,
    pub(super) in_paragraph: bool,
    pub(super) in_deletion: bool,
}

#[derive(Debug, Clone, Copy)]
struct OpenAltBranch {
    alt_id: usize,
    start_event_idx: usize,
    in_paragraph: bool,
    in_deletion: bool,
    is_choice: bool,
}

pub(super) struct CanonicalDocxParse {
    pub(super) canonical: String,
    pub(super) text_elems: Vec<DocxTextElement>,
    pub(super) pieces: Vec<DocxCanonicalPiece>,
    pub(super) hyperlinks: Vec<HyperlinkNodeInfo>,
    pub(super) fallbacks: Vec<FallbackSubtree>,
}

pub(super) struct ParsedDocxPart {
    pub(super) canonical: String,
    pub(super) events: Vec<Event<'static>>,
    pub(super) text_elems: Vec<DocxTextElement>,
    pub(super) pieces: Vec<DocxCanonicalPiece>,
    pub(super) hyperlinks: Vec<HyperlinkNodeInfo>,
    pub(super) fallbacks: Vec<FallbackSubtree>,
}

#[derive(Default)]
struct ParaPieces {
    id: u64,
    items: Vec<(PieceOrigin, String)>,
}

#[derive(Default)]
struct DelPieces {
    items: Vec<(PieceOrigin, String)>,
    in_del_text_depth: usize,
}

struct DocxEventParser {
    ignore_alt_content: bool,
    text_elems: Vec<DocxTextElement>,
    pieces: Vec<DocxCanonicalPiece>,
    canonical: String,
    hyperlinks: Vec<HyperlinkNodeInfo>,
    fallbacks: Vec<FallbackSubtree>,
    next_para_id: u64,
    last_emitted_para_id: Option<u64>,
    para_stack: Vec<ParaPieces>,
    para_deletions: Vec<Vec<Vec<(PieceOrigin, String)>>>,
    del_stack: Vec<DelPieces>,
    alt_stack: Vec<AltFrame>,
    next_alt_id: usize,
    fallback_skip_depth: usize,
    open_fallback: Option<OpenAltBranch>,
    prop_depth: usize,
    in_text_depth: usize,
    hyperlink_stack: Vec<usize>,
    open_text_elem: Option<OpenTextElement>,
}

impl DocxEventParser {
    fn new(ignore_alt_content: bool, seed_root_paragraph: bool, seed_root_deletion: bool) -> Self {
        let mut para_stack = Vec::new();
        let mut para_deletions = Vec::new();
        let mut next_para_id = 0u64;
        if seed_root_paragraph {
            para_stack.push(ParaPieces {
                id: 0,
                items: Vec::new(),
            });
            para_deletions.push(Vec::new());
            next_para_id = 1;
        }
        let mut del_stack = Vec::new();
        if seed_root_deletion {
            del_stack.push(DelPieces::default());
        }
        Self {
            ignore_alt_content,
            text_elems: Vec::new(),
            pieces: Vec::new(),
            canonical: String::new(),
            hyperlinks: Vec::new(),
            fallbacks: Vec::new(),
            next_para_id,
            last_emitted_para_id: None,
            para_stack,
            para_deletions,
            del_stack,
            alt_stack: Vec::new(),
            next_alt_id: 0,
            fallback_skip_depth: 0,
            open_fallback: None,
            prop_depth: 0,
            in_text_depth: 0,
            hyperlink_stack: Vec::new(),
            open_text_elem: None,
        }
    }

    fn emit_items(&mut self, seg_id: u64, items: Vec<(PieceOrigin, String)>) {
        let non_empty: Vec<(PieceOrigin, String)> =
            items.into_iter().filter(|(_, s)| !s.is_empty()).collect();
        if non_empty.is_empty() {
            return;
        }
        if self.last_emitted_para_id.is_some_and(|p| p != seg_id) {
            let s = self.canonical.len();
            self.canonical.push('\n');
            self.pieces.push(DocxCanonicalPiece {
                canonical_start: s,
                canonical_end: s + 1,
                origin: PieceOrigin::Synthetic,
            });
        }
        self.last_emitted_para_id = Some(seg_id);
        for (origin, s) in non_empty {
            let cs = self.canonical.len();
            self.canonical.push_str(&s);
            let ce = self.canonical.len();
            self.pieces.push(DocxCanonicalPiece {
                canonical_start: cs,
                canonical_end: ce,
                origin,
            });
        }
    }

    fn current_choice_alt_ids(&self) -> Vec<usize> {
        self.alt_stack
            .iter()
            .filter(|f| f.in_choice)
            .map(|f| f.alt_id)
            .collect()
    }

    fn record_hyperlink_start(
        &mut self,
        ev_idx: usize,
        start: &BytesStart<'_>,
        dec: Decoder,
    ) -> RewriteResult<()> {
        let mut rid = None;
        for attr_res in start.attributes().with_checks(false) {
            let attr = attr_res.map_err(io_err)?;
            if attr.key.local_name().as_ref() == b"id" {
                rid = Some(decode_attr_value(&attr.value, dec).map_err(io_err)?);
                break;
            }
        }
        let occ_idx = self.hyperlinks.len();
        self.hyperlinks.push(HyperlinkNodeInfo {
            occ_idx,
            start_event_idx: ev_idx,
            r_id: rid.unwrap_or_default(),
        });
        self.hyperlink_stack.push(occ_idx);
        Ok(())
    }

    fn open_skipped_alt_branch(&mut self, ev_idx: usize, alt_id: usize, is_choice: bool) {
        if self.fallback_skip_depth == 0 {
            self.open_fallback = Some(OpenAltBranch {
                alt_id,
                start_event_idx: ev_idx,
                in_paragraph: !self.para_stack.is_empty(),
                in_deletion: !self.del_stack.is_empty(),
                is_choice,
            });
        }
        self.fallback_skip_depth += 1;
    }

    fn close_skipped_alt_branch(&mut self, ev_idx: usize, alt_id: usize, is_choice: bool) {
        if self.fallback_skip_depth == 1
            && self
                .open_fallback
                .is_some_and(|fb| fb.alt_id == alt_id && fb.is_choice == is_choice)
            && let Some(fb) = self.open_fallback.take()
        {
            self.fallbacks.push(FallbackSubtree {
                alt_id: fb.alt_id,
                start_event_idx: fb.start_event_idx,
                end_event_idx: ev_idx,
                in_paragraph: fb.in_paragraph,
                in_deletion: fb.in_deletion,
            });
        }
        self.fallback_skip_depth = self.fallback_skip_depth.saturating_sub(1);
    }

    fn handle_start_alt(&mut self, ev_idx: usize, local: &[u8]) -> bool {
        if self.ignore_alt_content {
            return false;
        }
        if local == b"AlternateContent" {
            self.alt_stack.push(AltFrame {
                alt_id: self.next_alt_id,
                in_choice: false,
                choice_had_text: false,
                skipped_branches: 0,
            });
            self.next_alt_id += 1;
            return true;
        }
        if local == b"Choice"
            && let Some(top) = self.alt_stack.last_mut()
        {
            top.in_choice = true;
            if top.choice_had_text {
                let alt_id = top.alt_id;
                top.skipped_branches += 1;
                self.open_skipped_alt_branch(ev_idx, alt_id, true);
            }
            return true;
        }
        if local == b"Fallback"
            && let Some(top) = self.alt_stack.last_mut()
        {
            if top.choice_had_text {
                let alt_id = top.alt_id;
                top.skipped_branches += 1;
                self.open_skipped_alt_branch(ev_idx, alt_id, false);
            }
            return true;
        }
        self.fallback_skip_depth > 0
    }

    fn handle_start(
        &mut self,
        ev_idx: usize,
        start: &BytesStart<'_>,
        dec: Decoder,
    ) -> RewriteResult<()> {
        let name = start.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();
        let local_bytes = local.as_ref();

        if self.handle_start_alt(ev_idx, local_bytes) {
            return Ok(());
        }
        if is_property_container_tag(local_bytes) {
            self.prop_depth += 1;
            return Ok(());
        }
        if self.prop_depth > 0 {
            return Ok(());
        }
        if local_bytes == b"hyperlink" {
            self.record_hyperlink_start(ev_idx, start, dec)?;
        }
        if is_deletion_container_tag(prefix_bytes, local_bytes) {
            self.del_stack.push(DelPieces::default());
            return Ok(());
        }

        let alt_ids = self.current_choice_alt_ids();
        let h_occ = self.hyperlink_stack.last().copied();
        if let Some(del) = self.del_stack.last_mut() {
            if is_deleted_text_tag(prefix_bytes, local_bytes)
                || is_text_run_tag(prefix_bytes, local_bytes)
            {
                del.in_del_text_depth += 1;
                if del.in_del_text_depth == 1 {
                    self.open_text_elem = Some(OpenTextElement {
                        start_event_idx: ev_idx,
                        text_buf: String::new(),
                        choice_alt_ids: alt_ids,
                        hyperlink_occ: h_occ,
                    });
                }
            } else if is_paragraph_tag(prefix_bytes, local_bytes) && !del.items.is_empty() {
                del.items.push((PieceOrigin::Synthetic, String::from("\n")));
            } else if local_bytes == b"tab" {
                del.items.push((PieceOrigin::Synthetic, String::from("\t")));
            } else if matches!(local_bytes, b"br" | b"cr") {
                del.items.push((PieceOrigin::Synthetic, String::from("\n")));
            }
            return Ok(());
        }

        if is_paragraph_tag(prefix_bytes, local_bytes) {
            let pid = self.next_para_id;
            self.next_para_id += 1;
            self.para_stack.push(ParaPieces {
                id: pid,
                items: Vec::new(),
            });
            self.para_deletions.push(Vec::new());
        } else if is_text_run_tag(prefix_bytes, local_bytes) && !self.para_stack.is_empty() {
            self.in_text_depth += 1;
            if self.in_text_depth == 1 {
                self.open_text_elem = Some(OpenTextElement {
                    start_event_idx: ev_idx,
                    text_buf: String::new(),
                    choice_alt_ids: alt_ids,
                    hyperlink_occ: h_occ,
                });
            }
        } else if local_bytes == b"tab"
            && let Some(top) = self.para_stack.last_mut()
        {
            top.items.push((PieceOrigin::Synthetic, String::from("\t")));
        } else if matches!(local_bytes, b"br" | b"cr")
            && let Some(top) = self.para_stack.last_mut()
        {
            top.items.push((PieceOrigin::Synthetic, String::from("\n")));
        }
        Ok(())
    }

    fn handle_empty(&mut self, empty: &BytesStart<'_>) {
        if (!self.ignore_alt_content && self.fallback_skip_depth != 0) || self.prop_depth != 0 {
            return;
        }
        let local = empty.local_name();
        let target_items = if let Some(del) = self.del_stack.last_mut() {
            &mut del.items
        } else if let Some(top) = self.para_stack.last_mut() {
            &mut top.items
        } else {
            return;
        };
        if local.as_ref() == b"tab" {
            target_items.push((PieceOrigin::Synthetic, String::from("\t")));
        } else if matches!(local.as_ref(), b"br" | b"cr") {
            target_items.push((PieceOrigin::Synthetic, String::from("\n")));
        }
    }

    fn handle_end_alt(&mut self, ev_idx: usize, local: &[u8]) -> bool {
        if self.ignore_alt_content {
            return false;
        }
        if local == b"AlternateContent" {
            self.alt_stack.pop();
            return true;
        }
        if local == b"Choice"
            && let Some(top) = self.alt_stack.last_mut()
        {
            top.in_choice = false;
            if top.skipped_branches > 0 {
                let alt_id = top.alt_id;
                top.skipped_branches -= 1;
                self.close_skipped_alt_branch(ev_idx, alt_id, true);
            }
            return true;
        }
        if local == b"Fallback"
            && let Some(top) = self.alt_stack.last_mut()
        {
            if top.skipped_branches > 0 {
                let alt_id = top.alt_id;
                top.skipped_branches -= 1;
                self.close_skipped_alt_branch(ev_idx, alt_id, false);
            }
            return true;
        }
        self.fallback_skip_depth > 0
    }

    fn close_text_element(&mut self, ev_idx: usize, is_deleted: bool) {
        let Some(open) = self.open_text_elem.take() else {
            return;
        };
        let elem_idx = self.text_elems.len();
        self.text_elems.push(DocxTextElement {
            start_event_idx: open.start_event_idx,
            end_event_idx: ev_idx,
            raw_text: open.text_buf.clone(),
            choice_alt_ids: open.choice_alt_ids,
            hyperlink_occ: open.hyperlink_occ,
        });
        let piece = (
            PieceOrigin::TextElement {
                elem_idx,
                is_deleted,
            },
            open.text_buf,
        );
        if is_deleted {
            if let Some(del) = self.del_stack.last_mut() {
                del.items.push(piece);
            }
        } else if let Some(top) = self.para_stack.last_mut() {
            top.items.push(piece);
        }
    }

    fn handle_end(&mut self, ev_idx: usize, end: &BytesEnd<'_>) {
        let name = end.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();
        let local_bytes = local.as_ref();

        if self.handle_end_alt(ev_idx, local_bytes) {
            return;
        }
        if is_property_container_tag(local_bytes) {
            self.prop_depth = self.prop_depth.saturating_sub(1);
            return;
        }
        if self.prop_depth > 0 {
            return;
        }
        if local_bytes == b"hyperlink" {
            self.hyperlink_stack.pop();
        }

        if is_deletion_container_tag(prefix_bytes, local_bytes) {
            if let Some(del) = self.del_stack.pop()
                && !del.items.is_empty()
            {
                if let Some(parent) = self.del_stack.last_mut() {
                    if !parent.items.is_empty() {
                        parent
                            .items
                            .push((PieceOrigin::Synthetic, String::from("\n")));
                    }
                    parent.items.extend(del.items);
                } else if let Some(pending) = self.para_deletions.last_mut() {
                    pending.push(del.items);
                } else {
                    let seg_id = self.next_para_id;
                    self.next_para_id += 1;
                    self.emit_items(seg_id, del.items);
                }
            }
            return;
        }

        if !self.del_stack.is_empty() {
            if is_deleted_text_tag(prefix_bytes, local_bytes)
                || is_text_run_tag(prefix_bytes, local_bytes)
            {
                let depth = self.del_stack.last().map_or(0, |d| d.in_del_text_depth);
                if depth == 1 {
                    self.close_text_element(ev_idx, true);
                }
                if let Some(del) = self.del_stack.last_mut() {
                    del.in_del_text_depth = del.in_del_text_depth.saturating_sub(1);
                }
            }
            return;
        }

        if is_text_run_tag(prefix_bytes, local_bytes) {
            if self.in_text_depth == 1 {
                self.close_text_element(ev_idx, false);
            }
            self.in_text_depth = self.in_text_depth.saturating_sub(1);
        } else if is_paragraph_tag(prefix_bytes, local_bytes) {
            if let Some(para) = self.para_stack.pop() {
                self.emit_items(para.id, para.items);
            }
            if let Some(deletions) = self.para_deletions.pop() {
                for del_items in deletions {
                    let seg_id = self.next_para_id;
                    self.next_para_id += 1;
                    self.emit_items(seg_id, del_items);
                }
            }
        }
    }

    fn handle_text(&mut self, ev: &Event<'_>, dec: Decoder) -> RewriteResult<()> {
        if (!self.ignore_alt_content && self.fallback_skip_depth != 0) || self.prop_depth != 0 {
            return Ok(());
        }
        let Some(ref mut open) = self.open_text_elem else {
            return Ok(());
        };
        let Some(piece) = resolve_xml_text_event(ev, dec).map_err(io_err)? else {
            return Ok(());
        };
        if !piece.is_empty() && !self.ignore_alt_content {
            for frame in &mut self.alt_stack {
                if frame.in_choice {
                    frame.choice_had_text = true;
                }
            }
        }
        open.text_buf.push_str(&piece);
        Ok(())
    }

    fn finish(mut self) -> CanonicalDocxParse {
        while let Some(del) = self.del_stack.pop() {
            let seg_id = self.next_para_id;
            self.next_para_id += 1;
            self.emit_items(seg_id, del.items);
        }
        while let Some(para) = self.para_stack.pop() {
            self.emit_items(para.id, para.items);
            if let Some(deletions) = self.para_deletions.pop() {
                for del_items in deletions {
                    let seg_id = self.next_para_id;
                    self.next_para_id += 1;
                    self.emit_items(seg_id, del_items);
                }
            }
        }
        CanonicalDocxParse {
            canonical: self.canonical,
            text_elems: self.text_elems,
            pieces: self.pieces,
            hyperlinks: self.hyperlinks,
            fallbacks: self.fallbacks,
        }
    }
}

pub(super) fn parse_docx_events_canonical(
    events_in: &[Event<'static>],
    ignore_alt_content: bool,
    seed_root_paragraph: bool,
    seed_root_deletion: bool,
) -> RewriteResult<CanonicalDocxParse> {
    let mut parser =
        DocxEventParser::new(ignore_alt_content, seed_root_paragraph, seed_root_deletion);
    let dec = Reader::from_str("").decoder();

    for (ev_idx, ev) in events_in.iter().enumerate() {
        match ev {
            Event::Start(start) => parser.handle_start(ev_idx, start, dec)?,
            Event::Empty(empty) => parser.handle_empty(empty),
            Event::End(end) => parser.handle_end(ev_idx, end),
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
                parser.handle_text(ev, dec)?;
            }
            _ => {}
        }
    }

    Ok(parser.finish())
}

pub(super) fn parse_docx_xml_part(xml_bytes: &[u8]) -> RewriteResult<ParsedDocxPart> {
    let mut reader = Reader::from_reader(BufReader::new(xml_bytes));
    reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(4096);
    let mut events = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => events.push(ev.into_owned()),
            Err(e) => return Err(io_err(e)),
        }
    }
    let parsed = parse_docx_events_canonical(&events, false, false, false)?;
    Ok(ParsedDocxPart {
        canonical: parsed.canonical,
        events,
        text_elems: parsed.text_elems,
        pieces: parsed.pieces,
        hyperlinks: parsed.hyperlinks,
        fallbacks: parsed.fallbacks,
    })
}

//! Read-only format-aware resolver for `XML`.

use std::collections::HashMap;
use std::io::BufReader;

use ads_reveal::{LedgerMasterKey, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader as XmlReader;

use crate::source::RandomAccessSource;
use crate::structured::{JsonPathBuilder, MAX_INLINE_SCALAR_BYTES};
use crate::xml::{
    is_ascii_compatible_xml_encoding, is_xml_prose_leaf_name, normalize_and_unescape_attr,
};

use super::super::verify_util::CatalogRule;
use super::{
    BestCandidate, MAX_STRUCTURED_LINE_BYTES, SourceReader, SourceUtf8Transcoder,
    last_member_from_json_path, read_head_and_detect,
};

const MAX_XML_DEPTH: usize = 256;
const MAX_XML_CHILD_COUNTERS: usize = 1024;

struct XmlVisitFrame {
    local_name: String,
    has_child_elements: bool,
    pushed_index: bool,
    has_attrs: bool,
    text_buf: String,
    child_counts: HashMap<String, u64>,
}

/// Resolves `XML` (`[JsonPath]` or `[JsonPath, FileByteRange]`).
pub(crate) fn resolve_xml_from_source(
    source: &dyn RandomAccessSource,
    json_path: &str,
    archive_path: Option<String>,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> ResolveOutcome {
    let (encoding, bom_len) = match read_head_and_detect(source, req.encoding.as_deref()) {
        Ok(res) => res,
        Err(e) => return ResolveOutcome::IoError(e.to_string()),
    };

    let mut best = BestCandidate::empty();
    let res = if is_ascii_compatible_xml_encoding(encoding) {
        let mut reader = XmlReader::from_reader(BufReader::with_capacity(
            64 * 1024,
            SourceReader::new(source),
        ));
        scan_xml_reader_for_path(
            &mut reader,
            true,
            json_path,
            &mut best,
            req,
            rule,
            master_key,
        )
    } else {
        // Non-ASCII-compatible encodings (e.g. UTF-16) are transcoded to UTF-8 first, so never ask
        // `quick_xml` to re-decode using an XML `encoding="..."` declaration attribute.
        let transcoder = SourceUtf8Transcoder::new(source, encoding, bom_len);
        let mut reader = XmlReader::from_reader(BufReader::with_capacity(64 * 1024, transcoder));
        scan_xml_reader_for_path(
            &mut reader,
            false,
            json_path,
            &mut best,
            req,
            rule,
            master_key,
        )
    };
    if let Err(err) = res {
        return *err;
    }

    let meta = ResolvedContextMeta {
        format: Some(String::from("xml")),
        column_name: last_member_from_json_path(json_path),
        archive_path,
        ..ResolvedContextMeta::default()
    };
    best.into_outcome(meta)
}

fn push_xml_elem_path(
    stack: &mut [XmlVisitFrame],
    path: &mut JsonPathBuilder,
    local_name: &str,
) -> bool {
    if let Some(parent) = stack.last_mut() {
        parent.has_child_elements = true;
        let idx = next_xml_child_idx(&mut parent.child_counts, local_name);
        path.push_member(local_name);
        path.push_index(idx);
        true
    } else {
        path.push_member(local_name);
        false
    }
}

fn append_xml_general_ref(
    gref: &quick_xml::events::BytesRef<'_>,
    dec: Option<quick_xml::encoding::Decoder>,
    buf: &mut String,
    max_text: usize,
) -> Result<(), Box<ResolveOutcome>> {
    if gref.is_char_ref() {
        let ch = gref
            .resolve_char_ref()
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?
            .unwrap_or('\u{FFFD}');
        if buf.len().saturating_add(ch.len_utf8()) <= max_text {
            buf.push(ch);
        }
    } else {
        let entity_name = decode_xml_str(gref.as_ref(), dec)?;
        if let Some(predef) = resolve_predefined_entity(&entity_name) {
            if buf.len().saturating_add(predef.len()) <= max_text {
                buf.push_str(predef);
            }
        } else {
            let piece_len = entity_name.len().saturating_add(2);
            if buf.len().saturating_add(piece_len) <= max_text {
                buf.push('&');
                buf.push_str(&entity_name);
                buf.push(';');
            }
        }
    }
    Ok(())
}

fn scan_xml_reader_for_path<R: std::io::BufRead>(
    xml_reader: &mut XmlReader<R>,
    use_xml_decoder: bool,
    target_path: &str,
    best: &mut BestCandidate,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> Result<(), Box<ResolveOutcome>> {
    xml_reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(4096);
    let mut stack: Vec<XmlVisitFrame> = Vec::with_capacity(16);
    let mut path = JsonPathBuilder::new();
    let max_text = usize::try_from(MAX_STRUCTURED_LINE_BYTES).unwrap_or(usize::MAX);

    loop {
        buf.clear();
        let ev = match xml_reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return Err(Box::new(ResolveOutcome::IoError(e.to_string()))),
        };
        let dec = use_xml_decoder.then(|| xml_reader.decoder());
        match ev {
            Event::Start(start) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(Box::new(ResolveOutcome::IoError(String::from(
                        "XML nesting depth exceeds limit",
                    ))));
                }
                let local_name = decode_xml_str(start.local_name().as_ref(), dec)?;
                let pushed_index = push_xml_elem_path(&mut stack, &mut path, &local_name);
                let (has_attrs, matched_done) =
                    check_xml_attrs(&start, dec, &path, target_path, best, req, rule, master_key)?;
                if matched_done {
                    return Ok(());
                }
                stack.push(XmlVisitFrame {
                    local_name,
                    has_child_elements: false,
                    pushed_index,
                    has_attrs,
                    text_buf: String::new(),
                    child_counts: HashMap::new(),
                });
            }
            Event::Empty(empty) => {
                let local_name = decode_xml_str(empty.local_name().as_ref(), dec)?;
                let pushed_index = push_xml_elem_path(&mut stack, &mut path, &local_name);
                let (_, matched_done) =
                    check_xml_attrs(&empty, dec, &path, target_path, best, req, rule, master_key)?;
                if pushed_index {
                    path.pop();
                }
                path.pop();
                if matched_done {
                    return Ok(());
                }
            }
            Event::End(_) => {
                if handle_xml_end_event(
                    &mut stack,
                    &mut path,
                    target_path,
                    best,
                    req,
                    rule,
                    master_key,
                )? {
                    return Ok(());
                }
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    let s = decode_xml_str(t.as_ref(), dec)?;
                    if top.text_buf.len().saturating_add(s.len()) <= max_text {
                        top.text_buf.push_str(&s);
                    }
                }
            }
            Event::CData(c) => {
                if let Some(top) = stack.last_mut() {
                    let s = decode_xml_str(c.as_ref(), dec)?;
                    if top.text_buf.len().saturating_add(s.len()) <= max_text {
                        top.text_buf.push_str(&s);
                    }
                }
            }
            Event::GeneralRef(gref) => {
                if let Some(top) = stack.last_mut() {
                    append_xml_general_ref(&gref, dec, &mut top.text_buf, max_text)?;
                }
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) | Event::DocType(_) | Event::Eof => {}
        }
    }
    Ok(())
}

fn handle_xml_end_event(
    stack: &mut Vec<XmlVisitFrame>,
    path: &mut JsonPathBuilder,
    target_path: &str,
    best: &mut BestCandidate,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> Result<bool, Box<ResolveOutcome>> {
    let Some(frame) = stack.pop() else {
        return Ok(false);
    };
    let elem_path = path.current();
    if frame.pushed_index {
        path.pop();
    }
    path.pop();
    let trimmed = frame.text_buf.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let is_leaf = !frame.has_child_elements && !frame.has_attrs;
    let is_prose_leaf = is_leaf && is_xml_prose_leaf_name(&frame.local_name);
    let path_matches = if elem_path == target_path {
        true
    } else if is_leaf && !is_prose_leaf {
        path.format_with_member(&frame.local_name) == target_path
    } else {
        false
    };
    let is_cell = !is_prose_leaf && frame.text_buf.len() <= MAX_INLINE_SCALAR_BYTES;
    if path_matches {
        best.update_from_text(trimmed, is_cell, req, rule, master_key)
    } else {
        Ok(false)
    }
}

fn decode_xml_str(
    raw: &[u8],
    dec: Option<quick_xml::encoding::Decoder>,
) -> Result<String, Box<ResolveOutcome>> {
    match dec {
        Some(decoder) => decoder
            .decode(raw)
            .map(std::borrow::Cow::into_owned)
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string()))),
        None => std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string()))),
    }
}

fn next_xml_child_idx(counts: &mut HashMap<String, u64>, key: &str) -> u64 {
    if let Some(cnt) = counts.get_mut(key) {
        let idx = *cnt;
        *cnt = cnt.saturating_add(1);
        idx
    } else if counts.len() < MAX_XML_CHILD_COUNTERS {
        counts.insert(key.to_owned(), 1);
        0
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn check_xml_attrs(
    tag: &BytesStart<'_>,
    dec: Option<quick_xml::encoding::Decoder>,
    path: &JsonPathBuilder,
    target_path: &str,
    best: &mut BestCandidate,
    req: &ResolveLocatorRequest<'_>,
    rule: CatalogRule<'_>,
    master_key: &LedgerMasterKey,
) -> Result<(bool, bool), Box<ResolveOutcome>> {
    let mut has_non_empty = false;
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
        let key = decode_xml_str(attr.key.local_name().as_ref(), dec)?;
        let raw_val = decode_xml_str(&attr.value, dec)?;
        let val = normalize_and_unescape_attr(&raw_val)
            .map_err(|e| Box::new(ResolveOutcome::IoError(e.to_string())))?;
        if val.is_empty() {
            continue;
        }
        has_non_empty = true;
        if path.format_with_member(&key) == target_path
            && best.update_from_text(&val, true, req, rule, master_key)?
        {
            return Ok((has_non_empty, true));
        }
    }
    Ok((has_non_empty, false))
}

#[cfg(test)]
mod tests {
    use quick_xml::events::BytesRef;

    use super::*;

    #[test]
    fn f3_append_xml_general_ref_respects_max_text() {
        let mut buf = String::from("abcd");
        let max_text = 6;

        // Predefined entity "&amp;" -> "&" (1 byte): 4 + 1 <= 6 -> allowed.
        append_xml_general_ref(&BytesRef::new("amp"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&");

        // Multi-byte char ref "&#x1F600;" (4 bytes): 5 + 4 > 6 -> must be skipped.
        append_xml_general_ref(&BytesRef::new("#x1F600"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&");

        // Unknown entity "&foo;" (5 bytes): 5 + 5 > 6 -> must be skipped.
        append_xml_general_ref(&BytesRef::new("foo"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&");

        // Single-byte char ref "&#65;" ('A', 1 byte): 5 + 1 <= 6 -> allowed.
        append_xml_general_ref(&BytesRef::new("#65"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&A");

        // One more predefined entity "&lt;" (1 byte): 6 + 1 > 6 -> must be skipped.
        append_xml_general_ref(&BytesRef::new("lt"), None, &mut buf, max_text).unwrap();
        assert_eq!(buf, "abcd&A");
        assert!(buf.len() <= max_text);
    }
}

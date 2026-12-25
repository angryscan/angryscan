//! Worksheet cell (`inlineStr`) and `xl/sharedStrings.xml` slot-zeroing rewriters.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, Write};

use ads_mem::{BufferLease, MemoryGovernor};
use ads_reveal::{MaskOptions, MaskOutcome};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;
use zeroize::Zeroizing;

use ads_extract::office::{find_zip_entry, resolve_xml_text_event};
use ads_extract::ooxml::{XlsxCellType, parse_cell_attrs, parse_row_attr};
use ads_extract::zip::ZipArchive;

use super::super::ooxml_util::{
    acquire_container_lease, acquire_streaming_part_lease, clone_start_with_attrs,
    open_zip_entry_streaming_reader,
};
use super::super::{
    PreparedTarget, RewriteResult, abort_rewrite, apply_text_edits, assign_explicit_targets_in_text,
};

fn account_sst_bytes(
    governor: &MemoryGovernor,
    leases: &mut Vec<BufferLease>,
    unleased_bytes: &mut u64,
    add_bytes: u64,
    flush: bool,
) -> RewriteResult<()> {
    *unleased_bytes = unleased_bytes.saturating_add(add_bytes);
    if *unleased_bytes >= 16 * 1024 || (flush && *unleased_bytes > 0) {
        leases.push(acquire_container_lease(governor, *unleased_bytes)?);
        *unleased_bytes = 0;
    }
    Ok(())
}

pub(super) fn load_shared_string_values(
    archive: &ZipArchive,
    governor: &MemoryGovernor,
) -> RewriteResult<(Vec<String>, Vec<BufferLease>)> {
    let Some(entry) = find_zip_entry(archive, "xl/sharedStrings.xml") else {
        return Ok((Vec::new(), Vec::new()));
    };
    let reader_in = open_zip_entry_streaming_reader(archive, entry)?;
    let reader_lease = acquire_streaming_part_lease(governor, entry)?;
    let mut xml = Reader::from_reader(reader_in);
    xml.config_mut().check_end_names = true;

    let mut out = Vec::new();
    let mut leases = Vec::new();
    let mut unleased_bytes = 0u64;
    let slot_overhead = u64::try_from(std::mem::size_of::<String>()).unwrap_or(24);
    let mut buf = Vec::with_capacity(4096);
    let mut in_si = false;
    let mut in_t = false;
    let mut phonetic_depth = 0usize;
    let mut cur = String::new();

    loop {
        buf.clear();
        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(ref s)) => match s.local_name().as_ref() {
                b"si" => {
                    in_si = true;
                    in_t = false;
                    phonetic_depth = 0;
                    cur.clear();
                }
                b"rPh" if in_si => phonetic_depth += 1,
                b"t" if in_si && phonetic_depth == 0 => in_t = true,
                _ => {}
            },
            Ok(Event::Empty(ref e)) if e.local_name().as_ref() == b"si" => {
                account_sst_bytes(
                    governor,
                    &mut leases,
                    &mut unleased_bytes,
                    slot_overhead,
                    false,
                )?;
                out.push(String::new());
            }
            Ok(Event::End(ref e)) => match e.local_name().as_ref() {
                b"si" if in_si => {
                    account_sst_bytes(
                        governor,
                        &mut leases,
                        &mut unleased_bytes,
                        slot_overhead,
                        false,
                    )?;
                    out.push(std::mem::take(&mut cur));
                    in_si = false;
                    in_t = false;
                    phonetic_depth = 0;
                }
                b"rPh" if in_si => phonetic_depth = phonetic_depth.saturating_sub(1),
                b"t" if in_si && phonetic_depth == 0 => in_t = false,
                _ => {}
            },
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if in_si
                    && in_t
                    && phonetic_depth == 0
                    && let Some(piece) = resolve_xml_text_event(&ev, xml.decoder())
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
                {
                    account_sst_bytes(
                        governor,
                        &mut leases,
                        &mut unleased_bytes,
                        piece.len() as u64,
                        false,
                    )?;
                    cur.push_str(&piece);
                }
            }
            Ok(_) => {}
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        }
    }
    drop(reader_lease);
    account_sst_bytes(governor, &mut leases, &mut unleased_bytes, 0, true)?;
    Ok((out, leases))
}

#[derive(Default)]
struct WorksheetScanState {
    in_row: bool,
    cur_row: u32,
    cur_col: u32,
    visited_targets: BTreeSet<(u32, u32)>,
    replaced_count: usize,
    counting_sst_cell: bool,
    counting_in_v: bool,
    counting_v_buf: String,
    capturing_cell: Option<CapturedTargetCell>,
}

struct CapturedTargetCell {
    start_tag: BytesStart<'static>,
    ctype: XlsxCellType,
    item_indices: Vec<usize>,
    depth: usize,
    in_v: bool,
    in_is: bool,
    in_t: bool,
    phonetic_depth: usize,
    raw_text: String,
}

fn handle_captured_cell_event(
    cap: &mut CapturedTargetCell,
    ev: &Event<'_>,
    dec: quick_xml::encoding::Decoder,
) -> RewriteResult<bool> {
    match ev {
        Event::Start(s) => {
            cap.depth += 1;
            match s.local_name().as_ref() {
                b"f" => return abort_rewrite(MaskOutcome::UnsupportedFormulaCell),
                b"v" if cap.depth == 1 => cap.in_v = true,
                b"is" if cap.depth == 1 && cap.ctype == XlsxCellType::InlineStr => {
                    cap.in_is = true;
                }
                b"rPh" if cap.in_is => cap.phonetic_depth += 1,
                b"t" if cap.in_is && cap.phonetic_depth == 0 => cap.in_t = true,
                _ => {}
            }
        }
        Event::Empty(e) if e.local_name().as_ref() == b"f" => {
            return abort_rewrite(MaskOutcome::UnsupportedFormulaCell);
        }
        Event::End(e) => {
            if cap.depth == 0 && e.local_name().as_ref() == b"c" {
                return Ok(true);
            }
            match e.local_name().as_ref() {
                b"v" if cap.depth == 1 => cap.in_v = false,
                b"is" if cap.depth == 1 => cap.in_is = false,
                b"rPh" if cap.in_is => cap.phonetic_depth = cap.phonetic_depth.saturating_sub(1),
                b"t" if cap.in_is && cap.phonetic_depth == 0 => cap.in_t = false,
                _ => {}
            }
            cap.depth = cap.depth.saturating_sub(1);
        }
        Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
            let capture_text = (cap.in_v && cap.ctype != XlsxCellType::InlineStr)
                || (cap.in_t && cap.phonetic_depth == 0);
            if capture_text
                && let Some(piece) = resolve_xml_text_event(ev, dec)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
            {
                cap.raw_text.push_str(&piece);
            }
        }
        _ => {}
    }
    Ok(false)
}

fn handle_worksheet_passthrough_start(
    st: &mut WorksheetScanState,
    s: &BytesStart<'_>,
    dec: quick_xml::encoding::Decoder,
    sheet_cells: &BTreeMap<(u32, u32), Vec<usize>>,
) -> RewriteResult<bool> {
    match s.local_name().as_ref() {
        b"row" => {
            st.in_row = true;
            st.cur_col = 0;
            st.cur_row = parse_row_attr(s, dec)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
                .unwrap_or_else(|| st.cur_row.saturating_add(1));
        }
        b"c" if st.in_row => {
            let (pc, pr, ct) = parse_cell_attrs(s, dec)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            let col = pc.unwrap_or_else(|| st.cur_col.saturating_add(1));
            st.cur_col = col;
            let row = pr.unwrap_or(st.cur_row).max(st.cur_row);
            if let Some(item_indices) = sheet_cells.get(&(row, col)) {
                st.visited_targets.insert((row, col));
                st.capturing_cell = Some(CapturedTargetCell {
                    start_tag: s.clone().into_owned(),
                    ctype: ct,
                    item_indices: item_indices.clone(),
                    depth: 0,
                    in_v: false,
                    in_is: false,
                    in_t: false,
                    phonetic_depth: 0,
                    raw_text: String::new(),
                });
                return Ok(true);
            }
            if ct == XlsxCellType::SharedString {
                st.counting_sst_cell = true;
                st.counting_in_v = false;
                st.counting_v_buf.clear();
            }
        }
        b"v" if st.counting_sst_cell => st.counting_in_v = true,
        _ => {}
    }
    Ok(false)
}

fn handle_worksheet_passthrough_event<W: Write>(
    st: &mut WorksheetScanState,
    ev: Event<'_>,
    dec: quick_xml::encoding::Decoder,
    sheet_cells: &BTreeMap<(u32, u32), Vec<usize>>,
    remaining_sst_refs: &mut HashMap<usize, usize>,
    writer: &mut Writer<W>,
) -> RewriteResult<()> {
    match &ev {
        Event::Start(s) => {
            if handle_worksheet_passthrough_start(st, s, dec, sheet_cells)? {
                return Ok(());
            }
        }
        Event::Empty(e) => match e.local_name().as_ref() {
            b"row" => {
                st.cur_row = parse_row_attr(e, dec)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
                    .unwrap_or_else(|| st.cur_row.saturating_add(1));
            }
            b"c" if st.in_row => {
                let (pc, pr, _) = parse_cell_attrs(e, dec)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                let col = pc.unwrap_or_else(|| st.cur_col.saturating_add(1));
                st.cur_col = col;
                let row = pr.unwrap_or(st.cur_row).max(st.cur_row);
                if sheet_cells.contains_key(&(row, col)) {
                    return abort_rewrite(MaskOutcome::AbortedSourceModified);
                }
            }
            _ => {}
        },
        Event::End(e) => match e.local_name().as_ref() {
            b"v" if st.counting_sst_cell => st.counting_in_v = false,
            b"c" if st.counting_sst_cell => {
                if let Ok(idx) = st.counting_v_buf.trim().parse::<usize>() {
                    *remaining_sst_refs.entry(idx).or_insert(0) += 1;
                }
                st.counting_sst_cell = false;
                st.counting_in_v = false;
                st.counting_v_buf.clear();
            }
            b"row" if st.in_row => st.in_row = false,
            _ => {}
        },
        Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
            if st.counting_sst_cell
                && st.counting_in_v
                && let Some(piece) = resolve_xml_text_event(&ev, dec)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
            {
                st.counting_v_buf.push_str(&piece);
            }
        }
        _ => {}
    }
    writer
        .write_event(ev)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    Ok(())
}

fn emit_rewritten_target_cell<W: Write>(
    writer: &mut Writer<W>,
    cell: CapturedTargetCell,
    prepared: &[PreparedTarget<'_>],
    sst_strings: &[String],
    options: &MaskOptions<'_>,
    affected_sst_indices: &mut BTreeSet<usize>,
) -> RewriteResult<usize> {
    let cell_text = Zeroizing::new(match cell.ctype {
        XlsxCellType::SharedString => {
            let trimmed = cell.raw_text.trim();
            let idx = trimmed
                .parse::<usize>()
                .map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
            let Some(val) = sst_strings.get(idx) else {
                return abort_rewrite(MaskOutcome::AbortedSourceModified);
            };
            affected_sst_indices.insert(idx);
            val.clone()
        }
        XlsxCellType::InlineStr | XlsxCellType::StringOrNumber => cell.raw_text,
    });

    let targets: Vec<&PreparedTarget<'_>> = cell
        .item_indices
        .iter()
        .map(|&idx| &prepared[idx])
        .collect();
    let edits =
        assign_explicit_targets_in_text(&cell_text, true, &targets, options.custom_validator)?;
    let masked = apply_text_edits(&cell_text, &edits);

    let new_c_start = clone_start_with_attrs(&cell.start_tag, &[b"t"], &[("t", "inlineStr")])?;
    let c_name_bytes = cell.start_tag.name().into_inner().to_vec();
    let c_name = std::str::from_utf8(&c_name_bytes)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
        .to_owned();
    let prefix = cell
        .start_tag
        .name()
        .prefix()
        .and_then(|p| std::str::from_utf8(p.as_ref()).ok().map(str::to_owned));
    let is_name = match &prefix {
        Some(p) => format!("{p}:is"),
        None => String::from("is"),
    };
    let t_name = match &prefix {
        Some(p) => format!("{p}:t"),
        None => String::from("t"),
    };

    let mut t_start = BytesStart::new(t_name.as_str());
    t_start.push_attribute(("xml:space", "preserve"));

    for ev in [
        Event::Start(new_c_start),
        Event::Start(BytesStart::new(is_name.as_str())),
        Event::Start(t_start),
        Event::Text(BytesText::new(&masked)),
        Event::End(BytesEnd::new(t_name.as_str())),
        Event::End(BytesEnd::new(is_name.as_str())),
        Event::End(BytesEnd::new(c_name.as_str())),
    ] {
        writer
            .write_event(ev)
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    }

    Ok(edits.len())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn rewrite_worksheet_xml_streaming<R: BufRead, W: Write>(
    reader_in: R,
    writer_out: W,
    sheet_cells: &BTreeMap<(u32, u32), Vec<usize>>,
    prepared: &[PreparedTarget<'_>],
    sst_strings: &[String],
    options: &MaskOptions<'_>,
    affected_sst_indices: &mut BTreeSet<usize>,
    remaining_sst_refs: &mut HashMap<usize, usize>,
) -> RewriteResult<usize> {
    let mut reader = Reader::from_reader(reader_in);
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(writer_out);
    let mut buf = Vec::with_capacity(4096);
    let mut st = WorksheetScanState::default();

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = reader.decoder();

        if let Some(ref mut cap) = st.capturing_cell {
            if handle_captured_cell_event(cap, &ev, dec)? {
                let finished = st.capturing_cell.take().expect("checked");
                st.replaced_count += emit_rewritten_target_cell(
                    &mut writer,
                    finished,
                    prepared,
                    sst_strings,
                    options,
                    affected_sst_indices,
                )?;
            }
            continue;
        }

        handle_worksheet_passthrough_event(
            &mut st,
            ev,
            dec,
            sheet_cells,
            remaining_sst_refs,
            &mut writer,
        )?;
    }

    if st.visited_targets.len() != sheet_cells.len() {
        return abort_rewrite(MaskOutcome::AbortedSourceModified);
    }

    writer
        .into_inner()
        .flush()
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    Ok(st.replaced_count)
}

pub(super) fn count_sheet_sst_refs<R: BufRead>(
    reader_in: R,
    remaining_sst_refs: &mut HashMap<usize, usize>,
) -> RewriteResult<()> {
    let mut reader = Reader::from_reader(reader_in);
    reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(4096);
    let mut in_sst_cell = false;
    let mut in_v = false;
    let mut v_buf = String::new();

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = reader.decoder();
        match &ev {
            Event::Start(s) => match s.local_name().as_ref() {
                b"c" => {
                    let (_, _, ct) = parse_cell_attrs(s, dec)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                    if ct == XlsxCellType::SharedString {
                        in_sst_cell = true;
                        in_v = false;
                        v_buf.clear();
                    }
                }
                b"v" if in_sst_cell => in_v = true,
                _ => {}
            },
            Event::End(e) => match e.local_name().as_ref() {
                b"v" if in_sst_cell => in_v = false,
                b"c" if in_sst_cell => {
                    if let Ok(idx) = v_buf.trim().parse::<usize>() {
                        *remaining_sst_refs.entry(idx).or_insert(0) += 1;
                    }
                    in_sst_cell = false;
                    in_v = false;
                    v_buf.clear();
                }
                _ => {}
            },
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => {
                if in_sst_cell
                    && in_v
                    && let Some(piece) = resolve_xml_text_event(&ev, dec)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
                {
                    v_buf.push_str(&piece);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_empty_si<W: Write>(writer: &mut Writer<W>) -> RewriteResult<()> {
    for ev in [
        Event::Start(BytesStart::new("si")),
        Event::Empty(BytesStart::new("t")),
        Event::End(BytesEnd::new("si")),
    ] {
        writer
            .write_event(ev)
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    }
    Ok(())
}

pub(super) fn zero_shared_string_slots_streaming<R: BufRead, W: Write>(
    reader_in: R,
    writer_out: W,
    zero_indices: &BTreeSet<usize>,
) -> RewriteResult<()> {
    let mut reader = Reader::from_reader(reader_in);
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(writer_out);
    let mut buf = Vec::with_capacity(4096);

    let mut cur_idx = 0usize;
    let mut skip_si = false;

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        match &ev {
            Event::Start(s) if s.local_name().as_ref() == b"si" => {
                if zero_indices.contains(&cur_idx) {
                    skip_si = true;
                    write_empty_si(&mut writer)?;
                } else {
                    writer
                        .write_event(ev)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                }
            }
            Event::Empty(e) if e.local_name().as_ref() == b"si" => {
                if zero_indices.contains(&cur_idx) {
                    write_empty_si(&mut writer)?;
                } else {
                    writer
                        .write_event(ev)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                }
                cur_idx += 1;
            }
            Event::End(e) if e.local_name().as_ref() == b"si" => {
                if skip_si {
                    skip_si = false;
                } else {
                    writer
                        .write_event(ev)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                }
                cur_idx += 1;
            }
            _ => {
                if !skip_si {
                    writer
                        .write_event(ev)
                        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                }
            }
        }
    }
    writer
        .into_inner()
        .flush()
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    Ok(())
}

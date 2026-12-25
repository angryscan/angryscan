//! 3-level transactional handling for `xl/pivotCache/pivotCacheDefinition*.xml`
//! and `xl/pivotCache/pivotCacheRecords*.xml`.

use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, BufReader};

use ads_mem::MemoryGovernor;
use ads_reveal::{MaskOptions, MaskOutcome, MaskWarning, apply_mask_for_detector};
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;

use ads_extract::office::decode_attr_value;
use ads_extract::ooxml::{XlsxAuxPartKind, classify_xlsx_aux_part};
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::{ZipArchive, ZipEntryMeta};

use super::super::ooxml_util::{
    OoxmlPartSink, acquire_streaming_part_lease, clone_start_with_attrs,
    open_zip_entry_streaming_reader, read_zip_entry_bytes_governed,
};
use super::super::{
    PreparedTarget, RewriteResult, VerifiedTextMatch, abort_rewrite, apply_text_edits,
    find_all_verified_matches_in_text, verify_utf8_span_for_mask,
};
use super::AuxTargetsLowerMap;
use super::aux_parts::{AuxTextOrigin, parse_xlsx_aux_canonical_stream};

pub(super) fn scan_pivot_cache_olap_flags(
    archive: &ZipArchive,
    governor: &MemoryGovernor,
) -> RewriteResult<HashMap<String, bool>> {
    let mut olap_by_def_lower = HashMap::new();
    for entry in archive.entries() {
        if entry.is_dir {
            continue;
        }
        if classify_xlsx_aux_part(&entry.name) == Some(XlsxAuxPartKind::PivotCacheDefinition) {
            let reader_in = open_zip_entry_streaming_reader(archive, entry)?;
            let _lease = acquire_streaming_part_lease(governor, entry)?;
            let is_olap = detect_olap_pivot_cache_streaming(reader_in)?;
            olap_by_def_lower.insert(entry.name.to_ascii_lowercase(), is_olap);
        }
    }
    Ok(olap_by_def_lower)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn process_single_pivot_cache_records(
    source: &dyn RandomAccessSource,
    archive: &ZipArchive,
    rec_entry: &ZipEntryMeta,
    aux_by_lower: &AuxTargetsLowerMap,
    olap_by_def_lower: &HashMap<String, bool>,
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
    governor: &MemoryGovernor,
    sink: &mut OoxmlPartSink<'_>,
    modified_record_defs_lower: &mut BTreeSet<String>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<usize> {
    let explicit = aux_by_lower
        .get(&rec_entry.name.to_ascii_lowercase())
        .map_or(&[][..], Vec::as_slice);
    let paired_def_lower =
        pair_definition_for_records(&rec_entry.name).map(|p| p.to_ascii_lowercase());
    let is_olap_external = paired_def_lower
        .as_deref()
        .and_then(|k| olap_by_def_lower.get(k))
        .copied()
        .unwrap_or(false);

    let rec_bytes = read_zip_entry_bytes_governed(archive, rec_entry, governor)?;
    let (maybe_new, rep_cnt) = rewrite_pivot_cache_records(
        &rec_entry.name,
        &rec_bytes,
        is_olap_external,
        explicit,
        prepared,
        unique_targets,
        options,
    )?;
    if let Some(new_bytes) = maybe_new {
        sink.write_deflated_bytes(&rec_entry.name, Some(rec_entry), &new_bytes)?;
        warnings.push(MaskWarning::PivotCacheModified {
            part_path: rec_entry.name.clone(),
        });
        if let Some(paired) = paired_def_lower {
            modified_record_defs_lower.insert(paired);
        }
    } else {
        sink.raw_copy_entry(source, rec_entry)?;
    }
    Ok(rep_cnt)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn process_single_pivot_cache_definition(
    source: &dyn RandomAccessSource,
    archive: &ZipArchive,
    def_entry: &ZipEntryMeta,
    aux_by_lower: &AuxTargetsLowerMap,
    olap_by_def_lower: &HashMap<String, bool>,
    modified_record_defs_lower: &BTreeSet<String>,
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
    governor: &MemoryGovernor,
    sink: &mut OoxmlPartSink<'_>,
    warnings: &mut Vec<MaskWarning>,
) -> RewriteResult<usize> {
    let lower = def_entry.name.to_ascii_lowercase();
    let explicit = aux_by_lower.get(&lower).map_or(&[][..], Vec::as_slice);
    let is_olap_external = olap_by_def_lower.get(&lower).copied().unwrap_or(false);
    let force_refresh_on_load = modified_record_defs_lower.contains(&lower);

    let def_bytes = read_zip_entry_bytes_governed(archive, def_entry, governor)?;
    let (maybe_new, rep_cnt) = rewrite_pivot_cache_definition(
        &def_entry.name,
        &def_bytes,
        is_olap_external,
        explicit,
        prepared,
        unique_targets,
        force_refresh_on_load,
        options,
    )?;
    if let Some(new_bytes) = maybe_new {
        sink.write_deflated_bytes(&def_entry.name, Some(def_entry), &new_bytes)?;
        warnings.push(MaskWarning::PivotCacheModified {
            part_path: def_entry.name.clone(),
        });
    } else {
        sink.raw_copy_entry(source, def_entry)?;
    }
    Ok(rep_cnt)
}

fn pair_definition_for_records(records_path: &str) -> Option<String> {
    let lower = records_path.to_ascii_lowercase();
    let suffix_len = lower.strip_prefix("xl/pivotcache/pivotcacherecords")?.len();
    let suffix = &records_path[records_path.len() - suffix_len..];
    Some(format!("xl/pivotCache/pivotCacheDefinition{suffix}"))
}

fn verify_explicit_pivot_locators(
    kind: XlsxAuxPartKind,
    xml_bytes: &[u8],
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<HashMap<(usize, String), Vec<VerifiedTextMatch>>> {
    let mut out: HashMap<(usize, String), Vec<VerifiedTextMatch>> = HashMap::new();
    if explicit.is_empty() {
        return Ok(out);
    }
    let (canonical, _, _, pieces) = parse_xlsx_aux_canonical_stream(kind, xml_bytes)?;

    for &(item_idx, raw_start, raw_end) in explicit {
        let s =
            usize::try_from(raw_start).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let e =
            usize::try_from(raw_end).map_err(|_| Box::new(MaskOutcome::AbortedSourceModified))?;
        let target = &prepared[item_idx];
        let live_value = verify_utf8_span_for_mask(
            &canonical,
            s..e,
            true,
            true,
            target,
            options.custom_validator,
        )?;
        let masked_value =
            apply_mask_for_detector(&live_value, &target.mask_config, target.detector_key());

        let piece = pieces
            .iter()
            .find(|p| p.canonical_start <= s && e <= p.canonical_end)
            .ok_or_else(|| Box::new(MaskOutcome::AbortedSourceModified))?;
        let AuxTextOrigin::Attr {
            event_idx,
            attr_name,
        } = &piece.origin
        else {
            return abort_rewrite(MaskOutcome::AbortedSourceModified);
        };
        out.entry((*event_idx, attr_name.clone()))
            .or_default()
            .push(VerifiedTextMatch {
                start: s - piece.canonical_start,
                end: e - piece.canonical_start,
                masked_value,
                target_index: item_idx,
            });
    }
    Ok(out)
}

fn check_pivot_tag_for_olap_or_numeric(
    tag: &BytesStart<'_>,
    dec: quick_xml::encoding::Decoder,
    is_olap_external: bool,
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<()> {
    let local = tag.local_name();
    if local.as_ref() == b"n" {
        for attr_res in tag.attributes().with_checks(false) {
            let attr = attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            if attr.key.local_name().as_ref() == b"v" {
                let val = decode_attr_value(&attr.value, dec)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                let (found, saw_unverified) = find_all_verified_matches_in_text(
                    &val,
                    true,
                    unique_targets,
                    options.custom_validator,
                )?;
                if saw_unverified {
                    return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
                }
                if !found.is_empty() {
                    return abort_rewrite(MaskOutcome::AbortedUnsupportedCachedData(String::from(
                        "numeric <n> item in pivot cache matches masked PII",
                    )));
                }
            }
        }
    } else if is_olap_external {
        for attr_res in tag.attributes().with_checks(false) {
            let attr = attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            let val = decode_attr_value(&attr.value, dec)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            if !val.is_empty() {
                let (found, saw_unverified) = find_all_verified_matches_in_text(
                    &val,
                    true,
                    unique_targets,
                    options.custom_validator,
                )?;
                if saw_unverified {
                    return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
                }
                if !found.is_empty() {
                    return abort_rewrite(MaskOutcome::AbortedUnsupportedCachedData(String::from(
                        "external OLAP pivot cache contains masked PII",
                    )));
                }
            }
        }
    }
    Ok(())
}

fn detect_olap_pivot_cache_streaming<R: BufRead>(reader_in: R) -> RewriteResult<bool> {
    let mut pre = Reader::from_reader(reader_in);
    pre.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(2048);
    loop {
        buf.clear();
        let ev = match pre.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = pre.decoder();
        if let Event::Start(ref s) | Event::Empty(ref s) = ev {
            match s.local_name().as_ref() {
                b"pivotCacheDefinition" => {
                    for attr_res in s.attributes().with_checks(false) {
                        let attr =
                            attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                        if attr.key.local_name().as_ref() == b"olap" {
                            let v = decode_attr_value(&attr.value, dec)
                                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                            if v == "1" || v.eq_ignore_ascii_case("true") {
                                return Ok(true);
                            }
                        }
                    }
                }
                b"cacheSource" => {
                    for attr_res in s.attributes().with_checks(false) {
                        let attr =
                            attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                        if attr.key.local_name().as_ref() == b"type" {
                            let v = decode_attr_value(&attr.value, dec)
                                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                            if v.eq_ignore_ascii_case("external")
                                || v.eq_ignore_ascii_case("consolidation")
                            {
                                return Ok(true);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(false)
}

struct PivotDefEventsResult {
    events: Vec<Event<'static>>,
    root_open_idx: Option<usize>,
    any_modified: bool,
    replaced_count: usize,
}

fn process_pivot_def_events(
    part_path: &str,
    xml_bytes: &[u8],
    is_olap_external: bool,
    explicit_map: &HashMap<(usize, String), Vec<VerifiedTextMatch>>,
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<PivotDefEventsResult> {
    let mut reader = Reader::from_reader(BufReader::new(xml_bytes));
    reader.config_mut().check_end_names = true;
    let mut buf = Vec::with_capacity(4096);
    let mut event_idx = 0usize;
    let mut shared_items_stack: Vec<Vec<(String, bool)>> = Vec::new();
    let mut any_modified = false;
    let mut replaced_count = 0usize;
    let mut root_open_idx: Option<usize> = None;
    let mut written_events: Vec<Event<'static>> = Vec::new();

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev.into_owned(),
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = reader.decoder();
        let cur_ev_idx = event_idx;
        event_idx += 1;

        match ev {
            Event::Start(ref s) | Event::Empty(ref s) => {
                let is_empty = matches!(ev, Event::Empty(_));
                let local = s.local_name();
                if local.as_ref() == b"pivotCacheDefinition" && root_open_idx.is_none() {
                    root_open_idx = Some(written_events.len());
                }
                check_pivot_tag_for_olap_or_numeric(
                    s,
                    dec,
                    is_olap_external,
                    unique_targets,
                    options,
                )?;
                if !is_empty && matches!(local.as_ref(), b"sharedItems" | b"groupItems") {
                    shared_items_stack.push(Vec::new());
                }
                let (new_ev, modified, rep_cnt) = rewrite_pivot_s_or_field_tag(
                    s,
                    is_empty,
                    cur_ev_idx,
                    !shared_items_stack.is_empty(),
                    is_olap_external,
                    explicit_map,
                    unique_targets,
                    options,
                    shared_items_stack.last_mut(),
                )?;
                any_modified |= modified;
                replaced_count += rep_cnt;
                written_events.push(new_ev);
            }
            Event::End(ref e) => {
                if matches!(e.local_name().as_ref(), b"sharedItems" | b"groupItems")
                    && let Some(items) = shared_items_stack.pop()
                {
                    check_shared_items_uniqueness(part_path, &items)?;
                }
                written_events.push(ev);
            }
            other => written_events.push(other),
        }
    }

    Ok(PivotDefEventsResult {
        events: written_events,
        root_open_idx,
        any_modified,
        replaced_count,
    })
}

#[allow(clippy::too_many_arguments)]
fn rewrite_pivot_cache_definition(
    part_path: &str,
    xml_bytes: &[u8],
    is_olap_external: bool,
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    force_refresh_on_load: bool,
    options: &MaskOptions<'_>,
) -> RewriteResult<(Option<Vec<u8>>, usize)> {
    let explicit_map = verify_explicit_pivot_locators(
        XlsxAuxPartKind::PivotCacheDefinition,
        xml_bytes,
        explicit,
        prepared,
        options,
    )?;

    if is_olap_external && (!explicit.is_empty() || force_refresh_on_load) {
        return abort_rewrite(MaskOutcome::AbortedUnsupportedCachedData(format!(
            "external OLAP pivot cache {part_path} cannot be rewritten"
        )));
    }

    let mut processed = process_pivot_def_events(
        part_path,
        xml_bytes,
        is_olap_external,
        &explicit_map,
        unique_targets,
        options,
    )?;

    if !processed.any_modified && !force_refresh_on_load {
        return Ok((None, 0));
    }

    if let Some(root_idx) = processed.root_open_idx {
        match &processed.events[root_idx] {
            Event::Start(s) => {
                let rebuilt = clone_start_with_attrs(s, &[], &[("refreshOnLoad", "1")])?;
                processed.events[root_idx] = Event::Start(rebuilt);
            }
            Event::Empty(s) => {
                let rebuilt = clone_start_with_attrs(s, &[], &[("refreshOnLoad", "1")])?;
                processed.events[root_idx] = Event::Empty(rebuilt);
            }
            _ => {}
        }
    }

    let mut writer = Writer::new(Vec::with_capacity(xml_bytes.len()));
    for ev in processed.events {
        writer
            .write_event(ev)
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    }
    Ok((Some(writer.into_inner()), processed.replaced_count))
}

#[allow(clippy::too_many_arguments)]
fn rewrite_pivot_s_or_field_tag(
    tag: &BytesStart<'static>,
    is_empty: bool,
    cur_ev_idx: usize,
    in_shared_items: bool,
    is_olap_external: bool,
    explicit_map: &HashMap<(usize, String), Vec<VerifiedTextMatch>>,
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
    shared_items_bucket: Option<&mut Vec<(String, bool)>>,
) -> RewriteResult<(Event<'static>, bool, usize)> {
    let local = tag.local_name();
    let target_attr: Option<&str> = if local.as_ref() == b"s" && in_shared_items {
        Some("v")
    } else if local.as_ref() == b"cacheField" {
        Some("name")
    } else {
        None
    };

    let passthrough = || -> Event<'static> {
        if is_empty {
            Event::Empty(tag.clone())
        } else {
            Event::Start(tag.clone())
        }
    };

    let Some(attr_name) = target_attr else {
        return Ok((passthrough(), false, 0));
    };

    let dec = Reader::from_str("").decoder();
    let attr_val = tag
        .attributes()
        .with_checks(false)
        .filter_map(Result::ok)
        .find(|a| a.key.as_ref() == attr_name.as_bytes())
        .map(|a| decode_attr_value(&a.value, dec))
        .transpose()
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;

    let Some(val) = attr_val else {
        return Ok((passthrough(), false, 0));
    };

    let explicit_edits = explicit_map.get(&(cur_ev_idx, attr_name.to_owned()));
    let (opp_matches, saw_unverified) =
        find_all_verified_matches_in_text(&val, true, unique_targets, options.custom_validator)?;

    if saw_unverified {
        return abort_rewrite(MaskOutcome::AbortedUnverifiedPlugin);
    }

    let mut combined: Vec<VerifiedTextMatch> = explicit_edits.cloned().unwrap_or_default();
    for m in opp_matches {
        if !combined
            .iter()
            .any(|ex| m.start < ex.end && ex.start < m.end)
        {
            combined.push(m);
        }
    }

    if combined.is_empty() {
        if let Some(bucket) = shared_items_bucket
            && attr_name == "v"
        {
            bucket.push((val, false));
        }
        return Ok((passthrough(), false, 0));
    }

    if is_olap_external {
        return abort_rewrite(MaskOutcome::AbortedUnsupportedCachedData(String::from(
            "external OLAP pivot cache cannot be masked",
        )));
    }

    combined.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let masked = apply_text_edits(&val, &combined);
    let rep_cnt = explicit_edits.map_or(0, Vec::len);

    if let Some(bucket) = shared_items_bucket
        && attr_name == "v"
    {
        bucket.push((masked.to_string(), true));
    }

    let rebuilt = clone_start_with_attrs(tag, &[], &[(attr_name, &masked)])?;
    let ev = if is_empty {
        Event::Empty(rebuilt)
    } else {
        Event::Start(rebuilt)
    };
    Ok((ev, true, rep_cnt))
}

fn check_shared_items_uniqueness(part_path: &str, items: &[(String, bool)]) -> RewriteResult<()> {
    if !items.iter().any(|(_, modified)| *modified) {
        return Ok(());
    }
    let mut counts: HashMap<&str, (usize, bool)> = HashMap::with_capacity(items.len());
    for (val, modified) in items {
        let entry = counts.entry(val.as_str()).or_insert((0, false));
        entry.0 += 1;
        entry.1 |= *modified;
    }
    for (_val, (count, had_modified)) in counts {
        if count > 1 && had_modified {
            return abort_rewrite(MaskOutcome::AbortedUnsupportedCachedData(format!(
                "masking caused duplicate <s v/> collision in {part_path} <sharedItems>"
            )));
        }
    }
    Ok(())
}

fn rewrite_pivot_cache_records(
    part_path: &str,
    xml_bytes: &[u8],
    is_olap_external: bool,
    explicit: &[(usize, u64, u64)],
    prepared: &[PreparedTarget<'_>],
    unique_targets: &[&PreparedTarget<'_>],
    options: &MaskOptions<'_>,
) -> RewriteResult<(Option<Vec<u8>>, usize)> {
    let explicit_map = verify_explicit_pivot_locators(
        XlsxAuxPartKind::PivotCacheRecords,
        xml_bytes,
        explicit,
        prepared,
        options,
    )?;

    if is_olap_external && !explicit.is_empty() {
        return abort_rewrite(MaskOutcome::AbortedUnsupportedCachedData(format!(
            "external OLAP pivot cache {part_path} cannot be rewritten"
        )));
    }

    let mut reader = Reader::from_reader(BufReader::new(xml_bytes));
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(Vec::with_capacity(xml_bytes.len()));
    let mut buf = Vec::with_capacity(4096);

    let mut event_idx = 0usize;
    let mut record_depth = 0usize;
    let mut any_modified = false;
    let mut replaced_count = 0usize;

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev.into_owned(),
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = reader.decoder();
        let cur_ev_idx = event_idx;
        event_idx += 1;

        match ev {
            Event::Start(ref s) | Event::Empty(ref s) => {
                let is_empty = matches!(ev, Event::Empty(_));
                if !is_empty && s.local_name().as_ref() == b"r" {
                    record_depth += 1;
                }
                check_pivot_tag_for_olap_or_numeric(
                    s,
                    dec,
                    is_olap_external,
                    unique_targets,
                    options,
                )?;
                let (new_ev, modified, rep_cnt) = rewrite_pivot_s_or_field_tag(
                    s,
                    is_empty,
                    cur_ev_idx,
                    record_depth > 0,
                    is_olap_external,
                    &explicit_map,
                    unique_targets,
                    options,
                    None,
                )?;
                any_modified |= modified;
                replaced_count += rep_cnt;
                writer
                    .write_event(new_ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            Event::End(ref e) => {
                if e.local_name().as_ref() == b"r" {
                    record_depth = record_depth.saturating_sub(1);
                }
                writer
                    .write_event(ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            other => writer
                .write_event(other)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?,
        }
    }

    if any_modified {
        Ok((Some(writer.into_inner()), replaced_count))
    } else {
        Ok((None, 0))
    }
}

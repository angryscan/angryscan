//! Pure-Rust streaming ODF extractors (`ODS`, `ODT`, `ODP`) with O(1) repeated-cell bomb
//! protection and canonical logical UTF-8 text streams.

use std::collections::HashMap;
use std::io::BufReader;
use std::sync::{Arc, PoisonError};

use ads_sink::{SkipReason, StructuralUnit};
use ads_types::LocatorSegment;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use crate::archive::{CONTAINER_PROBE_PRIORITY, ContainerQuotaState};
use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, OwnedRecordField, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::office::{
    ByteCountingReader, CanonicalTextSink, CanonicalTextState, CanonicalTextStreamEmitter,
    FastScanConfig, MAX_XML_DEPTH, ODF_MIME_PRESENTATION, ODF_MIME_SPREADSHEET, ODF_MIME_TEXT,
    OdfMimeKind, decode_attr_value, emit_zip_raster_media, find_zip_entry, has_zip_raster_media,
    is_supported_zip_entry, map_xml_error, open_office_zip, probe_odf_kind, resolve_xml_text_event,
};
use crate::source::{ExtractInput, ProbeInfo};
use crate::structured::looks_like_header_row;
use crate::zip::{ZipArchive, ZipEntryMeta};

const ODS_EXTENSIONS: &[&str] = &["ods", "ots"];
const ODS_MIMES: &[&str] = &[
    ODF_MIME_SPREADSHEET,
    "application/vnd.oasis.opendocument.spreadsheet-template",
];

const ODT_EXTENSIONS: &[&str] = &["odt", "ott"];
const ODT_MIMES: &[&str] = &[
    ODF_MIME_TEXT,
    "application/vnd.oasis.opendocument.text-template",
];

const ODP_EXTENSIONS: &[&str] = &["odp", "otp"];
const ODP_MIMES: &[&str] = &[
    ODF_MIME_PRESENTATION,
    "application/vnd.oasis.opendocument.presentation-template",
];

const MAX_ODF_SPACES: usize = 256;
const MAX_NON_EMPTY_COL_REPEAT: u64 = 64;
const MAX_NON_EMPTY_ROW_REPEAT: u64 = 64;

/// Pure-Rust streaming `ODS` spreadsheet extractor (`builtin.ods`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OdsExtractor;

impl OdsExtractor {
    /// Creates a new [`OdsExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for OdsExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.ods", "ods", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_fast_scan(true)
            .with_container(true)
            .with_structured_records(true)
            .with_extensions(ODS_EXTENSIONS.iter().copied())
            .with_mime_types(ODS_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        probe_odf_kind(info, OdfMimeKind::Spreadsheet, ODS_EXTENSIONS, ODS_MIMES)
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        let fast_scan = FastScanConfig::from_read_plan(ctx.read_plan)?;
        let Some(opened) = open_office_zip(input, ctx)? else {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        };
        let archive = &opened.archive;
        let quota = &opened.quota;

        if odf_archive_is_encrypted(archive, quota, ctx)? {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }

        emitter.mark_committed()?;

        let mut remaining_budget = fast_scan.map(|fs| fs.total_budget);
        let mut estimated = false;

        if let Some(content_entry) = find_zip_entry(archive, "content.xml")
            && is_supported_zip_entry(content_entry)
        {
            let (read_bytes, truncated) = extract_ods_content(
                archive,
                content_entry,
                quota,
                ctx,
                remaining_budget,
                emitter,
            )?;
            if let Some(rem) = remaining_budget.as_mut() {
                *rem = rem.saturating_sub(read_bytes);
            }
            estimated |= truncated;
        }

        if let Some(styles_entry) = find_zip_entry(archive, "styles.xml")
            && is_supported_zip_entry(styles_entry)
        {
            if let Some(0) = remaining_budget {
                estimated = true;
            } else if !estimated {
                let (read_bytes, truncated) = extract_odf_text_part(
                    archive,
                    styles_entry,
                    quota,
                    ctx,
                    remaining_budget,
                    true,
                    emitter,
                )?;
                if let Some(rem) = remaining_budget.as_mut() {
                    *rem = rem.saturating_sub(read_bytes);
                }
                estimated |= truncated;
            }
        }

        if let Some(0) = remaining_budget {
            if ctx.ocr_available && has_zip_raster_media(archive, "Pictures/") {
                estimated = true;
            }
        } else if !estimated {
            estimated |= emit_zip_raster_media(archive, "Pictures/", quota, ctx, emitter)?;
        }

        Ok(ExtractOutcome::Completed {
            estimated,
            encoding: Some(String::from("UTF-8")),
            detected_format: None,
        })
    }
}

/// Pure-Rust streaming `ODT` document extractor (`builtin.odt`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OdtExtractor;

impl OdtExtractor {
    /// Creates a new [`OdtExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for OdtExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.odt", "odt", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_fast_scan(true)
            .with_container(true)
            .with_extensions(ODT_EXTENSIONS.iter().copied())
            .with_mime_types(ODT_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        probe_odf_kind(info, OdfMimeKind::Text, ODT_EXTENSIONS, ODT_MIMES)
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        extract_odf_document(input, ctx, emitter, StructuralUnit::Entries)
    }
}

/// Pure-Rust streaming `ODP` presentation extractor (`builtin.odp`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OdpExtractor;

impl OdpExtractor {
    /// Creates a new [`OdpExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for OdpExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.odp", "odp", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_fast_scan(true)
            .with_container(true)
            .with_extensions(ODP_EXTENSIONS.iter().copied())
            .with_mime_types(ODP_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        probe_odf_kind(info, OdfMimeKind::Presentation, ODP_EXTENSIONS, ODP_MIMES)
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        extract_odf_document(input, ctx, emitter, StructuralUnit::Pages)
    }
}

fn extract_odf_document(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    unit: StructuralUnit,
) -> Result<ExtractOutcome, ExtractError> {
    let fast_scan = FastScanConfig::from_read_plan(ctx.read_plan)?;
    let Some(opened) = open_office_zip(input, ctx)? else {
        return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
    };
    let archive = &opened.archive;
    let quota = &opened.quota;

    if odf_archive_is_encrypted(archive, quota, ctx)? {
        return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
    }

    let mut parts = Vec::new();
    if let Some(content) = find_zip_entry(archive, "content.xml")
        && is_supported_zip_entry(content)
    {
        parts.push((content, false));
    }
    if let Some(styles) = find_zip_entry(archive, "styles.xml")
        && is_supported_zip_entry(styles)
    {
        parts.push((styles, true));
    }

    emitter.mark_committed()?;

    let total = u64::try_from(parts.len()).unwrap_or(u64::MAX);
    emitter.emit(ExtractEvent::Progress {
        scanned_bytes_delta: 0,
        structural: Some((unit, 0, Some(total))),
    })?;

    let mut remaining_budget = fast_scan.map(|fs| fs.total_budget);
    let mut estimated = false;

    for (idx, (entry, headers_footers_only)) in parts.iter().enumerate() {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;

        if let Some(0) = remaining_budget {
            estimated = true;
            break;
        }
        let (read_bytes, truncated) = extract_odf_text_part(
            archive,
            entry,
            quota,
            ctx,
            remaining_budget,
            *headers_footers_only,
            emitter,
        )?;
        if let Some(rem) = remaining_budget.as_mut() {
            *rem = rem.saturating_sub(read_bytes);
        }
        estimated |= truncated;
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: entry.compressed_size,
            structural: Some((
                unit,
                u64::try_from(idx + 1).unwrap_or(u64::MAX),
                Some(total),
            )),
        })?;
        if truncated {
            break;
        }
    }

    if let Some(0) = remaining_budget {
        if ctx.ocr_available && has_zip_raster_media(archive, "Pictures/") {
            estimated = true;
        }
    } else if !estimated {
        estimated |= emit_zip_raster_media(archive, "Pictures/", quota, ctx, emitter)?;
    }

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(String::from("UTF-8")),
        detected_format: None,
    })
}

fn odf_archive_is_encrypted(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<bool, ExtractError> {
    if let Some(content) = find_zip_entry(archive, "content.xml")
        && content.is_encrypted
    {
        return Ok(true);
    }

    let Some(manifest) = find_zip_entry(archive, "META-INF/manifest.xml") else {
        return Ok(false);
    };
    if manifest.is_encrypted {
        return Ok(true);
    }
    if !is_supported_zip_entry(manifest) {
        return Ok(false);
    }

    let quota_reader = archive.open_quota_entry_reader(
        manifest,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let mut xml = Reader::from_reader(BufReader::with_capacity(16 * 1024, quota_reader));
    xml.config_mut().check_end_names = true;

    let mut buf = Vec::with_capacity(1024);
    let mut xml_depth = 0usize;

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(ref s)) => {
                xml_depth += 1;
                if xml_depth > MAX_XML_DEPTH {
                    return Err(ExtractError::Corrupt(String::from(
                        "ODF manifest.xml nesting depth exceeds limit",
                    )));
                }
                if s.local_name().as_ref() == b"encryption-data" {
                    return Ok(true);
                }
            }
            Ok(Event::Empty(ref s)) => {
                if s.local_name().as_ref() == b"encryption-data" {
                    return Ok(true);
                }
            }
            Ok(Event::End(_)) => {
                xml_depth = xml_depth.saturating_sub(1);
            }
            Ok(_) => {}
            Err(err) => {
                ctx.check_cancelled()?;
                quota.tripwire.check()?;
                let inner = xml.get_ref().get_ref();
                if let quick_xml::Error::Io(ref io_err) = err {
                    return Err(inner.classify_error(io_err));
                }
                return Err(map_xml_error(err));
            }
        }
    }

    Ok(false)
}

fn is_odf_paragraph_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    matches!(prefix, Some(b"text") | None) && matches!(local, b"p" | b"h")
}

fn is_odf_header_footer_container(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    matches!(prefix, Some(b"style") | None)
        && matches!(
            local,
            b"header"
                | b"footer"
                | b"header-left"
                | b"footer-left"
                | b"header-first"
                | b"footer-first"
        )
}

fn extract_odf_text_part(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    byte_cap: Option<u64>,
    headers_footers_only: bool,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(u64, bool), ExtractError> {
    extract_odf_text_part_to_sink(
        archive,
        entry,
        quota,
        ctx,
        byte_cap,
        headers_footers_only,
        emitter,
    )
}

pub(crate) fn extract_odf_text_part_to_sink<S: CanonicalTextSink + ?Sized>(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    byte_cap: Option<u64>,
    headers_footers_only: bool,
    sink: &mut S,
) -> Result<(u64, bool), ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let counting = ByteCountingReader::new(quota_reader, byte_cap);
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, counting));
    xml.config_mut().check_end_names = true;

    let mut stream_emitter = CanonicalTextStreamEmitter::new(entry.name.clone(), sink);
    let mut buf = Vec::with_capacity(4096);
    let mut parser = OdfTextParser::new(headers_footers_only);
    let mut truncated = false;

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => {
                if xml.get_ref().get_ref().hit_cap() {
                    truncated = true;
                }
                break;
            }
            Ok(ev) => {
                let pos = xml.buffer_position();
                if parser.handle_event(&ev, xml.decoder(), pos, byte_cap, &mut stream_emitter)? {
                    truncated = true;
                    break;
                }
            }
            Err(err) => {
                ctx.check_cancelled()?;
                let counting_ref = xml.get_ref().get_ref();
                if byte_cap.is_some() && counting_ref.hit_cap() {
                    truncated = true;
                    break;
                }
                if let quick_xml::Error::Io(ref io_err) = err {
                    return Err(counting_ref.inner_ref().classify_error(io_err));
                }
                return Err(map_xml_error(err));
            }
        }
    }

    stream_emitter.finish()?;
    let bytes_read = xml.buffer_position();
    Ok((bytes_read, truncated))
}

pub(crate) struct OdfTextParser {
    headers_footers_only: bool,
    xml_depth: usize,
    binary_depth: usize,
    hf_depth: usize,
}

impl OdfTextParser {
    pub(crate) fn new(headers_footers_only: bool) -> Self {
        Self {
            headers_footers_only,
            xml_depth: 0,
            binary_depth: 0,
            hf_depth: usize::from(!headers_footers_only),
        }
    }

    pub(crate) fn handle_event<S: CanonicalTextSink + ?Sized>(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<bool, ExtractError> {
        match event {
            Event::Start(start) => self.on_start(start, decoder, pos, byte_cap, stream),
            Event::Empty(empty) => {
                if self.hf_depth > 0 && self.binary_depth == 0 && stream.in_paragraph() {
                    let name = empty.name();
                    if name.prefix().is_none_or(|p| p.as_ref() == b"text") {
                        handle_odf_inline_tag(
                            name.local_name().as_ref(),
                            Some(empty),
                            decoder,
                            stream,
                        )?;
                    }
                }
                Ok(false)
            }
            Event::End(end) => {
                self.on_end(end, stream)?;
                Ok(false)
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                if self.hf_depth > 0
                    && self.binary_depth == 0
                    && stream.in_paragraph()
                    && let Some(piece) = resolve_xml_text_event(ev, decoder)?
                {
                    stream.push_str(&piece)?;
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn on_start<S: CanonicalTextSink + ?Sized>(
        &mut self,
        start: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<bool, ExtractError> {
        self.xml_depth += 1;
        if self.xml_depth > MAX_XML_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "ODF XML nesting depth exceeds limit",
            )));
        }
        let name = start.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if local.as_ref() == b"binary-data" {
            self.binary_depth += 1;
            return Ok(false);
        }
        if self.headers_footers_only && is_odf_header_footer_container(prefix_bytes, local.as_ref())
        {
            self.hf_depth += 1;
        }
        if self.hf_depth == 0 || self.binary_depth > 0 {
            return Ok(false);
        }

        if is_odf_paragraph_tag(prefix_bytes, local.as_ref()) {
            if byte_cap.is_some_and(|cap| !stream.in_paragraph() && pos >= cap) {
                return Ok(true);
            }
            stream.push_paragraph();
        } else if stream.in_paragraph() && matches!(prefix_bytes, Some(b"text") | None) {
            handle_odf_inline_tag(local.as_ref(), Some(start), decoder, stream)?;
        }
        Ok(false)
    }

    fn on_end<S: CanonicalTextSink + ?Sized>(
        &mut self,
        end: &quick_xml::events::BytesEnd<'_>,
        stream: &mut CanonicalTextStreamEmitter<'_, S>,
    ) -> Result<(), ExtractError> {
        self.xml_depth = self.xml_depth.saturating_sub(1);
        let name = end.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if local.as_ref() == b"binary-data" {
            self.binary_depth = self.binary_depth.saturating_sub(1);
            return Ok(());
        }
        if self.headers_footers_only && is_odf_header_footer_container(prefix_bytes, local.as_ref())
        {
            self.hf_depth = self.hf_depth.saturating_sub(1);
            return Ok(());
        }
        if self.hf_depth == 0 || self.binary_depth > 0 {
            return Ok(());
        }
        if is_odf_paragraph_tag(prefix_bytes, local.as_ref()) {
            stream.pop_paragraph()?;
        }
        Ok(())
    }
}

fn handle_odf_inline_tag_state<S: CanonicalTextSink + ?Sized>(
    local: &[u8],
    tag: Option<&BytesStart<'_>>,
    decoder: quick_xml::encoding::Decoder,
    stream: &mut CanonicalTextState,
    sink: &mut S,
) -> Result<(), ExtractError> {
    match local {
        b"tab" => stream.push_char('\t', sink),
        b"line-break" => stream.push_char('\n', sink),
        b"s" => {
            let count = if let Some(t) = tag {
                parse_odf_space_count(t, decoder)?
            } else {
                1
            };
            for _ in 0..count {
                stream.push_char(' ', sink)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn handle_odf_inline_tag<S: CanonicalTextSink + ?Sized>(
    local: &[u8],
    tag: Option<&BytesStart<'_>>,
    decoder: quick_xml::encoding::Decoder,
    stream: &mut CanonicalTextStreamEmitter<'_, S>,
) -> Result<(), ExtractError> {
    let (state, sink) = stream.parts_mut();
    handle_odf_inline_tag_state(local, tag, decoder, state, sink)
}

pub(crate) fn parse_odf_space_count(
    tag: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<usize, ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        if attr.key.local_name().as_ref() == b"c" {
            let val = decode_attr_value(&attr.value, decoder)?;
            let parsed = val.trim().parse::<usize>().unwrap_or(1);
            return Ok(parsed.min(MAX_ODF_SPACES));
        }
    }
    Ok(1)
}

struct OdsSheetState {
    name: String,
    row_idx: u64,
    headers: HashMap<u32, String>,
    has_headers: bool,
    first_row_checked: bool,
}

impl OdsSheetState {
    fn new(name: String) -> Self {
        Self {
            name,
            row_idx: 1,
            headers: HashMap::new(),
            has_headers: false,
            first_row_checked: false,
        }
    }
}

fn extract_ods_content(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    byte_cap: Option<u64>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(u64, bool), ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let counting = ByteCountingReader::new(quota_reader, byte_cap);
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, counting));
    xml.config_mut().check_end_names = true;

    let mut buf = Vec::with_capacity(4096);
    let mut state = OdsContentState::new(&entry.name, quota, ctx);
    let mut truncated = false;

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => {
                if xml.get_ref().get_ref().hit_cap() {
                    truncated = true;
                }
                break;
            }
            Ok(ev) => {
                let pos = xml.buffer_position();
                if state.handle_event(&ev, xml.decoder(), pos, byte_cap, emitter)? {
                    truncated = true;
                    break;
                }
            }
            Err(err) => {
                ctx.check_cancelled()?;
                let counting_ref = xml.get_ref().get_ref();
                if byte_cap.is_some() && counting_ref.hit_cap() {
                    truncated = true;
                    break;
                }
                if let quick_xml::Error::Io(ref io_err) = err {
                    return Err(counting_ref.inner_ref().classify_error(io_err));
                }
                return Err(map_xml_error(err));
            }
        }
    }

    state.finish(emitter)?;
    let sheet_count = state.sheet_count;

    let bytes_read = xml.buffer_position();
    emitter.emit(ExtractEvent::Progress {
        scanned_bytes_delta: entry.compressed_size,
        structural: Some((StructuralUnit::Sheets, sheet_count, Some(sheet_count))),
    })?;
    Ok((bytes_read, truncated))
}

/// Replays `content.xml` auxiliary streams (`<table:tracked-changes>` and `<office:annotation>`)
/// into `sink` with exact `[ArchiveEntry { path: "content.xml" }, FileByteRange]` byte ranges.
#[allow(dead_code)]
pub(crate) fn extract_ods_aux_text_to_sink<S: CanonicalTextSink + ?Sized>(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    sink: &mut S,
) -> Result<(), ExtractError> {
    let quota_reader = archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&quota.session),
        quota.local_session(),
        Arc::clone(&quota.tripwire),
        ctx.cancel,
    )?;
    let mut xml = Reader::from_reader(BufReader::with_capacity(64 * 1024, quota_reader));
    xml.config_mut().check_end_names = true;

    let mut aux_stream = CanonicalTextState::new(entry.name.clone());
    let mut parser = OdsAuxTextParser::new();
    let mut buf = Vec::with_capacity(4096);
    let mut xml_depth = 0usize;

    loop {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        buf.clear();

        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => {
                match &ev {
                    Event::Start(_) => {
                        xml_depth += 1;
                        if xml_depth > MAX_XML_DEPTH {
                            return Err(ExtractError::Corrupt(String::from(
                                "ODS XML nesting depth exceeds limit",
                            )));
                        }
                    }
                    Event::End(_) => {
                        xml_depth = xml_depth.saturating_sub(1);
                    }
                    _ => {}
                }
                parser.handle_event(&ev, xml.decoder(), &mut aux_stream, sink)?;
            }
            Err(err) => {
                ctx.check_cancelled()?;
                let inner = xml.get_ref().get_ref();
                if let quick_xml::Error::Io(ref io_err) = err {
                    return Err(inner.classify_error(io_err));
                }
                return Err(map_xml_error(err));
            }
        }
    }

    aux_stream.finish(sink)
}

fn is_ods_tracked_changes_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"tracked-changes" && matches!(prefix, Some(b"table") | None)
}

fn is_ods_annotation_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"annotation" && matches!(prefix, Some(b"office") | None)
}

fn is_ods_creator_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"creator" && matches!(prefix, Some(b"dc") | None)
}

fn is_ods_change_track_cell_tag(prefix: Option<&[u8]>, local: &[u8]) -> bool {
    local == b"change-track-table-cell" && matches!(prefix, Some(b"table") | None)
}

/// Streaming parser for `ODS` `<table:tracked-changes>` and `<office:annotation>` blocks
/// inside `content.xml`, emitting isolated canonical UTF-8 segments without disturbing table cells.
pub(crate) struct OdsAuxTextParser {
    tracked_changes_depth: usize,
    annotation_depth: usize,
    binary_depth: usize,
    in_change_track_cell: bool,
    change_track_cell_had_para: bool,
    change_track_cell_fallback: String,
}

impl OdsAuxTextParser {
    pub(crate) const fn new() -> Self {
        Self {
            tracked_changes_depth: 0,
            annotation_depth: 0,
            binary_depth: 0,
            in_change_track_cell: false,
            change_track_cell_had_para: false,
            change_track_cell_fallback: String::new(),
        }
    }

    #[must_use]
    pub(crate) const fn is_active(&self) -> bool {
        self.tracked_changes_depth > 0 || self.annotation_depth > 0
    }

    pub(crate) fn handle_event<S: CanonicalTextSink + ?Sized>(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextState,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        match event {
            Event::Start(start) => self.on_start(start, decoder, stream, sink),
            Event::Empty(empty) => self.on_empty(empty, decoder, stream, sink),
            Event::End(end) => self.on_end(end, stream, sink),
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                if self.binary_depth == 0
                    && self.is_active()
                    && stream.in_paragraph()
                    && let Some(piece) = resolve_xml_text_event(ev, decoder)?
                {
                    stream.push_str(&piece, sink)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn on_start<S: CanonicalTextSink + ?Sized>(
        &mut self,
        start: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextState,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        let name = start.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if local.as_ref() == b"binary-data" {
            self.binary_depth += 1;
            return Ok(());
        }
        if self.binary_depth > 0 {
            return Ok(());
        }
        if is_ods_tracked_changes_tag(prefix_bytes, local.as_ref()) {
            self.tracked_changes_depth += 1;
            return Ok(());
        }
        if is_ods_annotation_tag(prefix_bytes, local.as_ref()) {
            self.annotation_depth += 1;
            return Ok(());
        }
        if !self.is_active() {
            return Ok(());
        }

        if self.tracked_changes_depth > 0
            && is_ods_change_track_cell_tag(prefix_bytes, local.as_ref())
        {
            self.in_change_track_cell = true;
            self.change_track_cell_had_para = false;
            self.change_track_cell_fallback = parse_ods_cell_fallback_value(start, decoder)?;
            return Ok(());
        }
        if is_odf_paragraph_tag(prefix_bytes, local.as_ref())
            || is_ods_creator_tag(prefix_bytes, local.as_ref())
        {
            if self.in_change_track_cell && is_odf_paragraph_tag(prefix_bytes, local.as_ref()) {
                self.change_track_cell_had_para = true;
            }
            stream.push_paragraph();
        } else if stream.in_paragraph() && matches!(prefix_bytes, Some(b"text") | None) {
            handle_odf_inline_tag_state(local.as_ref(), Some(start), decoder, stream, sink)?;
        }
        Ok(())
    }

    fn on_empty<S: CanonicalTextSink + ?Sized>(
        &mut self,
        empty: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        stream: &mut CanonicalTextState,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        if self.binary_depth > 0 || !self.is_active() {
            return Ok(());
        }
        let name = empty.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if self.tracked_changes_depth > 0
            && is_ods_change_track_cell_tag(prefix_bytes, local.as_ref())
        {
            let fallback = parse_ods_cell_fallback_value(empty, decoder)?;
            if !fallback.is_empty() {
                stream.emit_standalone_segment(&fallback, sink)?;
            }
        } else if stream.in_paragraph() && matches!(prefix_bytes, Some(b"text") | None) {
            handle_odf_inline_tag_state(local.as_ref(), Some(empty), decoder, stream, sink)?;
        }
        Ok(())
    }

    fn on_end<S: CanonicalTextSink + ?Sized>(
        &mut self,
        end: &quick_xml::events::BytesEnd<'_>,
        stream: &mut CanonicalTextState,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        let name = end.name();
        let prefix = name.prefix();
        let prefix_bytes = prefix.as_ref().map(AsRef::as_ref);
        let local = name.local_name();

        if local.as_ref() == b"binary-data" {
            self.binary_depth = self.binary_depth.saturating_sub(1);
            return Ok(());
        }
        if self.binary_depth > 0 {
            return Ok(());
        }
        if is_ods_tracked_changes_tag(prefix_bytes, local.as_ref()) {
            self.tracked_changes_depth = self.tracked_changes_depth.saturating_sub(1);
            return Ok(());
        }
        if is_ods_annotation_tag(prefix_bytes, local.as_ref()) {
            self.annotation_depth = self.annotation_depth.saturating_sub(1);
            return Ok(());
        }
        if !self.is_active() {
            return Ok(());
        }

        if self.in_change_track_cell && is_ods_change_track_cell_tag(prefix_bytes, local.as_ref()) {
            self.in_change_track_cell = false;
            if !self.change_track_cell_had_para && !self.change_track_cell_fallback.is_empty() {
                stream.emit_standalone_segment(&self.change_track_cell_fallback, sink)?;
            }
            self.change_track_cell_fallback.clear();
            return Ok(());
        }
        if is_odf_paragraph_tag(prefix_bytes, local.as_ref())
            || is_ods_creator_tag(prefix_bytes, local.as_ref())
        {
            stream.pop_paragraph(sink)?;
        }
        Ok(())
    }
}

struct OdsContentState<'a> {
    archive_path: &'a str,
    quota: &'a ContainerQuotaState,
    ctx: &'a ExtractContext<'a>,
    xml_depth: usize,
    sheet_count: u64,
    cur_sheet: Option<OdsSheetState>,
    in_row: bool,
    row_repeat: u64,
    col_idx: u64,
    row_cells: Vec<(u32, String)>,
    in_cell: bool,
    col_repeat: u64,
    cell_fallback_val: String,
    cell_text: String,
    cell_para_count: usize,
    in_text_p: bool,
    aux_parser: OdsAuxTextParser,
    aux_stream: CanonicalTextState,
}

impl<'a> OdsContentState<'a> {
    fn new(
        archive_path: &'a str,
        quota: &'a ContainerQuotaState,
        ctx: &'a ExtractContext<'a>,
    ) -> Self {
        Self {
            archive_path,
            quota,
            ctx,
            xml_depth: 0,
            sheet_count: 0,
            cur_sheet: None,
            in_row: false,
            row_repeat: 1,
            col_idx: 1,
            row_cells: Vec::new(),
            in_cell: false,
            col_repeat: 1,
            cell_fallback_val: String::new(),
            cell_text: String::new(),
            cell_para_count: 0,
            in_text_p: false,
            aux_parser: OdsAuxTextParser::new(),
            aux_stream: CanonicalTextState::new(archive_path.to_owned()),
        }
    }

    fn finish(&mut self, emitter: &mut AttemptEmitter<'_>) -> Result<(), ExtractError> {
        self.aux_stream.finish(emitter)
    }

    fn handle_event(
        &mut self,
        event: &Event<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<bool, ExtractError> {
        let aux_was_active = self.aux_parser.is_active();
        self.aux_parser
            .handle_event(event, decoder, &mut self.aux_stream, emitter)?;
        let aux_active = aux_was_active || self.aux_parser.is_active();

        match event {
            Event::Start(start) => self.on_start(start, decoder, pos, byte_cap, aux_active),
            Event::Empty(empty) => self.on_empty(empty, decoder, pos, byte_cap, aux_active),
            Event::End(end) => {
                self.on_end(end, emitter, aux_active)?;
                Ok(false)
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                if !aux_active
                    && self.in_cell
                    && self.in_text_p
                    && let Some(piece) = resolve_xml_text_event(ev, decoder)?
                {
                    self.cell_text.push_str(&piece);
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn on_start(
        &mut self,
        start: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        aux_active: bool,
    ) -> Result<bool, ExtractError> {
        self.xml_depth += 1;
        if self.xml_depth > MAX_XML_DEPTH {
            return Err(ExtractError::Corrupt(String::from(
                "ODS XML nesting depth exceeds limit",
            )));
        }
        if aux_active {
            return Ok(false);
        }
        match start.local_name().as_ref() {
            b"table" => {
                self.sheet_count = self.sheet_count.saturating_add(1);
                let name = parse_ods_table_name(start, decoder)?
                    .unwrap_or_else(|| format!("Sheet{}", self.sheet_count));
                self.cur_sheet = Some(OdsSheetState::new(name));
            }
            b"table-row" if self.cur_sheet.is_some() => {
                if byte_cap.is_some_and(|cap| {
                    self.cur_sheet.as_ref().is_some_and(|s| s.first_row_checked) && pos >= cap
                }) {
                    return Ok(true);
                }
                self.in_row = true;
                self.row_repeat = parse_repeat_attr(start, b"number-rows-repeated", decoder)?;
                self.col_idx = 1;
                self.row_cells.clear();
            }
            b"table-cell" | b"covered-table-cell" if self.in_row => {
                self.in_cell = true;
                self.col_repeat = parse_repeat_attr(start, b"number-columns-repeated", decoder)?;
                self.cell_fallback_val = parse_ods_cell_fallback_value(start, decoder)?;
                self.cell_text.clear();
                self.cell_para_count = 0;
                self.in_text_p = false;
            }
            b"p" | b"h" if self.in_cell => {
                self.in_text_p = true;
                if self.cell_para_count > 0 {
                    self.cell_text.push('\n');
                }
                self.cell_para_count += 1;
            }
            b"tab" if self.in_cell && self.in_text_p => self.cell_text.push('\t'),
            b"line-break" if self.in_cell && self.in_text_p => self.cell_text.push('\n'),
            b"s" if self.in_cell && self.in_text_p => {
                let c = parse_odf_space_count(start, decoder)?;
                for _ in 0..c {
                    self.cell_text.push(' ');
                }
            }
            _ => {}
        }
        Ok(false)
    }

    fn on_empty(
        &mut self,
        empty: &BytesStart<'_>,
        decoder: quick_xml::encoding::Decoder,
        pos: u64,
        byte_cap: Option<u64>,
        aux_active: bool,
    ) -> Result<bool, ExtractError> {
        if aux_active {
            return Ok(false);
        }
        match empty.local_name().as_ref() {
            b"table-row" if self.cur_sheet.is_some() => {
                if byte_cap.is_some_and(|cap| {
                    self.cur_sheet.as_ref().is_some_and(|s| s.first_row_checked) && pos >= cap
                }) {
                    return Ok(true);
                }
                let repeat = parse_repeat_attr(empty, b"number-rows-repeated", decoder)?;
                if let Some(sheet) = self.cur_sheet.as_mut() {
                    sheet.row_idx = sheet.row_idx.saturating_add(repeat);
                }
            }
            b"table-cell" | b"covered-table-cell" if self.in_row => {
                let repeat = parse_repeat_attr(empty, b"number-columns-repeated", decoder)?;
                let fallback = parse_ods_cell_fallback_value(empty, decoder)?;
                if fallback.is_empty() {
                    self.col_idx = self.col_idx.saturating_add(repeat);
                } else {
                    push_repeated_ods_cell(
                        &mut self.row_cells,
                        &mut self.col_idx,
                        repeat,
                        &fallback,
                        self.quota,
                        self.ctx.depth,
                    )?;
                }
            }
            b"tab" if self.in_cell && self.in_text_p => self.cell_text.push('\t'),
            b"line-break" if self.in_cell && self.in_text_p => self.cell_text.push('\n'),
            b"s" if self.in_cell && self.in_text_p => {
                let c = parse_odf_space_count(empty, decoder)?;
                for _ in 0..c {
                    self.cell_text.push(' ');
                }
            }
            _ => {}
        }
        Ok(false)
    }

    fn on_end(
        &mut self,
        end: &quick_xml::events::BytesEnd<'_>,
        emitter: &mut AttemptEmitter<'_>,
        aux_active: bool,
    ) -> Result<(), ExtractError> {
        self.xml_depth = self.xml_depth.saturating_sub(1);
        if aux_active {
            return Ok(());
        }
        match end.local_name().as_ref() {
            b"p" | b"h" if self.in_cell => self.in_text_p = false,
            b"table-cell" | b"covered-table-cell" if self.in_cell => {
                self.in_cell = false;
                let effective = if self.cell_text.is_empty() {
                    std::mem::take(&mut self.cell_fallback_val)
                } else {
                    std::mem::take(&mut self.cell_text)
                };
                if effective.is_empty() {
                    self.col_idx = self.col_idx.saturating_add(self.col_repeat);
                } else {
                    push_repeated_ods_cell(
                        &mut self.row_cells,
                        &mut self.col_idx,
                        self.col_repeat,
                        &effective,
                        self.quota,
                        self.ctx.depth,
                    )?;
                }
                self.cell_text.clear();
                self.cell_fallback_val.clear();
            }
            b"table-row" if self.in_row => {
                self.in_row = false;
                if let Some(sheet) = self.cur_sheet.as_mut() {
                    if self.row_cells.is_empty() {
                        sheet.row_idx = sheet.row_idx.saturating_add(self.row_repeat);
                    } else {
                        emit_ods_row(
                            sheet,
                            &mut self.row_cells,
                            self.row_repeat,
                            self.archive_path,
                            self.quota,
                            self.ctx,
                            emitter,
                        )?;
                    }
                }
            }
            b"table" => {
                self.cur_sheet = None;
                emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: 0,
                    structural: Some((StructuralUnit::Sheets, self.sheet_count, None)),
                })?;
            }
            _ => {}
        }
        Ok(())
    }
}

fn record_synthetic_expansion(
    quota: &ContainerQuotaState,
    depth: u32,
    expanded_bytes: u64,
) -> Result<(), ExtractError> {
    if expanded_bytes == 0 {
        return Ok(());
    }
    if let Some(local) = quota.local_session() {
        let mut local_guard = local.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = local_guard.record_expansion(depth, 0, expanded_bytes) {
            drop(local_guard);
            quota.tripwire.trip(err);
            return Err(ExtractError::Quota(err));
        }
    }
    let mut guard = quota.session.lock().unwrap_or_else(PoisonError::into_inner);
    if let Err(err) = guard.record_expansion(depth, 0, expanded_bytes) {
        drop(guard);
        quota.tripwire.trip(err);
        return Err(ExtractError::Quota(err));
    }
    Ok(())
}

fn push_repeated_ods_cell(
    row_cells: &mut Vec<(u32, String)>,
    col_idx: &mut u64,
    repeat: u64,
    val: &str,
    quota: &ContainerQuotaState,
    depth: u32,
) -> Result<(), ExtractError> {
    let emit_count = repeat.min(MAX_NON_EMPTY_COL_REPEAT);
    let approx_cell_bytes = u64::try_from(val.len().saturating_add(16)).unwrap_or(0);
    for r in 0..emit_count {
        if r > 0 {
            record_synthetic_expansion(quota, depth, approx_cell_bytes)?;
        }
        if let Ok(col_u32) = u32::try_from(col_idx.saturating_add(r)) {
            row_cells.push((col_u32, val.to_owned()));
        }
    }
    *col_idx = col_idx.saturating_add(repeat);
    Ok(())
}

fn emit_ods_row(
    sheet: &mut OdsSheetState,
    row_cells: &mut Vec<(u32, String)>,
    row_repeat: u64,
    archive_path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    let mut emit_start = 0u64;
    if !sheet.first_row_checked {
        sheet.first_row_checked = true;
        let cell_strs: Vec<&str> = row_cells.iter().map(|(_, v)| v.as_str()).collect();
        if looks_like_header_row(&cell_strs) {
            sheet.has_headers = true;
            for (col, val) in row_cells.iter() {
                sheet.headers.insert(*col, val.clone());
            }
            emit_start = 1;
        }
    }

    let max_rows = row_repeat.min(MAX_NON_EMPTY_ROW_REPEAT);
    for r in emit_start..max_rows {
        let abs_row = sheet.row_idx.saturating_add(r);
        let Ok(row_u32) = u32::try_from(abs_row) else {
            break;
        };
        if r > emit_start {
            let approx_bytes = u64::try_from(
                row_cells
                    .iter()
                    .map(|(_, v)| v.len().saturating_add(16))
                    .sum::<usize>(),
            )
            .unwrap_or(0);
            record_synthetic_expansion(quota, ctx.depth, approx_bytes)?;
        }
        let mut fields = Vec::with_capacity(row_cells.len());
        for (col, val) in row_cells.iter() {
            let field_name = if sheet.has_headers {
                sheet
                    .headers
                    .get(col)
                    .cloned()
                    .unwrap_or_else(|| format!("col_{col}"))
            } else {
                String::new()
            };
            fields.push(OwnedRecordField::new(
                field_name,
                val.clone(),
                vec![
                    LocatorSegment::ArchiveEntry {
                        path: archive_path.to_owned(),
                    },
                    LocatorSegment::SpreadsheetCell {
                        sheet: sheet.name.clone(),
                        row: row_u32,
                        col: *col,
                    },
                ],
            ));
        }
        if !fields.is_empty() {
            emitter.emit(ExtractEvent::RecordBatch { fields })?;
        }
    }

    row_cells.clear();
    sheet.row_idx = sheet.row_idx.saturating_add(row_repeat);
    Ok(())
}

pub(crate) fn parse_ods_table_name(
    tag: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<Option<String>, ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        if attr.key.local_name().as_ref() == b"name" {
            let name = decode_attr_value(&attr.value, decoder)?;
            if !name.is_empty() {
                return Ok(Some(name));
            }
        }
    }
    Ok(None)
}

pub(crate) fn parse_repeat_attr(
    tag: &BytesStart<'_>,
    attr_local: &[u8],
    decoder: quick_xml::encoding::Decoder,
) -> Result<u64, ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        if attr.key.local_name().as_ref() == attr_local {
            let raw = decode_attr_value(&attr.value, decoder)?;
            let parsed = raw.trim().parse::<u64>().unwrap_or(1);
            return Ok(parsed.max(1));
        }
    }
    Ok(1)
}

pub(crate) fn parse_ods_cell_fallback_value(
    tag: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<String, ExtractError> {
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| ExtractError::Corrupt(e.to_string()))?;
        if matches!(
            attr.key.local_name().as_ref(),
            b"string-value" | b"value" | b"date-value" | b"time-value"
        ) {
            let val = decode_attr_value(&attr.value, decoder)?;
            if !val.is_empty() {
                return Ok(val);
            }
        }
    }
    Ok(String::new())
}

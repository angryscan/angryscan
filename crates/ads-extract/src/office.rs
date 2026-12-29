//! Shared OOXML/ODF container probing, canonical text stream framing, XML helpers,
//! and `FastScan` utilities.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::io::{self, Read};
use std::sync::Arc;

use ads_mem::ContainerAdmissionPermit;
use ads_sink::StructuralUnit;
use ads_types::{LocatorSegment, ObjectFlags, ReadPlan};
use memchr::memchr;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;

use crate::archive::{
    ContainerQuotaState, acquire_root_admission_if_needed, materialize_child_stream,
    materialize_child_stream_with_prefix, materialize_zip_source, validate_safe_archive_entry_path,
};
use crate::context::ExtractContext;
use crate::contracts::{ExtractError, ExtractEvent, ProbeMatch};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, fast_scan_byte_cap};
use crate::structured::{ext_matches, mime_matches};
use crate::zip::{ZIP_METHOD_DEFLATE, ZIP_METHOD_STORE, ZipArchive};

pub(crate) const MAX_XML_DEPTH: usize = 256;
pub(crate) const TEXT_CHUNK_TARGET_BYTES: usize = 64 * 1024;
pub(crate) const MAX_PARAGRAPH_BUFFER_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_OFFICE_RASTER_MEDIA_ENTRIES: usize = 256;
const MAX_OOXML_SIG_META_PART_BYTES: u64 = 256 * 1024;

const OFFICE_RASTER_MEDIA_EXTENSIONS: &[&str] =
    &["png", "jpg", "jpeg", "tif", "tiff", "bmp", "webp"];

const LFH_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const CD_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

pub(crate) const ODF_MIME_SPREADSHEET: &str = "application/vnd.oasis.opendocument.spreadsheet";
pub(crate) const ODF_MIME_TEXT: &str = "application/vnd.oasis.opendocument.text";
pub(crate) const ODF_MIME_PRESENTATION: &str = "application/vnd.oasis.opendocument.presentation";

/// Returns `true` when `head` begins with a ZIP signature (`PK\x03\x04`, `PK\x05\x06`, `PK\x07\x08`).
#[inline]
#[must_use]
pub fn is_zip_magic(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
}

/// Returns `true` when `head` begins with the OLE2 Compound Binary File signature.
#[inline]
#[must_use]
pub fn is_ole2_magic(head: &[u8]) -> bool {
    head.starts_with(&OLE2_MAGIC)
}

/// Returns `true` when `head` has a non-ZIP container/binary magic that must not be claimed
/// by OOXML/ODF extension-only probing.
#[inline]
#[must_use]
pub(crate) fn is_conflicting_binary_magic(head: &[u8]) -> bool {
    is_ole2_magic(head) || head.starts_with(b"%PDF-")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OdfMimeKind {
    Spreadsheet,
    Text,
    Presentation,
    Other,
}

const MARKER_XL: u8 = 1 << 0;
const MARKER_WORD: u8 = 1 << 1;
const MARKER_PPT: u8 = 1 << 2;
const MARKER_CONTENT_XML: u8 = 1 << 3;
const MARKER_SAW_EOCD: u8 = 1 << 4;
const MARKER_CONTENT_TYPES: u8 = 1 << 5;

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ZipProbeMarkers {
    flags: u8,
    pub(crate) odf_mime: Option<OdfMimeKind>,
}

impl ZipProbeMarkers {
    #[inline]
    const fn has_flag(self, mask: u8) -> bool {
        (self.flags & mask) != 0
    }

    #[inline]
    fn set_flag(&mut self, mask: u8) {
        self.flags |= mask;
    }
}

pub(crate) fn scan_zip_probe_markers(head: &[u8], tail: Option<&[u8]>) -> ZipProbeMarkers {
    let mut markers = ZipProbeMarkers::default();
    scan_zip_slice_markers(head, &mut markers);
    if let Some(tail_bytes) = tail {
        scan_zip_slice_markers(tail_bytes, &mut markers);
    }
    markers
}

/// Inspects a Local File Header at `pos`. Returns `Some(next_lfh_offset)` when the header
/// is valid and its `compressed_size` is known (`(flags & 0x0008) == 0`), `Some(header_end)`
/// when `flags & 0x0008 != 0`, or `None` if `pos` is not a valid LFH.
fn inspect_lfh_at(buf: &[u8], pos: usize, markers: &mut ZipProbeMarkers) -> Option<usize> {
    if pos + 30 > buf.len() || buf[pos..pos + 4] != LFH_SIG {
        return None;
    }
    let flags = u16::from_le_bytes([buf[pos + 6], buf[pos + 7]]);
    let method = u16::from_le_bytes([buf[pos + 8], buf[pos + 9]]);
    let comp_size =
        u32::from_le_bytes([buf[pos + 18], buf[pos + 19], buf[pos + 20], buf[pos + 21]]);
    let name_len = usize::from(u16::from_le_bytes([buf[pos + 26], buf[pos + 27]]));
    let extra_len = usize::from(u16::from_le_bytes([buf[pos + 28], buf[pos + 29]]));
    let name_end = pos.checked_add(30)?.checked_add(name_len)?;
    if method > 99 || name_len == 0 || name_len > 512 || name_end > buf.len() {
        return None;
    }
    let name = parse_valid_zip_name(&buf[pos + 30..name_end])?;
    record_entry_name_marker(name, markers);
    let payload_start = name_end.saturating_add(extra_len);
    if name == "mimetype" && method == ZIP_METHOD_STORE && payload_start < buf.len() {
        let max_len = if (flags & 0x0008) != 0 || comp_size == 0 {
            128
        } else {
            usize::try_from(comp_size).unwrap_or(128).clamp(16, 128)
        };
        let payload_end = payload_start.saturating_add(max_len).min(buf.len());
        classify_odf_mimetype_bytes(&buf[payload_start..payload_end], markers);
    }
    if (flags & 0x0008) != 0 || comp_size == 0xFFFF_FFFF {
        Some(payload_start)
    } else {
        let payload_len = usize::try_from(comp_size).ok()?;
        payload_start.checked_add(payload_len)
    }
}

fn scan_zip_slice_markers(buf: &[u8], markers: &mut ZipProbeMarkers) {
    let mut pos = 0usize;
    if buf.starts_with(&LFH_SIG) {
        while let Some(next_pos) = inspect_lfh_at(buf, pos, markers) {
            if next_pos <= pos || next_pos > buf.len() {
                pos = next_pos.min(buf.len());
                break;
            }
            pos = next_pos;
        }
    }

    while pos + 4 <= buf.len() {
        let Some(rel) = memchr(b'P', &buf[pos..]) else {
            break;
        };
        pos += rel;
        if pos + 4 > buf.len() {
            break;
        }
        let sig = &buf[pos..pos + 4];
        if sig == LFH_SIG {
            let _ = inspect_lfh_at(buf, pos, markers);
        } else if sig == CD_SIG && pos + 46 <= buf.len() {
            let method = u16::from_le_bytes([buf[pos + 10], buf[pos + 11]]);
            let name_len = usize::from(u16::from_le_bytes([buf[pos + 28], buf[pos + 29]]));
            if method <= 99
                && name_len > 0
                && name_len <= 512
                && pos + 46 + name_len <= buf.len()
                && let Some(name) = parse_valid_zip_name(&buf[pos + 46..pos + 46 + name_len])
            {
                record_entry_name_marker(name, markers);
            }
        } else if sig == EOCD_SIG && pos + 22 <= buf.len() {
            let comment_len = usize::from(u16::from_le_bytes([buf[pos + 20], buf[pos + 21]]));
            if pos + 22 + comment_len == buf.len() {
                markers.set_flag(MARKER_SAW_EOCD);
            }
        }
        pos += 1;
    }
}

fn parse_valid_zip_name(bytes: &[u8]) -> Option<&str> {
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

/// Returns `true` when `name` carries an `.xml` extension (case-insensitive ASCII).
#[must_use]
pub fn has_xml_ext(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
}

fn matches_ooxml_prefix_xml(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| !rest.contains('/') && has_xml_ext(name))
}

fn record_entry_name_marker(name: &str, markers: &mut ZipProbeMarkers) {
    if matches!(
        name,
        "xl/workbook.xml" | "xl/sharedStrings.xml" | "xl/styles.xml"
    ) || matches_ooxml_prefix_xml(name, "xl/worksheets/")
    {
        markers.set_flag(MARKER_XL);
    } else if matches!(
        name,
        "word/document.xml"
            | "word/styles.xml"
            | "word/comments.xml"
            | "word/footnotes.xml"
            | "word/endnotes.xml"
    ) || matches_ooxml_prefix_xml(name, "word/header")
        || matches_ooxml_prefix_xml(name, "word/footer")
    {
        markers.set_flag(MARKER_WORD);
    } else if name == "ppt/presentation.xml"
        || matches_ooxml_prefix_xml(name, "ppt/slides/slide")
        || matches_ooxml_prefix_xml(name, "ppt/notesSlides/notesSlide")
    {
        markers.set_flag(MARKER_PPT);
    } else if name == "[Content_Types].xml" {
        markers.set_flag(MARKER_CONTENT_TYPES);
    } else if name == "content.xml" {
        markers.set_flag(MARKER_CONTENT_XML);
    }
}

fn classify_odf_mimetype_bytes(payload: &[u8], markers: &mut ZipProbeMarkers) {
    let end = payload
        .iter()
        .position(|&b| b < 0x20 || b == 0x7F)
        .unwrap_or(payload.len());
    let Ok(s) = std::str::from_utf8(&payload[..end]) else {
        return;
    };
    let trimmed = s.trim();
    if trimmed.starts_with(ODF_MIME_SPREADSHEET) {
        markers.odf_mime = Some(OdfMimeKind::Spreadsheet);
    } else if trimmed.starts_with(ODF_MIME_TEXT) {
        markers.odf_mime = Some(OdfMimeKind::Text);
    } else if trimmed.starts_with(ODF_MIME_PRESENTATION) {
        markers.odf_mime = Some(OdfMimeKind::Presentation);
    } else if trimmed.starts_with("application/vnd.oasis.opendocument.") {
        markers.odf_mime = Some(OdfMimeKind::Other);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OoxmlKind {
    Xlsx,
    Docx,
    Pptx,
}

pub(crate) fn probe_ooxml_kind(
    info: &ProbeInfo<'_>,
    kind: OoxmlKind,
    extensions: &[&str],
    mimes: &[&str],
) -> ProbeMatch {
    if is_conflicting_binary_magic(info.head) {
        return ProbeMatch::None;
    }

    let ext_or_mime =
        ext_matches(info.effective_extension(), extensions) || mime_matches(info.mime_hint, mimes);

    if is_zip_magic(info.head) {
        let markers = scan_zip_probe_markers(info.head, info.tail);
        let direct = match kind {
            OoxmlKind::Xlsx => markers.has_flag(MARKER_XL),
            OoxmlKind::Docx => markers.has_flag(MARKER_WORD),
            OoxmlKind::Pptx => markers.has_flag(MARKER_PPT),
        };
        let conflicting = match kind {
            OoxmlKind::Xlsx => {
                markers.has_flag(MARKER_WORD | MARKER_PPT) || markers.odf_mime.is_some()
            }
            OoxmlKind::Docx => {
                markers.has_flag(MARKER_XL | MARKER_PPT) || markers.odf_mime.is_some()
            }
            OoxmlKind::Pptx => {
                markers.has_flag(MARKER_XL | MARKER_WORD) || markers.odf_mime.is_some()
            }
        };
        if direct {
            if !conflicting || ext_or_mime {
                return ProbeMatch::ContainerSpecialized;
            }
            return ProbeMatch::None;
        }
        if !conflicting && ext_or_mime {
            let head_len = u64::try_from(info.head.len()).unwrap_or(u64::MAX);
            let has_uninspected = match info.tail {
                None => {
                    !markers.has_flag(MARKER_SAW_EOCD)
                        && info
                            .total_len
                            .map_or(info.head.len() >= PROBE_HEAD_MAX_BYTES, |total| {
                                total > head_len
                            })
                }
                Some(tail) => {
                    info.total_len
                        .map_or(info.head.len() >= PROBE_HEAD_MAX_BYTES, |total| {
                            let tail_len = u64::try_from(tail.len()).unwrap_or(u64::MAX);
                            total > head_len.saturating_add(tail_len)
                        })
                }
            };
            if has_uninspected || markers.has_flag(MARKER_CONTENT_TYPES) {
                return ProbeMatch::ContainerSpecialized;
            }
        }
        return ProbeMatch::None;
    }

    if ext_or_mime {
        return ProbeMatch::ExtensionOnly;
    }
    ProbeMatch::None
}

pub(crate) fn probe_odf_kind(
    info: &ProbeInfo<'_>,
    kind: OdfMimeKind,
    extensions: &[&str],
    mimes: &[&str],
) -> ProbeMatch {
    if is_conflicting_binary_magic(info.head) {
        return ProbeMatch::None;
    }

    let ext_or_mime =
        ext_matches(info.effective_extension(), extensions) || mime_matches(info.mime_hint, mimes);

    if is_zip_magic(info.head) {
        let markers = scan_zip_probe_markers(info.head, info.tail);
        if markers.odf_mime == Some(kind) {
            return ProbeMatch::ContainerSpecialized;
        }
        if markers.odf_mime.is_some() || markers.has_flag(MARKER_XL | MARKER_WORD | MARKER_PPT) {
            return ProbeMatch::None;
        }
        if ext_or_mime {
            if markers.has_flag(MARKER_CONTENT_XML) {
                return ProbeMatch::ContainerSpecialized;
            }
            let truncated = info.tail.is_none()
                && !markers.has_flag(MARKER_SAW_EOCD)
                && info.head.len() >= PROBE_HEAD_MAX_BYTES;
            if truncated {
                return ProbeMatch::ContainerSpecialized;
            }
        }
        return ProbeMatch::None;
    }

    if ext_or_mime {
        return ProbeMatch::ExtensionOnly;
    }
    ProbeMatch::None
}

pub(crate) struct OpenedOfficeZip {
    pub(crate) archive: ZipArchive,
    pub(crate) quota: ContainerQuotaState,
    pub(crate) _permit: Option<ContainerAdmissionPermit>,
}

/// Opens an OOXML/ODF ZIP container under `ContainerAdmissionGate` (`depth == 0`) and
/// `ArchiveQuotaSession`. Returns `Ok(None)` when all non-directory entries are encrypted.
pub(crate) fn open_office_zip(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
) -> Result<Option<OpenedOfficeZip>, ExtractError> {
    ctx.check_cancelled()?;
    let permit = acquire_root_admission_if_needed(ctx)?;
    let quota = ContainerQuotaState::from_context(ctx)?;
    let source = materialize_zip_source(input, ctx)?;
    let archive = ZipArchive::open_with_cancel(source, quota.limits, ctx.cancel)?;

    let mut has_non_dir = false;
    let mut all_encrypted = true;
    for entry in archive.entries() {
        if !entry.is_dir {
            has_non_dir = true;
            if !entry.is_encrypted {
                all_encrypted = false;
                break;
            }
        }
    }
    if has_non_dir && all_encrypted {
        return Ok(None);
    }

    Ok(Some(OpenedOfficeZip {
        archive,
        quota,
        _permit: permit,
    }))
}

/// Looks up a non-directory ZIP entry in `archive` by exact path first, falling back to
/// ASCII case-insensitive path matching.
#[must_use]
pub fn find_zip_entry<'a>(
    archive: &'a ZipArchive,
    exact_path: &str,
) -> Option<&'a crate::zip::ZipEntryMeta> {
    archive.find_entry(exact_path).or_else(|| {
        archive
            .entries()
            .iter()
            .find(|e| !e.is_dir && e.name.eq_ignore_ascii_case(exact_path))
    })
}

/// Returns `true` when `entry` is an unencrypted file entry using `STORE` or `DEFLATE`.
#[must_use]
pub fn is_supported_zip_entry(entry: &crate::zip::ZipEntryMeta) -> bool {
    !entry.is_dir
        && !entry.is_encrypted
        && (entry.compression_method == ZIP_METHOD_STORE
            || entry.compression_method == ZIP_METHOD_DEFLATE)
}

fn is_ooxml_signature_entry(name: &str) -> bool {
    let trimmed = name.trim_start_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    lower == "_xmlsignatures" || lower.starts_with("_xmlsignatures/")
}

fn read_small_ooxml_meta_part(
    archive: &ZipArchive,
    path: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Option<Vec<u8>>, ExtractError> {
    ctx.check_cancelled()?;
    let Some(entry) = find_zip_entry(archive, path) else {
        return Ok(None);
    };
    if !is_supported_zip_entry(entry) || entry.uncompressed_size > MAX_OOXML_SIG_META_PART_BYTES {
        return Ok(None);
    }
    let isolated = quota.snapshot_isolated();
    let reader = match archive.open_quota_entry_reader(
        entry,
        ctx.depth,
        Arc::clone(&isolated.session),
        isolated.local_session(),
        Arc::clone(&isolated.tripwire),
        ctx.cancel,
    ) {
        Ok(r) => r,
        Err(err @ (ExtractError::Cancelled | ExtractError::Quota(_))) => return Err(err),
        Err(_) => return Ok(None),
    };
    let mut limited = reader.take(MAX_OOXML_SIG_META_PART_BYTES + 1);
    let mut buf = Vec::new();
    if let Err(err) = limited.read_to_end(&mut buf) {
        match limited.get_ref().classify_error(&err) {
            classified @ (ExtractError::Cancelled | ExtractError::Quota(_)) => {
                return Err(classified);
            }
            _ => return Ok(None),
        }
    }
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_OOXML_SIG_META_PART_BYTES {
        return Ok(None);
    }
    Ok(Some(buf))
}

fn xml_rels_has_digital_signature(xml_bytes: &[u8]) -> bool {
    let mut reader = quick_xml::Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e) | Event::Empty(ref e)) => {
                if e.local_name().as_ref() != b"Relationship" {
                    continue;
                }
                let dec = reader.decoder();
                for attr in e.attributes().with_checks(false).flatten() {
                    if attr.key.local_name().as_ref() == b"Type"
                        && let Ok(val) = decode_attr_value(&attr.value, dec)
                        && val
                            .to_ascii_lowercase()
                            .contains("digital-signature/origin")
                    {
                        return true;
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => return false,
            _ => {}
        }
    }
}

fn xml_content_types_has_digital_signature(xml_bytes: &[u8]) -> bool {
    let mut reader = quick_xml::Reader::from_reader(xml_bytes);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e) | Event::Empty(ref e)) => {
                if !matches!(e.local_name().as_ref(), b"Override" | b"Default") {
                    continue;
                }
                let dec = reader.decoder();
                for attr in e.attributes().with_checks(false).flatten() {
                    if matches!(attr.key.local_name().as_ref(), b"PartName" | b"ContentType")
                        && let Ok(val) = decode_attr_value(&attr.value, dec)
                    {
                        let lower = val.to_ascii_lowercase();
                        if lower.starts_with("/_xmlsignatures/")
                            || lower.starts_with("_xmlsignatures/")
                            || lower.contains("digital-signature")
                        {
                            return true;
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => return false,
            _ => {}
        }
    }
}

/// Returns `true` if the OOXML package contains digital signature parts (`_xmlsignatures/`)
/// or digital-signature relationships/content-types in `_rels/.rels` / `[Content_Types].xml`.
pub(crate) fn ooxml_has_digital_signature(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<bool, ExtractError> {
    if archive
        .entries()
        .iter()
        .any(|e| !e.is_dir && is_ooxml_signature_entry(&e.name))
    {
        return Ok(true);
    }
    if let Some(rels) = read_small_ooxml_meta_part(archive, "_rels/.rels", quota, ctx)?
        && xml_rels_has_digital_signature(&rels)
    {
        return Ok(true);
    }
    if let Some(ct) = read_small_ooxml_meta_part(archive, "[Content_Types].xml", quota, ctx)?
        && xml_content_types_has_digital_signature(&ct)
    {
        return Ok(true);
    }
    Ok(false)
}

/// Emits root-only OOXML [`ObjectFlags`] (such as [`ObjectFlags::DIGITALLY_SIGNED`])
/// strictly when `ctx.depth == 0`.
pub(crate) fn emit_ooxml_root_flags(
    archive: &ZipArchive,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<(), ExtractError> {
    if ctx.depth == 0 && ooxml_has_digital_signature(archive, quota, ctx)? {
        emitter.emit_object_flags(ObjectFlags::DIGITALLY_SIGNED)?;
    }
    Ok(())
}

pub(crate) fn emit_zip_embeddings(
    archive: &ZipArchive,
    prefix: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    mut structural_progress: Option<(StructuralUnit, u64, u64)>,
) -> Result<(), ExtractError> {
    let mut embeddings: Vec<&crate::zip::ZipEntryMeta> = archive
        .entries()
        .iter()
        .filter(|e| !e.is_dir && e.name.starts_with(prefix))
        .collect();
    embeddings.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));

    for entry in embeddings {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        if !is_supported_zip_entry(entry) {
            if let Some((unit, done, total)) = structural_progress.as_mut() {
                *done = done.saturating_add(1);
                emitter.emit(ExtractEvent::Progress {
                    scanned_bytes_delta: 0,
                    structural: Some((*unit, *done, Some(*total))),
                })?;
            }
            continue;
        }
        let mut reader = archive.open_quota_entry_reader(
            entry,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
        )?;
        let child_data = materialize_child_stream(&mut reader, Some(entry.uncompressed_size), ctx)?;
        emitter.emit(ExtractEvent::ChildStream {
            entry_path: entry.name.clone(),
            data: child_data,
            known_len: Some(entry.uncompressed_size),
            locator_segment: LocatorSegment::ArchiveEntry {
                path: entry.name.clone(),
            },
        })?;
        let structural = structural_progress.as_mut().map(|(unit, done, total)| {
            *done = done.saturating_add(1);
            (*unit, *done, Some(*total))
        });
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: entry.compressed_size,
            structural,
        })?;
    }
    Ok(())
}

fn office_entry_extension(name: &str) -> Option<&str> {
    let file_name = name.rsplit('/').next().unwrap_or(name);
    let dot = file_name.rfind('.')?;
    if dot == 0 || dot + 1 >= file_name.len() {
        return None;
    }
    Some(&file_name[dot + 1..])
}

fn is_whitelisted_raster_ext(ext: &str) -> bool {
    OFFICE_RASTER_MEDIA_EXTENSIONS
        .iter()
        .any(|allowed| ext.eq_ignore_ascii_case(allowed))
}

pub(crate) fn has_zip_raster_media(archive: &ZipArchive, prefix: &str) -> bool {
    archive.entries().iter().any(|entry| {
        !entry.is_dir
            && entry.name.starts_with(prefix)
            && is_supported_zip_entry(entry)
            && validate_safe_archive_entry_path(&entry.name).is_ok()
            && office_entry_extension(&entry.name).is_none_or(is_whitelisted_raster_ext)
    })
}

pub(crate) fn emit_zip_raster_media(
    archive: &ZipArchive,
    prefix: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<bool, ExtractError> {
    if !ctx.ocr_available {
        return Ok(false);
    }

    let mut media: Vec<&crate::zip::ZipEntryMeta> = archive
        .entries()
        .iter()
        .filter(|e| !e.is_dir && e.name.starts_with(prefix))
        .collect();
    media.sort_by(|a, b| natural_entry_cmp(&a.name, &b.name));

    let mut emitted_count = 0usize;
    for entry in media {
        ctx.check_cancelled()?;
        quota.tripwire.check()?;
        if !is_supported_zip_entry(entry) || validate_safe_archive_entry_path(&entry.name).is_err()
        {
            continue;
        }

        let ext = office_entry_extension(&entry.name);
        if let Some(ext) = ext
            && !is_whitelisted_raster_ext(ext)
        {
            continue;
        }

        if emitted_count >= MAX_OFFICE_RASTER_MEDIA_ENTRIES {
            if ext.is_none() {
                let mut reader = archive.open_quota_entry_reader(
                    entry,
                    ctx.depth,
                    Arc::clone(&quota.session),
                    quota.local_session(),
                    Arc::clone(&quota.tripwire),
                    ctx.cancel,
                )?;
                let mut head = [0u8; 18];
                let mut head_len = 0usize;
                while head_len < head.len() {
                    ctx.check_cancelled()?;
                    match reader.read(&mut head[head_len..]) {
                        Ok(0) => break,
                        Ok(n) => head_len += n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(err) => return Err(reader.classify_error(&err)),
                    }
                }
                if !crate::pdf::has_raster_magic(&head[..head_len]) {
                    continue;
                }
            }
            return Ok(true);
        }

        let mut reader = archive.open_quota_entry_reader(
            entry,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
        )?;

        let child_data = if ext.is_none() {
            let mut head = [0u8; 18];
            let mut head_len = 0usize;
            while head_len < head.len() {
                ctx.check_cancelled()?;
                match reader.read(&mut head[head_len..]) {
                    Ok(0) => break,
                    Ok(n) => head_len += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(reader.classify_error(&err)),
                }
            }
            if !crate::pdf::has_raster_magic(&head[..head_len]) {
                continue;
            }
            materialize_child_stream_with_prefix(
                &head[..head_len],
                &mut reader,
                Some(entry.uncompressed_size),
                ctx,
            )?
        } else {
            materialize_child_stream(&mut reader, Some(entry.uncompressed_size), ctx)?
        };

        emitter.emit(ExtractEvent::ChildStream {
            entry_path: entry.name.clone(),
            data: child_data,
            known_len: Some(entry.uncompressed_size),
            locator_segment: LocatorSegment::ArchiveEntry {
                path: entry.name.clone(),
            },
        })?;
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: entry.compressed_size,
            structural: None,
        })?;
        emitted_count += 1;
    }

    Ok(false)
}

/// Natural comparison sorting numeric runs by numeric value (`slide2.xml` < `slide10.xml`).
#[must_use]
pub(crate) fn natural_entry_cmp(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < ab.len() && j < bb.len() {
        if ab[i].is_ascii_digit() && bb[j].is_ascii_digit() {
            let i_start = i;
            let j_start = j;
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let na = trim_leading_zeros(&ab[i_start..i]);
            let nb = trim_leading_zeros(&bb[j_start..j]);
            match na.len().cmp(&nb.len()).then_with(|| na.cmp(nb)) {
                Ordering::Equal => {
                    let raw_ord = (i - i_start).cmp(&(j - j_start));
                    if raw_ord != Ordering::Equal {
                        return raw_ord;
                    }
                }
                ord => return ord,
            }
        } else {
            match ab[i].cmp(&bb[j]) {
                Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
                ord => return ord,
            }
        }
    }
    ab.len().cmp(&bb.len())
}

fn trim_leading_zeros(mut slice: &[u8]) -> &[u8] {
    while let Some((&b'0', rest)) = slice.split_first() {
        slice = rest;
    }
    slice
}

/// Sink receiving canonical UTF-8 chunks and their exact logical `[start, end)` byte ranges.
pub(crate) trait CanonicalTextSink {
    fn on_text_chunk(
        &mut self,
        part_path: &str,
        text: String,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError>;
}

impl CanonicalTextSink for AttemptEmitter<'_> {
    fn on_text_chunk(
        &mut self,
        part_path: &str,
        text: String,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        self.emit(ExtractEvent::TextChunk {
            text: Cow::Owned(text),
            locator_segments: vec![
                LocatorSegment::ArchiveEntry {
                    path: part_path.to_owned(),
                },
                LocatorSegment::FileByteRange { start, end },
            ],
            base_offset: Some(start),
            encoding: Some(String::from("UTF-8")),
            offset_map: None,
        })
    }
}

/// In-memory [`CanonicalTextSink`] collecting the canonical UTF-8 stream for read-only resolution.
#[derive(Debug, Default)]
#[allow(dead_code)]
pub(crate) struct CanonicalTextBuffer {
    pub(crate) text: String,
}

impl CanonicalTextSink for CanonicalTextBuffer {
    fn on_text_chunk(
        &mut self,
        _part_path: &str,
        text: String,
        start: u64,
        end: u64,
    ) -> Result<(), ExtractError> {
        debug_assert_eq!(start, u64::try_from(self.text.len()).unwrap_or(u64::MAX));
        debug_assert_eq!(end - start, u64::try_from(text.len()).unwrap_or(u64::MAX));
        self.text.push_str(&text);
        Ok(())
    }
}

/// Paragraph buffer on the [`CanonicalTextStreamEmitter`] stack.
#[derive(Debug)]
struct ParagraphState {
    id: u64,
    buf: String,
}

/// State for building a deterministic logical UTF-8 text stream per XML part without holding
/// a sink borrow across events.
pub(crate) struct CanonicalTextState {
    part_path: String,
    stack: Vec<ParagraphState>,
    out_buf: String,
    logical_offset: u64,
    next_para_id: u64,
    last_emitted_para_id: Option<u64>,
}

impl CanonicalTextState {
    pub(crate) fn new(part_path: String) -> Self {
        Self {
            part_path,
            stack: Vec::with_capacity(4),
            out_buf: String::with_capacity(4096),
            logical_offset: 0,
            next_para_id: 0,
            last_emitted_para_id: None,
        }
    }

    pub(crate) fn push_paragraph(&mut self) {
        let id = self.next_para_id;
        self.next_para_id = self.next_para_id.saturating_add(1);
        self.stack.push(ParagraphState {
            id,
            buf: String::new(),
        });
    }

    #[must_use]
    pub(crate) fn in_paragraph(&self) -> bool {
        !self.stack.is_empty()
    }

    pub(crate) fn push_char<S: CanonicalTextSink + ?Sized>(
        &mut self,
        ch: char,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        let Some(top) = self.stack.last_mut() else {
            return Ok(());
        };
        top.buf.push(ch);
        self.maybe_flush_giant_paragraph(sink)
    }

    pub(crate) fn push_str<S: CanonicalTextSink + ?Sized>(
        &mut self,
        text: &str,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        if text.is_empty() {
            return Ok(());
        }
        let Some(top) = self.stack.last_mut() else {
            return Ok(());
        };
        top.buf.push_str(text);
        self.maybe_flush_giant_paragraph(sink)
    }

    pub(crate) fn alloc_segment_id(&mut self) -> u64 {
        let id = self.next_para_id;
        self.next_para_id = self.next_para_id.saturating_add(1);
        id
    }

    pub(crate) fn emit_standalone_segment<S: CanonicalTextSink + ?Sized>(
        &mut self,
        text: &str,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        if text.is_empty() {
            return Ok(());
        }
        let seg_id = self.alloc_segment_id();
        self.emit_paragraph_piece(seg_id, text, sink)
    }

    pub(crate) fn emit_segment_piece<S: CanonicalTextSink + ?Sized>(
        &mut self,
        seg_id: u64,
        text: &str,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        if text.is_empty() {
            return Ok(());
        }
        self.emit_paragraph_piece(seg_id, text, sink)
    }

    fn maybe_flush_giant_paragraph<S: CanonicalTextSink + ?Sized>(
        &mut self,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        let Some(top) = self.stack.last_mut() else {
            return Ok(());
        };
        if top.buf.len() < MAX_PARAGRAPH_BUFFER_BYTES {
            return Ok(());
        }
        let para_id = top.id;
        let para_buf = std::mem::take(&mut top.buf);
        self.emit_paragraph_piece(para_id, &para_buf, sink)
    }

    pub(crate) fn pop_paragraph<S: CanonicalTextSink + ?Sized>(
        &mut self,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        let Some(para) = self.stack.pop() else {
            return Ok(());
        };
        if para.buf.is_empty() {
            return Ok(());
        }
        self.emit_paragraph_piece(para.id, &para.buf, sink)
    }

    fn emit_paragraph_piece<S: CanonicalTextSink + ?Sized>(
        &mut self,
        para_id: u64,
        text: &str,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        if self
            .last_emitted_para_id
            .is_some_and(|prev| prev != para_id)
        {
            self.append_output_str("\n", sink)?;
        }
        self.last_emitted_para_id = Some(para_id);
        self.append_output_str(text, sink)
    }

    fn append_output_str<S: CanonicalTextSink + ?Sized>(
        &mut self,
        s: &str,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        let mut rest = s;
        while !rest.is_empty() {
            let room = TEXT_CHUNK_TARGET_BYTES.saturating_sub(self.out_buf.len());
            if room == 0 {
                self.flush_out_buf(sink)?;
                continue;
            }
            if rest.len() <= room {
                self.out_buf.push_str(rest);
                if self.out_buf.len() >= TEXT_CHUNK_TARGET_BYTES {
                    self.flush_out_buf(sink)?;
                }
                break;
            }
            let mut split = room;
            while split > 0 && !rest.is_char_boundary(split) {
                split -= 1;
            }
            if split == 0 {
                if !self.out_buf.is_empty() {
                    self.flush_out_buf(sink)?;
                    continue;
                }
                split = rest.chars().next().map_or(rest.len(), char::len_utf8);
            }
            self.out_buf.push_str(&rest[..split]);
            rest = &rest[split..];
            self.flush_out_buf(sink)?;
        }
        Ok(())
    }

    fn flush_out_buf<S: CanonicalTextSink + ?Sized>(
        &mut self,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        if self.out_buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::take(&mut self.out_buf);
        let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let start = self.logical_offset;
        let end = start.saturating_add(len);
        self.logical_offset = end;

        sink.on_text_chunk(&self.part_path, chunk, start, end)
    }

    pub(crate) fn finish<S: CanonicalTextSink + ?Sized>(
        &mut self,
        sink: &mut S,
    ) -> Result<(), ExtractError> {
        while !self.stack.is_empty() {
            self.pop_paragraph(sink)?;
        }
        self.flush_out_buf(sink)
    }
}

/// Builds a deterministic logical UTF-8 text stream per XML part with a `Vec<ParagraphState>`
/// stack (for nested textboxes/tables) and emits chunks with exact
/// `[ArchiveEntry { path }, FileByteRange { start, end }]` byte ranges.
pub(crate) struct CanonicalTextStreamEmitter<'a, S: CanonicalTextSink + ?Sized> {
    state: CanonicalTextState,
    sink: &'a mut S,
}

impl<'a, S: CanonicalTextSink + ?Sized> CanonicalTextStreamEmitter<'a, S> {
    pub(crate) fn new(part_path: String, sink: &'a mut S) -> Self {
        Self {
            state: CanonicalTextState::new(part_path),
            sink,
        }
    }

    pub(crate) fn push_paragraph(&mut self) {
        self.state.push_paragraph();
    }

    #[must_use]
    pub(crate) fn in_paragraph(&self) -> bool {
        self.state.in_paragraph()
    }

    pub(crate) fn push_char(&mut self, ch: char) -> Result<(), ExtractError> {
        self.state.push_char(ch, self.sink)
    }

    pub(crate) fn push_str(&mut self, text: &str) -> Result<(), ExtractError> {
        self.state.push_str(text, self.sink)
    }

    pub(crate) fn alloc_segment_id(&mut self) -> u64 {
        self.state.alloc_segment_id()
    }

    pub(crate) fn emit_standalone_segment(&mut self, text: &str) -> Result<(), ExtractError> {
        self.state.emit_standalone_segment(text, self.sink)
    }

    pub(crate) fn emit_segment_piece(
        &mut self,
        seg_id: u64,
        text: &str,
    ) -> Result<(), ExtractError> {
        self.state.emit_segment_piece(seg_id, text, self.sink)
    }

    pub(crate) fn parts_mut(&mut self) -> (&mut CanonicalTextState, &mut S) {
        (&mut self.state, self.sink)
    }

    pub(crate) fn pop_paragraph(&mut self) -> Result<(), ExtractError> {
        self.state.pop_paragraph(self.sink)
    }

    pub(crate) fn finish(&mut self) -> Result<(), ExtractError> {
        self.state.finish(self.sink)
    }
}

pub(crate) fn map_xml_error(err: quick_xml::Error) -> ExtractError {
    match err {
        quick_xml::Error::Io(io_err) => {
            if let Ok(inner) = Arc::try_unwrap(io_err) {
                ExtractError::from(inner)
            } else {
                ExtractError::Io(String::from("XML I/O error"))
            }
        }
        other => ExtractError::Corrupt(other.to_string()),
    }
}

pub(crate) fn decode_xml_bytes(
    raw: &[u8],
    decoder: quick_xml::encoding::Decoder,
) -> Result<Cow<'_, str>, ExtractError> {
    decoder
        .decode(raw)
        .map_err(|e| ExtractError::Corrupt(e.to_string()))
}

/// Decodes a `quick-xml` text, `CDATA`, or general/character entity reference event into UTF-8.
pub fn resolve_xml_text_event<'a>(
    event: &'a Event<'a>,
    decoder: quick_xml::encoding::Decoder,
) -> Result<Option<Cow<'a, str>>, ExtractError> {
    match event {
        Event::Text(text) => Ok(Some(decode_xml_bytes(text.as_ref(), decoder)?)),
        Event::CData(cdata) => Ok(Some(decode_xml_bytes(cdata.as_ref(), decoder)?)),
        Event::GeneralRef(gref) => {
            let piece: Cow<'a, str> = if gref.is_char_ref() {
                let ch = gref
                    .resolve_char_ref()
                    .map_err(map_xml_error)?
                    .unwrap_or('\u{FFFD}');
                Cow::Owned(ch.to_string())
            } else {
                let entity_name = decode_xml_bytes(gref.as_ref(), decoder)?;
                if let Some(predef) = resolve_predefined_entity(&entity_name) {
                    Cow::Borrowed(predef)
                } else {
                    Cow::Owned(format!("&{entity_name};"))
                }
            };
            Ok(Some(piece))
        }
        _ => Ok(None),
    }
}

/// Decodes an XML attribute value byte slice under `decoder`, resolving predefined and numeric entities.
pub fn decode_attr_value(
    raw: &[u8],
    decoder: quick_xml::encoding::Decoder,
) -> Result<String, ExtractError> {
    let raw_text = decode_xml_bytes(raw, decoder)?;
    let mut out = String::with_capacity(raw_text.len());
    let mut rest = raw_text.as_ref();
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            if let Some(predef) = resolve_predefined_entity(entity) {
                out.push_str(predef);
            } else if let Some(ch) = parse_numeric_char_ref(entity) {
                out.push(ch);
            } else {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
            rest = &after_amp[semi + 1..];
        } else {
            out.push('&');
            rest = after_amp;
            break;
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_numeric_char_ref(entity: &str) -> Option<char> {
    let digits = entity.strip_prefix('#')?;
    let code = if let Some(hex) = digits.strip_prefix(['x', 'X']) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<u32>().ok()?
    };
    char::from_u32(code)
}

/// Byte-counting wrapper for decompressed XML streams (for `FastScan` caps & progress).
pub(crate) struct ByteCountingReader<R> {
    inner: R,
    bytes_read: u64,
    byte_cap: Option<u64>,
    hit_cap: bool,
    inner_eof: bool,
}

impl<R> ByteCountingReader<R> {
    pub(crate) const fn new(inner: R, byte_cap: Option<u64>) -> Self {
        let hard_cap = match byte_cap {
            Some(c) => Some(c.saturating_add(64 * 1024)),
            None => None,
        };
        Self {
            inner,
            bytes_read: 0,
            byte_cap: hard_cap,
            hit_cap: false,
            inner_eof: false,
        }
    }

    pub(crate) const fn hit_cap(&self) -> bool {
        self.hit_cap
    }

    pub(crate) fn inner_ref(&self) -> &R {
        &self.inner
    }
}

impl<R: Read> ByteCountingReader<R> {
    fn probe_has_more(&mut self) -> Result<bool, io::Error> {
        if self.hit_cap {
            return Ok(true);
        }
        if self.inner_eof {
            return Ok(false);
        }
        let mut probe = [0u8; 1];
        loop {
            match self.inner.read(&mut probe) {
                Ok(0) => {
                    self.inner_eof = true;
                    return Ok(false);
                }
                Ok(_) => {
                    self.hit_cap = true;
                    return Ok(true);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(err),
            }
        }
    }
}

impl<R: Read> Read for ByteCountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some(cap) = self.byte_cap
            && self.bytes_read >= cap
        {
            let _ = self.probe_has_more()?;
            return Ok(0);
        }
        let max_len = if let Some(cap) = self.byte_cap {
            usize::try_from(cap.saturating_sub(self.bytes_read))
                .unwrap_or(usize::MAX)
                .min(buf.len())
        } else {
            buf.len()
        };
        let n = self.inner.read(&mut buf[..max_len])?;
        if n == 0 {
            self.inner_eof = true;
        } else {
            self.bytes_read = self
                .bytes_read
                .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
        Ok(n)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FastScanConfig {
    pub(crate) seed: u64,
    pub(crate) num_windows: usize,
    pub(crate) window_size: u64,
    pub(crate) total_budget: u64,
}

impl FastScanConfig {
    pub(crate) fn from_read_plan(read_plan: ReadPlan) -> Result<Option<Self>, ExtractError> {
        let Some(total_budget) = fast_scan_byte_cap(read_plan)? else {
            return Ok(None);
        };
        let ReadPlan::FastScan {
            seed,
            num_windows,
            window_size,
        } = read_plan
        else {
            unreachable!();
        };
        Ok(Some(Self {
            seed,
            num_windows,
            window_size,
            total_budget,
        }))
    }
}

/// Deterministic `SplitMix64` PRNG matching `ads_types::read_plan::SplitMix64`.
pub(crate) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub(crate) const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub(crate) const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Deterministically selects up to `num_windows` stratified indices from `0..total`.
/// Returns `(selected_indices, truncated)`.
pub(crate) fn select_fast_scan_indices(
    total: usize,
    num_windows: usize,
    seed: u64,
) -> (Vec<usize>, bool) {
    if total == 0 || num_windows >= total {
        return ((0..total).collect(), false);
    }
    let mut rng = SplitMix64::new(seed);
    let mut out = Vec::with_capacity(num_windows);
    let total_u64 = u64::try_from(total).unwrap_or(u64::MAX);
    let windows_u64 = u64::try_from(num_windows).unwrap_or(u64::MAX);
    for k in 0..windows_u64 {
        let start = k * total_u64 / windows_u64;
        let end = ((k + 1) * total_u64 / windows_u64).max(start + 1);
        let span = end - start;
        let pick = start + (rng.next_u64() % span);
        let idx = usize::try_from(pick).unwrap_or(total - 1).min(total - 1);
        if out.last().copied() != Some(idx) {
            out.push(idx);
        }
    }
    let truncated = out.len() < total;
    (out, truncated)
}

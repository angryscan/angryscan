//! Shared OOXML ZIP / XML rewriting helpers for `XlsxFormatRewriter` and `DocxFormatRewriter`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::{Arc, Mutex};

use ads_mem::ContainerQuotaGuard;
use ads_reveal::{MaskOutcome, MaskWarning};
use quick_xml::escape::escape;
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;

use crate::archive::QuotaTripwire;
use crate::office::{decode_attr_value, find_zip_entry, is_ole2_magic, is_supported_zip_entry};
use crate::ole2::ole2_source_has_encrypted_package;
use crate::resolver::FileRandomAccessSource;
use crate::source::RandomAccessSource;
use crate::zip::{ZipArchive, ZipEntryMeta, ZipWriter};

const MAX_OOXML_PART_BYTES: u64 = 128 * 1024 * 1024;
const MAX_INITIAL_ZIP_CAP: usize = 1024 * 1024;

use super::{RewriteResult, abort_rewrite};

pub(crate) type OpenedOoxmlArchive = (
    Arc<dyn RandomAccessSource>,
    ZipArchive,
    BTreeMap<String, Vec<u8>>,
    Vec<MaskWarning>,
    bool,
);

pub(crate) fn is_signature_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "_xmlsignatures" || lower.starts_with("_xmlsignatures/")
}

pub(crate) fn open_ooxml_for_rewrite(
    resolved_source: &Path,
    main_part_path: &str,
    strip_digital_signatures: bool,
) -> RewriteResult<OpenedOoxmlArchive> {
    let file_src = FileRandomAccessSource::open(resolved_source)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    let source: Arc<dyn RandomAccessSource> = Arc::new(file_src);

    let total_len = source.len();
    let head_len = usize::try_from(total_len.min(8)).unwrap_or(8);
    let mut head = [0u8; 8];
    if head_len > 0 {
        source
            .read_exact_at(0, &mut head[..head_len])
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    }
    if is_ole2_magic(&head[..head_len]) {
        let encrypted = ole2_source_has_encrypted_package(source.as_ref())
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        if encrypted {
            return abort_rewrite(MaskOutcome::UnsupportedEncryptedContainer);
        }
        return abort_rewrite(MaskOutcome::UnsupportedLocator);
    }

    let archive = ZipArchive::open(Arc::clone(&source))
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;

    if let Some(main_entry) = find_zip_entry(&archive, main_part_path)
        && main_entry.is_encrypted
    {
        return abort_rewrite(MaskOutcome::UnsupportedEncryptedContainer);
    }

    let mut has_non_dir = false;
    let mut all_encrypted = true;
    for e in archive.entries() {
        if !e.is_dir {
            has_non_dir = true;
            if !e.is_encrypted {
                all_encrypted = false;
                break;
            }
        }
    }
    if has_non_dir && all_encrypted {
        return abort_rewrite(MaskOutcome::UnsupportedEncryptedContainer);
    }

    let has_signatures = archive
        .entries()
        .iter()
        .any(|e| !e.is_dir && is_signature_entry(&e.name));

    let mut modified_parts = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut strip_sigs = false;

    if has_signatures {
        if !strip_digital_signatures {
            return abort_rewrite(MaskOutcome::AbortedDigitallySigned);
        }
        strip_sigs = true;
        warnings.push(MaskWarning::DigitalSignatureStripped);

        if let Some(rels_entry) = find_zip_entry(&archive, "_rels/.rels") {
            let rels_bytes = read_zip_entry_bytes(&archive, rels_entry)?;
            let stripped = strip_digital_signature_from_root_rels(&rels_bytes)?;
            modified_parts.insert(rels_entry.name.clone(), stripped);
        }
        if let Some(ct_entry) = find_zip_entry(&archive, "[Content_Types].xml") {
            let ct_bytes = read_zip_entry_bytes(&archive, ct_entry)?;
            let stripped = strip_digital_signature_from_content_types(&ct_bytes)?;
            modified_parts.insert(ct_entry.name.clone(), stripped);
        }
    }

    Ok((source, archive, modified_parts, warnings, strip_sigs))
}

pub(crate) fn read_zip_entry_bytes(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
) -> RewriteResult<Vec<u8>> {
    if entry.is_encrypted {
        return abort_rewrite(MaskOutcome::UnsupportedEncryptedContainer);
    }
    if !is_supported_zip_entry(entry) {
        return abort_rewrite(MaskOutcome::IoError(format!(
            "unsupported ZIP entry '{}'",
            entry.name
        )));
    }
    if entry.uncompressed_size > MAX_OOXML_PART_BYTES {
        return abort_rewrite(MaskOutcome::IoError(format!(
            "ZIP entry '{}' declared uncompressed size {} exceeds {} byte limit",
            entry.name, entry.uncompressed_size, MAX_OOXML_PART_BYTES
        )));
    }
    let session = Arc::new(Mutex::new(
        ContainerQuotaGuard::new(archive.limits()).session(),
    ));
    let tripwire = Arc::new(QuotaTripwire::default());
    let reader = archive
        .open_quota_entry_reader(entry, 0, session, None, tripwire, None)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    let cap = usize::try_from(entry.uncompressed_size)
        .unwrap_or(0)
        .min(MAX_INITIAL_ZIP_CAP);
    let mut buf = Vec::with_capacity(cap);
    reader
        .take(MAX_OOXML_PART_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    if buf.len() as u64 > MAX_OOXML_PART_BYTES {
        return abort_rewrite(MaskOutcome::IoError(format!(
            "ZIP entry '{}' expanded beyond {} byte limit",
            entry.name, MAX_OOXML_PART_BYTES
        )));
    }
    Ok(buf)
}

pub(crate) fn write_rewritten_zip(
    source: &dyn RandomAccessSource,
    archive: &ZipArchive,
    temp_file: &mut File,
    modified_parts: &BTreeMap<String, Vec<u8>>,
    strip_sigs: bool,
) -> RewriteResult<()> {
    let mut zip_writer = ZipWriter::new(temp_file);
    for entry in archive.entries() {
        if strip_sigs && is_signature_entry(&entry.name) {
            continue;
        }
        if let Some(new_bytes) = modified_parts.get(&entry.name) {
            zip_writer
                .write_deflated_bytes(&entry.name, Some(entry), new_bytes)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        } else {
            zip_writer
                .raw_copy_entry(source, entry)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        }
    }
    zip_writer
        .finish()
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    Ok(())
}

pub(crate) fn clone_start_with_attrs(
    orig: &BytesStart<'_>,
    drop_keys: &[&[u8]],
    set_attrs: &[(&str, &str)],
) -> RewriteResult<BytesStart<'static>> {
    let name_bytes = orig.name().into_inner().to_vec();
    let name_str = std::str::from_utf8(&name_bytes)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?
        .to_owned();
    let mut rebuilt = BytesStart::new(name_str);

    for attr_res in orig.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        let key_bytes = attr.key.as_ref();
        if drop_keys.contains(&key_bytes)
            || set_attrs.iter().any(|&(k, _)| k.as_bytes() == key_bytes)
        {
            continue;
        }
        rebuilt.push_attribute(attr);
    }

    for &(k, v) in set_attrs {
        let escaped = escape(v);
        rebuilt.push_attribute((k, escaped.as_ref()));
    }

    Ok(rebuilt.into_owned())
}

pub(crate) fn clone_with_space_preserve_if_needed(
    start_tag: &BytesStart<'_>,
    new_text: &str,
) -> RewriteResult<BytesStart<'static>> {
    let needs_preserve =
        new_text.starts_with(char::is_whitespace) || new_text.ends_with(char::is_whitespace);
    if needs_preserve {
        clone_start_with_attrs(start_tag, &[], &[("xml:space", "preserve")])
    } else {
        Ok(start_tag.clone().into_owned())
    }
}

pub(crate) fn push_rewritten_text_element(
    out: &mut Vec<Event<'static>>,
    start_tag: &BytesStart<'_>,
    end_event: Event<'static>,
    new_text: &str,
) -> RewriteResult<()> {
    let rebuilt = clone_with_space_preserve_if_needed(start_tag, new_text)?;
    out.push(Event::Start(rebuilt));
    out.push(Event::Text(BytesText::new(new_text).into_owned()));
    out.push(end_event);
    Ok(())
}

fn is_digital_sig_rel(
    tag: &BytesStart<'_>,
    dec: quick_xml::encoding::Decoder,
) -> RewriteResult<bool> {
    if tag.local_name().as_ref() != b"Relationship" {
        return Ok(false);
    }
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        if attr.key.local_name().as_ref() == b"Type" {
            let val = decode_attr_value(&attr.value, dec)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            if val
                .to_ascii_lowercase()
                .contains("digital-signature/origin")
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn strip_digital_signature_from_root_rels(xml_bytes: &[u8]) -> RewriteResult<Vec<u8>> {
    filter_xml_elements(xml_bytes, is_digital_sig_rel)
}

fn is_digital_sig_content_type(
    tag: &BytesStart<'_>,
    dec: quick_xml::encoding::Decoder,
) -> RewriteResult<bool> {
    let local = tag.local_name();
    if !matches!(local.as_ref(), b"Override" | b"Default") {
        return Ok(false);
    }
    for attr_res in tag.attributes().with_checks(false) {
        let attr = attr_res.map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
        let key_local = attr.key.local_name();
        if matches!(key_local.as_ref(), b"PartName" | b"ContentType") {
            let val = decode_attr_value(&attr.value, dec)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            let lower = val.to_ascii_lowercase();
            if lower.starts_with("/_xmlsignatures/")
                || lower.starts_with("_xmlsignatures/")
                || lower.contains("digital-signature")
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn strip_digital_signature_from_content_types(xml_bytes: &[u8]) -> RewriteResult<Vec<u8>> {
    filter_xml_elements(xml_bytes, is_digital_sig_content_type)
}

fn filter_xml_elements<F>(xml_bytes: &[u8], mut should_strip: F) -> RewriteResult<Vec<u8>>
where
    F: FnMut(&BytesStart<'_>, quick_xml::encoding::Decoder) -> RewriteResult<bool>,
{
    let mut reader = Reader::from_reader(BufReader::new(xml_bytes));
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(Vec::with_capacity(xml_bytes.len()));
    let mut buf = Vec::with_capacity(1024);
    let mut skip_depth = 0usize;

    loop {
        buf.clear();
        let ev = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(ev) => ev,
            Err(e) => return abort_rewrite(MaskOutcome::IoError(e.to_string())),
        };
        let dec = reader.decoder();
        match &ev {
            Event::Start(s) => {
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                if should_strip(s, dec)? {
                    skip_depth = 1;
                    continue;
                }
                writer
                    .write_event(ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            Event::End(_) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                writer
                    .write_event(ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            Event::Empty(e) => {
                if skip_depth > 0 || should_strip(e, dec)? {
                    continue;
                }
                writer
                    .write_event(ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
            _ => {
                if skip_depth > 0 {
                    continue;
                }
                writer
                    .write_event(ev)
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
            }
        }
    }
    Ok(writer.into_inner())
}

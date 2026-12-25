//! Shared OOXML ZIP / XML rewriting helpers for `XlsxFormatRewriter` and `DocxFormatRewriter`.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use ads_mem::{BufferLease, ContainerQuotaGuard, MemoryGovernor, PoolKind};
use ads_reveal::{MaskOutcome, MaskWarning};
use quick_xml::escape::escape;
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use quick_xml::writer::Writer;

use crate::resolver::FileRandomAccessSource;
use ads_extract::archive::QuotaTripwire;
use ads_extract::contracts::ExtractError;
use ads_extract::office::{
    decode_attr_value, find_zip_entry, is_ole2_magic, is_supported_zip_entry,
};
use ads_extract::ole2::ole2_source_has_encrypted_package;
use ads_extract::source::RandomAccessSource;
use ads_extract::zip::{ZipArchive, ZipEntryMeta, ZipWriter};

const MAX_OOXML_PART_BYTES: u64 = 128 * 1024 * 1024;
const MAX_INITIAL_ZIP_CAP: usize = 1024 * 1024;
pub(crate) const STREAMING_PART_LEASE_BYTES: u64 = 64 * 1024;

use super::{RewriteResult, abort_rewrite};

pub(crate) struct OpenedOoxmlArchive {
    pub(crate) source: Arc<dyn RandomAccessSource>,
    pub(crate) archive: ZipArchive,
    pub(crate) warnings: Vec<MaskWarning>,
    pub(crate) strip_sigs: bool,
    pub(crate) rels_entry_name: Option<String>,
    pub(crate) content_types_entry_name: Option<String>,
}

enum ZipWriteOrMaskErr {
    Extract(ExtractError),
    Mask(Box<MaskOutcome>),
}

impl From<ExtractError> for ZipWriteOrMaskErr {
    fn from(err: ExtractError) -> Self {
        Self::Extract(err)
    }
}

impl From<ZipWriteOrMaskErr> for Box<MaskOutcome> {
    fn from(err: ZipWriteOrMaskErr) -> Self {
        match err {
            ZipWriteOrMaskErr::Extract(e) => Box::new(MaskOutcome::IoError(e.to_string())),
            ZipWriteOrMaskErr::Mask(m) => m,
        }
    }
}

pub(crate) enum OoxmlPartSink<'a> {
    Zip(ZipWriter<&'a mut File>),
    DryRun,
}

impl<'a> OoxmlPartSink<'a> {
    pub(crate) fn new(temp_file: Option<&'a mut File>) -> Self {
        match temp_file {
            Some(file) => Self::Zip(ZipWriter::new(file)),
            None => Self::DryRun,
        }
    }

    pub(crate) fn raw_copy_entry(
        &mut self,
        source: &dyn RandomAccessSource,
        entry: &ZipEntryMeta,
    ) -> RewriteResult<()> {
        match self {
            Self::Zip(zip_writer) => zip_writer
                .raw_copy_entry(source, entry)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string()))),
            Self::DryRun => Ok(()),
        }
    }

    pub(crate) fn write_deflated_bytes(
        &mut self,
        name: &str,
        meta: Option<&ZipEntryMeta>,
        data: &[u8],
    ) -> RewriteResult<()> {
        match self {
            Self::Zip(zip_writer) => zip_writer
                .write_deflated_bytes(name, meta, data)
                .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string()))),
            Self::DryRun => Ok(()),
        }
    }

    pub(crate) fn write_deflated_with<F>(
        &mut self,
        name: &str,
        meta: Option<&ZipEntryMeta>,
        write_fn: F,
    ) -> RewriteResult<()>
    where
        F: FnOnce(&mut dyn Write) -> RewriteResult<()>,
    {
        match self {
            Self::Zip(zip_writer) => zip_writer
                .write_deflated_with(name, meta, |out| {
                    write_fn(out).map_err(ZipWriteOrMaskErr::Mask)
                })
                .map_err(Box::<MaskOutcome>::from),
            Self::DryRun => {
                let mut sink = io::sink();
                write_fn(&mut sink)
            }
        }
    }

    pub(crate) fn finish(self) -> RewriteResult<()> {
        match self {
            Self::Zip(zip_writer) => {
                zip_writer
                    .finish()
                    .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
                Ok(())
            }
            Self::DryRun => Ok(()),
        }
    }
}

pub(crate) struct GovernedBytes {
    data: Vec<u8>,
    _leases: Vec<BufferLease>,
}

impl std::ops::Deref for GovernedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

pub(crate) fn acquire_container_lease(
    governor: &MemoryGovernor,
    requested_bytes: u64,
) -> RewriteResult<BufferLease> {
    governor
        .try_acquire_lease(PoolKind::ContainerState, requested_bytes.max(1))
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))
}

pub(crate) fn acquire_streaming_part_lease(
    governor: &MemoryGovernor,
    entry: &ZipEntryMeta,
) -> RewriteResult<BufferLease> {
    let requested = entry
        .uncompressed_size
        .clamp(4096, STREAMING_PART_LEASE_BYTES);
    acquire_container_lease(governor, requested)
}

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

    let mut warnings = Vec::new();
    let mut strip_sigs = false;
    let mut rels_entry_name = None;
    let mut content_types_entry_name = None;

    if has_signatures {
        if !strip_digital_signatures {
            return abort_rewrite(MaskOutcome::AbortedDigitallySigned);
        }
        strip_sigs = true;
        warnings.push(MaskWarning::DigitalSignatureStripped);
        rels_entry_name = find_zip_entry(&archive, "_rels/.rels").map(|e| e.name.clone());
        content_types_entry_name =
            find_zip_entry(&archive, "[Content_Types].xml").map(|e| e.name.clone());
    }

    Ok(OpenedOoxmlArchive {
        source,
        archive,
        warnings,
        strip_sigs,
        rels_entry_name,
        content_types_entry_name,
    })
}

pub(crate) fn open_zip_entry_streaming_reader<'a>(
    archive: &'a ZipArchive,
    entry: &'a ZipEntryMeta,
) -> RewriteResult<impl io::BufRead + 'a> {
    open_zip_entry_streaming_reader_with_limit(archive, entry, MAX_OOXML_PART_BYTES)
}

fn open_zip_entry_streaming_reader_with_limit<'a>(
    archive: &'a ZipArchive,
    entry: &'a ZipEntryMeta,
    max_part_bytes: u64,
) -> RewriteResult<impl io::BufRead + 'a> {
    if entry.is_encrypted {
        return abort_rewrite(MaskOutcome::UnsupportedEncryptedContainer);
    }
    if !is_supported_zip_entry(entry) {
        return abort_rewrite(MaskOutcome::IoError(format!(
            "unsupported ZIP entry '{}'",
            entry.name
        )));
    }
    if entry.uncompressed_size > max_part_bytes {
        return abort_rewrite(MaskOutcome::IoError(format!(
            "ZIP entry '{}' declared uncompressed size {} exceeds {} byte limit",
            entry.name, entry.uncompressed_size, max_part_bytes
        )));
    }
    let mut limits = archive.limits();
    limits.max_expanded_bytes = limits.max_expanded_bytes.min(max_part_bytes);
    let session = Arc::new(Mutex::new(ContainerQuotaGuard::new(limits).session()));
    let tripwire = Arc::new(QuotaTripwire::default());
    let reader = archive
        .open_quota_entry_reader(entry, 0, session, None, tripwire, None)
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    Ok(BufReader::new(reader))
}

pub(crate) fn read_zip_entry_bytes_governed(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    governor: &MemoryGovernor,
) -> RewriteResult<GovernedBytes> {
    let mut reader = open_zip_entry_streaming_reader(archive, entry)?;
    let initial_bytes = entry.uncompressed_size.max(4096);
    let mut leases = vec![acquire_container_lease(governor, initial_bytes)?];
    let mut leased_bytes = initial_bytes;
    let cap = usize::try_from(entry.uncompressed_size)
        .unwrap_or(0)
        .min(MAX_INITIAL_ZIP_CAP);
    let mut buf = Vec::with_capacity(cap);
    let mut chunk = [0u8; 16 * 1024];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let next_len = buf.len().saturating_add(n) as u64;
                if next_len > MAX_OOXML_PART_BYTES {
                    return abort_rewrite(MaskOutcome::IoError(format!(
                        "ZIP entry '{}' expanded beyond {} byte limit",
                        entry.name, MAX_OOXML_PART_BYTES
                    )));
                }
                if next_len > leased_bytes {
                    let extra = next_len - leased_bytes;
                    leases.push(acquire_container_lease(governor, extra)?);
                    leased_bytes = next_len;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Box::new(MaskOutcome::IoError(e.to_string()))),
        }
    }

    Ok(GovernedBytes {
        data: buf,
        _leases: leases,
    })
}

pub(crate) fn maybe_rewrite_signature_entry(
    archive: &ZipArchive,
    entry: &ZipEntryMeta,
    opened: &OpenedOoxmlArchive,
    sink: &mut OoxmlPartSink<'_>,
    governor: &MemoryGovernor,
) -> RewriteResult<bool> {
    if !opened.strip_sigs {
        return Ok(false);
    }
    if is_signature_entry(&entry.name) {
        return Ok(true);
    }
    if opened.rels_entry_name.as_deref() == Some(entry.name.as_str()) {
        let reader = open_zip_entry_streaming_reader(archive, entry)?;
        let _lease = acquire_streaming_part_lease(governor, entry)?;
        sink.write_deflated_with(&entry.name, Some(entry), |out| {
            filter_xml_elements_streaming(reader, out, is_digital_sig_rel)
        })?;
        return Ok(true);
    }
    if opened.content_types_entry_name.as_deref() == Some(entry.name.as_str()) {
        let reader = open_zip_entry_streaming_reader(archive, entry)?;
        let _lease = acquire_streaming_part_lease(governor, entry)?;
        sink.write_deflated_with(&entry.name, Some(entry), |out| {
            filter_xml_elements_streaming(reader, out, is_digital_sig_content_type)
        })?;
        return Ok(true);
    }
    Ok(false)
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

fn filter_xml_elements_streaming<R: io::BufRead, W: Write, F>(
    reader_in: R,
    writer_out: W,
    mut should_strip: F,
) -> RewriteResult<()>
where
    F: FnMut(&BytesStart<'_>, quick_xml::encoding::Decoder) -> RewriteResult<bool>,
{
    let mut reader = Reader::from_reader(reader_in);
    reader.config_mut().check_end_names = true;
    let mut writer = Writer::new(writer_out);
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn patch_declared_uncompressed_size(
        zip_bytes: &mut [u8],
        target_name: &str,
        fake_uncomp_size: u32,
    ) {
        let name_bytes = target_name.as_bytes();
        let mut i = 0;
        while i + 30 <= zip_bytes.len() {
            if &zip_bytes[i..i + 4] == b"PK\x03\x04" {
                let nlen = u16::from_le_bytes([zip_bytes[i + 26], zip_bytes[i + 27]]) as usize;
                if i + 30 + nlen <= zip_bytes.len()
                    && &zip_bytes[i + 30..i + 30 + nlen] == name_bytes
                {
                    zip_bytes[i + 22..i + 26].copy_from_slice(&fake_uncomp_size.to_le_bytes());
                }
            } else if i + 46 <= zip_bytes.len() && &zip_bytes[i..i + 4] == b"PK\x01\x02" {
                let nlen = u16::from_le_bytes([zip_bytes[i + 28], zip_bytes[i + 29]]) as usize;
                if i + 46 + nlen <= zip_bytes.len()
                    && &zip_bytes[i + 46..i + 46 + nlen] == name_bytes
                {
                    zip_bytes[i + 24..i + 28].copy_from_slice(&fake_uncomp_size.to_le_bytes());
                }
            }
            i += 1;
        }
    }

    #[test]
    fn streaming_reader_errors_instead_of_truncating_when_stream_exceeds_part_limit() {
        let mut xml = String::from("<root><item>ok</item></root>");
        while xml.len() <= 8192 {
            xml.push(' ');
        }

        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .write_deflated_bytes("xl/part.xml", None, xml.as_bytes())
            .unwrap();
        let mut zip_bytes = writer.finish().unwrap().into_inner();
        patch_declared_uncompressed_size(&mut zip_bytes, "xl/part.xml", 512);

        let source: Arc<dyn RandomAccessSource> = Arc::new(zip_bytes);
        let archive = ZipArchive::open(source).unwrap();
        let entry = archive.find_entry("xl/part.xml").unwrap();
        assert_eq!(entry.uncompressed_size, 512);

        let mut raw_reader = open_zip_entry_streaming_reader_with_limit(&archive, entry, 4096)
            .expect("header size is under limit");
        let mut raw_buf = Vec::new();
        let raw_res = raw_reader.read_to_end(&mut raw_buf);
        assert!(
            raw_res.is_err(),
            "expected io::Error when stream exceeds limit, got {raw_res:?}"
        );

        let reader = open_zip_entry_streaming_reader_with_limit(&archive, entry, 4096)
            .expect("header size is under limit");
        let mut out = Vec::new();
        let res = filter_xml_elements_streaming(reader, &mut out, |_, _| Ok(false));
        assert!(
            matches!(&res, Err(err) if matches!(err.as_ref(), MaskOutcome::IoError(_))),
            "expected MaskOutcome::IoError on oversized decompressed stream, got {res:?}"
        );
    }
}

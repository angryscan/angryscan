//! Bounded-RAM disk spill log for nested child extraction attempts (`depth > 0`).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ads_sink::FindingRecord;
use ads_types::{
    DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview, Normalizer,
    PluginFaultSummary, Severity,
};

const TAG_FAULT: u8 = 0x01;
const TAG_FINDING: u8 = 0x02;

const SEG_FILE_BYTE_RANGE: u8 = 0;
const SEG_ARCHIVE_ENTRY: u8 = 1;
const SEG_DOCUMENT_PAGE: u8 = 2;
const SEG_SPREADSHEET_CELL: u8 = 3;
const SEG_DB_CELL: u8 = 4;
const SEG_JSON_PATH: u8 = 5;
const SEG_DB_RECORD: u8 = 6;
const SEG_UTF8_SPAN: u8 = 7;

static SPILL_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) enum SpilledChildItem {
    Fault(PluginFaultSummary),
    Finding(FindingRecord),
}

pub(crate) struct ChildSpillFile {
    path: PathBuf,
    writer: Option<BufWriter<File>>,
}

impl ChildSpillFile {
    pub(crate) fn create() -> io::Result<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        for _ in 0..64 {
            let seq = SPILL_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!("ads_child_spill_{pid}_{nanos}_{seq}.bin"));
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_FLAG_DELETE_ON_CLOSE ensures Windows deletes the spill file on close/crash.
                opts.custom_flags(0x0400_0000);
            }
            match opts.open(&path) {
                Ok(file) => {
                    #[cfg(unix)]
                    let _ = fs::remove_file(&path);
                    return Ok(Self {
                        path,
                        writer: Some(BufWriter::new(file)),
                    });
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique child spill file",
        ))
    }

    pub(crate) fn write_fault(&mut self, fault: &PluginFaultSummary) -> io::Result<()> {
        let w = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("child spill writer already consumed"))?;
        w.write_all(&[TAG_FAULT])?;
        write_str(w, &fault.plugin_id)?;
        write_u64(w, fault.fault_count)?;
        w.write_all(&[u8::from(fault.disabled_faulted)])?;
        write_opt_str(w, fault.last_error.as_deref())
    }

    pub(crate) fn write_finding(&mut self, record: &FindingRecord) -> io::Result<()> {
        let w = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("child spill writer already consumed"))?;
        w.write_all(&[TAG_FINDING])?;
        write_u64(w, record.object_id)?;
        write_u16(w, record.detector_id.as_u16())?;
        write_u16(w, record.severity.as_u16())?;
        write_u32(w, record.flags.bits())?;
        w.write_all(record.value_hmac.as_bytes())?;
        write_str(w, record.masked_preview.as_str())?;
        write_str(w, &record.locator.source_uri)?;
        let seg_count = u32::try_from(record.locator.segments.len())
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "too many locator segments"))?;
        write_u32(w, seg_count)?;
        for seg in &record.locator.segments {
            write_segment(w, seg)?;
        }
        write_u16(w, record.confidence_bp)?;
        write_str(w, &record.detector_key)?;
        w.write_all(&[encode_normalizer(record.normalizer)])?;
        write_u16(w, record.normalizer_version)?;
        write_opt_str(w, record.raw_value.as_deref())?;
        write_opt_str(w, record.sanitized_context.as_deref())
    }

    pub(crate) fn drain<E, F>(mut self, mut on_item: F) -> Result<(), E>
    where
        E: From<io::Error>,
        F: FnMut(SpilledChildItem) -> Result<(), E>,
    {
        let mut writer = self
            .writer
            .take()
            .ok_or_else(|| E::from(io::Error::other("child spill writer already consumed")))?;
        writer.flush()?;
        let mut file = writer
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::new(file);

        let mut tag = [0u8; 1];
        loop {
            match reader.read_exact(&mut tag) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
                Err(err) => return Err(E::from(err)),
            }
            let item = match tag[0] {
                TAG_FAULT => SpilledChildItem::Fault(read_fault(&mut reader)?),
                TAG_FINDING => SpilledChildItem::Finding(read_finding(&mut reader)?),
                other => {
                    return Err(E::from(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("unknown child spill tag {other}"),
                    )));
                }
            };
            on_item(item)?;
        }
        Ok(())
    }
}

impl Drop for ChildSpillFile {
    fn drop(&mut self) {
        drop(self.writer.take());
        let _ = fs::remove_file(&self.path);
    }
}

fn write_u16(w: &mut impl Write, v: u16) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u32(w: &mut impl Write, v: u32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u64(w: &mut impl Write, v: u64) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_str(w: &mut impl Write, s: &str) -> io::Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "string exceeds u32 length"))?;
    write_u32(w, len)?;
    w.write_all(s.as_bytes())
}

fn write_opt_str(w: &mut impl Write, s: Option<&str>) -> io::Result<()> {
    match s {
        Some(text) => {
            w.write_all(&[1])?;
            write_str(w, text)
        }
        None => w.write_all(&[0]),
    }
}

fn read_u8(r: &mut impl Read) -> io::Result<u8> {
    let mut buf = [0u8; 1];
    r.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn read_u16(r: &mut impl Read) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64(r: &mut impl Read) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn read_str(r: &mut impl Read) -> io::Result<String> {
    let len = usize::try_from(read_u32(r)?)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "string length overflow"))?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|err| io::Error::new(ErrorKind::InvalidData, err))
}

fn read_opt_str(r: &mut impl Read) -> io::Result<Option<String>> {
    match read_u8(r)? {
        0 => Ok(None),
        1 => read_str(r).map(Some),
        other => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid option tag {other}"),
        )),
    }
}

fn write_segment(w: &mut impl Write, seg: &LocatorSegment) -> io::Result<()> {
    match seg {
        LocatorSegment::FileByteRange { start, end } => {
            w.write_all(&[SEG_FILE_BYTE_RANGE])?;
            write_u64(w, *start)?;
            write_u64(w, *end)
        }
        LocatorSegment::ArchiveEntry { path } => {
            w.write_all(&[SEG_ARCHIVE_ENTRY])?;
            write_str(w, path)
        }
        LocatorSegment::DocumentPage { page } => {
            w.write_all(&[SEG_DOCUMENT_PAGE])?;
            write_u32(w, *page)
        }
        LocatorSegment::SpreadsheetCell { sheet, row, col } => {
            w.write_all(&[SEG_SPREADSHEET_CELL])?;
            write_str(w, sheet)?;
            write_u32(w, *row)?;
            write_u32(w, *col)
        }
        LocatorSegment::DbCell {
            table,
            pk_hash,
            column,
        } => {
            w.write_all(&[SEG_DB_CELL])?;
            write_str(w, table)?;
            w.write_all(pk_hash)?;
            write_str(w, column)
        }
        LocatorSegment::JsonPath { path } => {
            w.write_all(&[SEG_JSON_PATH])?;
            write_str(w, path)
        }
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            byte_range,
        } => {
            w.write_all(&[SEG_DB_RECORD])?;
            write_opt_str(w, schema.as_deref())?;
            write_str(w, table)?;
            write_str(w, row_locator)?;
            write_str(w, column)?;
            match byte_range {
                Some((start, end)) => {
                    w.write_all(&[1])?;
                    write_u64(w, *start)?;
                    write_u64(w, *end)
                }
                None => w.write_all(&[0]),
            }
        }
        LocatorSegment::Utf8Span { start, end } => {
            w.write_all(&[SEG_UTF8_SPAN])?;
            write_u64(w, *start)?;
            write_u64(w, *end)
        }
    }
}

fn read_segment(r: &mut impl Read) -> io::Result<LocatorSegment> {
    match read_u8(r)? {
        SEG_FILE_BYTE_RANGE => Ok(LocatorSegment::FileByteRange {
            start: read_u64(r)?,
            end: read_u64(r)?,
        }),
        SEG_ARCHIVE_ENTRY => Ok(LocatorSegment::ArchiveEntry { path: read_str(r)? }),
        SEG_DOCUMENT_PAGE => Ok(LocatorSegment::DocumentPage { page: read_u32(r)? }),
        SEG_SPREADSHEET_CELL => Ok(LocatorSegment::SpreadsheetCell {
            sheet: read_str(r)?,
            row: read_u32(r)?,
            col: read_u32(r)?,
        }),
        SEG_DB_CELL => {
            let table = read_str(r)?;
            let mut pk_hash = [0u8; 16];
            r.read_exact(&mut pk_hash)?;
            let column = read_str(r)?;
            Ok(LocatorSegment::DbCell {
                table,
                pk_hash,
                column,
            })
        }
        SEG_JSON_PATH => Ok(LocatorSegment::JsonPath { path: read_str(r)? }),
        SEG_DB_RECORD => {
            let schema = read_opt_str(r)?;
            let table = read_str(r)?;
            let row_locator = read_str(r)?;
            let column = read_str(r)?;
            let byte_range = match read_u8(r)? {
                0 => None,
                1 => Some((read_u64(r)?, read_u64(r)?)),
                other => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("invalid DbRecord byte_range tag {other}"),
                    ));
                }
            };
            Ok(LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                byte_range,
            })
        }
        SEG_UTF8_SPAN => Ok(LocatorSegment::Utf8Span {
            start: read_u64(r)?,
            end: read_u64(r)?,
        }),
        other => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unknown locator segment tag {other}"),
        )),
    }
}

const fn encode_normalizer(normalizer: Normalizer) -> u8 {
    match normalizer {
        Normalizer::Raw => 0,
        Normalizer::DigitsOnly => 1,
        Normalizer::AsciiLower => 2,
        Normalizer::TrimWhitespace => 3,
        Normalizer::StripSeparators => 4,
        Normalizer::StripSeparatorsLower => 5,
        Normalizer::UnicodeLowerCollapseWs => 6,
    }
}

fn decode_normalizer(byte: u8) -> io::Result<Normalizer> {
    match byte {
        0 => Ok(Normalizer::Raw),
        1 => Ok(Normalizer::DigitsOnly),
        2 => Ok(Normalizer::AsciiLower),
        3 => Ok(Normalizer::TrimWhitespace),
        4 => Ok(Normalizer::StripSeparators),
        5 => Ok(Normalizer::StripSeparatorsLower),
        6 => Ok(Normalizer::UnicodeLowerCollapseWs),
        other => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unknown normalizer tag {other}"),
        )),
    }
}

fn read_fault(r: &mut impl Read) -> io::Result<PluginFaultSummary> {
    let plugin_id = read_str(r)?;
    let fault_count = read_u64(r)?;
    let disabled_faulted = read_u8(r)? != 0;
    let last_error = read_opt_str(r)?;
    Ok(PluginFaultSummary {
        plugin_id,
        fault_count,
        disabled_faulted,
        last_error,
    })
}

fn read_finding(r: &mut impl Read) -> io::Result<FindingRecord> {
    let object_id = read_u64(r)?;
    let detector_id = DetectorId(read_u16(r)?);
    let severity_u16 = read_u16(r)?;
    let severity = Severity::from_u16(severity_u16).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid severity {severity_u16}"),
        )
    })?;
    let flags = FindingFlags::from_bits_retain(read_u32(r)?);
    let mut hmac_bytes = [0u8; 32];
    r.read_exact(&mut hmac_bytes)?;
    let masked_preview = MaskedPreview::new(read_str(r)?);
    let source_uri = read_str(r)?;
    let seg_count = usize::try_from(read_u32(r)?)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "segment count overflow"))?;
    let mut segments = Vec::with_capacity(seg_count);
    for _ in 0..seg_count {
        segments.push(read_segment(r)?);
    }
    let confidence_bp = read_u16(r)?;
    let detector_key = read_str(r)?;
    let normalizer = decode_normalizer(read_u8(r)?)?;
    let normalizer_version = read_u16(r)?;
    let raw_value = read_opt_str(r)?;
    let sanitized_context = read_opt_str(r)?;

    Ok(FindingRecord {
        object_id,
        detector_id,
        severity,
        flags,
        value_hmac: Hmac256(hmac_bytes),
        masked_preview,
        locator: Locator::new(source_uri, segments),
        confidence_bp,
        detector_key,
        normalizer,
        normalizer_version,
        raw_value,
        sanitized_context,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_unlinks_path_on_unix_and_roundtrips_db_record() {
        let mut spill = ChildSpillFile::create().expect("create spill file");
        #[cfg(unix)]
        assert!(
            !spill.path.exists(),
            "spill path {} must be unlinked immediately after open on Unix",
            spill.path.display()
        );

        let rec = FindingRecord {
            object_id: 7,
            detector_id: DetectorId(2),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: Hmac256([0x3C; 32]),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::new(
                "postgres://db/billing",
                vec![LocatorSegment::DbRecord {
                    schema: Some(String::from("billing")),
                    table: String::from("invoices"),
                    row_locator: String::from("rowid=42"),
                    column: String::from("notes"),
                    byte_range: Some((12, 31)),
                }],
            ),
            confidence_bp: 9000,
            detector_key: String::from("pii.email"),
            normalizer: Normalizer::Raw,
            normalizer_version: 1,
            raw_value: None,
            sanitized_context: None,
        };
        spill.write_finding(&rec).expect("write DbRecord finding");

        let mut drained = Vec::new();
        spill
            .drain::<io::Error, _>(|item| {
                if let SpilledChildItem::Finding(f) = item {
                    drained.push(f);
                }
                Ok(())
            })
            .expect("drain spill");
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].locator, rec.locator);
    }
}

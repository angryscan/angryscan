//! Epochal per-worker `zstd`-compressed occurrence segments (`occ_e{epoch}_w{tid}.seg`)
//! and safe cross-platform random-access reading via `pread` / `seek_read`.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use ads_sink::{FindingRecord, SinkError};
use ads_types::Hmac256;
use serde::{Deserialize, Serialize};
use zstd::bulk::{Compressor, Decompressor};
use zstd::dict::{DecoderDictionary, EncoderDictionary};

/// Target uncompressed payload threshold (~64 KiB) before flushing a `zstd` frame.
pub const OCC_TARGET_FRAME_BYTES: usize = 64 * 1024;

/// Safety cap for decompressing a single `occ` frame (64 MiB).
const MAX_OCC_FRAME_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Safety cap for compressed `occ` frame size before buffer allocation (65 MiB).
pub const MAX_OCC_FRAME_COMPRESSED_BYTES: u32 = 65 * 1024 * 1024;

/// Default zstd compression level for `occ` frames.
const OCC_ZSTD_LEVEL: i32 = 3;

/// Deterministic raw-content mini-dictionary shared across all epochs and workers.
const OCC_RAW_DICTIONARY_V1: &[u8] = b"\
object_id detector_id severity flags value_hmac masked_preview locator \
source_uri segments confidence_bp detector_key normalizer normalizer_version \
raw_value sanitized_context FileByteRange ArchiveEntry DocumentPage \
SpreadsheetCell DbCell JsonPath start end path page sheet row col table \
pk_hash column Raw DigitsOnly AsciiLower TrimWhitespace StripSeparators \
StripSeparatorsLower UnicodeLowerCollapseWs file:/// stdin://- \
ru.inn.10 ru.inn.12 ru.snils ru.passport ru.phone ru.email card.pan \
secret.aws secret.jwt secret.private_key pii financial credential \
**** [REDACTED] low medium high critical";

/// Builds the shared `zstd` encoder dictionary.
#[must_use]
pub(crate) fn build_encoder_dictionary() -> Arc<EncoderDictionary<'static>> {
    Arc::new(EncoderDictionary::copy(
        OCC_RAW_DICTIONARY_V1,
        OCC_ZSTD_LEVEL,
    ))
}

/// Builds the shared `zstd` decoder dictionary.
#[must_use]
pub(crate) fn build_decoder_dictionary() -> Arc<DecoderDictionary<'static>> {
    Arc::new(DecoderDictionary::copy(OCC_RAW_DICTIONARY_V1))
}

/// Canonical filename for a per-worker epochal `occ` segment.
#[must_use]
pub(crate) fn segment_filename(epoch: u32, worker_id: u16) -> String {
    format!("occ_e{epoch}_w{worker_id}.seg")
}

/// Compact reference to a single compressed `zstd` frame inside `occ_e{epoch}_w{worker_id}.seg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OccFrameRef {
    /// Store epoch in which this frame was written.
    pub epoch: u32,
    /// Logical worker ID that wrote this frame.
    pub worker_id: u16,
    /// Byte offset of the `zstd` frame inside `occ_e{epoch}_w{worker_id}.seg`.
    pub offset: u64,
    /// Compressed byte length of the `zstd` frame.
    pub compressed_len: u32,
}

/// Per-worker writer for `occ/occ_e{epoch}_w{worker_id}.seg`.
pub struct OccSegmentWriter {
    seg_path: PathBuf,
    epoch: u32,
    worker_id: u16,
    file: Option<File>,
    current_offset: u64,
    compressor: Compressor<'static>,
    raw_scratch: Vec<u8>,
}

impl std::fmt::Debug for OccSegmentWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OccSegmentWriter")
            .field("seg_path", &self.seg_path)
            .field("epoch", &self.epoch)
            .field("worker_id", &self.worker_id)
            .field("current_offset", &self.current_offset)
            .finish_non_exhaustive()
    }
}

impl OccSegmentWriter {
    /// Creates a new per-worker segment writer for `(epoch, worker_id)` inside `occ_dir`.
    pub fn new(
        occ_dir: &Path,
        epoch: u32,
        worker_id: u16,
        dict: &EncoderDictionary<'static>,
    ) -> Result<Self, SinkError> {
        let compressor = Compressor::with_prepared_dictionary(dict)
            .map_err(|err| SinkError::Io(err.to_string()))?;
        Ok(Self {
            seg_path: occ_dir.join(segment_filename(epoch, worker_id)),
            epoch,
            worker_id,
            file: None,
            current_offset: 0,
            compressor,
            raw_scratch: Vec::with_capacity(OCC_TARGET_FRAME_BYTES + 4096),
        })
    }

    fn ensure_file(&mut self) -> Result<&mut File, SinkError> {
        if self.file.is_none() {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&self.seg_path)?;
            let end_offset = file.seek(SeekFrom::End(0))?;
            self.current_offset = end_offset;
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("file initialized above"))
    }

    /// Serializes and compresses `findings` into a single `zstd` frame and appends it to disk.
    ///
    /// Returns `Ok(None)` if `findings` is empty; otherwise returns the resulting [`OccFrameRef`]
    /// and the distinct `object_id`s contained in the frame.
    pub fn write_frame(
        &mut self,
        findings: &[FindingRecord],
    ) -> Result<Option<(OccFrameRef, Vec<u64>)>, SinkError> {
        if findings.is_empty() {
            return Ok(None);
        }

        self.raw_scratch.clear();
        let mut object_ids = Vec::with_capacity(findings.len());
        for record in findings {
            encode_record_framed(&mut self.raw_scratch, record)?;
            object_ids.push(record.object_id);
        }
        object_ids.sort_unstable();
        object_ids.dedup();

        let compressed = self
            .compressor
            .compress(&self.raw_scratch)
            .map_err(|err| SinkError::Io(err.to_string()))?;
        let compressed_len = u32::try_from(compressed.len())
            .map_err(|_| SinkError::Io(String::from("compressed occ frame exceeds u32")))?;

        let offset = {
            let _ = self.ensure_file()?;
            let offset = self.current_offset;
            let file = self.file.as_mut().expect("file initialized above");
            if let Err(err) = file.write_all(&compressed) {
                let _ = file.set_len(offset);
                let _ = file.seek(SeekFrom::Start(offset));
                return Err(SinkError::from(err));
            }
            offset
        };
        self.current_offset = offset
            .checked_add(u64::from(compressed_len))
            .ok_or_else(|| SinkError::Io(String::from("occ segment offset overflow")))?;

        let frame_ref = OccFrameRef {
            epoch: self.epoch,
            worker_id: self.worker_id,
            offset,
            compressed_len,
        };
        Ok(Some((frame_ref, object_ids)))
    }

    /// Syncs the underlying segment file if it has been opened.
    pub fn sync(&self) -> Result<(), SinkError> {
        if let Some(file) = &self.file {
            file.sync_all()?;
        }
        Ok(())
    }
}

/// Cached random-access reader for `occ/occ_e{epoch}_w{worker_id}.seg` across all epochs.
pub struct OccSegmentReader {
    occ_dir: PathBuf,
    decoder_dict: Arc<DecoderDictionary<'static>>,
    open_files: Mutex<HashMap<(u32, u16), Arc<File>>>,
}

impl std::fmt::Debug for OccSegmentReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OccSegmentReader")
            .field("occ_dir", &self.occ_dir)
            .finish_non_exhaustive()
    }
}

impl OccSegmentReader {
    /// Creates a new segment reader rooted at `occ_dir`.
    #[must_use]
    pub fn new(occ_dir: &Path) -> Self {
        Self::with_dictionary(occ_dir, build_decoder_dictionary())
    }

    /// Creates a new segment reader sharing a prebuilt [`DecoderDictionary`].
    #[must_use]
    pub(crate) fn with_dictionary(
        occ_dir: &Path,
        decoder_dict: Arc<DecoderDictionary<'static>>,
    ) -> Self {
        Self {
            occ_dir: occ_dir.to_path_buf(),
            decoder_dict,
            open_files: Mutex::new(HashMap::new()),
        }
    }

    fn get_or_open(&self, epoch: u32, worker_id: u16) -> Result<Arc<File>, SinkError> {
        {
            let cache = self
                .open_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = cache.get(&(epoch, worker_id)) {
                return Ok(Arc::clone(existing));
            }
        }

        let path = self.occ_dir.join(segment_filename(epoch, worker_id));
        let opened = Arc::new(File::open(path)?);
        let mut cache = self
            .open_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = cache
            .entry((epoch, worker_id))
            .or_insert_with(|| Arc::clone(&opened));
        Ok(Arc::clone(entry))
    }

    fn try_for_each_object_record<F>(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
        mut on_record: F,
    ) -> Result<(), SinkError>
    where
        F: FnMut(FindingRecord) -> Result<(), SinkError>,
    {
        if refs.is_empty() {
            return Ok(());
        }

        let mut decompressor = Decompressor::with_prepared_dictionary(&self.decoder_dict)
            .map_err(|err| SinkError::Io(err.to_string()))?;
        let mut seen = HashSet::with_capacity(refs.len());
        let mut compressed = Vec::new();

        for &frame_ref in refs {
            if !seen.insert(frame_ref) {
                continue;
            }
            if frame_ref.compressed_len > MAX_OCC_FRAME_COMPRESSED_BYTES {
                return Err(SinkError::Io(format!(
                    "occ frame compressed_len {} exceeds MAX_OCC_FRAME_COMPRESSED_BYTES ({MAX_OCC_FRAME_COMPRESSED_BYTES})",
                    frame_ref.compressed_len
                )));
            }
            let file = self.get_or_open(frame_ref.epoch, frame_ref.worker_id)?;
            let file_len = file.metadata()?.len();
            let end_offset = frame_ref
                .offset
                .checked_add(u64::from(frame_ref.compressed_len))
                .ok_or_else(|| SinkError::Io(String::from("occ frame offset overflow")))?;
            if end_offset > file_len {
                return Err(SinkError::Io(format!(
                    "occ frame range {}..{end_offset} exceeds segment length {file_len}",
                    frame_ref.offset
                )));
            }
            let len = usize::try_from(frame_ref.compressed_len)
                .map_err(|_| SinkError::Io(String::from("frame length exceeds usize")))?;
            compressed.resize(len, 0);
            read_exact_at_file(&file, &mut compressed, frame_ref.offset)?;

            let decompressed = decompressor
                .decompress(&compressed, MAX_OCC_FRAME_UNCOMPRESSED_BYTES)
                .map_err(|err| SinkError::Io(err.to_string()))?;

            decode_records_try_for_each(&decompressed, object_id, &mut on_record)?;
        }

        Ok(())
    }

    fn for_each_object_record<F>(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
        mut on_record: F,
    ) -> Result<(), SinkError>
    where
        F: FnMut(FindingRecord),
    {
        self.try_for_each_object_record(object_id, refs, |record| {
            on_record(record);
            Ok(())
        })
    }

    /// Reads and decodes findings belonging to `object_id` across `refs`.
    pub fn read_object_findings(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
    ) -> Result<Vec<FindingRecord>, SinkError> {
        let mut out = Vec::new();
        self.for_each_object_record(object_id, refs, |record| out.push(record))?;
        Ok(out)
    }

    /// Streams `value_hmac` for each finding belonging to `object_id` across `refs`
    /// without materializing the full findings list in memory.
    pub fn for_each_object_hmac<F>(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
        mut f: F,
    ) -> Result<(), SinkError>
    where
        F: FnMut(Hmac256),
    {
        self.for_each_object_record(object_id, refs, |record| f(record.value_hmac))
    }

    /// Fallibly streams `value_hmac` for each finding belonging to `object_id` across `refs`,
    /// short-circuiting on the first callback error.
    pub fn try_for_each_object_hmac<F>(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
        mut f: F,
    ) -> Result<(), SinkError>
    where
        F: FnMut(Hmac256) -> Result<(), SinkError>,
    {
        self.try_for_each_object_record(object_id, refs, |record| f(record.value_hmac))
    }
}

fn encode_record_framed(buf: &mut Vec<u8>, record: &FindingRecord) -> Result<(), SinkError> {
    let header_pos = buf.len();
    buf.extend_from_slice(&[0u8; 4]);
    ciborium::into_writer(record, &mut *buf).map_err(|err| SinkError::Io(err.to_string()))?;
    let payload_len = buf.len() - header_pos - 4;
    let payload_len_u32 = u32::try_from(payload_len)
        .map_err(|_| SinkError::Io(String::from("FindingRecord exceeds u32 length")))?;
    buf[header_pos..header_pos + 4].copy_from_slice(&payload_len_u32.to_le_bytes());
    Ok(())
}

fn decode_records_try_for_each<F>(
    frame_bytes: &[u8],
    object_id: u64,
    on_record: &mut F,
) -> Result<(), SinkError>
where
    F: FnMut(FindingRecord) -> Result<(), SinkError>,
{
    let mut cursor = frame_bytes;
    while !cursor.is_empty() {
        if cursor.len() < 4 {
            return Err(SinkError::Io(String::from("truncated occ record length")));
        }
        let len = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
        cursor = &cursor[4..];
        if cursor.len() < len {
            return Err(SinkError::Io(String::from("truncated occ record payload")));
        }
        let (payload, rest) = cursor.split_at(len);
        cursor = rest;
        let record: FindingRecord =
            ciborium::from_reader(payload).map_err(|err| SinkError::Io(err.to_string()))?;
        if record.object_id == object_id {
            on_record(record)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> Result<(), SinkError> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)?;
    Ok(())
}

#[cfg(windows)]
fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> Result<(), SinkError> {
    use std::os::windows::fs::FileExt;
    let mut read = 0usize;
    while read < buf.len() {
        let n = file.seek_read(&mut buf[read..], offset + read as u64)?;
        if n == 0 {
            return Err(SinkError::from(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading occ frame",
            )));
        }
        read += n;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> Result<(), SinkError> {
    use std::io::Read;
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buf)?;
    Ok(())
}

/// Estimates uncompressed serialized size of a [`FindingRecord`] for the 64 KiB frame threshold.
#[must_use]
pub(crate) fn estimate_record_uncompressed_bytes(record: &FindingRecord) -> usize {
    let mut batch_probe = 128usize;
    batch_probe = batch_probe
        .saturating_add(record.masked_preview.as_str().len())
        .saturating_add(record.locator.source_uri.len())
        .saturating_add(record.detector_key.len())
        .saturating_add(record.raw_value.as_ref().map_or(0, String::len))
        .saturating_add(record.sanitized_context.as_ref().map_or(0, String::len))
        .saturating_add(record.locator.segments.len().saturating_mul(32));
    for seg in &record.locator.segments {
        match seg {
            ads_types::LocatorSegment::FileByteRange { .. }
            | ads_types::LocatorSegment::DocumentPage { .. } => {}
            ads_types::LocatorSegment::Utf8Span { .. } => {
                batch_probe = batch_probe.saturating_add(16);
            }
            ads_types::LocatorSegment::ArchiveEntry { path }
            | ads_types::LocatorSegment::JsonPath { path } => {
                batch_probe = batch_probe.saturating_add(path.len());
            }
            ads_types::LocatorSegment::SpreadsheetCell { sheet, .. } => {
                batch_probe = batch_probe.saturating_add(sheet.len());
            }
            ads_types::LocatorSegment::DbCell { table, column, .. } => {
                batch_probe = batch_probe
                    .saturating_add(table.len())
                    .saturating_add(column.len());
            }
            ads_types::LocatorSegment::DbRecord {
                schema,
                table,
                row_locator,
                column,
                byte_range,
            } => {
                batch_probe = batch_probe
                    .saturating_add(schema.as_ref().map_or(0, String::len))
                    .saturating_add(table.len())
                    .saturating_add(row_locator.len())
                    .saturating_add(column.len())
                    .saturating_add(if byte_range.is_some() { 16 } else { 0 });
            }
        }
    }
    batch_probe
}

#[cfg(test)]
mod tests {
    use ads_types::{
        DetectorId, FindingFlags, Hmac256, Locator, LocatorSegment, MaskedPreview,
        NORMALIZER_VERSION_V1, Normalizer, Severity,
    };

    use super::*;

    #[test]
    fn estimate_record_uncompressed_bytes_accounts_for_db_record_fields() {
        let base_record = FindingRecord {
            object_id: 1,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: Hmac256([0x11; 32]),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::new("postgres://db/billing", Vec::new()),
            confidence_bp: 9000,
            detector_key: String::from("pii.email"),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: None,
            sanitized_context: None,
        };
        let base_size = estimate_record_uncompressed_bytes(&base_record);

        let mut with_db_record = base_record;
        let schema = "billing_schema";
        let table = "invoices_table";
        let row_locator = "rowid=123456789";
        let column = "customer_notes";
        with_db_record.locator.segments = vec![LocatorSegment::DbRecord {
            schema: Some(String::from(schema)),
            table: String::from(table),
            row_locator: String::from(row_locator),
            column: String::from(column),
            byte_range: None,
        }];
        let db_size_no_range = estimate_record_uncompressed_bytes(&with_db_record);

        with_db_record.locator.segments = vec![LocatorSegment::DbRecord {
            schema: Some(String::from(schema)),
            table: String::from(table),
            row_locator: String::from(row_locator),
            column: String::from(column),
            byte_range: Some((10, 42)),
        }];
        let db_size = estimate_record_uncompressed_bytes(&with_db_record);
        let expected_min_delta =
            32 + schema.len() + table.len() + row_locator.len() + column.len() + 16;
        assert!(
            db_size >= base_size + expected_min_delta,
            "expected db_size ({db_size}) >= base_size ({base_size}) + {expected_min_delta}"
        );
        assert_eq!(db_size, db_size_no_range + 16);
    }

    #[test]
    fn estimate_record_uncompressed_bytes_accounts_for_utf8_span() {
        let base_record = FindingRecord {
            object_id: 2,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EXTERNAL_ANALYZER,
            value_hmac: Hmac256([0x22; 32]),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::new(
                "file:///doc.pdf",
                vec![LocatorSegment::DocumentPage { page: 1 }],
            ),
            confidence_bp: 9000,
            detector_key: String::from("ru.full_name"),
            normalizer: Normalizer::UnicodeLowerCollapseWs,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: None,
            sanitized_context: None,
        };
        let without_span = estimate_record_uncompressed_bytes(&base_record);

        let mut with_span = base_record;
        with_span
            .locator
            .segments
            .push(LocatorSegment::Utf8Span { start: 12, end: 34 });
        let with_span_bytes = estimate_record_uncompressed_bytes(&with_span);
        assert_eq!(with_span_bytes, without_span + 32 + 16);
    }

    #[test]
    fn for_each_object_hmac_streams_filtered_hmacs_across_frames_and_dedups_refs() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let enc = build_encoder_dictionary();
        let dec = build_decoder_dictionary();

        let make_rec = |object_id: u64, tag: u8| FindingRecord {
            object_id,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: Hmac256([tag; 32]),
            masked_preview: MaskedPreview::new("***"),
            locator: Locator::file_byte_range("file:///x.txt", 0, 4),
            confidence_bp: 9000,
            detector_key: String::from("pii.email"),
            normalizer: Normalizer::Raw,
            normalizer_version: NORMALIZER_VERSION_V1,
            raw_value: None,
            sanitized_context: None,
        };

        let mut w0 = OccSegmentWriter::new(tmp.path(), 0, 0, &enc).expect("w0");
        let (ref0, _) = w0
            .write_frame(&[make_rec(10, 0xAA), make_rec(99, 0xFF)])
            .expect("write f0")
            .expect("some f0");
        w0.sync().expect("sync w0");

        let mut w1 = OccSegmentWriter::new(tmp.path(), 1, 0, &enc).expect("w1");
        let (ref1, _) = w1
            .write_frame(&[make_rec(10, 0xBB), make_rec(10, 0xAA)])
            .expect("write f1")
            .expect("some f1");
        w1.sync().expect("sync w1");

        let reader = OccSegmentReader::with_dictionary(tmp.path(), dec);
        let mut hmacs = Vec::new();
        // Include duplicate ref0 to verify frame deduplication.
        reader
            .for_each_object_hmac(10, &[ref0, ref0, ref1], |h| hmacs.push(h))
            .expect("for_each_object_hmac");
        assert_eq!(
            hmacs,
            vec![
                Hmac256([0xAA; 32]),
                Hmac256([0xBB; 32]),
                Hmac256([0xAA; 32])
            ]
        );
    }
}

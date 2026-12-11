//! Segment codec (`distinct/p{00..63}.seg`, `distinct/index.bin`) and bounds-checked segment reader.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ads_sink::SinkError;
use ads_types::{DetectorId, Hmac256, MaskedPreview, Severity};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::{
    DISTINCT_PARTITIONS, DistinctIndexSummary, DistinctPartitionMeta, MAX_DISTINCT_STRING_BYTES,
    StoredDistinctValue, distinct_partition, persist_temp_file, read_and_crc, write_and_crc,
};

const DISTINCT_SEG_MAGIC: &[u8; 8] = b"ADSDSP01";
const DISTINCT_INDEX_MAGIC: &[u8; 8] = b"ADSDIX01";
const DISTINCT_SEG_HEADER_LEN: usize = 28;
const DISTINCT_SEG_HEADER_BYTES: u64 = 28;
const DISTINCT_ENTRY_FIXED_BYTES: u64 = 64;
const MAX_DISTINCT_BITMAP_BYTES: u32 = 64 * 1024 * 1024;

fn write_all_opt_crc<W: Write>(
    writer: &mut W,
    crc: Option<&mut u32>,
    bytes: &[u8],
) -> Result<(), SinkError> {
    if let Some(c) = crc {
        write_and_crc(writer, c, bytes)
    } else {
        writer.write_all(bytes)?;
        Ok(())
    }
}

pub(super) fn write_stored_distinct_fields<W: Write>(
    writer: &mut W,
    mut crc: Option<&mut u32>,
    value: &StoredDistinctValue,
    bitmap_scratch: &mut Vec<u8>,
) -> Result<u64, SinkError> {
    bitmap_scratch.clear();
    value.object_row_ids.serialize_into(&mut *bitmap_scratch)?;

    let det_bytes = value.detector_key.as_bytes();
    let det_len = u32::try_from(det_bytes.len())
        .map_err(|_| SinkError::Io(String::from("detector_key exceeds u32")))?;
    let prev_bytes = value.masked_preview.as_str().as_bytes();
    let prev_len = u32::try_from(prev_bytes.len())
        .map_err(|_| SinkError::Io(String::from("masked_preview exceeds u32")))?;
    let bmp_len = u32::try_from(bitmap_scratch.len())
        .map_err(|_| SinkError::Io(String::from("RoaringBitmap exceeds u32")))?;

    write_all_opt_crc(writer, crc.as_deref_mut(), &value.value_hmac.0)?;
    write_all_opt_crc(
        writer,
        crc.as_deref_mut(),
        &value.detector_id.0.to_le_bytes(),
    )?;
    write_all_opt_crc(
        writer,
        crc.as_deref_mut(),
        &value.severity.as_u16().to_le_bytes(),
    )?;
    write_all_opt_crc(
        writer,
        crc.as_deref_mut(),
        &value.total_count.to_le_bytes(),
    )?;
    write_all_opt_crc(
        writer,
        crc.as_deref_mut(),
        &value.affected_object_count.to_le_bytes(),
    )?;
    write_all_opt_crc(writer, crc.as_deref_mut(), &det_len.to_le_bytes())?;
    write_all_opt_crc(writer, crc.as_deref_mut(), &prev_len.to_le_bytes())?;
    write_all_opt_crc(writer, crc.as_deref_mut(), &bmp_len.to_le_bytes())?;
    write_all_opt_crc(writer, crc.as_deref_mut(), det_bytes)?;
    write_all_opt_crc(writer, crc.as_deref_mut(), prev_bytes)?;
    write_all_opt_crc(writer, crc, bitmap_scratch)?;

    let entry_len = DISTINCT_ENTRY_FIXED_BYTES
        .saturating_add(det_bytes.len() as u64)
        .saturating_add(prev_bytes.len() as u64)
        .saturating_add(bitmap_scratch.len() as u64);
    Ok(entry_len)
}

pub(super) struct DistinctSegmentWriter {
    dest_path: PathBuf,
    partition: u8,
    writer: BufWriter<NamedTempFile>,
    entry_offsets: Vec<u64>,
    current_offset: u64,
    total_occurrences: u64,
    bitmap_scratch: Vec<u8>,
}

impl DistinctSegmentWriter {
    pub(super) fn create(distinct_dir: &Path, partition: usize) -> Result<Self, SinkError> {
        let part_u8 = u8::try_from(partition)
            .map_err(|_| SinkError::Io(format!("invalid distinct partition {partition}")))?;
        let dest_path = distinct_dir.join(format!("p{partition:02}.seg"));
        let tmp = NamedTempFile::new_in(distinct_dir)?;
        let mut writer = BufWriter::new(tmp);
        writer.write_all(&[0u8; DISTINCT_SEG_HEADER_LEN])?;
        Ok(Self {
            dest_path,
            partition: part_u8,
            writer,
            entry_offsets: Vec::new(),
            current_offset: DISTINCT_SEG_HEADER_BYTES,
            total_occurrences: 0,
            bitmap_scratch: Vec::with_capacity(256),
        })
    }

    pub(super) fn write_entry(&mut self, value: &StoredDistinctValue) -> Result<(), SinkError> {
        self.entry_offsets.push(self.current_offset);
        let entry_len = write_stored_distinct_fields(
            &mut self.writer,
            None,
            value,
            &mut self.bitmap_scratch,
        )?;
        self.current_offset = self
            .current_offset
            .checked_add(entry_len)
            .ok_or_else(|| SinkError::Io(String::from("distinct segment offset overflow")))?;
        self.total_occurrences = self.total_occurrences.saturating_add(value.total_count);
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<DistinctPartitionMeta, SinkError> {
        let index_offset = self.current_offset;
        let entry_count = u64::try_from(self.entry_offsets.len())
            .map_err(|_| SinkError::Io(String::from("entry_count exceeds u64")))?;
        for &off in &self.entry_offsets {
            self.writer.write_all(&off.to_le_bytes())?;
        }
        self.writer.flush()?;

        let mut tmp = self
            .writer
            .into_inner()
            .map_err(|err| SinkError::Io(err.error().to_string()))?;

        let mut header = [0u8; DISTINCT_SEG_HEADER_LEN];
        header[0..8].copy_from_slice(DISTINCT_SEG_MAGIC);
        header[8] = self.partition;
        header[12..20].copy_from_slice(&entry_count.to_le_bytes());
        header[20..28].copy_from_slice(&index_offset.to_le_bytes());

        tmp.as_file_mut().seek(SeekFrom::Start(0))?;
        tmp.as_file_mut().write_all(&header)?;
        persist_temp_file(tmp, &self.dest_path)?;

        let segment_bytes = entry_count
            .checked_mul(8)
            .and_then(|bytes| index_offset.checked_add(bytes))
            .ok_or_else(|| SinkError::Io(String::from("segment_bytes overflow")))?;
        Ok(DistinctPartitionMeta {
            partition: self.partition,
            distinct_count: entry_count,
            total_occurrences: self.total_occurrences,
            segment_bytes,
            data_offset: DISTINCT_SEG_HEADER_BYTES,
            index_offset,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DistinctIndexFile {
    committed_object_count: u64,
    summary: DistinctIndexSummary,
}

pub(super) fn write_distinct_index(
    distinct_dir: &Path,
    summary: &DistinctIndexSummary,
    committed_object_count: u64,
) -> Result<(), SinkError> {
    let record = DistinctIndexFile {
        committed_object_count,
        summary: summary.clone(),
    };
    let mut payload = Vec::with_capacity(4096);
    ciborium::into_writer(&record, &mut payload).map_err(|err| SinkError::Io(err.to_string()))?;
    let crc = crc32c::crc32c(&payload);

    let tmp = NamedTempFile::new_in(distinct_dir)?;
    let mut writer = BufWriter::new(tmp);
    writer.write_all(DISTINCT_INDEX_MAGIC)?;
    writer.write_all(&crc.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    let tmp = writer
        .into_inner()
        .map_err(|err| SinkError::Io(err.error().to_string()))?;
    persist_temp_file(tmp, &distinct_dir.join("index.bin"))
}

pub(crate) fn read_distinct_index_with_meta(
    distinct_dir: &Path,
) -> Result<(DistinctIndexSummary, u64), SinkError> {
    let path = distinct_dir.join("index.bin");
    let bytes = fs::read(&path)?;
    if bytes.len() < 12 {
        return Err(SinkError::Io(format!(
            "distinct/index.bin {} is truncated",
            path.display()
        )));
    }
    if &bytes[0..8] != DISTINCT_INDEX_MAGIC {
        return Err(SinkError::Io(format!(
            "invalid magic in distinct/index.bin {}",
            path.display()
        )));
    }
    let expected_crc = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    let payload = &bytes[12..];
    if crc32c::crc32c(payload) != expected_crc {
        return Err(SinkError::Io(format!(
            "CRC32C mismatch in distinct/index.bin {}",
            path.display()
        )));
    }
    let file: DistinctIndexFile =
        ciborium::from_reader(payload).map_err(|err| SinkError::Io(err.to_string()))?;
    Ok((file.summary, file.committed_object_count))
}

pub(crate) fn read_distinct_index(distinct_dir: &Path) -> Result<DistinctIndexSummary, SinkError> {
    let (summary, _) = read_distinct_index_with_meta(distinct_dir)?;
    Ok(summary)
}

/// Validates `distinct/index.bin` (magic + CRC32C) and all 64 `distinct/p{00..63}.seg` headers/lengths.
/// Returns `Some((summary, committed_object_count))` when intact, `None` when absent or corrupt.
pub(crate) fn verify_distinct_store_intact(
    distinct_dir: &Path,
) -> Option<(DistinctIndexSummary, u64)> {
    if !distinct_dir.join("index.bin").is_file() {
        return None;
    }
    let Ok((summary, committed_object_count)) = read_distinct_index_with_meta(distinct_dir) else {
        return None;
    };
    if summary.partitions.len() != DISTINCT_PARTITIONS {
        return None;
    }
    for (p, meta) in summary.partitions.iter().enumerate() {
        if usize::from(meta.partition) != p {
            return None;
        }
        let seg_path = distinct_dir.join(format!("p{p:02}.seg"));
        let Ok(mut file) = File::open(&seg_path) else {
            return None;
        };
        let Ok(header) = read_segment_header(&mut file, p) else {
            return None;
        };
        let Ok(file_meta) = file.metadata() else {
            return None;
        };
        if header.entry_count != meta.distinct_count || file_meta.len() != meta.segment_bytes {
            return None;
        }
    }
    Some((summary, committed_object_count))
}

struct SegmentHeader {
    entry_count: u64,
    index_offset: u64,
}

fn read_segment_header(file: &mut File, expected_partition: usize) -> Result<SegmentHeader, SinkError> {
    file.seek(SeekFrom::Start(0))?;
    let mut header = [0u8; DISTINCT_SEG_HEADER_LEN];
    file.read_exact(&mut header)?;
    if &header[0..8] != DISTINCT_SEG_MAGIC {
        return Err(SinkError::Io(String::from("invalid distinct segment magic")));
    }
    if usize::from(header[8]) != expected_partition {
        return Err(SinkError::Io(format!(
            "distinct segment partition mismatch: expected {expected_partition}, got {}",
            header[8]
        )));
    }
    let entry_count = u64::from_le_bytes(header[12..20].try_into().expect("8 bytes"));
    let index_offset = u64::from_le_bytes(header[20..28].try_into().expect("8 bytes"));
    let file_len = file.metadata()?.len();
    let index_bytes = entry_count
        .checked_mul(8)
        .ok_or_else(|| SinkError::Io(String::from("distinct segment entry_count overflow")))?;
    let expected_len = index_offset
        .checked_add(index_bytes)
        .ok_or_else(|| SinkError::Io(String::from("distinct segment length overflow")))?;
    if index_offset < DISTINCT_SEG_HEADER_BYTES || file_len != expected_len {
        return Err(SinkError::Io(String::from(
            "corrupt distinct segment length or index_offset",
        )));
    }
    let data_bytes = index_offset - DISTINCT_SEG_HEADER_BYTES;
    if entry_count > data_bytes / DISTINCT_ENTRY_FIXED_BYTES {
        return Err(SinkError::Io(String::from(
            "distinct segment entry_count exceeds data section bounds",
        )));
    }
    Ok(SegmentHeader {
        entry_count,
        index_offset,
    })
}

fn read_exact_opt_crc<R: Read>(
    reader: &mut R,
    crc: Option<&mut u32>,
    buf: &mut [u8],
) -> Result<(), SinkError> {
    if let Some(c) = crc {
        read_and_crc(reader, c, buf)
    } else {
        reader.read_exact(buf)?;
        Ok(())
    }
}

fn read_len_prefixed_string<R: Read>(
    reader: &mut R,
    crc: Option<&mut u32>,
    len: usize,
    field_name: &str,
) -> Result<String, SinkError> {
    let mut buf = vec![0u8; len];
    read_exact_opt_crc(reader, crc, &mut buf)?;
    String::from_utf8(buf)
        .map_err(|err| SinkError::Io(format!("invalid UTF-8 in {field_name}: {err}")))
}

fn read_segment_entry_at<R: Read>(
    reader: &mut R,
    remaining_data: u64,
) -> Result<(StoredDistinctValue, u64), SinkError> {
    read_segment_entry_at_opt_crc(reader, remaining_data, None)
}

pub(super) fn read_segment_entry_at_opt_crc<R: Read>(
    reader: &mut R,
    remaining_data: u64,
    mut crc: Option<&mut u32>,
) -> Result<(StoredDistinctValue, u64), SinkError> {
    if remaining_data < DISTINCT_ENTRY_FIXED_BYTES {
        return Err(SinkError::Io(String::from(
            "truncated distinct segment entry header",
        )));
    }

    let mut fixed = [0u8; 64];
    read_exact_opt_crc(reader, crc.as_deref_mut(), &mut fixed)?;

    let mut hmac = [0u8; 32];
    hmac.copy_from_slice(&fixed[0..32]);
    let detector_id = DetectorId(u16::from_le_bytes([fixed[32], fixed[33]]));
    let severity_raw = u16::from_le_bytes([fixed[34], fixed[35]]);
    let severity = Severity::from_u16(severity_raw)
        .ok_or_else(|| SinkError::Io(format!("invalid severity {severity_raw} in distinct seg")))?;
    let total_count = u64::from_le_bytes(fixed[36..44].try_into().expect("8 bytes"));
    let affected_object_count = u64::from_le_bytes(fixed[44..52].try_into().expect("8 bytes"));
    let det_len_u32 = u32::from_le_bytes(fixed[52..56].try_into().expect("4 bytes"));
    let prev_len_u32 = u32::from_le_bytes(fixed[56..60].try_into().expect("4 bytes"));
    let bmp_len_u32 = u32::from_le_bytes(fixed[60..64].try_into().expect("4 bytes"));

    if det_len_u32 > MAX_DISTINCT_STRING_BYTES
        || prev_len_u32 > MAX_DISTINCT_STRING_BYTES
        || bmp_len_u32 > MAX_DISTINCT_BITMAP_BYTES
    {
        return Err(SinkError::Io(String::from(
            "distinct segment field length exceeds safety limit",
        )));
    }

    let var_bytes = u64::from(det_len_u32)
        .saturating_add(u64::from(prev_len_u32))
        .saturating_add(u64::from(bmp_len_u32));
    let remaining_after_fixed = remaining_data - DISTINCT_ENTRY_FIXED_BYTES;
    if var_bytes > remaining_after_fixed {
        return Err(SinkError::Io(format!(
            "distinct segment entry payload ({var_bytes}) exceeds data bounds ({remaining_after_fixed})"
        )));
    }

    let det_len = usize::try_from(det_len_u32)
        .map_err(|_| SinkError::Io(String::from("detector_key length exceeds usize")))?;
    let prev_len = usize::try_from(prev_len_u32)
        .map_err(|_| SinkError::Io(String::from("masked_preview length exceeds usize")))?;
    let bmp_len = usize::try_from(bmp_len_u32)
        .map_err(|_| SinkError::Io(String::from("bitmap length exceeds usize")))?;

    let detector_key =
        read_len_prefixed_string(reader, crc.as_deref_mut(), det_len, "detector_key")?;
    let masked_preview_str =
        read_len_prefixed_string(reader, crc.as_deref_mut(), prev_len, "masked_preview")?;

    let mut bmp_buf = vec![0u8; bmp_len];
    read_exact_opt_crc(reader, crc, &mut bmp_buf)?;
    let object_row_ids = RoaringBitmap::deserialize_from(bmp_buf.as_slice())?;

    let consumed = DISTINCT_ENTRY_FIXED_BYTES.saturating_add(var_bytes);
    Ok((
        StoredDistinctValue {
            value_hmac: Hmac256(hmac),
            detector_id,
            detector_key,
            severity,
            masked_preview: MaskedPreview::new(masked_preview_str),
            total_count,
            affected_object_count,
            object_row_ids,
        },
        consumed,
    ))
}

fn read_offset_at(file: &mut File, header: &SegmentHeader, idx: u64) -> Result<u64, SinkError> {
    if idx >= header.entry_count {
        return Err(SinkError::Io(String::from(
            "distinct segment offset index out of bounds",
        )));
    }
    let table_offset = idx
        .checked_mul(8)
        .and_then(|delta| header.index_offset.checked_add(delta))
        .ok_or_else(|| SinkError::Io(String::from("distinct segment offset table overflow")))?;
    file.seek(SeekFrom::Start(table_offset))?;
    let mut buf = [0u8; 8];
    file.read_exact(&mut buf)?;
    let entry_off = u64::from_le_bytes(buf);
    if entry_off < DISTINCT_SEG_HEADER_BYTES
        || entry_off >= header.index_offset
        || header.index_offset - entry_off < DISTINCT_ENTRY_FIXED_BYTES
    {
        return Err(SinkError::Io(format!(
            "corrupt distinct segment entry offset {entry_off} (data range {DISTINCT_SEG_HEADER_BYTES}..{})",
            header.index_offset
        )));
    }
    Ok(entry_off)
}

/// Looks up all [`StoredDistinctValue`] entries matching `value_hmac` by reading ONLY
/// the single target partition `distinct/p{p:02}.seg` via binary search.
pub(crate) fn lookup_distinct_value_in_dir(
    distinct_dir: &Path,
    value_hmac: &Hmac256,
) -> Result<Vec<StoredDistinctValue>, SinkError> {
    let partition = distinct_partition(value_hmac);
    let path = distinct_dir.join(format!("p{partition:02}.seg"));
    let mut file = File::open(&path)?;
    let header = read_segment_header(&mut file, partition)?;
    if header.entry_count == 0 {
        return Ok(Vec::new());
    }

    let mut lo = 0u64;
    let mut hi = header.entry_count;
    let mut probe = [0u8; 32];
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry_off = read_offset_at(&mut file, &header, mid)?;
        file.seek(SeekFrom::Start(entry_off))?;
        file.read_exact(&mut probe)?;
        if probe < value_hmac.0 {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let mut out = Vec::new();
    let mut idx = lo;
    while idx < header.entry_count {
        let entry_off = read_offset_at(&mut file, &header, idx)?;
        file.seek(SeekFrom::Start(entry_off))?;
        file.read_exact(&mut probe)?;
        if probe != value_hmac.0 {
            break;
        }
        file.seek(SeekFrom::Start(entry_off))?;
        let remaining_data = header.index_offset - entry_off;
        let (entry, _) = read_segment_entry_at(&mut file, remaining_data)?;
        out.push(entry);
        idx += 1;
    }

    Ok(out)
}

/// Reads all [`StoredDistinctValue`] entries from a single partition `distinct/p{partition:02}.seg`.
pub(crate) fn read_distinct_partition_in_dir(
    distinct_dir: &Path,
    partition: usize,
) -> Result<Vec<StoredDistinctValue>, SinkError> {
    if partition >= DISTINCT_PARTITIONS {
        return Err(SinkError::Io(format!(
            "distinct partition {partition} out of range 0..{DISTINCT_PARTITIONS}"
        )));
    }
    let path = distinct_dir.join(format!("p{partition:02}.seg"));
    let mut file = File::open(&path)?;
    let header = read_segment_header(&mut file, partition)?;
    let cap = usize::try_from(header.entry_count).unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    file.seek(SeekFrom::Start(DISTINCT_SEG_HEADER_BYTES))?;
    let mut reader = BufReader::new(file);
    let mut remaining_data = header.index_offset - DISTINCT_SEG_HEADER_BYTES;
    for _ in 0..header.entry_count {
        let (entry, consumed) = read_segment_entry_at(&mut reader, remaining_data)?;
        remaining_data = remaining_data.saturating_sub(consumed);
        out.push(entry);
    }
    if remaining_data != 0 {
        return Err(SinkError::Io(String::from(
            "distinct segment has trailing unparsed bytes in data section",
        )));
    }
    Ok(out)
}

/// Iterates all 64 `distinct/p{00..63}.seg` partitions in order.
pub(crate) fn iter_distinct_values_in_dir(
    distinct_dir: &Path,
) -> Result<Vec<StoredDistinctValue>, SinkError> {
    let mut out = Vec::new();
    for p in 0..DISTINCT_PARTITIONS {
        let mut part = read_distinct_partition_in_dir(distinct_dir, p)?;
        out.append(&mut part);
    }
    Ok(out)
}

/// Streaming forward reader over a single sorted `distinct/p{partition:02}.seg` partition.
pub(crate) struct DistinctPartitionStream {
    reader: BufReader<File>,
    remaining_entries: u64,
    remaining_data: u64,
}

impl DistinctPartitionStream {
    pub(crate) fn open(distinct_dir: &Path, partition: usize) -> Result<Self, SinkError> {
        if partition >= DISTINCT_PARTITIONS {
            return Err(SinkError::Io(format!(
                "distinct partition {partition} out of range 0..{DISTINCT_PARTITIONS}"
            )));
        }
        let path = distinct_dir.join(format!("p{partition:02}.seg"));
        let mut file = File::open(&path)?;
        let header = read_segment_header(&mut file, partition)?;
        file.seek(SeekFrom::Start(DISTINCT_SEG_HEADER_BYTES))?;
        let remaining_data = header.index_offset - DISTINCT_SEG_HEADER_BYTES;
        Ok(Self {
            reader: BufReader::new(file),
            remaining_entries: header.entry_count,
            remaining_data,
        })
    }

    pub(crate) fn next_entry(&mut self) -> Result<Option<StoredDistinctValue>, SinkError> {
        if self.remaining_entries == 0 {
            if self.remaining_data != 0 {
                return Err(SinkError::Io(String::from(
                    "distinct segment has trailing unparsed bytes in data section",
                )));
            }
            return Ok(None);
        }
        let (entry, consumed) = read_segment_entry_at(&mut self.reader, self.remaining_data)?;
        self.remaining_data = self.remaining_data.saturating_sub(consumed);
        self.remaining_entries -= 1;
        if self.remaining_entries == 0 && self.remaining_data != 0 {
            return Err(SinkError::Io(String::from(
                "distinct segment has trailing unparsed bytes in data section",
            )));
        }
        Ok(Some(entry))
    }
}

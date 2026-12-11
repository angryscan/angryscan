//! K-way merge into `distinct/p{00..63}.seg` + `distinct/index.bin` and bounds-checked segment reader.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ads_sink::SinkError;
use ads_types::{DetectorId, Hmac256, MaskedPreview, Severity};
use roaring::RoaringBitmap;
use tempfile::NamedTempFile;

use super::{
    DISTINCT_PARTITIONS, DistinctAccum, DistinctIndexSummary, DistinctKey, DistinctPartitionMeta,
    MAX_DISTINCT_STRING_BYTES, RunReader, StoredDistinctValue, cleanup_runs_dir,
    distinct_partition, parse_run_filename, persist_temp_file,
};

const DISTINCT_SEG_MAGIC: &[u8; 8] = b"ADSDSP01";
const DISTINCT_INDEX_MAGIC: &[u8; 8] = b"ADSDIX01";
const DISTINCT_SEG_HEADER_LEN: usize = 28;
const DISTINCT_SEG_HEADER_BYTES: u64 = 28;
const DISTINCT_ENTRY_FIXED_BYTES: u64 = 64;
const MAX_DISTINCT_BITMAP_BYTES: u32 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
struct MergeHeapItem {
    key: DistinctKey,
    accum: DistinctAccum,
    reader_idx: usize,
}

impl PartialEq for MergeHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.reader_idx == other.reader_idx
    }
}

impl Eq for MergeHeapItem {}

impl Ord for MergeHeapItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key
            .cmp(&other.key)
            .then_with(|| self.reader_idx.cmp(&other.reader_idx))
    }
}

impl PartialOrd for MergeHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct DistinctSegmentWriter {
    dest_path: PathBuf,
    partition: u8,
    writer: BufWriter<NamedTempFile>,
    entry_offsets: Vec<u64>,
    current_offset: u64,
    total_occurrences: u64,
    bitmap_scratch: Vec<u8>,
}

impl DistinctSegmentWriter {
    fn create(distinct_dir: &Path, partition: usize) -> Result<Self, SinkError> {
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

    fn write_entry(&mut self, value: &StoredDistinctValue) -> Result<(), SinkError> {
        self.entry_offsets.push(self.current_offset);
        self.bitmap_scratch.clear();
        value
            .object_row_ids
            .serialize_into(&mut self.bitmap_scratch)?;

        let det_bytes = value.detector_key.as_bytes();
        let det_len = u32::try_from(det_bytes.len())
            .map_err(|_| SinkError::Io(String::from("detector_key exceeds u32")))?;
        let prev_bytes = value.masked_preview.as_str().as_bytes();
        let prev_len = u32::try_from(prev_bytes.len())
            .map_err(|_| SinkError::Io(String::from("masked_preview exceeds u32")))?;
        let bmp_len = u32::try_from(self.bitmap_scratch.len())
            .map_err(|_| SinkError::Io(String::from("RoaringBitmap exceeds u32")))?;

        self.writer.write_all(&value.value_hmac.0)?;
        self.writer.write_all(&value.detector_id.0.to_le_bytes())?;
        self.writer
            .write_all(&value.severity.as_u16().to_le_bytes())?;
        self.writer.write_all(&value.total_count.to_le_bytes())?;
        self.writer
            .write_all(&value.affected_object_count.to_le_bytes())?;
        self.writer.write_all(&det_len.to_le_bytes())?;
        self.writer.write_all(&prev_len.to_le_bytes())?;
        self.writer.write_all(&bmp_len.to_le_bytes())?;
        self.writer.write_all(det_bytes)?;
        self.writer.write_all(prev_bytes)?;
        self.writer.write_all(&self.bitmap_scratch)?;

        let entry_len = DISTINCT_ENTRY_FIXED_BYTES
            .saturating_add(det_bytes.len() as u64)
            .saturating_add(prev_bytes.len() as u64)
            .saturating_add(self.bitmap_scratch.len() as u64);
        self.current_offset = self
            .current_offset
            .checked_add(entry_len)
            .ok_or_else(|| SinkError::Io(String::from("distinct segment offset overflow")))?;
        self.total_occurrences = self.total_occurrences.saturating_add(value.total_count);
        Ok(())
    }

    fn finish(mut self) -> Result<DistinctPartitionMeta, SinkError> {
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

/// Performs streaming O(K)-memory k-way merge across all `runs/p{00..63}_*.run`
/// into `distinct/p{00..63}.seg` + `distinct/index.bin` and deletes temporary `runs/` files.
pub(crate) fn merge_runs_to_distinct(
    runs_dir: &Path,
    distinct_dir: &Path,
    object_lookup: &HashMap<u64, (u32, u64)>,
) -> Result<DistinctIndexSummary, SinkError> {
    fs::create_dir_all(distinct_dir)?;

    let mut runs_by_partition: Vec<Vec<PathBuf>> = (0..DISTINCT_PARTITIONS).map(|_| Vec::new()).collect();
    if runs_dir.is_dir() {
        for entry in fs::read_dir(runs_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && let Some((part, _epoch)) = parse_run_filename(name)
            {
                runs_by_partition[part].push(path);
            }
        }
    }

    for list in &mut runs_by_partition {
        list.sort();
    }

    let mut partitions_meta = Vec::with_capacity(DISTINCT_PARTITIONS);
    let mut total_distinct_values = 0u64;
    let mut total_occurrences = 0u64;

    for (part_idx, run_paths) in runs_by_partition.iter().enumerate() {
        let mut seg_writer = DistinctSegmentWriter::create(distinct_dir, part_idx)?;
        merge_single_partition(part_idx, run_paths, object_lookup, &mut seg_writer)?;
        let meta = seg_writer.finish()?;
        total_distinct_values = total_distinct_values.saturating_add(meta.distinct_count);
        total_occurrences = total_occurrences.saturating_add(meta.total_occurrences);
        partitions_meta.push(meta);
    }

    let summary = DistinctIndexSummary {
        total_distinct_values,
        total_occurrences,
        partitions: partitions_meta,
    };
    write_distinct_index(distinct_dir, &summary)?;
    cleanup_runs_dir(runs_dir)?;
    Ok(summary)
}

fn merge_single_partition(
    partition: usize,
    run_paths: &[PathBuf],
    object_lookup: &HashMap<u64, (u32, u64)>,
    seg_writer: &mut DistinctSegmentWriter,
) -> Result<(), SinkError> {
    if run_paths.is_empty() {
        return Ok(());
    }

    let mut readers = Vec::with_capacity(run_paths.len());
    let mut heap = BinaryHeap::new();
    for (idx, path) in run_paths.iter().enumerate() {
        let mut reader = RunReader::open(path, partition)?;
        if let Some((key, accum)) = reader.next_entry()? {
            heap.push(Reverse(MergeHeapItem {
                key,
                accum,
                reader_idx: idx,
            }));
        }
        readers.push(reader);
    }

    let mut current: Option<StoredDistinctValue> = None;

    while let Some(Reverse(item)) = heap.pop() {
        if let Some((next_key, next_accum)) = readers[item.reader_idx].next_entry()? {
            heap.push(Reverse(MergeHeapItem {
                key: next_key,
                accum: next_accum,
                reader_idx: item.reader_idx,
            }));
        }

        let Some(&(row_id, valid_gen)) = object_lookup.get(&item.key.object_id) else {
            continue;
        };
        if item.key.generation != valid_gen {
            continue;
        }

        match &mut current {
            Some(acc)
                if acc.value_hmac == item.key.value_hmac
                    && acc.detector_id == item.key.detector_id =>
            {
                acc.total_count = acc.total_count.saturating_add(item.accum.count);
                acc.object_row_ids.insert(row_id);
                acc.affected_object_count = acc.object_row_ids.len();
                if item.accum.severity > acc.severity {
                    acc.severity = item.accum.severity;
                }
                if acc.masked_preview.as_str().is_empty()
                    && !item.accum.masked_preview.as_str().is_empty()
                {
                    acc.masked_preview = item.accum.masked_preview;
                }
            }
            prev_slot => {
                if let Some(finished) = prev_slot.take() {
                    seg_writer.write_entry(&finished)?;
                }
                let mut bitmap = RoaringBitmap::new();
                bitmap.insert(row_id);
                *prev_slot = Some(StoredDistinctValue {
                    value_hmac: item.key.value_hmac,
                    detector_id: item.key.detector_id,
                    detector_key: item.accum.detector_key,
                    severity: item.accum.severity,
                    masked_preview: item.accum.masked_preview,
                    total_count: item.accum.count,
                    affected_object_count: 1,
                    object_row_ids: bitmap,
                });
            }
        }
    }

    if let Some(finished) = current {
        seg_writer.write_entry(&finished)?;
    }

    Ok(())
}

fn write_distinct_index(
    distinct_dir: &Path,
    summary: &DistinctIndexSummary,
) -> Result<(), SinkError> {
    let mut payload = Vec::with_capacity(4096);
    ciborium::into_writer(summary, &mut payload).map_err(|err| SinkError::Io(err.to_string()))?;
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

pub(crate) fn read_distinct_index(distinct_dir: &Path) -> Result<DistinctIndexSummary, SinkError> {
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
    let summary: DistinctIndexSummary =
        ciborium::from_reader(payload).map_err(|err| SinkError::Io(err.to_string()))?;
    Ok(summary)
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

fn read_len_prefixed_string<R: Read>(
    reader: &mut R,
    len: usize,
    field_name: &str,
) -> Result<String, SinkError> {
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    String::from_utf8(buf)
        .map_err(|err| SinkError::Io(format!("invalid UTF-8 in {field_name}: {err}")))
}

fn read_segment_entry_at<R: Read>(
    reader: &mut R,
    remaining_data: u64,
) -> Result<(StoredDistinctValue, u64), SinkError> {
    if remaining_data < DISTINCT_ENTRY_FIXED_BYTES {
        return Err(SinkError::Io(String::from(
            "truncated distinct segment entry header",
        )));
    }

    let mut fixed = [0u8; 64];
    reader.read_exact(&mut fixed)?;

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

    let detector_key = read_len_prefixed_string(reader, det_len, "detector_key")?;
    let masked_preview_str = read_len_prefixed_string(reader, prev_len, "masked_preview")?;

    let mut bmp_buf = vec![0u8; bmp_len];
    reader.read_exact(&mut bmp_buf)?;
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

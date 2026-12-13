//! Multi-pass external k-way spill-merge from `runs/p{00..63}_*.run`
//! into `distinct/p{00..63}.seg` + `distinct/index.bin`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use ads_sink::SinkError;
use ads_types::{DetectorId, Hmac256, MaskedPreview, Severity};
use roaring::RoaringBitmap;
use tempfile::NamedTempFile;

use super::segment::{
    DistinctSegmentWriter, read_segment_entry_at_opt_crc, write_distinct_index,
    write_stored_distinct_fields,
};
use super::{
    DISTINCT_PARTITIONS, DistinctIndexSummary, RunReader, StoredDistinctValue, cleanup_runs_dir,
    parse_run_filename, read_and_crc, sync_dir, write_and_crc,
};

/// Maximum number of `.run` / intermediate files opened simultaneously per partition during merge.
pub const MAX_MERGE_FAN_IN: usize = 64;

const MERGE_RUN_MAGIC: &[u8; 8] = b"ADSMRG01";
const MERGE_RUN_HEADER_BYTES: u64 = 12;
const MERGE_RUN_TRAILER_BYTES: u64 = 4;

#[derive(Debug, Clone)]
enum MergeRows {
    Single(u32),
    Bitmap(RoaringBitmap),
}

#[derive(Debug, Clone)]
struct MergeEntry {
    value_hmac: Hmac256,
    detector_id: DetectorId,
    detector_key: String,
    severity: Severity,
    masked_preview: MaskedPreview,
    total_count: u64,
    rows: MergeRows,
}

#[derive(Debug, Clone)]
struct MergeHeapItem {
    entry: MergeEntry,
    reader_idx: usize,
}

impl PartialEq for MergeHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.entry.value_hmac == other.entry.value_hmac
            && self.entry.detector_id == other.entry.detector_id
            && self.reader_idx == other.reader_idx
    }
}

impl Eq for MergeHeapItem {}

impl Ord for MergeHeapItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.entry
            .value_hmac
            .cmp(&other.entry.value_hmac)
            .then_with(|| self.entry.detector_id.cmp(&other.entry.detector_id))
            .then_with(|| self.reader_idx.cmp(&other.reader_idx))
    }
}

impl PartialOrd for MergeHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct MergeRunWriter {
    dest_path: PathBuf,
    writer: BufWriter<NamedTempFile>,
    crc: u32,
    entry_count: u64,
    bitmap_scratch: Vec<u8>,
}

impl MergeRunWriter {
    fn create(runs_dir: &Path, dest_path: PathBuf, partition: usize) -> Result<Self, SinkError> {
        let part_u8 = u8::try_from(partition)
            .map_err(|_| SinkError::Io(format!("invalid distinct partition {partition}")))?;
        let tmp = NamedTempFile::new_in(runs_dir)?;
        let mut writer = BufWriter::new(tmp);
        let mut crc = 0u32;
        write_and_crc(&mut writer, &mut crc, MERGE_RUN_MAGIC)?;
        write_and_crc(&mut writer, &mut crc, &[part_u8, 0, 0, 0])?;
        Ok(Self {
            dest_path,
            writer,
            crc,
            entry_count: 0,
            bitmap_scratch: Vec::with_capacity(256),
        })
    }

    fn write_entry(&mut self, value: &StoredDistinctValue) -> Result<(), SinkError> {
        write_and_crc(&mut self.writer, &mut self.crc, &[1u8])?;
        let _ = write_stored_distinct_fields(
            &mut self.writer,
            Some(&mut self.crc),
            value,
            &mut self.bitmap_scratch,
        )?;
        self.entry_count = self.entry_count.saturating_add(1);
        Ok(())
    }

    fn finish(mut self) -> Result<u64, SinkError> {
        if self.entry_count == 0 {
            return Ok(0);
        }
        write_and_crc(&mut self.writer, &mut self.crc, &[0u8])?;
        self.writer.write_all(&self.crc.to_le_bytes())?;
        self.writer.flush()?;
        let tmp = self
            .writer
            .into_inner()
            .map_err(|err| SinkError::Io(err.error().to_string()))?;
        tmp.persist(&self.dest_path)
            .map_err(|err| SinkError::Io(err.error.to_string()))?;
        Ok(self.entry_count)
    }
}

struct MergeRunReader {
    path: PathBuf,
    reader: BufReader<File>,
    bytes_read: u64,
    data_end: u64,
    crc: u32,
    finished: bool,
}

impl MergeRunReader {
    fn open(path: &Path, expected_partition: usize) -> Result<Self, SinkError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let min_len = MERGE_RUN_HEADER_BYTES + 1 + MERGE_RUN_TRAILER_BYTES;
        if file_len < min_len {
            return Err(SinkError::Io(format!(
                "intermediate merge run {} truncated ({file_len} bytes)",
                path.display()
            )));
        }
        let data_end = file_len - MERGE_RUN_TRAILER_BYTES;
        let mut reader = BufReader::new(file);
        let mut crc = 0u32;
        let mut header = [0u8; 12];
        read_and_crc(&mut reader, &mut crc, &mut header)?;
        if &header[0..8] != MERGE_RUN_MAGIC {
            return Err(SinkError::Io(format!(
                "invalid intermediate merge run magic in {}",
                path.display()
            )));
        }
        let part = usize::from(header[8]);
        if part != expected_partition {
            return Err(SinkError::Io(format!(
                "intermediate merge run partition mismatch in {}: expected {expected_partition}, got {part}",
                path.display()
            )));
        }
        Ok(Self {
            path: path.to_path_buf(),
            reader,
            bytes_read: MERGE_RUN_HEADER_BYTES,
            data_end,
            crc,
            finished: false,
        })
    }

    fn next_entry(&mut self) -> Result<Option<StoredDistinctValue>, SinkError> {
        if self.finished {
            return Ok(None);
        }
        let remaining_data = self.data_end.saturating_sub(self.bytes_read);
        if remaining_data < 1 {
            return Err(SinkError::Io(format!(
                "truncated marker in intermediate merge run {}",
                self.path.display()
            )));
        }
        let mut marker = [0u8; 1];
        read_and_crc(&mut self.reader, &mut self.crc, &mut marker)?;
        self.bytes_read = self.bytes_read.saturating_add(1);

        match marker[0] {
            0 => {
                if self.bytes_read != self.data_end {
                    return Err(SinkError::Io(format!(
                        "trailing unparsed bytes in intermediate merge run {}",
                        self.path.display()
                    )));
                }
                let mut crc_buf = [0u8; 4];
                self.reader.read_exact(&mut crc_buf)?;
                let expected_crc = u32::from_le_bytes(crc_buf);
                if expected_crc != self.crc {
                    return Err(SinkError::Io(format!(
                        "CRC32C mismatch in intermediate merge run {}",
                        self.path.display()
                    )));
                }
                self.finished = true;
                Ok(None)
            }
            1 => {
                let remaining_entry = self.data_end.saturating_sub(self.bytes_read);
                let (value, consumed) = read_segment_entry_at_opt_crc(
                    &mut self.reader,
                    remaining_entry,
                    Some(&mut self.crc),
                )?;
                self.bytes_read = self.bytes_read.saturating_add(consumed);
                Ok(Some(value))
            }
            other => Err(SinkError::Io(format!(
                "invalid marker {other} in intermediate merge run {}",
                self.path.display()
            ))),
        }
    }
}

enum MergeSource {
    Initial(RunReader),
    Intermediate(MergeRunReader),
}

impl MergeSource {
    fn next_entry(
        &mut self,
        object_lookup: &HashMap<u64, (u32, u64)>,
    ) -> Result<Option<MergeEntry>, SinkError> {
        match self {
            Self::Initial(reader) => {
                while let Some((key, accum)) = reader.next_entry()? {
                    let Some(&(row_id, valid_gen)) = object_lookup.get(&key.object_id) else {
                        continue;
                    };
                    if key.generation != valid_gen {
                        continue;
                    }
                    return Ok(Some(MergeEntry {
                        value_hmac: key.value_hmac,
                        detector_id: key.detector_id,
                        detector_key: accum.detector_key,
                        severity: accum.severity,
                        masked_preview: accum.masked_preview,
                        total_count: accum.count,
                        rows: MergeRows::Single(row_id),
                    }));
                }
                Ok(None)
            }
            Self::Intermediate(reader) => {
                let Some(val) = reader.next_entry()? else {
                    return Ok(None);
                };
                Ok(Some(MergeEntry {
                    value_hmac: val.value_hmac,
                    detector_id: val.detector_id,
                    detector_key: val.detector_key,
                    severity: val.severity,
                    masked_preview: val.masked_preview,
                    total_count: val.total_count,
                    rows: MergeRows::Bitmap(val.object_row_ids),
                }))
            }
        }
    }
}

enum MergeSink<'a> {
    Segment(&'a mut DistinctSegmentWriter),
    Intermediate(&'a mut MergeRunWriter),
}

impl MergeSink<'_> {
    fn write_entry(&mut self, value: &StoredDistinctValue) -> Result<(), SinkError> {
        match self {
            Self::Segment(writer) => writer.write_entry(value),
            Self::Intermediate(writer) => writer.write_entry(value),
        }
    }
}

fn merge_chunk(
    mut sources: Vec<MergeSource>,
    object_lookup: &HashMap<u64, (u32, u64)>,
    mut sink: MergeSink<'_>,
) -> Result<(), SinkError> {
    let mut heap = BinaryHeap::with_capacity(sources.len());
    for (idx, source) in sources.iter_mut().enumerate() {
        if let Some(entry) = source.next_entry(object_lookup)? {
            heap.push(Reverse(MergeHeapItem {
                entry,
                reader_idx: idx,
            }));
        }
    }

    let mut current: Option<StoredDistinctValue> = None;

    while let Some(Reverse(item)) = heap.pop() {
        if let Some(next_entry) = sources[item.reader_idx].next_entry(object_lookup)? {
            heap.push(Reverse(MergeHeapItem {
                entry: next_entry,
                reader_idx: item.reader_idx,
            }));
        }

        let entry = item.entry;
        match &mut current {
            Some(acc)
                if acc.value_hmac == entry.value_hmac && acc.detector_id == entry.detector_id =>
            {
                acc.total_count = acc.total_count.saturating_add(entry.total_count);
                match entry.rows {
                    MergeRows::Single(row_id) => {
                        acc.object_row_ids.insert(row_id);
                    }
                    MergeRows::Bitmap(bmp) => {
                        acc.object_row_ids |= bmp;
                    }
                }
                acc.affected_object_count = acc.object_row_ids.len();
                if entry.severity > acc.severity {
                    acc.severity = entry.severity;
                }
                if acc.masked_preview.as_str().is_empty()
                    && !entry.masked_preview.as_str().is_empty()
                {
                    acc.masked_preview = entry.masked_preview;
                }
            }
            prev_slot => {
                if let Some(finished) = prev_slot.take() {
                    sink.write_entry(&finished)?;
                }
                let object_row_ids = match entry.rows {
                    MergeRows::Single(row_id) => {
                        let mut bitmap = RoaringBitmap::new();
                        bitmap.insert(row_id);
                        bitmap
                    }
                    MergeRows::Bitmap(bmp) => bmp,
                };
                let affected_object_count = object_row_ids.len();
                *prev_slot = Some(StoredDistinctValue {
                    value_hmac: entry.value_hmac,
                    detector_id: entry.detector_id,
                    detector_key: entry.detector_key,
                    severity: entry.severity,
                    masked_preview: entry.masked_preview,
                    total_count: entry.total_count,
                    affected_object_count,
                    object_row_ids,
                });
            }
        }
    }

    if let Some(finished) = current {
        sink.write_entry(&finished)?;
    }

    Ok(())
}

/// Performs streaming O(K)-memory k-way merge across all `runs/p{00..63}_*.run`
/// into `distinct/p{00..63}.seg` + `distinct/index.bin` and deletes temporary `runs/` files.
pub(crate) fn merge_runs_to_distinct(
    runs_dir: &Path,
    distinct_dir: &Path,
    object_lookup: &HashMap<u64, (u32, u64)>,
    committed_object_count: u64,
) -> Result<DistinctIndexSummary, SinkError> {
    fs::create_dir_all(distinct_dir)?;

    let mut runs_by_partition: Vec<Vec<PathBuf>> =
        (0..DISTINCT_PARTITIONS).map(|_| Vec::new()).collect();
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
        merge_single_partition_with_fan_in(
            part_idx,
            runs_dir,
            run_paths,
            object_lookup,
            &mut seg_writer,
            MAX_MERGE_FAN_IN,
        )?;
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
    write_distinct_index(distinct_dir, &summary, committed_object_count)?;
    sync_dir(distinct_dir);
    cleanup_runs_dir(runs_dir)?;
    Ok(summary)
}

fn open_merge_sources(
    partition: usize,
    paths: &[PathBuf],
    are_intermediate: bool,
) -> Result<Vec<MergeSource>, SinkError> {
    let mut sources = Vec::with_capacity(paths.len());
    for path in paths {
        let src = if are_intermediate {
            MergeSource::Intermediate(MergeRunReader::open(path, partition)?)
        } else {
            MergeSource::Initial(RunReader::open(path, partition)?)
        };
        sources.push(src);
    }
    Ok(sources)
}

fn merge_single_partition_with_fan_in(
    partition: usize,
    runs_dir: &Path,
    run_paths: &[PathBuf],
    object_lookup: &HashMap<u64, (u32, u64)>,
    seg_writer: &mut DistinctSegmentWriter,
    fan_in: usize,
) -> Result<(), SinkError> {
    if run_paths.is_empty() {
        return Ok(());
    }
    let fan_in = fan_in.max(2);
    let mut current_paths: Vec<PathBuf> = run_paths.to_vec();
    let mut inputs_are_intermediate = false;
    let mut round = 0usize;

    while current_paths.len() > fan_in {
        let mut next_paths = Vec::with_capacity(current_paths.len().div_ceil(fan_in));
        for (chunk_idx, chunk) in current_paths.chunks(fan_in).enumerate() {
            let sources = open_merge_sources(partition, chunk, inputs_are_intermediate)?;
            let inter_path =
                runs_dir.join(format!(".merge_p{partition:02}_r{round}_c{chunk_idx}.run"));
            let mut inter_writer = MergeRunWriter::create(runs_dir, inter_path.clone(), partition)?;
            merge_chunk(
                sources,
                object_lookup,
                MergeSink::Intermediate(&mut inter_writer),
            )?;
            if inter_writer.finish()? > 0 {
                next_paths.push(inter_path);
            }
        }
        if inputs_are_intermediate {
            for consumed in &current_paths {
                let _ = fs::remove_file(consumed);
            }
        }
        current_paths = next_paths;
        inputs_are_intermediate = true;
        round = round.saturating_add(1);
    }

    if !current_paths.is_empty() {
        let sources = open_merge_sources(partition, &current_paths, inputs_are_intermediate)?;
        merge_chunk(sources, object_lookup, MergeSink::Segment(seg_writer))?;
        if inputs_are_intermediate {
            for consumed in &current_paths {
                let _ = fs::remove_file(consumed);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::distinct::{
        DistinctAccum, DistinctKey, lookup_distinct_value_in_dir, write_run_file,
    };

    #[test]
    fn merge_single_partition_with_small_fan_in_executes_multiple_rounds_and_cleans_intermediate() {
        let tmp = TempDir::new().expect("tempdir");
        let runs_dir = tmp.path().join("runs");
        let distinct_dir = tmp.path().join("distinct");
        fs::create_dir_all(&runs_dir).expect("mkdir runs");
        fs::create_dir_all(&distinct_dir).expect("mkdir distinct");

        let mut h_shared = [0u8; 32];
        h_shared[1] = 1;
        let hmac_shared = Hmac256(h_shared);

        let mut object_lookup = HashMap::new();
        let mut run_paths = Vec::new();
        // 19 runs with fan_in = 4 -> Round 0 (5 files) -> Round 1 (2 files) -> Final (segment).
        for idx in 0..19u64 {
            let obj_id = idx + 1;
            let row_id = u32::try_from(idx).expect("fits u32");
            object_lookup.insert(obj_id, (row_id, 0));

            let mut h_unique = [0u8; 32];
            h_unique[1..9].copy_from_slice(&(idx + 100).to_le_bytes());

            let mut entries = vec![
                (
                    DistinctKey {
                        value_hmac: hmac_shared,
                        detector_id: DetectorId(0),
                        object_id: obj_id,
                        generation: 0,
                    },
                    DistinctAccum {
                        detector_key: String::from("ru.inn.12"),
                        severity: Severity::High,
                        masked_preview: MaskedPreview::new("****1"),
                        count: 2,
                    },
                ),
                (
                    DistinctKey {
                        value_hmac: Hmac256(h_unique),
                        detector_id: DetectorId(0),
                        object_id: obj_id,
                        generation: 0,
                    },
                    DistinctAccum {
                        detector_key: String::from("ru.inn.12"),
                        severity: Severity::Medium,
                        masked_preview: MaskedPreview::new("****u"),
                        count: 1,
                    },
                ),
            ];
            entries.sort_unstable_by_key(|a| a.0);

            let filename = format!("p00_e0_w0_{idx}.run");
            write_run_file(&runs_dir, &filename, 0, &entries).expect("write run");
            run_paths.push(runs_dir.join(filename));
        }

        let mut seg_writer = DistinctSegmentWriter::create(&distinct_dir, 0).expect("seg writer");
        merge_single_partition_with_fan_in(
            0,
            &runs_dir,
            &run_paths,
            &object_lookup,
            &mut seg_writer,
            4,
        )
        .expect("multi-pass merge");
        let meta = seg_writer.finish().expect("finish seg");

        assert_eq!(meta.distinct_count, 20);
        assert_eq!(meta.total_occurrences, 19 * 3);

        // No leftover intermediate `.merge_*` files in runs_dir
        let remaining: Vec<String> = fs::read_dir(&runs_dir)
            .expect("read runs")
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .collect();
        assert!(
            !remaining.iter().any(|n| n.starts_with(".merge_")),
            "intermediate merge files must be removed, found: {remaining:?}"
        );

        let found = lookup_distinct_value_in_dir(&distinct_dir, &hmac_shared).expect("lookup");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].total_count, 38);
        assert_eq!(found[0].affected_object_count, 19);
        assert_eq!(found[0].object_row_ids.len(), 19);
    }
}

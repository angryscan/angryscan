//! Run-file codec (`runs/p{00..63}_e{epoch}_*.run`) and crash recovery from WAL/OCC.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use ads_sink::{ScanLifecycleState, SinkError};
use ads_types::{DetectorId, Hmac256, MaskedPreview, Severity};
use tempfile::NamedTempFile;

use super::{
    DISTINCT_PARTITIONS, DistinctAccum, DistinctKey, MAX_DISTINCT_STRING_BYTES, insert_accum,
    persist_temp_file, sync_dir,
};
use crate::occ::OccSegmentReader;
use crate::state::RuntimeState;
use crate::wal::WalRecord;

const RUN_MAGIC: &[u8; 8] = b"ADSRUN01";
const RUN_HEADER_BYTES: u64 = 20;
const RUN_TRAILER_BYTES: u64 = 4;
const RUN_ENTRY_FIXED_BYTES: u64 = 68;
const RECOVERY_SPILL_THRESHOLD_BYTES: usize = 32 * 1024 * 1024;

pub(crate) fn write_and_crc<W: Write>(
    writer: &mut W,
    crc: &mut u32,
    bytes: &[u8],
) -> Result<(), SinkError> {
    writer.write_all(bytes)?;
    *crc = crc32c::crc32c_append(*crc, bytes);
    Ok(())
}

pub(crate) fn write_run_file(
    runs_dir: &Path,
    filename: &str,
    partition: usize,
    entries: &[(DistinctKey, DistinctAccum)],
) -> Result<(), SinkError> {
    let tmp = NamedTempFile::new_in(runs_dir)?;
    let part_u8 = u8::try_from(partition)
        .map_err(|_| SinkError::Io(format!("invalid distinct partition {partition}")))?;
    let count_u64 = u64::try_from(entries.len())
        .map_err(|_| SinkError::Io(String::from("run entry count exceeds u64")))?;

    let mut writer = BufWriter::new(tmp);
    let mut crc = 0u32;
    write_and_crc(&mut writer, &mut crc, RUN_MAGIC)?;
    write_and_crc(&mut writer, &mut crc, &[part_u8, 0, 0, 0])?;
    write_and_crc(&mut writer, &mut crc, &count_u64.to_le_bytes())?;

    for (key, accum) in entries {
        write_and_crc(&mut writer, &mut crc, &key.value_hmac.0)?;
        write_and_crc(&mut writer, &mut crc, &key.detector_id.0.to_le_bytes())?;
        write_and_crc(
            &mut writer,
            &mut crc,
            &accum.severity.as_u16().to_le_bytes(),
        )?;
        write_and_crc(&mut writer, &mut crc, &key.object_id.to_le_bytes())?;
        write_and_crc(&mut writer, &mut crc, &key.generation.to_le_bytes())?;
        write_and_crc(&mut writer, &mut crc, &accum.count.to_le_bytes())?;

        let det_bytes = accum.detector_key.as_bytes();
        let det_len = u32::try_from(det_bytes.len())
            .map_err(|_| SinkError::Io(String::from("detector_key exceeds u32")))?;
        let prev_bytes = accum.masked_preview.as_str().as_bytes();
        let prev_len = u32::try_from(prev_bytes.len())
            .map_err(|_| SinkError::Io(String::from("masked_preview exceeds u32")))?;
        write_and_crc(&mut writer, &mut crc, &det_len.to_le_bytes())?;
        write_and_crc(&mut writer, &mut crc, &prev_len.to_le_bytes())?;
        write_and_crc(&mut writer, &mut crc, det_bytes)?;
        write_and_crc(&mut writer, &mut crc, prev_bytes)?;
    }

    writer.write_all(&crc.to_le_bytes())?;
    writer.flush()?;
    let tmp = writer
        .into_inner()
        .map_err(|err| SinkError::Io(err.error().to_string()))?;
    persist_temp_file(tmp, &runs_dir.join(filename))
}

pub(crate) fn read_and_crc<R: Read>(
    reader: &mut R,
    crc: &mut u32,
    buf: &mut [u8],
) -> Result<(), SinkError> {
    reader.read_exact(buf)?;
    *crc = crc32c::crc32c_append(*crc, buf);
    Ok(())
}

fn read_string_and_crc<R: Read>(
    reader: &mut R,
    crc: &mut u32,
    len: u32,
    remaining_data: u64,
    field_name: &str,
) -> Result<String, SinkError> {
    if len > MAX_DISTINCT_STRING_BYTES || u64::from(len) > remaining_data {
        return Err(SinkError::Io(format!(
            "{field_name} length {len} exceeds bounds (remaining {remaining_data})"
        )));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| SinkError::Io(format!("{field_name} length exceeds usize")))?;
    let mut buf = vec![0u8; len_usize];
    read_and_crc(reader, crc, &mut buf)?;
    String::from_utf8(buf)
        .map_err(|err| SinkError::Io(format!("invalid UTF-8 in {field_name}: {err}")))
}

pub(crate) struct RunReader {
    path: PathBuf,
    reader: BufReader<File>,
    remaining_entries: u64,
    bytes_read: u64,
    data_end: u64,
    crc: u32,
    trailer_verified: bool,
}

impl RunReader {
    pub(crate) fn open(path: &Path, expected_partition: usize) -> Result<Self, SinkError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let min_len = RUN_HEADER_BYTES + RUN_TRAILER_BYTES;
        if file_len < min_len {
            return Err(SinkError::Io(format!(
                "run file {} truncated ({file_len} bytes)",
                path.display()
            )));
        }
        let data_end = file_len - RUN_TRAILER_BYTES;
        let mut reader = BufReader::new(file);
        let mut crc = 0u32;
        let mut header = [0u8; 20];
        read_and_crc(&mut reader, &mut crc, &mut header)?;

        if &header[0..8] != RUN_MAGIC {
            return Err(SinkError::Io(format!(
                "invalid run file magic in {}",
                path.display()
            )));
        }
        let part = usize::from(header[8]);
        if part != expected_partition {
            return Err(SinkError::Io(format!(
                "partition mismatch in {}: expected {expected_partition}, got {part}",
                path.display()
            )));
        }
        let remaining_entries = u64::from_le_bytes(header[12..20].try_into().expect("8 bytes"));
        let available_payload = data_end.saturating_sub(RUN_HEADER_BYTES);
        if remaining_entries > available_payload / RUN_ENTRY_FIXED_BYTES {
            return Err(SinkError::Io(format!(
                "entry count {remaining_entries} exceeds file bounds in {}",
                path.display()
            )));
        }

        Ok(Self {
            path: path.to_path_buf(),
            reader,
            remaining_entries,
            bytes_read: RUN_HEADER_BYTES,
            data_end,
            crc,
            trailer_verified: false,
        })
    }

    pub(crate) fn next_entry(&mut self) -> Result<Option<(DistinctKey, DistinctAccum)>, SinkError> {
        if self.remaining_entries == 0 {
            if !self.trailer_verified {
                if self.bytes_read != self.data_end {
                    return Err(SinkError::Io(format!(
                        "trailing unparsed bytes in run file {}",
                        self.path.display()
                    )));
                }
                let mut crc_buf = [0u8; 4];
                self.reader.read_exact(&mut crc_buf)?;
                let expected_crc = u32::from_le_bytes(crc_buf);
                if expected_crc != self.crc {
                    return Err(SinkError::Io(format!(
                        "CRC32C mismatch in run file {}",
                        self.path.display()
                    )));
                }
                self.trailer_verified = true;
            }
            return Ok(None);
        }
        self.remaining_entries -= 1;

        let remaining_data = self.data_end.saturating_sub(self.bytes_read);
        if remaining_data < RUN_ENTRY_FIXED_BYTES {
            return Err(SinkError::Io(format!(
                "truncated entry header in run file {}",
                self.path.display()
            )));
        }

        let mut fixed = [0u8; 68];
        read_and_crc(&mut self.reader, &mut self.crc, &mut fixed)?;
        self.bytes_read = self.bytes_read.saturating_add(RUN_ENTRY_FIXED_BYTES);

        let mut hmac = [0u8; 32];
        hmac.copy_from_slice(&fixed[0..32]);
        let detector_id = DetectorId(u16::from_le_bytes([fixed[32], fixed[33]]));
        let severity_raw = u16::from_le_bytes([fixed[34], fixed[35]]);
        let severity = Severity::from_u16(severity_raw).ok_or_else(|| {
            SinkError::Io(format!(
                "invalid severity {severity_raw} in {}",
                self.path.display()
            ))
        })?;
        let object_id = u64::from_le_bytes(fixed[36..44].try_into().expect("8 bytes"));
        let generation = u64::from_le_bytes(fixed[44..52].try_into().expect("8 bytes"));
        let count = u64::from_le_bytes(fixed[52..60].try_into().expect("8 bytes"));
        let det_len = u32::from_le_bytes(fixed[60..64].try_into().expect("4 bytes"));
        let prev_len = u32::from_le_bytes(fixed[64..68].try_into().expect("4 bytes"));

        let var_total = u64::from(det_len).saturating_add(u64::from(prev_len));
        let remaining_after_fixed = self.data_end.saturating_sub(self.bytes_read);
        if var_total > remaining_after_fixed {
            return Err(SinkError::Io(format!(
                "run entry string lengths ({var_total}) exceed file bounds ({remaining_after_fixed}) in {}",
                self.path.display()
            )));
        }

        let detector_key = read_string_and_crc(
            &mut self.reader,
            &mut self.crc,
            det_len,
            remaining_after_fixed,
            "detector_key",
        )?;
        self.bytes_read = self.bytes_read.saturating_add(u64::from(det_len));

        let remaining_after_det = self.data_end.saturating_sub(self.bytes_read);
        let masked_preview_str = read_string_and_crc(
            &mut self.reader,
            &mut self.crc,
            prev_len,
            remaining_after_det,
            "masked_preview",
        )?;
        self.bytes_read = self.bytes_read.saturating_add(u64::from(prev_len));

        Ok(Some((
            DistinctKey {
                value_hmac: Hmac256(hmac),
                detector_id,
                object_id,
                generation,
            },
            DistinctAccum {
                detector_key,
                severity,
                masked_preview: MaskedPreview::new(masked_preview_str),
                count,
            },
        )))
    }
}

/// Parses `p{partition:02}_e{epoch}_*.run` filenames in `runs/`.
pub(crate) fn parse_run_filename(name: &str) -> Option<(usize, u32)> {
    let rest = name.strip_prefix('p')?.strip_suffix(".run")?;
    let (part_str, after_part) = rest.split_once("_e")?;
    if part_str.len() != 2 || !part_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let partition: usize = part_str.parse().ok()?;
    if partition >= DISTINCT_PARTITIONS {
        return None;
    }
    let (epoch_str, suffix) = after_part.split_once('_')?;
    if epoch_str.is_empty() || !epoch_str.bytes().all(|b| b.is_ascii_digit()) || suffix.is_empty() {
        return None;
    }
    let epoch: u32 = epoch_str.parse().ok()?;
    Some((partition, epoch))
}

pub(crate) fn cleanup_runs_dir(runs_dir: &Path) -> Result<(), SinkError> {
    if !runs_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(runs_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_file() {
            fs::remove_file(path)?;
        } else if file_type.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("distinct-recount-"))
        {
            fs::remove_dir_all(path)?;
        }
    }
    Ok(())
}

/// Reconciles `distinct/` and `runs/` during `open_for_resume`.
pub(crate) fn reconcile_distinct_and_runs_on_resume(
    prev_epoch: u32,
    runs_dir: &Path,
    distinct_dir: &Path,
    occ_reader: &OccSegmentReader,
    wal_records: &[WalRecord],
    runtime: &RuntimeState,
) -> Result<(), SinkError> {
    if distinct_dir.join("index.bin").exists() || runtime.saw_completed_in_wal {
        // Keep distinct/index.bin on disk until finalize() atomically replaces distinct/,
        // and clean any stale/partial runs/ so finalize() skips merge when distinct/ is valid
        // or rebuilds all epochs cleanly when distinct/ is stale/damaged.
        cleanup_runs_dir(runs_dir)?;
        return Ok(());
    }

    recover_runs_for_previous_epoch(prev_epoch, runs_dir, occ_reader, wal_records, runtime)
}

/// Rebuilds `.run` files in `runs_dir` across all committed indexed objects from all epochs (`0..=epoch`).
pub(crate) fn rebuild_all_runs_from_runtime(
    epoch: u32,
    runs_dir: &Path,
    occ_reader: &OccSegmentReader,
    runtime: &RuntimeState,
) -> Result<(), SinkError> {
    cleanup_runs_dir(runs_dir)?;

    let mut partitions: Vec<HashMap<DistinctKey, DistinctAccum>> =
        (0..DISTINCT_PARTITIONS).map(|_| HashMap::new()).collect();
    let mut approx_bytes = 0usize;
    let mut spill_seq = 0u64;

    for (&object_id, summary) in &runtime.completed_objects {
        if !summary.status.is_indexed() {
            continue;
        }
        let Some(refs) = runtime.object_occ_refs.get(&object_id) else {
            continue;
        };
        if refs.is_empty() {
            continue;
        }
        let valid_gen = runtime.committed_generation(object_id);
        let findings = occ_reader.read_object_findings(object_id, refs)?;
        for f in &findings {
            let delta = insert_accum(&mut partitions, f, valid_gen);
            approx_bytes = approx_bytes.saturating_add(delta);
        }
        if approx_bytes >= RECOVERY_SPILL_THRESHOLD_BYTES {
            flush_recovery_partitions(runs_dir, epoch, &mut partitions, &mut spill_seq)?;
            approx_bytes = 0;
        }
    }

    flush_recovery_partitions(runs_dir, epoch, &mut partitions, &mut spill_seq)?;
    sync_dir(runs_dir);
    Ok(())
}

/// Recovers or preserves `runs/` for `prev_epoch` during `open_for_resume`.
#[allow(clippy::too_many_lines)]
pub(crate) fn recover_runs_for_previous_epoch(
    prev_epoch: u32,
    runs_dir: &Path,
    occ_reader: &OccSegmentReader,
    wal_records: &[WalRecord],
    runtime: &RuntimeState,
) -> Result<(), SinkError> {
    let mut paused_in_prev_epoch = false;
    let mut commit_after_pause_in_prev_epoch = false;
    let mut current_epoch = 0u32;
    for rec in wal_records {
        match rec {
            WalRecord::StateTransition {
                state: ScanLifecycleState::Resumed { epoch },
                ..
            } => {
                current_epoch = *epoch;
            }
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch },
                ..
            } if current_epoch == prev_epoch && *epoch == prev_epoch => {
                paused_in_prev_epoch = true;
                commit_after_pause_in_prev_epoch = false;
            }
            WalRecord::ObjectCheckpoint { .. }
                if current_epoch == prev_epoch && paused_in_prev_epoch =>
            {
                commit_after_pause_in_prev_epoch = true;
            }
            _ => {}
        }
    }
    let cleanly_paused = paused_in_prev_epoch && !commit_after_pause_in_prev_epoch;

    if cleanly_paused {
        return Ok(());
    }

    if runs_dir.is_dir() {
        for entry in fs::read_dir(runs_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let is_temp = name.starts_with(".tmp") || name.starts_with(".merge_");
            let is_prev_epoch_run =
                parse_run_filename(&name).is_some_and(|(_, ep)| ep == prev_epoch);
            if is_temp || is_prev_epoch_run {
                fs::remove_file(path)?;
            }
        }
    }

    let mut partitions: Vec<HashMap<DistinctKey, DistinctAccum>> =
        (0..DISTINCT_PARTITIONS).map(|_| HashMap::new()).collect();
    let mut approx_bytes = 0usize;
    let mut spill_seq = 0u64;

    let mut current_epoch = 0u32;
    for rec in wal_records {
        match rec {
            WalRecord::StateTransition {
                state: ScanLifecycleState::Resumed { epoch },
                ..
            } => {
                current_epoch = *epoch;
            }
            WalRecord::ObjectCheckpoint { summary, occ_refs } if current_epoch == prev_epoch => {
                if !summary.status.is_indexed() || occ_refs.is_empty() {
                    continue;
                }
                let prev_refs: Vec<_> = occ_refs
                    .iter()
                    .copied()
                    .filter(|r| r.epoch == prev_epoch)
                    .collect();
                if prev_refs.is_empty() {
                    continue;
                }
                let valid_gen = runtime.committed_generation(summary.object_id);
                let findings = occ_reader.read_object_findings(summary.object_id, &prev_refs)?;
                for f in &findings {
                    let delta = insert_accum(&mut partitions, f, valid_gen);
                    approx_bytes = approx_bytes.saturating_add(delta);
                }
                if approx_bytes >= RECOVERY_SPILL_THRESHOLD_BYTES {
                    flush_recovery_partitions(
                        runs_dir,
                        prev_epoch,
                        &mut partitions,
                        &mut spill_seq,
                    )?;
                    approx_bytes = 0;
                }
            }
            _ => {}
        }
    }

    for entry in runtime.source_checkpoints.values() {
        if entry.occ_refs.is_empty() {
            continue;
        }
        let prev_refs: Vec<_> = entry
            .occ_refs
            .iter()
            .copied()
            .filter(|r| r.epoch == prev_epoch)
            .collect();
        if prev_refs.is_empty() {
            continue;
        }
        let valid_gen = runtime.discard_generation(entry.checkpoint.object_id);
        let findings = occ_reader.read_object_findings(entry.checkpoint.object_id, &prev_refs)?;
        for f in &findings {
            let delta = insert_accum(&mut partitions, f, valid_gen);
            approx_bytes = approx_bytes.saturating_add(delta);
        }
        if approx_bytes >= RECOVERY_SPILL_THRESHOLD_BYTES {
            flush_recovery_partitions(runs_dir, prev_epoch, &mut partitions, &mut spill_seq)?;
            approx_bytes = 0;
        }
    }

    flush_recovery_partitions(runs_dir, prev_epoch, &mut partitions, &mut spill_seq)?;
    sync_dir(runs_dir);
    Ok(())
}

fn flush_recovery_partitions(
    runs_dir: &Path,
    prev_epoch: u32,
    partitions: &mut [HashMap<DistinctKey, DistinctAccum>],
    spill_seq: &mut u64,
) -> Result<(), SinkError> {
    let mut wrote_any = false;
    for (part_idx, map) in partitions.iter_mut().enumerate() {
        if map.is_empty() {
            continue;
        }
        wrote_any = true;
        let mut entries: Vec<(DistinctKey, DistinctAccum)> = map.drain().collect();
        entries.sort_unstable_by_key(|a| a.0);
        let filename = if *spill_seq == 0 {
            format!("p{part_idx:02}_e{prev_epoch}_recovered.run")
        } else {
            format!("p{part_idx:02}_e{prev_epoch}_recovered_{}.run", *spill_seq)
        };
        write_run_file(runs_dir, &filename, part_idx, &entries)?;
    }
    if wrote_any {
        *spill_seq = spill_seq.saturating_add(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ads_sink::{FindingRecord, ObjectScanSummary, ObjectStatus};
    use ads_types::{
        DetectorId, FindingFlags, Hmac256, Locator, MaskedPreview, Normalizer, Severity,
    };
    use tempfile::TempDir;

    use super::*;
    use crate::occ::{
        OccSegmentReader, OccSegmentWriter, build_decoder_dictionary, build_encoder_dictionary,
    };

    fn make_occ_finding(object_id: u64, tag: u8) -> FindingRecord {
        FindingRecord {
            object_id,
            detector_id: DetectorId(0),
            severity: Severity::High,
            flags: FindingFlags::EMPTY,
            value_hmac: Hmac256([tag; 32]),
            masked_preview: MaskedPreview::new(format!("****{tag:02x}")),
            locator: Locator::file_byte_range(format!("file:///obj_{object_id}.txt"), 0, 8),
            confidence_bp: 9500,
            detector_key: String::from("ru.inn.12"),
            normalizer: Normalizer::DigitsOnly,
            normalizer_version: 1,
            raw_value: None,
            sanitized_context: None,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn recover_runs_for_previous_epoch_ignores_spurious_pause_in_earlier_epoch_and_resets_on_later_pause()
     {
        let tmp = TempDir::new().expect("tempdir");
        let occ_dir = tmp.path().join("occ");
        let runs_dir = tmp.path().join("runs");
        fs::create_dir_all(&occ_dir).expect("mkdir occ");
        fs::create_dir_all(&runs_dir).expect("mkdir runs");

        let enc = build_encoder_dictionary();
        let dec = build_decoder_dictionary();
        let mut writer = OccSegmentWriter::new(&occ_dir, 1, 0, &enc).expect("occ writer");
        let (fref, _) = writer
            .write_frame(&[make_occ_finding(10, 0x33)])
            .expect("write occ")
            .expect("frame");
        writer.sync().expect("sync occ");
        drop(writer);

        let occ_reader = OccSegmentReader::with_dictionary(&occ_dir, dec);

        let mut summary = ObjectScanSummary::new(10, "file:///ep1.txt", ObjectStatus::Affected);
        summary.occurrence_count = 1;
        summary.detector_ids = vec![DetectorId(0)];

        // Case 1: Spurious Paused { epoch: 1 } while current_epoch == 0, followed by Resumed { epoch: 1 }
        // and ObjectCheckpoint in epoch 1 without a real Paused { epoch: 1 }.
        // Recovery MUST rebuild runs/ for epoch 1 (must NOT treat epoch 1 as cleanly paused).
        let wal_spurious = vec![
            WalRecord::StateTransition {
                state: ScanLifecycleState::Running,
                timestamp_ns: 1,
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 1 },
                timestamp_ns: 2,
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Resumed { epoch: 1 },
                timestamp_ns: 3,
            },
            WalRecord::ObjectCheckpoint {
                summary: summary.clone(),
                occ_refs: vec![fref],
            },
        ];
        // Pre-seed a stale e1 run file to verify recovery removes it and creates a recovered run.
        let stale_run = runs_dir.join("p00_e1_w0.run");
        fs::write(&stale_run, b"stale").expect("write stale");

        recover_runs_for_previous_epoch(
            1,
            &runs_dir,
            &occ_reader,
            &wal_spurious,
            &RuntimeState::default(),
        )
        .expect("recover runs case 1");
        assert!(
            !stale_run.exists(),
            "spurious Paused in epoch 0 must not suppress epoch 1 recovery"
        );
        let recovered_files: Vec<_> = fs::read_dir(&runs_dir)
            .expect("read runs")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            recovered_files.iter().any(|n| n.contains("_e1_recovered")),
            "expected recovered run for epoch 1, found: {recovered_files:?}"
        );

        // Case 1b: Spurious Paused { epoch: 1 } in epoch 0 with no ObjectCheckpoint in epoch 1
        // must still clean stale epoch 1 runs (not treat epoch 1 as cleanly paused).
        cleanup_runs_dir(&runs_dir).expect("cleanup");
        let stale_run_b = runs_dir.join("p00_e1_w0.run");
        fs::write(&stale_run_b, b"stale-b").expect("write stale-b");
        let wal_spurious_no_ckpt = vec![
            WalRecord::StateTransition {
                state: ScanLifecycleState::Running,
                timestamp_ns: 1,
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 1 },
                timestamp_ns: 2,
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Resumed { epoch: 1 },
                timestamp_ns: 3,
            },
        ];
        recover_runs_for_previous_epoch(
            1,
            &runs_dir,
            &occ_reader,
            &wal_spurious_no_ckpt,
            &RuntimeState::default(),
        )
        .expect("recover runs case 1b");
        assert!(
            !stale_run_b.exists(),
            "spurious Paused in epoch 0 must not preserve stale epoch 1 runs"
        );

        // Case 2: In epoch 1, Paused { epoch: 1 } -> ObjectCheckpoint -> second Paused { epoch: 1 }.
        // The second Paused { epoch: 1 } resets commit_after_pause_in_prev_epoch = false, so
        // runs/ is treated as cleanly paused and preserved untouched.
        cleanup_runs_dir(&runs_dir).expect("cleanup");
        let sentinel_run = runs_dir.join("p00_e1_w0.run");
        fs::write(&sentinel_run, b"keep-me").expect("write sentinel");
        let wal_repaused = vec![
            WalRecord::StateTransition {
                state: ScanLifecycleState::Resumed { epoch: 1 },
                timestamp_ns: 10,
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 1 },
                timestamp_ns: 11,
            },
            WalRecord::ObjectCheckpoint {
                summary,
                occ_refs: vec![fref],
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 1 },
                timestamp_ns: 12,
            },
        ];
        recover_runs_for_previous_epoch(
            1,
            &runs_dir,
            &occ_reader,
            &wal_repaused,
            &RuntimeState::default(),
        )
        .expect("recover runs case 2");
        assert_eq!(
            fs::read(&sentinel_run).expect("read sentinel"),
            b"keep-me",
            "second Paused in prev_epoch must reset commit_after_pause_in_prev_epoch and preserve runs/"
        );
    }
}

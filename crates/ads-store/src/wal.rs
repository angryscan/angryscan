//! CRC32C append-only Write-Ahead Log (`ledger/wal.seg`) and crash-tail truncation.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::path::Path;

use ads_sink::{
    DiscoveryStats, GiantFileCheckpoint, ObjectScanSummary, ScanLifecycleState, SinkError,
};
use ads_types::{DetectorId, PluginFaultSummary, Severity, SourceFingerprint};
use serde::{Deserialize, Serialize};

use crate::occ::OccFrameRef;

/// 8-byte magic header at offset `0` of `ledger/wal.seg`.
pub const WAL_MAGIC: &[u8; 8] = b"ADSWAL01";

/// Maximum permitted payload length for a single WAL frame (64 MiB).
pub const MAX_WAL_FRAME_BYTES: u32 = 64 * 1024 * 1024;

/// Persisted remediation event recorded when an object's findings are remediated/masked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationEvent {
    /// Runtime `object_id` of the remediated object.
    pub object_id: u64,
    /// Canonical URI of the remediated object.
    pub source_uri: String,
    /// Updated source fingerprint observed after remediation.
    pub new_fingerprint: SourceFingerprint,
    /// Number of replaced occurrences.
    pub replaced_count: u64,
    /// Event timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: u64,
}

/// Framed records stored sequentially in `ledger/wal.seg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum WalRecord {
    /// Terminal checkpoint for a scanned/skipped/errored object and its `occ` frame references.
    ObjectCheckpoint {
        /// Terminal object summary.
        summary: ObjectScanSummary,
        /// References to all `occ` frames holding findings for this object.
        occ_refs: Vec<OccFrameRef>,
    },
    /// Intermediate checkpoint for a giant file up to `watermark_byte`.
    GiantFileCheckpoint {
        /// Giant-file checkpoint metadata.
        checkpoint: GiantFileCheckpoint,
        /// Cumulative `occ` frame references accumulated for stripes `< watermark_byte`.
        occ_refs: Vec<OccFrameRef>,
    },
    /// Snapshot of discovery counters.
    DiscoveryCheckpoint {
        /// Discovery statistics snapshot.
        stats: DiscoveryStats,
    },
    /// Plugin fault diagnostic emitted during the scan.
    PluginFault {
        /// Plugin fault summary.
        fault: PluginFaultSummary,
    },
    /// Scan lifecycle state transition.
    StateTransition {
        /// Target lifecycle state.
        state: ScanLifecycleState,
        /// Transition timestamp in nanoseconds since Unix epoch.
        timestamp_ns: u64,
    },
    /// Remediation/masking event recorded after scan.
    RemediationEvent {
        /// Runtime `object_id` of the remediated object.
        object_id: u64,
        /// Canonical URI of the remediated object.
        source_uri: String,
        /// Updated source fingerprint observed after remediation.
        new_fingerprint: SourceFingerprint,
        /// Number of replaced occurrences.
        replaced_count: u64,
        /// Event timestamp in nanoseconds since Unix epoch.
        timestamp_ns: u64,
    },
    /// Staged object findings discarded prior to commit (e.g. mid-stream tier escalation).
    ObjectDiscarded {
        /// Runtime `object_id` whose staged data was discarded.
        object_id: u64,
        /// New discard generation for `object_id`.
        generation: u64,
    },
    /// Data-source cursor checkpoint persisted for crash-safe connector or stream resume.
    SourceCheckpoint {
        /// Dense runtime identifier of the source object or stream.
        object_id: u64,
        /// Canonical URI of the source or stream.
        source_uri: String,
        /// Store epoch in which this checkpoint was recorded.
        epoch: u32,
        /// Opaque UTF-8 resume cursor supplied by the data source or connector.
        cursor: String,
        /// Cumulative scanned bytes recorded up to `cursor`.
        #[serde(default)]
        scanned_bytes: u64,
        /// Cumulative rows processed up to `cursor`.
        #[serde(default)]
        row_count: u64,
        /// Cumulative findings count recorded up to `cursor`.
        #[serde(default)]
        occurrence_count: u64,
        /// Distinct detector identifiers observed up to `cursor`.
        #[serde(default)]
        detector_ids: Vec<DetectorId>,
        /// Highest finding severity observed up to `cursor`.
        #[serde(default)]
        max_severity: Option<Severity>,
        /// Cumulative `occ` frame references accumulated up to `cursor`.
        #[serde(default)]
        occ_refs: Vec<OccFrameRef>,
    },
    /// Incremental engine-level telemetry counters (e.g. `HybridDfa` `GaveUp` fallbacks).
    EngineMetrics {
        /// Incremental count of pure-Rust `HybridDfa` `GaveUp` fallbacks observed.
        hybrid_gave_up_delta: u64,
    },
}

/// Result of replaying `ledger/wal.seg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalReplay {
    /// Valid records decoded before EOF or a corrupt tail.
    pub records: Vec<WalRecord>,
    /// Byte length of the valid WAL prefix (header + valid frames).
    pub valid_len: u64,
    /// Number of trailing corrupt/incomplete bytes detected (and truncated if opened rw).
    pub truncated_bytes: u64,
}

/// Summary metadata returned by streaming WAL traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalStreamSummary {
    /// Byte length of the valid WAL prefix (header + valid frames).
    pub valid_len: u64,
    /// Number of trailing corrupt/incomplete bytes detected (and truncated if opened rw).
    pub truncated_bytes: u64,
    /// Byte offset of the last valid WAL frame (`0` when no frames exist).
    pub last_frame_offset: u64,
    /// CRC32C of the last valid WAL frame (`0` when no frames exist).
    pub last_frame_crc32c: u32,
}

/// Append-only CRC32C WAL writer.
#[derive(Debug)]
pub struct WalWriter {
    file: File,
    current_offset: u64,
    last_frame_offset: u64,
    last_frame_crc32c: u32,
    frame_buf: Vec<u8>,
}

impl WalWriter {
    /// Creates a new `wal.seg` with `WAL_MAGIC` header.
    pub fn create(wal_path: &Path) -> Result<Self, SinkError> {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(wal_path)?;
        file.write_all(WAL_MAGIC)?;
        file.sync_all()?;
        Ok(Self {
            file,
            current_offset: WAL_MAGIC.len() as u64,
            last_frame_offset: 0,
            last_frame_crc32c: 0,
            frame_buf: Vec::with_capacity(4096),
        })
    }

    /// Opens an existing `wal.seg` for appending at EOF (call after [`replay_wal_and_truncate`]).
    pub fn open_append(wal_path: &Path) -> Result<Self, SinkError> {
        let mut file = OpenOptions::new().read(true).write(true).open(wal_path)?;
        let len = file.metadata()?.len();
        if len < WAL_MAGIC.len() as u64 {
            return Err(SinkError::Io(String::from(
                "WAL file shorter than magic header",
            )));
        }
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)?;
        if &magic != WAL_MAGIC {
            return Err(SinkError::Io(String::from("invalid WAL magic header")));
        }

        let mut offset = WAL_MAGIC.len() as u64;
        let mut last_frame_offset = 0u64;
        let mut last_frame_crc32c = 0u32;
        while offset.saturating_add(8) <= len {
            let mut hdr = [0u8; 8];
            if file.read_exact(&mut hdr).is_err() {
                break;
            }
            let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let frame_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            if payload_len == 0
                || payload_len > MAX_WAL_FRAME_BYTES
                || offset
                    .saturating_add(8)
                    .saturating_add(u64::from(payload_len))
                    > len
            {
                break;
            }
            file.seek(SeekFrom::Current(i64::from(payload_len)))?;
            last_frame_offset = offset;
            last_frame_crc32c = frame_crc;
            offset = offset
                .saturating_add(8)
                .saturating_add(u64::from(payload_len));
        }

        let end_offset = file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            current_offset: end_offset,
            last_frame_offset,
            last_frame_crc32c,
            frame_buf: Vec::with_capacity(4096),
        })
    }

    /// Opens an existing `wal.seg` at EOF with known tail metadata from a preceding replay/truncation.
    pub(crate) fn open_append_with_tail(
        wal_path: &Path,
        last_frame_offset: u64,
        last_frame_crc32c: u32,
    ) -> Result<Self, SinkError> {
        let mut file = OpenOptions::new().read(true).write(true).open(wal_path)?;
        let len = file.metadata()?.len();
        if len < WAL_MAGIC.len() as u64 {
            return Err(SinkError::Io(String::from(
                "WAL file shorter than magic header",
            )));
        }
        let mut magic = [0u8; 8];
        file.read_exact(&mut magic)?;
        if &magic != WAL_MAGIC {
            return Err(SinkError::Io(String::from("invalid WAL magic header")));
        }
        let end_offset = file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            current_offset: end_offset,
            last_frame_offset,
            last_frame_crc32c,
            frame_buf: Vec::with_capacity(4096),
        })
    }

    /// Appends a single framed record `[payload_len: u32 LE][crc32c: u32 LE][payload_bytes]`.
    pub fn append(&mut self, record: &WalRecord) -> Result<(), SinkError> {
        self.frame_buf.clear();
        self.frame_buf.extend_from_slice(&[0u8; 8]);
        ciborium::into_writer(record, &mut self.frame_buf)
            .map_err(|err| SinkError::Io(err.to_string()))?;

        let payload_len = self.frame_buf.len() - 8;
        let payload_len_u32 = u32::try_from(payload_len)
            .map_err(|_| SinkError::Io(String::from("WAL record exceeds u32 payload limit")))?;
        if payload_len_u32 > MAX_WAL_FRAME_BYTES {
            self.frame_buf.clear();
            self.frame_buf.shrink_to(4096);
            return Err(SinkError::Io(format!(
                "WAL record payload ({payload_len_u32} bytes) exceeds MAX_WAL_FRAME_BYTES ({MAX_WAL_FRAME_BYTES})"
            )));
        }
        let crc = crc32c::crc32c(&self.frame_buf[8..]);

        self.frame_buf[0..4].copy_from_slice(&payload_len_u32.to_le_bytes());
        self.frame_buf[4..8].copy_from_slice(&crc.to_le_bytes());

        let offset = self.current_offset;
        if let Err(err) = self.file.write_all(&self.frame_buf) {
            let _ = self.file.set_len(offset);
            let _ = self.file.seek(SeekFrom::Start(offset));
            return Err(SinkError::from(err));
        }
        self.last_frame_offset = offset;
        self.last_frame_crc32c = crc;
        self.current_offset = offset
            .checked_add(u64::try_from(self.frame_buf.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| SinkError::Io(String::from("WAL offset overflow")))?;
        Ok(())
    }

    /// Flushes and syncs WAL file data to disk.
    pub fn sync(&self) -> Result<(), SinkError> {
        self.file.sync_all()?;
        Ok(())
    }

    /// Returns the current valid byte length written to `ledger/wal.seg`.
    #[must_use]
    pub const fn valid_len(&self) -> u64 {
        self.current_offset
    }

    /// Returns the byte offset of the last appended WAL frame (`0` when no frames exist).
    #[must_use]
    pub const fn last_frame_offset(&self) -> u64 {
        self.last_frame_offset
    }

    /// Returns the CRC32C of the last appended WAL frame (`0` when no frames exist).
    #[must_use]
    pub const fn last_frame_crc32c(&self) -> u32 {
        self.last_frame_crc32c
    }
}

/// Streaming CRC32C WAL reader.
#[derive(Debug)]
pub struct WalReader;

impl WalReader {
    /// Replays `wal_path` read-only without truncating trailing incomplete/corrupt bytes.
    pub fn replay_readonly(wal_path: &Path) -> Result<WalReplay, SinkError> {
        replay_wal_readonly(wal_path)
    }

    /// Replays `wal_path` and truncates any trailing incomplete/corrupt bytes.
    pub fn replay_and_truncate(wal_path: &Path) -> Result<WalReplay, SinkError> {
        replay_wal_and_truncate(wal_path)
    }
}

enum HeaderRead {
    Eof,
    Partial,
    Full([u8; 8]),
}

fn read_frame_header<R: Read>(reader: &mut R) -> Result<HeaderRead, SinkError> {
    let mut buf = [0u8; 8];
    let mut filled = 0usize;
    while filled < 8 {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return if filled == 0 {
                    Ok(HeaderRead::Eof)
                } else {
                    Ok(HeaderRead::Partial)
                };
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(SinkError::from(err)),
        }
    }
    Ok(HeaderRead::Full(buf))
}

fn stream_wal_internal<F>(
    wal_path: &Path,
    max_len: Option<u64>,
    truncate: bool,
    mut on_record: F,
) -> Result<WalStreamSummary, SinkError>
where
    F: FnMut(WalRecord, u64, u32) -> Result<ControlFlow<()>, SinkError>,
{
    let file = OpenOptions::new()
        .read(true)
        .write(truncate)
        .open(wal_path)?;
    let file_len = file.metadata()?.len();
    if file_len < WAL_MAGIC.len() as u64 {
        return Err(SinkError::Io(format!(
            "WAL file {} is shorter than 8-byte header ({file_len} bytes)",
            wal_path.display()
        )));
    }

    let mut reader = BufReader::new(file);
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != WAL_MAGIC {
        return Err(SinkError::Io(format!(
            "invalid WAL magic header in {}",
            wal_path.display()
        )));
    }

    let scan_limit = max_len.map_or(file_len, |m| file_len.min(m));
    let mut valid_len = WAL_MAGIC.len() as u64;
    let mut last_frame_offset = 0u64;
    let mut last_frame_crc32c = 0u32;
    let mut payload_buf = Vec::new();

    while valid_len.saturating_add(8) <= scan_limit {
        let frame_offset = valid_len;
        let header = match read_frame_header(&mut reader)? {
            HeaderRead::Eof | HeaderRead::Partial => break,
            HeaderRead::Full(hdr) => hdr,
        };

        let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

        let remaining = scan_limit.saturating_sub(frame_offset.saturating_add(8));
        if payload_len == 0
            || payload_len > MAX_WAL_FRAME_BYTES
            || u64::from(payload_len) > remaining
        {
            break;
        }

        let payload_usize = usize::try_from(payload_len)
            .map_err(|_| SinkError::Io(String::from("WAL frame length exceeds usize")))?;
        payload_buf.resize(payload_usize, 0);
        match reader.read_exact(&mut payload_buf) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(SinkError::from(err)),
        }

        let actual_crc = crc32c::crc32c(&payload_buf);
        if actual_crc != expected_crc {
            break;
        }

        let Ok(record) = ciborium::from_reader::<WalRecord, _>(payload_buf.as_slice()) else {
            break;
        };
        last_frame_offset = frame_offset;
        last_frame_crc32c = expected_crc;
        valid_len = frame_offset
            .saturating_add(8)
            .saturating_add(u64::from(payload_len));

        if matches!(
            on_record(record, frame_offset, expected_crc)?,
            ControlFlow::Break(())
        ) {
            break;
        }
    }

    let truncated_bytes = scan_limit.saturating_sub(valid_len);
    if truncate && truncated_bytes > 0 {
        let file = reader.into_inner();
        file.set_len(valid_len)?;
        file.sync_all()?;
    }

    Ok(WalStreamSummary {
        valid_len,
        truncated_bytes,
        last_frame_offset,
        last_frame_crc32c,
    })
}

fn replay_wal_internal(wal_path: &Path, truncate: bool) -> Result<WalReplay, SinkError> {
    let mut records = Vec::new();
    let summary = stream_wal_internal(wal_path, None, truncate, |record, _, _| {
        records.push(record);
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(WalReplay {
        records,
        valid_len: summary.valid_len,
        truncated_bytes: summary.truncated_bytes,
    })
}

/// Streams valid WAL records in `wal_path` up to `max_len` (when `Some`) without loading all records into memory.
pub fn stream_wal_readonly<F>(
    wal_path: &Path,
    max_len: Option<u64>,
    mut callback: F,
) -> Result<WalStreamSummary, SinkError>
where
    F: FnMut(WalRecord, u64, u32) -> Result<(), SinkError>,
{
    stream_wal_internal(wal_path, max_len, false, |record, offset, crc| {
        callback(record, offset, crc)?;
        Ok(ControlFlow::Continue(()))
    })
}

/// Streams valid WAL records until `callback` returns [`ControlFlow::Break`].
pub(crate) fn stream_wal_until<F>(
    wal_path: &Path,
    max_len: Option<u64>,
    callback: F,
) -> Result<WalStreamSummary, SinkError>
where
    F: FnMut(WalRecord, u64, u32) -> Result<ControlFlow<()>, SinkError>,
{
    stream_wal_internal(wal_path, max_len, false, callback)
}

/// Streams and truncates any corrupt WAL tail without collecting all records into a `Vec`.
pub(crate) fn stream_wal_and_truncate<F>(
    wal_path: &Path,
    mut callback: F,
) -> Result<WalStreamSummary, SinkError>
where
    F: FnMut(WalRecord, u64, u32) -> Result<(), SinkError>,
{
    stream_wal_internal(wal_path, None, true, |record, offset, crc| {
        callback(record, offset, crc)?;
        Ok(ControlFlow::Continue(()))
    })
}

/// Reads and CRC32C-verifies a single WAL frame at `offset`, returning `(record, next_offset, crc32c)`.
pub fn read_wal_record_at(
    wal_path: &Path,
    offset: u64,
) -> Result<(WalRecord, u64, u32), SinkError> {
    if offset < WAL_MAGIC.len() as u64 {
        return Err(SinkError::Io(format!(
            "WAL frame offset {offset} precedes magic header"
        )));
    }
    let mut file = File::open(wal_path)?;
    let file_len = file.metadata()?.len();
    read_wal_record_from_file(&mut file, file_len, offset)
}

fn read_wal_frame_header_at(
    file: &mut File,
    file_len: u64,
    offset: u64,
) -> Result<(u32, u32, u64), SinkError> {
    if offset.checked_add(8).is_none_or(|end| end > file_len) {
        return Err(SinkError::Io(format!(
            "WAL frame header at offset {offset} exceeds WAL file length {file_len}"
        )));
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0u8; 8];
    file.read_exact(&mut header)?;
    let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if payload_len == 0 || payload_len > MAX_WAL_FRAME_BYTES {
        return Err(SinkError::Io(format!(
            "invalid WAL frame payload_len {payload_len} at offset {offset}"
        )));
    }
    let next_offset = offset
        .checked_add(8)
        .and_then(|v| v.checked_add(u64::from(payload_len)))
        .ok_or_else(|| SinkError::Io(String::from("WAL offset overflow")))?;
    if next_offset > file_len {
        return Err(SinkError::Io(format!(
            "WAL frame at offset {offset} (len {payload_len}) exceeds WAL file length {file_len}"
        )));
    }
    Ok((payload_len, expected_crc, next_offset))
}

fn read_wal_payload_and_decode(
    file: &mut File,
    offset: u64,
    payload_len: u32,
    expected_crc: u32,
) -> Result<WalRecord, SinkError> {
    let payload_usize = usize::try_from(payload_len)
        .map_err(|_| SinkError::Io(String::from("WAL frame length exceeds usize")))?;
    let mut payload_buf = vec![0u8; payload_usize];
    file.read_exact(&mut payload_buf)?;
    let actual_crc = crc32c::crc32c(&payload_buf);
    if actual_crc != expected_crc {
        return Err(SinkError::Io(format!(
            "WAL frame CRC32C mismatch at offset {offset}: expected {expected_crc:#x}, got {actual_crc:#x}"
        )));
    }
    ciborium::from_reader::<WalRecord, _>(payload_buf.as_slice())
        .map_err(|err| SinkError::Io(format!("WAL frame CBOR decode error at {offset}: {err}")))
}

pub(crate) fn read_wal_record_from_file(
    file: &mut File,
    file_len: u64,
    offset: u64,
) -> Result<(WalRecord, u64, u32), SinkError> {
    let (payload_len, expected_crc, next_offset) =
        read_wal_frame_header_at(file, file_len, offset)?;
    let record = read_wal_payload_and_decode(file, offset, payload_len, expected_crc)?;
    Ok((record, next_offset, expected_crc))
}

/// Verifies `WAL_MAGIC` and the last WAL frame at `last_frame_offset` in O(1) I/O.
pub(crate) fn verify_wal_tail_at(
    wal_path: &Path,
    expected_valid_len: u64,
    last_frame_offset: u64,
    last_frame_crc32c: u32,
) -> bool {
    let Ok(mut file) = File::open(wal_path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let file_len = meta.len();
    if file_len != expected_valid_len || expected_valid_len < WAL_MAGIC.len() as u64 {
        return false;
    }
    let mut magic = [0u8; 8];
    if file.read_exact(&mut magic).is_err() || &magic != WAL_MAGIC {
        return false;
    }
    if last_frame_offset == 0 {
        return expected_valid_len == WAL_MAGIC.len() as u64 && last_frame_crc32c == 0;
    }
    if last_frame_offset < WAL_MAGIC.len() as u64 || last_frame_offset >= expected_valid_len {
        return false;
    }
    let Ok((payload_len, expected_crc, next_offset)) =
        read_wal_frame_header_at(&mut file, file_len, last_frame_offset)
    else {
        return false;
    };
    if next_offset != expected_valid_len || expected_crc != last_frame_crc32c {
        return false;
    }
    read_wal_payload_and_decode(&mut file, last_frame_offset, payload_len, expected_crc).is_ok()
}

/// Replays `wal_path` read-only without modifying the file.
pub fn replay_wal_readonly(wal_path: &Path) -> Result<WalReplay, SinkError> {
    replay_wal_internal(wal_path, false)
}

/// Replays `wal_path` and truncates any incomplete or CRC32C-invalid tail (`set_len(valid_len)`).
pub fn replay_wal_and_truncate(wal_path: &Path) -> Result<WalReplay, SinkError> {
    replay_wal_internal(wal_path, true)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn stream_wal_readonly_with_max_len_reports_zero_truncated_bytes() {
        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("wal.seg");
        let mut writer = WalWriter::create(&wal_path).expect("create wal");
        writer
            .append(&WalRecord::StateTransition {
                state: ScanLifecycleState::Running,
                timestamp_ns: 1,
            })
            .expect("append 1");
        writer
            .append(&WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 0 },
                timestamp_ns: 2,
            })
            .expect("append 2");
        let prefix_len = writer.valid_len();
        writer
            .append(&WalRecord::StateTransition {
                state: ScanLifecycleState::Completed,
                timestamp_ns: 3,
            })
            .expect("append 3");
        writer.sync().expect("sync");

        let mut count = 0usize;
        let summary = stream_wal_readonly(&wal_path, Some(prefix_len), |_rec, _off, _crc| {
            count += 1;
            Ok(())
        })
        .expect("stream prefix");
        assert_eq!(count, 2);
        assert_eq!(summary.valid_len, prefix_len);
        assert_eq!(summary.truncated_bytes, 0);
    }

    #[test]
    fn read_wal_record_at_checks_file_bounds_before_allocating() {
        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("wal.seg");
        let mut writer = WalWriter::create(&wal_path).expect("create wal");
        writer
            .append(&WalRecord::StateTransition {
                state: ScanLifecycleState::Running,
                timestamp_ns: 1,
            })
            .expect("append 1");
        let bad_offset = writer.valid_len();
        writer.sync().expect("sync");
        drop(writer);

        // Append a truncated header claiming MAX_WAL_FRAME_BYTES (64 MiB) on a tiny file.
        let mut file = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open");
        file.write_all(&MAX_WAL_FRAME_BYTES.to_le_bytes())
            .expect("write len");
        file.write_all(&0x1234_5678u32.to_le_bytes())
            .expect("write crc");
        file.sync_all().expect("sync");

        let err = read_wal_record_at(&wal_path, bad_offset).expect_err("must reject out-of-bounds");
        assert!(
            err.to_string().contains("exceeds WAL file length"),
            "unexpected error (should fail bounds check before allocation): {err}"
        );
        assert!(!verify_wal_tail_at(
            &wal_path,
            bad_offset + 8,
            bad_offset,
            0x1234_5678
        ));
    }

    #[test]
    fn legacy_source_checkpoint_wal_record_deserializes_with_defaults() {
        #[derive(Serialize)]
        enum LegacyWalRecord {
            SourceCheckpoint {
                object_id: u64,
                source_uri: String,
                epoch: u32,
                cursor: String,
            },
        }

        let legacy = LegacyWalRecord::SourceCheckpoint {
            object_id: 42,
            source_uri: String::from("pg://db/users"),
            epoch: 1,
            cursor: String::from("id:500"),
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&legacy, &mut bytes).expect("encode legacy wal record");
        let decoded: WalRecord =
            ciborium::from_reader(bytes.as_slice()).expect("decode legacy SourceCheckpoint");
        assert_eq!(
            decoded,
            WalRecord::SourceCheckpoint {
                object_id: 42,
                source_uri: String::from("pg://db/users"),
                epoch: 1,
                cursor: String::from("id:500"),
                scanned_bytes: 0,
                row_count: 0,
                occurrence_count: 0,
                detector_ids: Vec::new(),
                max_severity: None,
                occ_refs: Vec::new(),
            }
        );
    }
}

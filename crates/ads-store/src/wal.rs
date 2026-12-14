//! CRC32C append-only Write-Ahead Log (`ledger/wal.seg`) and crash-tail truncation.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ads_sink::{
    DiscoveryStats, GiantFileCheckpoint, ObjectScanSummary, ScanLifecycleState, SinkError,
};
use ads_types::{PluginFaultSummary, SourceFingerprint};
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

/// Append-only CRC32C WAL writer.
#[derive(Debug)]
pub struct WalWriter {
    file: File,
    current_offset: u64,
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
        let end_offset = file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            current_offset: end_offset,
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

fn replay_wal_internal(wal_path: &Path, truncate: bool) -> Result<WalReplay, SinkError> {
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

    let mut records = Vec::new();
    let mut valid_len = WAL_MAGIC.len() as u64;
    let mut payload_buf = Vec::new();

    loop {
        let header = match read_frame_header(&mut reader)? {
            HeaderRead::Eof | HeaderRead::Partial => break,
            HeaderRead::Full(hdr) => hdr,
        };

        let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let expected_crc = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);

        let remaining = file_len.saturating_sub(valid_len.saturating_add(8));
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
        records.push(record);
        valid_len = valid_len
            .saturating_add(8)
            .saturating_add(u64::from(payload_len));
    }

    let truncated_bytes = file_len.saturating_sub(valid_len);
    if truncate && truncated_bytes > 0 {
        let file = reader.into_inner();
        file.set_len(valid_len)?;
        file.sync_all()?;
    }

    Ok(WalReplay {
        records,
        valid_len,
        truncated_bytes,
    })
}

/// Replays `wal_path` read-only without modifying the file.
pub fn replay_wal_readonly(wal_path: &Path) -> Result<WalReplay, SinkError> {
    replay_wal_internal(wal_path, false)
}

/// Replays `wal_path` and truncates any incomplete or CRC32C-invalid tail (`set_len(valid_len)`).
pub fn replay_wal_and_truncate(wal_path: &Path) -> Result<WalReplay, SinkError> {
    replay_wal_internal(wal_path, true)
}

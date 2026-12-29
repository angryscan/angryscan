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

use crate::occ::{
    OccFrameRef, PreadWindow, cbor_read_uint, cbor_skip_definite_map_header, read_exact_at_file,
};

/// 8-byte magic header at offset `0` of `ledger/wal.seg`.
pub const WAL_MAGIC: &[u8; 8] = b"ADSWAL01";

/// Maximum permitted payload length for a single WAL frame (64 MiB).
pub const MAX_WAL_FRAME_BYTES: u32 = 64 * 1024 * 1024;

const fn slice_is_empty<T>(slice: &[T]) -> bool {
    slice.is_empty()
}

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
    /// Remediation mode label (e.g. `"in_place"`, `"out_dir"`), if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Detector keys targeted by this remediation, if recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detector_keys: Vec<String>,
    /// Number of distinct `value_hmac` values among the masked findings of this object.
    #[serde(default)]
    pub value_hmac_count: u64,
    /// Number of findings/objects excluded from this remediation.
    #[serde(default)]
    pub excluded_count: u64,
    /// Whether a backup file was created prior to in-place modification.
    #[serde(default)]
    pub backup_created: bool,
    /// Whether digital signatures were stripped during remediation.
    #[serde(default)]
    pub signatures_stripped: bool,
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
        /// Remediation mode label, if recorded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        /// Detector keys targeted by this remediation, if recorded.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        detector_keys: Vec<String>,
        /// Number of distinct `value_hmac` filters applied, if any.
        #[serde(default)]
        value_hmac_count: u64,
        /// Number of findings/objects excluded from this remediation.
        #[serde(default)]
        excluded_count: u64,
        /// Whether a backup file was created prior to in-place modification.
        #[serde(default)]
        backup_created: bool,
        /// Whether digital signatures were stripped during remediation.
        #[serde(default)]
        signatures_stripped: bool,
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
        /// Whether any finding emitted up to `cursor` had `UNVERIFIED_PLUGIN_ERROR`.
        #[serde(default)]
        has_unverified_findings: bool,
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

/// Borrowing view of [`WalRecord`] that serializes to identical CBOR bytes without cloning
/// `ObjectScanSummary`, `OccFrameRef` vectors, or strings on WAL append.
#[derive(Debug, Clone, Copy, Serialize)]
pub enum WalRecordRef<'a> {
    /// Terminal checkpoint for a scanned/skipped/errored object and its `occ` frame references.
    ObjectCheckpoint {
        /// Terminal object summary.
        summary: &'a ObjectScanSummary,
        /// References to all `occ` frames holding findings for this object.
        occ_refs: &'a [OccFrameRef],
    },
    /// Intermediate checkpoint for a giant file up to `watermark_byte`.
    GiantFileCheckpoint {
        /// Giant-file checkpoint metadata.
        checkpoint: &'a GiantFileCheckpoint,
        /// Cumulative `occ` frame references accumulated for stripes `< watermark_byte`.
        occ_refs: &'a [OccFrameRef],
    },
    /// Snapshot of discovery counters.
    DiscoveryCheckpoint {
        /// Discovery statistics snapshot.
        stats: &'a DiscoveryStats,
    },
    /// Plugin fault diagnostic emitted during the scan.
    PluginFault {
        /// Plugin fault summary.
        fault: &'a PluginFaultSummary,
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
        source_uri: &'a str,
        /// Updated source fingerprint observed after remediation.
        new_fingerprint: &'a SourceFingerprint,
        /// Number of replaced occurrences.
        replaced_count: u64,
        /// Event timestamp in nanoseconds since Unix epoch.
        timestamp_ns: u64,
        /// Remediation mode label, if recorded.
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'a str>,
        /// Detector keys targeted by this remediation, if recorded.
        #[serde(skip_serializing_if = "slice_is_empty")]
        detector_keys: &'a [String],
        /// Number of distinct `value_hmac` filters applied, if any.
        value_hmac_count: u64,
        /// Number of findings/objects excluded from this remediation.
        excluded_count: u64,
        /// Whether a backup file was created prior to in-place modification.
        backup_created: bool,
        /// Whether digital signatures were stripped during remediation.
        signatures_stripped: bool,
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
        source_uri: &'a str,
        /// Store epoch in which this checkpoint was recorded.
        epoch: u32,
        /// Opaque UTF-8 resume cursor supplied by the data source or connector.
        cursor: &'a str,
        /// Cumulative scanned bytes recorded up to `cursor`.
        scanned_bytes: u64,
        /// Cumulative rows processed up to `cursor`.
        row_count: u64,
        /// Cumulative findings count recorded up to `cursor`.
        occurrence_count: u64,
        /// Distinct detector identifiers observed up to `cursor`.
        detector_ids: &'a [DetectorId],
        /// Highest finding severity observed up to `cursor`.
        max_severity: Option<Severity>,
        /// Whether any finding emitted up to `cursor` had `UNVERIFIED_PLUGIN_ERROR`.
        has_unverified_findings: bool,
        /// Cumulative `occ` frame references accumulated up to `cursor`.
        occ_refs: &'a [OccFrameRef],
    },
    /// Incremental engine-level telemetry counters (e.g. `HybridDfa` `GaveUp` fallbacks).
    EngineMetrics {
        /// Incremental count of pure-Rust `HybridDfa` `GaveUp` fallbacks observed.
        hybrid_gave_up_delta: u64,
    },
}

impl<'a> From<&'a WalRecord> for WalRecordRef<'a> {
    fn from(record: &'a WalRecord) -> Self {
        match record {
            WalRecord::ObjectCheckpoint { summary, occ_refs } => Self::ObjectCheckpoint {
                summary,
                occ_refs: occ_refs.as_slice(),
            },
            WalRecord::GiantFileCheckpoint {
                checkpoint,
                occ_refs,
            } => Self::GiantFileCheckpoint {
                checkpoint,
                occ_refs: occ_refs.as_slice(),
            },
            WalRecord::DiscoveryCheckpoint { stats } => Self::DiscoveryCheckpoint { stats },
            WalRecord::PluginFault { fault } => Self::PluginFault { fault },
            WalRecord::StateTransition {
                state,
                timestamp_ns,
            } => Self::StateTransition {
                state: *state,
                timestamp_ns: *timestamp_ns,
            },
            WalRecord::RemediationEvent {
                object_id,
                source_uri,
                new_fingerprint,
                replaced_count,
                timestamp_ns,
                mode,
                detector_keys,
                value_hmac_count,
                excluded_count,
                backup_created,
                signatures_stripped,
            } => Self::RemediationEvent {
                object_id: *object_id,
                source_uri: source_uri.as_str(),
                new_fingerprint,
                replaced_count: *replaced_count,
                timestamp_ns: *timestamp_ns,
                mode: mode.as_deref(),
                detector_keys: detector_keys.as_slice(),
                value_hmac_count: *value_hmac_count,
                excluded_count: *excluded_count,
                backup_created: *backup_created,
                signatures_stripped: *signatures_stripped,
            },
            WalRecord::ObjectDiscarded {
                object_id,
                generation,
            } => Self::ObjectDiscarded {
                object_id: *object_id,
                generation: *generation,
            },
            WalRecord::SourceCheckpoint {
                object_id,
                source_uri,
                epoch,
                cursor,
                scanned_bytes,
                row_count,
                occurrence_count,
                detector_ids,
                max_severity,
                has_unverified_findings,
                occ_refs,
            } => Self::SourceCheckpoint {
                object_id: *object_id,
                source_uri: source_uri.as_str(),
                epoch: *epoch,
                cursor: cursor.as_str(),
                scanned_bytes: *scanned_bytes,
                row_count: *row_count,
                occurrence_count: *occurrence_count,
                detector_ids: detector_ids.as_slice(),
                max_severity: *max_severity,
                has_unverified_findings: *has_unverified_findings,
                occ_refs: occ_refs.as_slice(),
            },
            WalRecord::EngineMetrics {
                hybrid_gave_up_delta,
            } => Self::EngineMetrics {
                hybrid_gave_up_delta: *hybrid_gave_up_delta,
            },
        }
    }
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
        self.append_serializable(record)
    }

    /// Appends a borrowed [`WalRecordRef`] without cloning owned payloads.
    pub fn append_ref(&mut self, record: &WalRecordRef<'_>) -> Result<(), SinkError> {
        self.append_serializable(record)
    }

    fn append_serializable<T: Serialize>(&mut self, record: &T) -> Result<(), SinkError> {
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
    let file = File::open(wal_path)?;
    let file_len = file.metadata()?.len();
    read_wal_record_at_from_file(&file, file_len, offset)
}

fn decode_wal_frame_header_bytes(
    header: [u8; 8],
    file_len: u64,
    offset: u64,
) -> Result<(u32, u32, u64), SinkError> {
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

fn verify_and_decode_wal_payload(
    payload: &[u8],
    offset: u64,
    expected_crc: u32,
) -> Result<WalRecord, SinkError> {
    let actual_crc = crc32c::crc32c(payload);
    if actual_crc != expected_crc {
        return Err(SinkError::Io(format!(
            "WAL frame CRC32C mismatch at offset {offset}: expected {expected_crc:#x}, got {actual_crc:#x}"
        )));
    }
    ciborium::from_reader::<WalRecord, _>(payload)
        .map_err(|err| SinkError::Io(format!("WAL frame CBOR decode error at {offset}: {err}")))
}

/// Reads and CRC32C-verifies a single WAL frame at `offset` from an open `&File` via positional
/// `pread`/`seek_read` without mutating the file cursor.
pub(crate) fn read_wal_record_at_from_file(
    file: &File,
    file_len: u64,
    offset: u64,
) -> Result<(WalRecord, u64, u32), SinkError> {
    const STACK_CHUNK_BYTES: usize = 1024;
    if offset < WAL_MAGIC.len() as u64 {
        return Err(SinkError::Io(format!(
            "WAL frame offset {offset} precedes magic header"
        )));
    }
    if offset.checked_add(8).is_none_or(|end| end > file_len) {
        return Err(SinkError::Io(format!(
            "WAL frame header at offset {offset} exceeds WAL file length {file_len}"
        )));
    }
    let chunk_len = usize::try_from((file_len - offset).min(STACK_CHUNK_BYTES as u64))
        .unwrap_or(STACK_CHUNK_BYTES);
    let mut stack_buf = [0u8; STACK_CHUNK_BYTES];
    read_exact_at_file(file, &mut stack_buf[..chunk_len], offset)?;

    let mut header = [0u8; 8];
    header.copy_from_slice(&stack_buf[..8]);
    let (payload_len, expected_crc, next_offset) =
        decode_wal_frame_header_bytes(header, file_len, offset)?;
    let payload_usize = usize::try_from(payload_len)
        .map_err(|_| SinkError::Io(String::from("WAL frame length exceeds usize")))?;

    if 8 + payload_usize <= chunk_len {
        let record =
            verify_and_decode_wal_payload(&stack_buf[8..8 + payload_usize], offset, expected_crc)?;
        return Ok((record, next_offset, expected_crc));
    }

    let mut payload_buf = vec![0u8; payload_usize];
    let prefix_copied = chunk_len - 8;
    payload_buf[..prefix_copied].copy_from_slice(&stack_buf[8..chunk_len]);
    read_exact_at_file(
        file,
        &mut payload_buf[prefix_copied..],
        offset + (chunk_len as u64),
    )?;
    let record = verify_and_decode_wal_payload(&payload_buf, offset, expected_crc)?;
    Ok((record, next_offset, expected_crc))
}

/// Reads and CRC32C-verifies a single WAL frame at `offset` through a reusable [`PreadWindow`].
pub(crate) fn read_wal_record_at_windowed(
    file: &File,
    file_len: u64,
    offset: u64,
    win: &mut PreadWindow,
    large_scratch: &mut Vec<u8>,
) -> Result<(WalRecord, u64, u32), SinkError> {
    if offset < WAL_MAGIC.len() as u64 {
        return Err(SinkError::Io(format!(
            "WAL frame offset {offset} precedes magic header"
        )));
    }
    if offset.checked_add(8).is_none_or(|end| end > file_len) {
        return Err(SinkError::Io(format!(
            "WAL frame header at offset {offset} exceeds WAL file length {file_len}"
        )));
    }
    let hdr_slice = win.read_slice(file, file_len, offset, 8, large_scratch)?;
    let mut header = [0u8; 8];
    header.copy_from_slice(hdr_slice);
    let (payload_len, expected_crc, next_offset) =
        decode_wal_frame_header_bytes(header, file_len, offset)?;
    let payload_usize = usize::try_from(payload_len)
        .map_err(|_| SinkError::Io(String::from("WAL frame length exceeds usize")))?;
    let payload = win.read_slice(file, file_len, offset + 8, payload_usize, large_scratch)?;
    let record = verify_and_decode_wal_payload(payload, offset, expected_crc)?;
    Ok((record, next_offset, expected_crc))
}

enum WalProbe {
    ObjectCheckpoint(u64),
    OtherValidVariant,
    InvalidCbor,
}

#[inline]
fn probe_object_checkpoint_fast(payload: &[u8]) -> Option<u64> {
    let rest = payload.strip_prefix(b"\xA1\x70ObjectCheckpoint\xA2\x67summary")?;
    let (map_len, rest) = cbor_skip_definite_map_header(rest)?;
    if map_len == 0 {
        return None;
    }
    let rest = rest.strip_prefix(b"\x69object_id")?;
    let (obj_id, _) = cbor_read_uint(rest)?;
    Some(obj_id)
}

#[inline]
fn is_known_non_object_checkpoint_prefix(payload: &[u8]) -> bool {
    payload.starts_with(b"\xA1\x73GiantFileCheckpoint")
        || payload.starts_with(b"\xA1\x73DiscoveryCheckpoint")
        || payload.starts_with(b"\xA1\x6BPluginFault")
        || payload.starts_with(b"\xA1\x6FStateTransition")
        || payload.starts_with(b"\xA1\x70RemediationEvent")
        || payload.starts_with(b"\xA1\x6FObjectDiscarded")
        || payload.starts_with(b"\xA1\x70SourceCheckpoint")
        || payload.starts_with(b"\xA1\x6DEngineMetrics")
}

fn probe_wal_record(payload: &[u8]) -> WalProbe {
    if let Some(obj_id) = probe_object_checkpoint_fast(payload) {
        return WalProbe::ObjectCheckpoint(obj_id);
    }
    if is_known_non_object_checkpoint_prefix(payload) {
        return WalProbe::OtherValidVariant;
    }
    match ciborium::from_reader::<WalRecord, _>(payload) {
        Ok(WalRecord::ObjectCheckpoint { summary, .. }) => {
            WalProbe::ObjectCheckpoint(summary.object_id)
        }
        Ok(_) => WalProbe::OtherValidVariant,
        Err(_) => WalProbe::InvalidCbor,
    }
}

#[derive(Deserialize)]
enum WalObjectCheckpointSummaryOnly {
    ObjectCheckpoint { summary: ObjectScanSummary },
}

fn decode_object_checkpoint_summary_payload(
    payload: &[u8],
    offset: u64,
    expected_crc: u32,
) -> Result<Option<ObjectScanSummary>, SinkError> {
    let actual_crc = crc32c::crc32c(payload);
    if actual_crc != expected_crc {
        return Err(SinkError::Io(format!(
            "WAL frame CRC32C mismatch at offset {offset}: expected {expected_crc:#x}, got {actual_crc:#x}"
        )));
    }
    if let Ok(WalObjectCheckpointSummaryOnly::ObjectCheckpoint { summary }) =
        ciborium::from_reader::<WalObjectCheckpointSummaryOnly, _>(payload)
    {
        return Ok(Some(summary));
    }
    match ciborium::from_reader::<WalRecord, _>(payload) {
        Ok(WalRecord::ObjectCheckpoint { summary, .. }) => Ok(Some(summary)),
        Ok(_) => Ok(None),
        Err(err) => Err(SinkError::Io(format!(
            "WAL frame CBOR decode error at {offset}: {err}"
        ))),
    }
}

#[derive(Clone, Copy)]
struct WalCheckpointEntry {
    object_id: u64,
    frame_offset: u64,
    payload_len: u32,
    expected_crc: u32,
}

fn scan_wal_object_checkpoint_entries(
    file: &File,
    scan_limit: u64,
    wal_path: &Path,
    win: &mut PreadWindow,
    large_buf: &mut Vec<u8>,
) -> Result<(Vec<WalCheckpointEntry>, bool), SinkError> {
    let magic = win.read_slice(file, scan_limit, 0, WAL_MAGIC.len(), large_buf)?;
    if magic != WAL_MAGIC {
        return Err(SinkError::Io(format!(
            "invalid WAL magic header in {}",
            wal_path.display()
        )));
    }

    let mut entries: Vec<WalCheckpointEntry> = Vec::new();
    let mut strictly_ascending = true;
    let mut prev_id = 0u64;
    let mut has_prev = false;
    let mut pos = WAL_MAGIC.len() as u64;

    while pos.saturating_add(8) <= scan_limit {
        let frame_offset = pos;
        let Ok(hdr) = win.read_slice(file, scan_limit, frame_offset, 8, large_buf) else {
            break;
        };
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let remaining = scan_limit.saturating_sub(frame_offset.saturating_add(8));
        if payload_len == 0
            || payload_len > MAX_WAL_FRAME_BYTES
            || u64::from(payload_len) > remaining
        {
            break;
        }
        let Ok(payload_usize) = usize::try_from(payload_len) else {
            break;
        };
        let Ok(payload) =
            win.read_slice(file, scan_limit, frame_offset + 8, payload_usize, large_buf)
        else {
            break;
        };
        if crc32c::crc32c(payload) != expected_crc {
            break;
        }
        match probe_wal_record(payload) {
            WalProbe::ObjectCheckpoint(object_id) => {
                if has_prev && object_id <= prev_id {
                    strictly_ascending = false;
                }
                prev_id = object_id;
                has_prev = true;
                entries.push(WalCheckpointEntry {
                    object_id,
                    frame_offset,
                    payload_len,
                    expected_crc,
                });
            }
            WalProbe::OtherValidVariant => {}
            WalProbe::InvalidCbor => break,
        }
        pos = frame_offset
            .saturating_add(8)
            .saturating_add(u64::from(payload_len));
    }
    Ok((entries, strictly_ascending))
}

/// Streams deduplicated [`ObjectScanSummary`] records in ascending `object_id` order up to
/// `max_len`, probing only `object_id` in Pass 1 and decoding surviving unique frames once in
/// Pass 2 through a single reused [`PreadWindow`].
pub(crate) fn for_each_deduped_object_checkpoint_in_wal<F, E>(
    file: &File,
    file_len: u64,
    wal_path: &Path,
    max_len: u64,
    mut f: F,
) -> Result<(), E>
where
    F: FnMut(ObjectScanSummary) -> Result<(), E>,
    E: From<SinkError>,
{
    if file_len < WAL_MAGIC.len() as u64 {
        return Err(E::from(SinkError::Io(format!(
            "WAL file {} is shorter than 8-byte header ({file_len} bytes)",
            wal_path.display()
        ))));
    }
    let scan_limit = file_len.min(max_len);
    if scan_limit < WAL_MAGIC.len() as u64 {
        return Err(E::from(SinkError::Io(format!(
            "WAL file {} scan limit ({scan_limit} bytes) is shorter than 8-byte header",
            wal_path.display()
        ))));
    }

    let mut win = PreadWindow::new();
    let mut large_buf = Vec::new();
    let (mut entries, strictly_ascending) =
        scan_wal_object_checkpoint_entries(file, scan_limit, wal_path, &mut win, &mut large_buf)
            .map_err(E::from)?;

    if entries.is_empty() {
        return Ok(());
    }
    if !strictly_ascending {
        entries.sort_unstable_by_key(|e| (e.object_id, e.frame_offset));
    }

    // Pass 2: Decode only surviving latest checkpoints in ascending `object_id` order.
    for idx in 0..entries.len() {
        if !strictly_ascending
            && idx + 1 < entries.len()
            && entries[idx + 1].object_id == entries[idx].object_id
        {
            continue;
        }
        let entry = entries[idx];
        let payload_usize = usize::try_from(entry.payload_len).map_err(|_| {
            E::from(SinkError::Io(String::from(
                "WAL frame length exceeds usize",
            )))
        })?;
        let payload = win
            .read_slice(
                file,
                scan_limit,
                entry.frame_offset + 8,
                payload_usize,
                &mut large_buf,
            )
            .map_err(E::from)?;
        if let Some(summary) = decode_object_checkpoint_summary_payload(
            payload,
            entry.frame_offset,
            entry.expected_crc,
        )
        .map_err(E::from)?
        {
            f(summary)?;
        }
    }

    Ok(())
}

/// Verifies `WAL_MAGIC` and the last WAL frame at `last_frame_offset` in O(1) I/O.
pub(crate) fn verify_wal_tail_at(
    wal_path: &Path,
    expected_valid_len: u64,
    last_frame_offset: u64,
    last_frame_crc32c: u32,
) -> bool {
    let Ok(file) = File::open(wal_path) else {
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
    if read_exact_at_file(&file, &mut magic, 0).is_err() || &magic != WAL_MAGIC {
        return false;
    }
    if last_frame_offset == 0 {
        return expected_valid_len == WAL_MAGIC.len() as u64 && last_frame_crc32c == 0;
    }
    if last_frame_offset < WAL_MAGIC.len() as u64 || last_frame_offset >= expected_valid_len {
        return false;
    }
    let Ok((_, next_offset, expected_crc)) =
        read_wal_record_at_from_file(&file, file_len, last_frame_offset)
    else {
        return false;
    };
    next_offset == expected_valid_len && expected_crc == last_frame_crc32c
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
        #[derive(Serialize)]
        struct LegacyGiantFileCheckpoint {
            object_id: u64,
            source_uri: String,
            watermark_byte: u64,
            total_bytes: u64,
            findings_count: u64,
            epoch: u32,
        }
        #[derive(Serialize)]
        enum LegacyGiantWalRecord {
            GiantFileCheckpoint {
                checkpoint: LegacyGiantFileCheckpoint,
                occ_refs: Vec<OccFrameRef>,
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
                has_unverified_findings: false,
                occ_refs: Vec::new(),
            }
        );

        // Legacy GiantFileCheckpoint without `has_unverified_findings` also defaults to `false`.
        let legacy_giant = LegacyGiantWalRecord::GiantFileCheckpoint {
            checkpoint: LegacyGiantFileCheckpoint {
                object_id: 99,
                source_uri: String::from("file:///legacy_giant.log"),
                watermark_byte: 4096,
                total_bytes: 8192,
                findings_count: 2,
                epoch: 0,
            },
            occ_refs: Vec::new(),
        };
        let mut giant_bytes = Vec::new();
        ciborium::into_writer(&legacy_giant, &mut giant_bytes)
            .expect("encode legacy giant wal record");
        let decoded_giant: WalRecord = ciborium::from_reader(giant_bytes.as_slice())
            .expect("decode legacy GiantFileCheckpoint");
        assert_eq!(
            decoded_giant,
            WalRecord::GiantFileCheckpoint {
                checkpoint: GiantFileCheckpoint {
                    object_id: 99,
                    source_uri: String::from("file:///legacy_giant.log"),
                    source_fingerprint: None,
                    watermark_byte: 4096,
                    total_bytes: 8192,
                    findings_count: 2,
                    epoch: 0,
                    has_unverified_findings: false,
                },
                occ_refs: Vec::new(),
            }
        );
    }

    #[test]
    fn wal_record_ref_encodes_byte_for_byte_identically_across_all_variants() {
        use ads_sink::ObjectStatus;

        let occ_ref = OccFrameRef {
            epoch: 1,
            worker_id: 2,
            offset: 128,
            compressed_len: 512,
        };
        let mut summary = ObjectScanSummary::new(7, "file:///doc.txt", ObjectStatus::Affected);
        summary.total_bytes = 1024;
        summary.scanned_bytes = 1024;
        summary.detector_ids = vec![DetectorId(0)];
        summary.max_severity = Some(Severity::High);

        let variants = vec![
            WalRecord::ObjectCheckpoint {
                summary,
                occ_refs: vec![occ_ref],
            },
            WalRecord::GiantFileCheckpoint {
                checkpoint: GiantFileCheckpoint {
                    object_id: 9,
                    source_uri: String::from("file:///giant.bin"),
                    source_fingerprint: None,
                    watermark_byte: 4096,
                    total_bytes: 8192,
                    findings_count: 3,
                    epoch: 1,
                    has_unverified_findings: true,
                },
                occ_refs: vec![occ_ref],
            },
            WalRecord::DiscoveryCheckpoint {
                stats: DiscoveryStats::default(),
            },
            WalRecord::PluginFault {
                fault: PluginFaultSummary {
                    plugin_id: String::from("test.plugin"),
                    fault_count: 2,
                    disabled_faulted: false,
                    last_error: Some(String::from("timeout")),
                },
            },
            WalRecord::StateTransition {
                state: ScanLifecycleState::Paused { epoch: 1 },
                timestamp_ns: 99,
            },
            WalRecord::RemediationEvent {
                object_id: 7,
                source_uri: String::from("file:///doc.txt"),
                new_fingerprint: SourceFingerprint {
                    size_bytes: 1020,
                    mtime_ns: Some(123),
                    etag_or_inode: None,
                    content_sha256: None,
                },
                replaced_count: 1,
                timestamp_ns: 100,
                mode: Some(String::from("in_place")),
                detector_keys: vec![String::from("ru.inn.12")],
                value_hmac_count: 1,
                excluded_count: 0,
                backup_created: true,
                signatures_stripped: false,
            },
            WalRecord::ObjectDiscarded {
                object_id: 11,
                generation: 2,
            },
            WalRecord::SourceCheckpoint {
                object_id: 12,
                source_uri: String::from("pg://db/t"),
                epoch: 1,
                cursor: String::from("c:10"),
                scanned_bytes: 500,
                row_count: 10,
                occurrence_count: 1,
                detector_ids: vec![DetectorId(1)],
                max_severity: Some(Severity::Critical),
                has_unverified_findings: true,
                occ_refs: vec![occ_ref],
            },
            WalRecord::EngineMetrics {
                hybrid_gave_up_delta: 4,
            },
        ];

        let tmp = TempDir::new().expect("tempdir");
        let wal_path = tmp.path().join("wal.seg");
        let mut writer = WalWriter::create(&wal_path).expect("create wal");

        for record in &variants {
            let mut owned_bytes = Vec::new();
            let mut ref_bytes = Vec::new();
            let borrowed = WalRecordRef::from(record);
            ciborium::into_writer(record, &mut owned_bytes).expect("encode owned");
            ciborium::into_writer(&borrowed, &mut ref_bytes).expect("encode ref");
            assert_eq!(owned_bytes, ref_bytes, "mismatch for {record:?}");
            writer.append_ref(&borrowed).expect("append_ref");
        }
        writer.sync().expect("sync");

        let replayed = WalReader::replay_readonly(&wal_path).expect("replay");
        assert_eq!(replayed.records, variants);
    }
}

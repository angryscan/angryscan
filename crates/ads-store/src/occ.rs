//! Epochal per-worker `zstd`-compressed occurrence segments (`occ_e{epoch}_w{tid}.seg`)
//! and safe cross-platform random-access reading via `pread` / `seek_read`.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use ads_sink::{FindingRecord, ObjectScanSummary, SinkError};
use ads_types::Hmac256;
use serde::{Deserialize, Serialize};
use zstd::bulk::{Compressor, Decompressor};
use zstd::dict::{DecoderDictionary, EncoderDictionary};

use crate::index::persist::ObjectDirWindow;
use crate::store::ScanStore;
use crate::wal::{WalRecord, read_wal_record_at_windowed};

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

    /// Serializes and compresses `findings` into a single `zstd` frame and appends it to disk
    /// without allocating a deduplicated `object_ids` vector.
    pub(crate) fn write_frame_ref_only(
        &mut self,
        findings: &[FindingRecord],
    ) -> Result<Option<OccFrameRef>, SinkError> {
        if findings.is_empty() {
            return Ok(None);
        }

        self.raw_scratch.clear();
        for record in findings {
            encode_record_framed(&mut self.raw_scratch, record)?;
        }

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

        Ok(Some(OccFrameRef {
            epoch: self.epoch,
            worker_id: self.worker_id,
            offset,
            compressed_len,
        }))
    }

    /// Serializes and compresses `findings` into a single `zstd` frame and appends it to disk.
    ///
    /// Returns `Ok(None)` if `findings` is empty; otherwise returns the resulting [`OccFrameRef`]
    /// and the distinct `object_id`s contained in the frame.
    pub fn write_frame(
        &mut self,
        findings: &[FindingRecord],
    ) -> Result<Option<(OccFrameRef, Vec<u64>)>, SinkError> {
        let Some(frame_ref) = self.write_frame_ref_only(findings)? else {
            return Ok(None);
        };
        let mut object_ids = Vec::with_capacity(findings.len());
        for record in findings {
            object_ids.push(record.object_id);
        }
        object_ids.sort_unstable();
        object_ids.dedup();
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

/// Bounded positional read-ahead window (64 KiB) over an immutable/append-only file.
pub(crate) const PREAD_WINDOW_BYTES: usize = 64 * 1024;

const SESSION_FRAME_CACHE_SLOTS: usize = 16;
const SESSION_FRAME_CACHE_MAX_BYTES: usize = 2 * 1024 * 1024;
const SESSION_MAX_CACHEABLE_FRAME_BYTES: usize = 256 * 1024;
const SESSION_SCRATCH_SHRINK_THRESHOLD: usize = 512 * 1024;

#[derive(Debug, Default)]
pub(crate) struct PreadWindow {
    buf: Vec<u8>,
    start: u64,
    end: u64,
}

impl PreadWindow {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            buf: Vec::new(),
            start: 0,
            end: 0,
        }
    }

    pub(crate) fn read_slice<'b>(
        &'b mut self,
        file: &File,
        file_len: u64,
        offset: u64,
        len: usize,
        large_scratch: &'b mut Vec<u8>,
    ) -> Result<&'b [u8], SinkError> {
        let end_offset = offset
            .checked_add(u64::try_from(len).unwrap_or(u64::MAX))
            .ok_or_else(|| SinkError::Io(String::from("pread window offset overflow")))?;
        if end_offset > file_len {
            return Err(SinkError::Io(format!(
                "pread range {offset}..{end_offset} exceeds file length {file_len}"
            )));
        }
        if offset >= self.start && end_offset <= self.end {
            let rel_start = usize::try_from(offset - self.start).unwrap_or(0);
            return Ok(&self.buf[rel_start..rel_start + len]);
        }
        if len > PREAD_WINDOW_BYTES {
            large_scratch.resize(len, 0);
            read_exact_at_file(file, large_scratch, offset)?;
            return Ok(large_scratch.as_slice());
        }
        let avail = file_len - offset;
        let read_len =
            usize::try_from(avail.min(PREAD_WINDOW_BYTES as u64)).unwrap_or(PREAD_WINDOW_BYTES);
        self.buf.resize(read_len, 0);
        read_exact_at_file(file, &mut self.buf[..read_len], offset)?;
        self.start = offset;
        self.end = offset + (read_len as u64);
        Ok(&self.buf[..len])
    }
}

struct CachedOccFrame {
    frame_ref: OccFrameRef,
    raw_bytes: Vec<u8>,
    slices_by_object: HashMap<u64, Vec<(u32, u32)>>,
    last_used_tick: u64,
}

impl Drop for CachedOccFrame {
    fn drop(&mut self) {
        self.raw_bytes.fill(0);
    }
}

/// Reusable streaming read session over `occ` segments (and optional `lazy_readonly` WAL/index
/// windows), amortizing the `zstd` decompression context, buffers, and sealed file lengths.
pub struct OccReadSession<'a> {
    reader: &'a OccSegmentReader,
    store: Option<&'a ScanStore>,
    lazy_readonly: bool,
    sealed_before_epoch: u32,
    decompressor: Decompressor<'a>,
    file_cache: HashMap<(u32, u16), (Arc<File>, Option<u64>)>,
    seen: HashSet<OccFrameRef>,
    compressed_buf: Vec<u8>,
    decompressed_buf: Vec<u8>,
    cached_frames: Vec<CachedOccFrame>,
    cached_frames_bytes: usize,
    tick: u64,
    obj_dir_win: ObjectDirWindow,
    wal_win: PreadWindow,
    wal_large_buf: Vec<u8>,
}

impl std::fmt::Debug for OccReadSession<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OccReadSession")
            .field("lazy_readonly", &self.lazy_readonly)
            .field("sealed_before_epoch", &self.sealed_before_epoch)
            .field("cached_frames", &self.cached_frames.len())
            .finish_non_exhaustive()
    }
}

impl Drop for OccReadSession<'_> {
    fn drop(&mut self) {
        self.decompressed_buf.fill(0);
        self.cached_frames.clear();
    }
}

impl<'a> OccReadSession<'a> {
    pub(crate) fn new_with_store(
        reader: &'a OccSegmentReader,
        store: Option<&'a ScanStore>,
        lazy_readonly: bool,
        sealed_before_epoch: u32,
    ) -> Result<Self, SinkError> {
        let decompressor = Decompressor::with_prepared_dictionary(&reader.decoder_dict)
            .map_err(|err| SinkError::Io(err.to_string()))?;
        Ok(Self {
            reader,
            store,
            lazy_readonly,
            sealed_before_epoch,
            decompressor,
            file_cache: HashMap::new(),
            seen: HashSet::new(),
            compressed_buf: Vec::new(),
            decompressed_buf: Vec::new(),
            cached_frames: Vec::new(),
            cached_frames_bytes: 0,
            tick: 0,
            obj_dir_win: ObjectDirWindow::default(),
            wal_win: PreadWindow::new(),
            wal_large_buf: Vec::new(),
        })
    }

    #[inline]
    const fn is_epoch_sealed(&self, epoch: u32) -> bool {
        self.lazy_readonly || epoch < self.sealed_before_epoch
    }

    fn resolve_segment_and_len(
        &mut self,
        epoch: u32,
        worker_id: u16,
    ) -> Result<(Arc<File>, u64), SinkError> {
        let sealed = self.is_epoch_sealed(epoch);
        if let Some((file, cached_len)) = self.file_cache.get(&(epoch, worker_id)) {
            let file_arc = Arc::clone(file);
            let len = match *cached_len {
                Some(len) => len,
                None => file_arc.metadata()?.len(),
            };
            return Ok((file_arc, len));
        }
        let file = self.reader.get_or_open(epoch, worker_id)?;
        let len = file.metadata()?.len();
        let cached_len = if sealed { Some(len) } else { None };
        self.file_cache
            .insert((epoch, worker_id), (Arc::clone(&file), cached_len));
        Ok((file, len))
    }

    fn read_and_decompress_frame(&mut self, frame_ref: OccFrameRef) -> Result<(), SinkError> {
        if frame_ref.compressed_len > MAX_OCC_FRAME_COMPRESSED_BYTES {
            return Err(SinkError::Io(format!(
                "occ frame compressed_len {} exceeds MAX_OCC_FRAME_COMPRESSED_BYTES ({MAX_OCC_FRAME_COMPRESSED_BYTES})",
                frame_ref.compressed_len
            )));
        }
        let (file, file_len) =
            self.resolve_segment_and_len(frame_ref.epoch, frame_ref.worker_id)?;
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
        self.compressed_buf.resize(len, 0);
        read_exact_at_file(&file, &mut self.compressed_buf, frame_ref.offset)?;

        self.decompressed_buf.fill(0);
        self.decompressed_buf.clear();
        if let Some(exact) = Decompressor::upper_bound(&self.compressed_buf) {
            if exact > MAX_OCC_FRAME_UNCOMPRESSED_BYTES {
                return Err(SinkError::Io(format!(
                    "occ frame uncompressed len {exact} exceeds MAX_OCC_FRAME_UNCOMPRESSED_BYTES ({MAX_OCC_FRAME_UNCOMPRESSED_BYTES})"
                )));
            }
            if self.decompressed_buf.capacity() < exact {
                self.decompressed_buf.reserve(exact);
            }
            self.decompressor
                .decompress_to_buffer(&self.compressed_buf, &mut self.decompressed_buf)
                .map_err(|err| SinkError::Io(err.to_string()))?;
        } else {
            self.decompressed_buf = self
                .decompressor
                .decompress(&self.compressed_buf, MAX_OCC_FRAME_UNCOMPRESSED_BYTES)
                .map_err(|err| SinkError::Io(err.to_string()))?;
        }
        if self.compressed_buf.capacity() > SESSION_SCRATCH_SHRINK_THRESHOLD {
            self.compressed_buf.clear();
            self.compressed_buf.shrink_to(OCC_TARGET_FRAME_BYTES);
        }
        Ok(())
    }

    fn insert_cached_frame(&mut self, frame: CachedOccFrame) {
        let frame_bytes = frame.raw_bytes.len();
        while !self.cached_frames.is_empty()
            && (self.cached_frames.len() >= SESSION_FRAME_CACHE_SLOTS
                || self.cached_frames_bytes.saturating_add(frame_bytes)
                    > SESSION_FRAME_CACHE_MAX_BYTES)
        {
            let mut lru_idx = 0usize;
            let mut lru_tick = self.cached_frames[0].last_used_tick;
            for (idx, item) in self.cached_frames.iter().enumerate().skip(1) {
                if item.last_used_tick < lru_tick {
                    lru_tick = item.last_used_tick;
                    lru_idx = idx;
                }
            }
            let evicted = self.cached_frames.swap_remove(lru_idx);
            self.cached_frames_bytes = self
                .cached_frames_bytes
                .saturating_sub(evicted.raw_bytes.len());
        }
        self.cached_frames_bytes = self.cached_frames_bytes.saturating_add(frame_bytes);
        self.cached_frames.push(frame);
    }

    /// Fallibly streams all [`FindingRecord`]s belonging to `object_id` across `refs` without
    /// allocating a per-object `Vec<FindingRecord>` or recreating the `zstd` decompression context.
    pub fn try_for_each_finding<F, E>(
        &mut self,
        object_id: u64,
        refs: &[OccFrameRef],
        mut on_record: F,
    ) -> Result<(), E>
    where
        F: FnMut(FindingRecord) -> Result<(), E>,
        E: From<SinkError>,
    {
        if refs.is_empty() {
            return Ok(());
        }

        self.seen.clear();
        for &frame_ref in refs {
            if !self.seen.insert(frame_ref) {
                continue;
            }
            self.tick = self.tick.wrapping_add(1);
            let now_tick = self.tick;

            if let Some(pos) = self
                .cached_frames
                .iter()
                .position(|c| c.frame_ref == frame_ref)
            {
                self.cached_frames[pos].last_used_tick = now_tick;
                let cached = &self.cached_frames[pos];
                if let Some(ranges) = cached.slices_by_object.get(&object_id) {
                    for &(start, end) in ranges {
                        let slice = &cached.raw_bytes[start as usize..end as usize];
                        let record: FindingRecord = ciborium::from_reader(slice)
                            .map_err(|err| E::from(SinkError::Io(err.to_string())))?;
                        on_record(record)?;
                    }
                }
                continue;
            }

            self.read_and_decompress_frame(frame_ref).map_err(E::from)?;
            if self.decompressed_buf.len() <= SESSION_MAX_CACHEABLE_FRAME_BYTES {
                let slices_by_object =
                    index_frame_slices_by_object(&self.decompressed_buf).map_err(E::from)?;
                let mut raw_bytes = Vec::with_capacity(self.decompressed_buf.len());
                raw_bytes.extend_from_slice(&self.decompressed_buf);
                self.insert_cached_frame(CachedOccFrame {
                    frame_ref,
                    raw_bytes,
                    slices_by_object,
                    last_used_tick: now_tick,
                });
                let cached = self.cached_frames.last().expect("cached frame just pushed");
                if let Some(ranges) = cached.slices_by_object.get(&object_id) {
                    for &(start, end) in ranges {
                        let slice = &cached.raw_bytes[start as usize..end as usize];
                        let record: FindingRecord = ciborium::from_reader(slice)
                            .map_err(|err| E::from(SinkError::Io(err.to_string())))?;
                        on_record(record)?;
                    }
                }
            } else {
                let decode_result = decode_records_try_for_each_generic(
                    &self.decompressed_buf,
                    object_id,
                    &mut on_record,
                );
                self.decompressed_buf.fill(0);
                self.decompressed_buf.clear();
                self.decompressed_buf.shrink_to(OCC_TARGET_FRAME_BYTES);
                decode_result?;
            }
        }
        Ok(())
    }

    /// Clears `out` and appends all [`FindingRecord`]s belonging to `object_id` across `refs`.
    pub fn read_findings_into(
        &mut self,
        object_id: u64,
        refs: &[OccFrameRef],
        out: &mut Vec<FindingRecord>,
    ) -> Result<(), SinkError> {
        out.clear();
        self.try_for_each_finding(object_id, refs, |rec| {
            out.push(rec);
            Ok(())
        })
    }

    /// Looks up `(Option<ObjectScanSummary>, Vec<OccFrameRef>)` using the session's sliding
    /// `object_dir.bin` and `wal.seg` windows when bound to a `lazy_readonly` [`ScanStore`].
    #[must_use]
    pub fn object_checkpoint_with_refs(
        &mut self,
        object_id: u64,
    ) -> (Option<ObjectScanSummary>, Vec<OccFrameRef>) {
        let Some(store) = self.store else {
            return (None, Vec::new());
        };
        if !store.inner.lazy_readonly {
            return store.object_checkpoint_with_refs(object_id);
        }

        let dir_lookup = store
            .inner
            .get_lazy_object_dir()
            .and_then(|&(ref file, len)| self.obj_dir_win.lookup(file, len, object_id));
        let wal_handle = store.inner.get_wal_read_file().ok();

        if let Ok(Some(wal_offset)) = dir_lookup {
            if let Some((wal_file, Some(wal_len))) = wal_handle
                && let Ok((WalRecord::ObjectCheckpoint { summary, occ_refs }, _, _)) =
                    read_wal_record_at_windowed(
                        wal_file,
                        wal_len,
                        wal_offset,
                        &mut self.wal_win,
                        &mut self.wal_large_buf,
                    )
                && summary.object_id == object_id
            {
                return (Some(summary), occ_refs);
            }
            let paused_refs = self.lookup_lazy_paused_giant_refs(store, object_id, wal_handle);
            return (None, paused_refs);
        }

        let paused_refs = self.lookup_lazy_paused_giant_refs(store, object_id, wal_handle);
        let summary = store.lookup_lazy_clean_object_summary(object_id);
        (summary, paused_refs)
    }

    /// Looks up `Option<ObjectScanSummary>` using the session's sliding `object_dir.bin` and
    /// `wal.seg` windows when bound to a `lazy_readonly` [`ScanStore`].
    #[must_use]
    pub fn object_summary(&mut self, object_id: u64) -> Option<ObjectScanSummary> {
        let store = self.store?;
        if !store.inner.lazy_readonly {
            return store.object_summary(object_id);
        }
        let dir_lookup = store
            .inner
            .get_lazy_object_dir()
            .and_then(|&(ref file, len)| self.obj_dir_win.lookup(file, len, object_id));
        if let Ok(Some(wal_offset)) = dir_lookup {
            if let Ok((wal_file, Some(wal_len))) = store.inner.get_wal_read_file()
                && let Ok((WalRecord::ObjectCheckpoint { summary, .. }, _, _)) =
                    read_wal_record_at_windowed(
                        wal_file,
                        wal_len,
                        wal_offset,
                        &mut self.wal_win,
                        &mut self.wal_large_buf,
                    )
                && summary.object_id == object_id
            {
                return Some(summary);
            }
            return None;
        }
        store.lookup_lazy_clean_object_summary(object_id)
    }

    fn lookup_lazy_paused_giant_refs(
        &mut self,
        store: &ScanStore,
        object_id: u64,
        wal_handle: Option<(&File, Option<u64>)>,
    ) -> Vec<OccFrameRef> {
        if let Some(wal_offset) = store
            .inner
            .persisted_summary
            .as_ref()
            .and_then(|summary| summary.paused_giant_offsets.get(&object_id).copied())
            && wal_offset < store.inner.wal_valid_len
            && let Some((wal_file, Some(wal_len))) = wal_handle
            && let Ok((
                WalRecord::GiantFileCheckpoint {
                    checkpoint,
                    occ_refs,
                },
                _,
                _,
            )) = read_wal_record_at_windowed(
                wal_file,
                wal_len,
                wal_offset,
                &mut self.wal_win,
                &mut self.wal_large_buf,
            )
            && checkpoint.object_id == object_id
        {
            return occ_refs;
        }
        Vec::new()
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

    /// Opens a reusable [`OccReadSession`] over this reader (treating all epochs as potentially live).
    pub fn session(&self) -> Result<OccReadSession<'_>, SinkError> {
        OccReadSession::new_with_store(self, None, false, 0)
    }

    fn try_for_each_object_record<F>(
        &self,
        object_id: u64,
        refs: &[OccFrameRef],
        on_record: F,
    ) -> Result<(), SinkError>
    where
        F: FnMut(FindingRecord) -> Result<(), SinkError>,
    {
        if refs.is_empty() {
            return Ok(());
        }
        let mut session = self.session()?;
        session.try_for_each_finding(object_id, refs, on_record)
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

#[inline]
pub(crate) fn cbor_read_uint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    if (first >> 5) != 0 {
        return None;
    }
    match first & 0x1f {
        ai @ 0..=23 => Some((u64::from(ai), rest)),
        24 => {
            let (&v, tail) = rest.split_first()?;
            Some((u64::from(v), tail))
        }
        25 => {
            if rest.len() < 2 {
                return None;
            }
            Some((
                u64::from(u16::from_be_bytes([rest[0], rest[1]])),
                &rest[2..],
            ))
        }
        26 => {
            if rest.len() < 4 {
                return None;
            }
            Some((
                u64::from(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]])),
                &rest[4..],
            ))
        }
        27 => {
            if rest.len() < 8 {
                return None;
            }
            Some((
                u64::from_be_bytes([
                    rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
                ]),
                &rest[8..],
            ))
        }
        _ => None,
    }
}

#[inline]
pub(crate) fn cbor_skip_definite_map_header(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    if (first >> 5) != 5 {
        return None;
    }
    match first & 0x1f {
        ai @ 0..=23 => Some((u64::from(ai), rest)),
        24 => {
            let (&v, tail) = rest.split_first()?;
            Some((u64::from(v), tail))
        }
        25 => {
            if rest.len() < 2 {
                return None;
            }
            Some((
                u64::from(u16::from_be_bytes([rest[0], rest[1]])),
                &rest[2..],
            ))
        }
        _ => None,
    }
}

#[inline]
fn probe_finding_object_id(payload: &[u8]) -> Option<u64> {
    let (map_len, rest) = cbor_skip_definite_map_header(payload)?;
    if map_len == 0 {
        return None;
    }
    let rest = rest.strip_prefix(b"\x69object_id")?;
    let (obj_id, _) = cbor_read_uint(rest)?;
    Some(obj_id)
}

fn index_frame_slices_by_object(
    frame_bytes: &[u8],
) -> Result<HashMap<u64, Vec<(u32, u32)>>, SinkError> {
    let mut map: HashMap<u64, Vec<(u32, u32)>> = HashMap::new();
    let mut pos = 0usize;
    while pos < frame_bytes.len() {
        if frame_bytes.len() - pos < 4 {
            return Err(SinkError::Io(String::from("truncated occ record length")));
        }
        let len = u32::from_le_bytes([
            frame_bytes[pos],
            frame_bytes[pos + 1],
            frame_bytes[pos + 2],
            frame_bytes[pos + 3],
        ]) as usize;
        pos += 4;
        if frame_bytes.len() - pos < len {
            return Err(SinkError::Io(String::from("truncated occ record payload")));
        }
        let start = pos;
        let end = pos + len;
        let payload = &frame_bytes[start..end];
        pos = end;

        let obj_id = if let Some(id) = probe_finding_object_id(payload) {
            id
        } else {
            let record: FindingRecord =
                ciborium::from_reader(payload).map_err(|err| SinkError::Io(err.to_string()))?;
            record.object_id
        };
        let start_u32 = u32::try_from(start)
            .map_err(|_| SinkError::Io(String::from("occ slice start exceeds u32")))?;
        let end_u32 = u32::try_from(end)
            .map_err(|_| SinkError::Io(String::from("occ slice end exceeds u32")))?;
        map.entry(obj_id).or_default().push((start_u32, end_u32));
    }
    Ok(map)
}

fn decode_records_try_for_each_generic<F, E>(
    frame_bytes: &[u8],
    object_id: u64,
    on_record: &mut F,
) -> Result<(), E>
where
    F: FnMut(FindingRecord) -> Result<(), E>,
    E: From<SinkError>,
{
    let mut cursor = frame_bytes;
    while !cursor.is_empty() {
        if cursor.len() < 4 {
            return Err(E::from(SinkError::Io(String::from(
                "truncated occ record length",
            ))));
        }
        let len = u32::from_le_bytes([cursor[0], cursor[1], cursor[2], cursor[3]]) as usize;
        cursor = &cursor[4..];
        if cursor.len() < len {
            return Err(E::from(SinkError::Io(String::from(
                "truncated occ record payload",
            ))));
        }
        let (payload, rest) = cursor.split_at(len);
        cursor = rest;
        if let Some(probed_id) = probe_finding_object_id(payload)
            && probed_id != object_id
        {
            continue;
        }
        let record: FindingRecord = ciborium::from_reader(payload)
            .map_err(|err| E::from(SinkError::Io(err.to_string())))?;
        if record.object_id == object_id {
            on_record(record)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn read_exact_at_file(
    file: &File,
    buf: &mut [u8],
    offset: u64,
) -> Result<(), SinkError> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn read_exact_at_file(
    file: &File,
    buf: &mut [u8],
    offset: u64,
) -> Result<(), SinkError> {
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
pub(crate) fn read_exact_at_file(
    file: &File,
    buf: &mut [u8],
    offset: u64,
) -> Result<(), SinkError> {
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

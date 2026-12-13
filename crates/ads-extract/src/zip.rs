//! Pure-Rust parallel `pread`-based `ZIP` reader with ZIP64 and anti-`zbsm` overlap protection.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{AntiBombLimits, ArchiveQuotaSession, ContainerQuotaGuard, QuotaError};
use flate2::read::DeflateDecoder;

use crate::archive::{QuotaLimitedReader, QuotaTripwire};
use crate::context::CancelToken;
use crate::contracts::ExtractError;
use crate::source::RandomAccessSource;

/// ZIP compression method `Store` (`0`, uncompressed).
pub const ZIP_METHOD_STORE: u16 = 0;

/// ZIP compression method `Deflate` (`8`).
pub const ZIP_METHOD_DEFLATE: u16 = 8;

const EOCD_SIG: u32 = 0x0605_4B50;
const ZIP64_EOCD_LOCATOR_SIG: u32 = 0x0706_4B50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4B50;
const CD_ENTRY_SIG: u32 = 0x0201_4B50;
const LFH_SIG: u32 = 0x0403_4B50;

const EOCD_MIN_LEN: usize = 22;
const ZIP64_EOCD_LOCATOR_LEN: u64 = 20;
const ZIP64_EOCD_MIN_LEN: u64 = 56;
const CD_ENTRY_FIXED_LEN: usize = 46;
const LFH_FIXED_LEN: usize = 30;
const MAX_EOCD_SEARCH_BYTES: u64 = 22 + 65_535;
const CD_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const INITIAL_ENTRIES_CAP: usize = 4096;

const ZIP64_EXTRA_TAG: u16 = 0x0001;
const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP_FLAG_UTF8: u16 = 0x0800;

/// Parsed Central Directory and Local File Header metadata for a single ZIP entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryMeta {
    /// Entry path inside the ZIP archive.
    pub name: String,
    /// Compression method (`0` = Store, `8` = Deflate).
    pub compression_method: u16,
    /// General purpose bit flag.
    pub flags: u16,
    /// Declared CRC-32 checksum.
    pub crc32: u32,
    /// Compressed payload size in bytes.
    pub compressed_size: u64,
    /// Declared uncompressed payload size in bytes.
    pub uncompressed_size: u64,
    /// Byte offset of the Local File Header (`PK\x03\x04`) in the source.
    pub local_header_offset: u64,
    /// Byte offset where the compressed payload begins (immediately after Local File Header).
    pub data_start: u64,
    /// `true` if this entry represents a directory.
    pub is_dir: bool,
    /// `true` if `general_purpose_bit_flag & 0x0001 != 0`.
    pub is_encrypted: bool,
}

/// Lock-free `pread`-backed bounded slice reader over a [`RandomAccessSource`].
struct RandomAccessSliceReader {
    source: Arc<dyn RandomAccessSource>,
    pos: u64,
    end: u64,
    compressed_bytes_read: Arc<AtomicU64>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
}

impl RandomAccessSliceReader {
    fn new(
        source: Arc<dyn RandomAccessSource>,
        start: u64,
        len: u64,
    ) -> Result<Self, ExtractError> {
        let end = start
            .checked_add(len)
            .ok_or_else(|| ExtractError::Corrupt(String::from("ZIP entry byte range overflow")))?;
        Ok(Self {
            source,
            pos: start,
            end,
            compressed_bytes_read: Arc::new(AtomicU64::new(0)),
            io_error: Arc::new(Mutex::new(None)),
        })
    }
}

impl io::Read for RandomAccessSliceReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.end {
            return Ok(0);
        }
        let remaining = self.end - self.pos;
        let max_len = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        match self.source.read_at(self.pos, &mut buf[..max_len]) {
            Ok(n) => {
                if n > max_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "RandomAccessSource::read_at returned more bytes than requested",
                    ));
                }
                let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                self.pos = self.pos.saturating_add(n_u64);
                self.compressed_bytes_read
                    .fetch_add(n_u64, Ordering::Relaxed);
                Ok(n)
            }
            Err(err) => {
                if err.kind() != io::ErrorKind::Interrupted {
                    let mut guard = self.io_error.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(ExtractError::from(io::Error::new(
                            err.kind(),
                            err.to_string(),
                        )));
                    }
                }
                Err(err)
            }
        }
    }
}

enum ZipEntryDecoder {
    Store(RandomAccessSliceReader),
    Deflate(DeflateDecoder<RandomAccessSliceReader>),
}

/// Streaming decompressor for a single ZIP entry backed by `&self` `pread` (`RandomAccessSource`).
pub struct ZipEntryReader {
    decoder: ZipEntryDecoder,
    compressed_bytes_read: Arc<AtomicU64>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
}

impl ZipEntryReader {
    /// Returns the shared atomic counter of compressed bytes pulled from the source.
    #[must_use]
    pub fn compressed_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.compressed_bytes_read)
    }

    /// Returns the shared underlying I/O error slot populated on `RandomAccessSource` failures.
    #[must_use]
    pub fn io_error(&self) -> Arc<Mutex<Option<ExtractError>>> {
        Arc::clone(&self.io_error)
    }

    /// Returns the number of compressed bytes pulled from the underlying source so far.
    #[must_use]
    pub fn compressed_bytes_read(&self) -> u64 {
        self.compressed_bytes_read.load(Ordering::Relaxed)
    }
}

impl io::Read for ZipEntryReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.decoder {
            ZipEntryDecoder::Store(r) => r.read(buf),
            ZipEntryDecoder::Deflate(d) => d.read(buf),
        }
    }
}

impl fmt::Debug for ZipEntryReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match &self.decoder {
            ZipEntryDecoder::Store(_) => "Store",
            ZipEntryDecoder::Deflate(_) => "Deflate",
        };
        f.debug_struct("ZipEntryReader")
            .field("mode", &mode)
            .field("compressed_bytes_read", &self.compressed_bytes_read())
            .finish_non_exhaustive()
    }
}

/// Reusable parallel `pread`-backed ZIP archive reader supporting ZIP64 and anti-`zbsm` overlap checks.
#[derive(Clone)]
pub struct ZipArchive {
    source: Arc<dyn RandomAccessSource>,
    entries: Vec<ZipEntryMeta>,
    limits: AntiBombLimits,
}

impl fmt::Debug for ZipArchive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZipArchive")
            .field("len", &self.source.len())
            .field("entry_count", &self.entries.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl ZipArchive {
    /// Opens a ZIP archive from a thread-safe [`RandomAccessSource`] using default [`AntiBombLimits`].
    ///
    /// Validates EOCD, ZIP64 metadata, Central Directory, Local File Headers, and rejects
    /// overlapping entry ranges (`zbsm` bombs) **before** any entry is decompressed.
    pub fn open(source: Arc<dyn RandomAccessSource>) -> Result<Self, ExtractError> {
        Self::open_with_cancel(source, AntiBombLimits::default(), None)
    }

    /// Opens a ZIP archive using custom [`AntiBombLimits`] for pre-decompression overlap reporting.
    pub fn open_with_limits(
        source: Arc<dyn RandomAccessSource>,
        limits: AntiBombLimits,
    ) -> Result<Self, ExtractError> {
        Self::open_with_cancel(source, limits, None)
    }

    /// Opens a ZIP archive using custom [`AntiBombLimits`] and cooperative [`CancelToken`].
    ///
    /// Streams Central Directory metadata through a bounded sliding buffer without allocating the
    /// entire Central Directory in RAM, checking cancellation throughout entry parsing.
    pub fn open_with_cancel(
        source: Arc<dyn RandomAccessSource>,
        limits: AntiBombLimits,
        cancel: Option<CancelToken<'_>>,
    ) -> Result<Self, ExtractError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ExtractError::Cancelled);
        }

        let file_len = source.len();
        if file_len < EOCD_MIN_LEN as u64 {
            return Err(ExtractError::Corrupt(String::from(
                "ZIP archive is smaller than 22-byte EOCD",
            )));
        }

        let eocd = locate_eocd(source.as_ref(), file_len)?;
        let (total_entries, cd_size, cd_offset, metadata_start) =
            resolve_zip64_or_standard(source.as_ref(), &eocd)?;

        let cd_end = cd_offset
            .checked_add(cd_size)
            .ok_or_else(|| ExtractError::Corrupt(String::from("ZIP Central Directory overflow")))?;
        if cd_end > metadata_start || cd_end > file_len {
            return Err(ExtractError::Corrupt(String::from(
                "ZIP Central Directory extends past EOCD or EOF",
            )));
        }
        if total_entries > cd_size / (CD_ENTRY_FIXED_LEN as u64) {
            return Err(ExtractError::Corrupt(String::from(
                "ZIP entry count exceeds Central Directory byte capacity",
            )));
        }

        let entries = parse_central_directory_streaming(
            source.as_ref(),
            cd_offset,
            cd_end,
            total_entries,
            file_len,
            limits,
            cancel,
        )?;
        verify_no_overlapping_entries(&entries, cd_offset, limits)?;

        Ok(Self {
            source,
            entries,
            limits,
        })
    }

    /// Returns the underlying [`RandomAccessSource`].
    #[must_use]
    pub fn source(&self) -> &Arc<dyn RandomAccessSource> {
        &self.source
    }

    /// Returns the configured [`AntiBombLimits`].
    #[must_use]
    pub const fn limits(&self) -> AntiBombLimits {
        self.limits
    }

    /// Returns all parsed Central Directory entries.
    #[must_use]
    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    /// Finds the first entry matching `name` exactly.
    #[must_use]
    pub fn find_entry(&self, name: &str) -> Option<&ZipEntryMeta> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Opens an independent `&self` `pread` [`ZipEntryReader`] for `entry`.
    ///
    /// Multiple threads can invoke this concurrently on distinct entries without locking or seeking.
    pub fn open_entry_reader(&self, entry: &ZipEntryMeta) -> Result<ZipEntryReader, ExtractError> {
        if entry.is_encrypted {
            return Err(ExtractError::Corrupt(format!(
                "ZIP entry '{}' is encrypted",
                entry.name
            )));
        }
        let slice_reader = RandomAccessSliceReader::new(
            Arc::clone(&self.source),
            entry.data_start,
            entry.compressed_size,
        )?;
        let counter = Arc::clone(&slice_reader.compressed_bytes_read);
        let io_error = Arc::clone(&slice_reader.io_error);
        let decoder = match entry.compression_method {
            ZIP_METHOD_STORE => ZipEntryDecoder::Store(slice_reader),
            ZIP_METHOD_DEFLATE => ZipEntryDecoder::Deflate(DeflateDecoder::new(slice_reader)),
            other => {
                return Err(ExtractError::Corrupt(format!(
                    "unsupported ZIP compression method {other} for entry '{}'",
                    entry.name
                )));
            }
        };
        Ok(ZipEntryReader {
            decoder,
            compressed_bytes_read: counter,
            io_error,
        })
    }

    /// Opens a quota-enforced, tripwire-aware [`QuotaLimitedReader`] for `entry`, suitable for
    /// parallel multi-threaded extraction across independent entries.
    ///
    /// Pass `local_session = Some(...)` for nested containers (`depth >= 1`) so per-container
    /// ratio checks share one session across entries without inflating `session`'s denominator.
    pub fn open_quota_entry_reader<'a>(
        &self,
        entry: &ZipEntryMeta,
        depth: u32,
        session: Arc<Mutex<ArchiveQuotaSession>>,
        local_session: Option<Arc<Mutex<ArchiveQuotaSession>>>,
        tripwire: Arc<QuotaTripwire>,
        cancel: Option<CancelToken<'a>>,
    ) -> Result<QuotaLimitedReader<'a, ZipEntryReader>, ExtractError> {
        let reader = self.open_entry_reader(entry)?;
        let counter = reader.compressed_counter();
        let io_error = reader.io_error();
        let resolved_local = if local_session.is_some() {
            local_session
        } else if depth > 0 {
            Some(Arc::new(Mutex::new(
                ContainerQuotaGuard::new(self.limits).session(),
            )))
        } else {
            None
        };
        Ok(QuotaLimitedReader::new(
            reader,
            counter,
            0,
            depth,
            session,
            resolved_local,
            tripwire,
            cancel,
            Some(io_error),
        ))
    }
}

struct EocdRecord {
    eocd_offset: u64,
    disk_num: u16,
    cd_start_disk: u16,
    entries_on_disk: u16,
    total_entries: u16,
    cd_size: u32,
    cd_offset: u32,
}

fn locate_eocd(source: &dyn RandomAccessSource, file_len: u64) -> Result<EocdRecord, ExtractError> {
    let tail_start = file_len.saturating_sub(MAX_EOCD_SEARCH_BYTES);
    let tail_len = usize::try_from(file_len - tail_start)
        .map_err(|_| ExtractError::Corrupt(String::from("ZIP EOCD search window exceeds usize")))?;
    let mut tail = vec![0u8; tail_len];
    source.read_exact_at(tail_start, &mut tail)?;

    let mut pos = tail.len().saturating_sub(EOCD_MIN_LEN);
    loop {
        if read_u32_le(&tail, pos)? == EOCD_SIG {
            let comment_len = usize::from(read_u16_le(&tail, pos + 20)?);
            if pos + EOCD_MIN_LEN + comment_len == tail.len() {
                return Ok(EocdRecord {
                    eocd_offset: tail_start + (pos as u64),
                    disk_num: read_u16_le(&tail, pos + 4)?,
                    cd_start_disk: read_u16_le(&tail, pos + 6)?,
                    entries_on_disk: read_u16_le(&tail, pos + 8)?,
                    total_entries: read_u16_le(&tail, pos + 10)?,
                    cd_size: read_u32_le(&tail, pos + 12)?,
                    cd_offset: read_u32_le(&tail, pos + 16)?,
                });
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }

    Err(ExtractError::Corrupt(String::from(
        "ZIP End of Central Directory signature not found",
    )))
}

fn resolve_zip64_or_standard(
    source: &dyn RandomAccessSource,
    eocd: &EocdRecord,
) -> Result<(u64, u64, u64, u64), ExtractError> {
    let needs_zip64 = eocd.disk_num == 0xFFFF
        || eocd.cd_start_disk == 0xFFFF
        || eocd.entries_on_disk == 0xFFFF
        || eocd.total_entries == 0xFFFF
        || eocd.cd_size == 0xFFFF_FFFF
        || eocd.cd_offset == 0xFFFF_FFFF;

    if eocd.eocd_offset >= ZIP64_EOCD_LOCATOR_LEN {
        let locator_offset = eocd.eocd_offset - ZIP64_EOCD_LOCATOR_LEN;
        let mut locator = [0u8; 20];
        source.read_exact_at(locator_offset, &mut locator)?;
        if read_u32_le(&locator, 0)? == ZIP64_EOCD_LOCATOR_SIG {
            let zip64_eocd_disk = read_u32_le(&locator, 4)?;
            let zip64_eocd_offset = read_u64_le(&locator, 8)?;
            let total_disks = read_u32_le(&locator, 16)?;
            if zip64_eocd_disk != 0 || total_disks > 1 {
                return Err(ExtractError::Corrupt(String::from(
                    "multi-disk ZIP64 archives are not supported",
                )));
            }
            let zip64_end = zip64_eocd_offset
                .checked_add(ZIP64_EOCD_MIN_LEN)
                .ok_or_else(|| ExtractError::Corrupt(String::from("ZIP64 EOCD offset overflow")))?;
            if zip64_end > locator_offset {
                return Err(ExtractError::Corrupt(String::from(
                    "ZIP64 EOCD overlaps ZIP64 locator",
                )));
            }
            let mut z64 = [0u8; 56];
            source.read_exact_at(zip64_eocd_offset, &mut z64)?;
            if read_u32_le(&z64, 0)? != ZIP64_EOCD_SIG {
                return Err(ExtractError::Corrupt(String::from(
                    "invalid ZIP64 EOCD signature",
                )));
            }
            let record_size = read_u64_le(&z64, 4)?;
            if record_size < 44 {
                return Err(ExtractError::Corrupt(String::from(
                    "ZIP64 EOCD record size smaller than minimum 44 bytes",
                )));
            }
            let disk_num = read_u32_le(&z64, 16)?;
            let cd_disk = read_u32_le(&z64, 20)?;
            let entries_on_disk = read_u64_le(&z64, 24)?;
            let total_entries = read_u64_le(&z64, 32)?;
            let cd_size = read_u64_le(&z64, 40)?;
            let cd_offset = read_u64_le(&z64, 48)?;
            if disk_num != 0 || cd_disk != 0 || entries_on_disk != total_entries {
                return Err(ExtractError::Corrupt(String::from(
                    "multi-disk ZIP64 archives are not supported",
                )));
            }
            return Ok((total_entries, cd_size, cd_offset, zip64_eocd_offset));
        }
    }

    if needs_zip64 {
        return Err(ExtractError::Corrupt(String::from(
            "ZIP64 sentinel values present without valid ZIP64 EOCD locator",
        )));
    }

    if eocd.disk_num != 0 || eocd.cd_start_disk != 0 || eocd.entries_on_disk != eocd.total_entries {
        return Err(ExtractError::Corrupt(String::from(
            "multi-disk ZIP archives are not supported",
        )));
    }

    Ok((
        u64::from(eocd.total_entries),
        u64::from(eocd.cd_size),
        u64::from(eocd.cd_offset),
        eocd.eocd_offset,
    ))
}

struct CdWindowReader<'a> {
    source: &'a dyn RandomAccessSource,
    file_pos: u64,
    cd_end: u64,
    buf: Vec<u8>,
    buf_pos: usize,
}

impl<'a> CdWindowReader<'a> {
    fn new(source: &'a dyn RandomAccessSource, cd_offset: u64, cd_end: u64) -> Self {
        Self {
            source,
            file_pos: cd_offset,
            cd_end,
            buf: Vec::new(),
            buf_pos: 0,
        }
    }

    fn ensure(&mut self, needed: usize) -> Result<bool, ExtractError> {
        if self.buf.len().saturating_sub(self.buf_pos) >= needed {
            return Ok(true);
        }
        if self.buf_pos > 0 {
            self.buf.drain(..self.buf_pos);
            self.buf_pos = 0;
        }
        while self.buf.len() < needed && self.file_pos < self.cd_end {
            let remaining_file = self.cd_end - self.file_pos;
            let missing = needed - self.buf.len();
            let want = missing.max(CD_STREAM_CHUNK_BYTES);
            let to_read = usize::try_from(remaining_file)
                .unwrap_or(usize::MAX)
                .min(want);
            let old_len = self.buf.len();
            self.buf.resize(old_len + to_read, 0);
            self.source
                .read_exact_at(self.file_pos, &mut self.buf[old_len..])?;
            self.file_pos = self
                .file_pos
                .saturating_add(u64::try_from(to_read).unwrap_or(u64::MAX));
        }
        Ok(self.buf.len() >= needed)
    }

    fn read_slice(&mut self, len: usize, eof_msg: &'static str) -> Result<&[u8], ExtractError> {
        if !self.ensure(len)? {
            return Err(ExtractError::Corrupt(String::from(eof_msg)));
        }
        let start = self.buf_pos;
        self.buf_pos += len;
        Ok(&self.buf[start..start + len])
    }

    fn is_exhausted(&self) -> bool {
        self.buf_pos == self.buf.len() && self.file_pos == self.cd_end
    }
}

fn parse_central_directory_streaming(
    source: &dyn RandomAccessSource,
    cd_offset: u64,
    cd_end: u64,
    total_entries: u64,
    file_len: u64,
    limits: AntiBombLimits,
    cancel: Option<CancelToken<'_>>,
) -> Result<Vec<ZipEntryMeta>, ExtractError> {
    let count_usize = usize::try_from(total_entries)
        .map_err(|_| ExtractError::Corrupt(String::from("ZIP entry count exceeds usize")))?;
    let mut entries = Vec::with_capacity(count_usize.min(INITIAL_ENTRIES_CAP));
    let mut cd = CdWindowReader::new(source, cd_offset, cd_end);

    for _ in 0..count_usize {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ExtractError::Cancelled);
        }

        let header = cd.read_slice(CD_ENTRY_FIXED_LEN, "truncated ZIP Central Directory entry")?;
        if read_u32_le(header, 0)? != CD_ENTRY_SIG {
            return Err(ExtractError::Corrupt(String::from(
                "invalid ZIP Central Directory entry signature",
            )));
        }

        let flags = read_u16_le(header, 8)?;
        let compression_method = read_u16_le(header, 10)?;
        let crc32 = read_u32_le(header, 16)?;
        let comp_32 = read_u32_le(header, 20)?;
        let uncomp_32 = read_u32_le(header, 24)?;
        let name_len = usize::from(read_u16_le(header, 28)?);
        let extra_len = usize::from(read_u16_le(header, 30)?);
        let comment_len = usize::from(read_u16_le(header, 32)?);
        let disk_start_16 = read_u16_le(header, 34)?;
        let lfh_offset_32 = read_u32_le(header, 42)?;

        let var_len = name_len + extra_len + comment_len;
        let var_bytes =
            cd.read_slice(var_len, "truncated ZIP Central Directory variable fields")?;
        let name_bytes = &var_bytes[..name_len];
        let extra_bytes = &var_bytes[name_len..name_len + extra_len];

        let (uncompressed_size, compressed_size, local_header_offset, disk_start) =
            resolve_cd_zip64_extra(
                extra_bytes,
                uncomp_32,
                comp_32,
                lfh_offset_32,
                disk_start_16,
            )?;

        if disk_start != 0 {
            return Err(ExtractError::Corrupt(String::from(
                "multi-disk ZIP entries are not supported",
            )));
        }

        let name = decode_zip_entry_name(name_bytes, flags);
        let is_dir = name.ends_with('/');
        let is_encrypted = (flags & ZIP_FLAG_ENCRYPTED) != 0;

        if compression_method == ZIP_METHOD_STORE
            && !is_encrypted
            && !is_dir
            && compressed_size != uncompressed_size
        {
            return Err(ExtractError::Corrupt(format!(
                "ZIP Store entry '{name}' has mismatched compressed/uncompressed sizes"
            )));
        }

        let data_start = read_local_header_data_start(
            source,
            local_header_offset,
            cd_offset,
            file_len,
            uncompressed_size,
            limits,
        )?;
        let data_end = data_start.checked_add(compressed_size).ok_or_else(|| {
            ExtractError::Corrupt(String::from("ZIP entry compressed data end overflow"))
        })?;
        if data_end > file_len {
            return Err(ExtractError::Corrupt(format!(
                "ZIP entry '{name}' extends past EOF"
            )));
        }
        if data_end > cd_offset {
            return Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected {
                expanded_bytes: uncompressed_size.max(data_end - cd_offset),
                compressed_bytes: cd_offset.max(1),
                max_expansion_ratio: limits.max_expansion_ratio,
            }));
        }

        entries.push(ZipEntryMeta {
            name,
            compression_method,
            flags,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            data_start,
            is_dir,
            is_encrypted,
        });
    }

    if !cd.is_exhausted() {
        return Err(ExtractError::Corrupt(String::from(
            "unexpected trailing bytes in ZIP Central Directory",
        )));
    }

    Ok(entries)
}

fn resolve_cd_zip64_extra(
    extra_bytes: &[u8],
    uncomp_32: u32,
    comp_32: u32,
    lfh_offset_32: u32,
    disk_start_16: u16,
) -> Result<(u64, u64, u64, u32), ExtractError> {
    let mut uncompressed_size = u64::from(uncomp_32);
    let mut compressed_size = u64::from(comp_32);
    let mut local_header_offset = u64::from(lfh_offset_32);
    let mut disk_start = u32::from(disk_start_16);

    let need_uncomp = uncomp_32 == 0xFFFF_FFFF;
    let need_comp = comp_32 == 0xFFFF_FFFF;
    let need_offset = lfh_offset_32 == 0xFFFF_FFFF;
    let need_disk = disk_start_16 == 0xFFFF;

    if !(need_uncomp || need_comp || need_offset || need_disk) {
        return Ok((
            uncompressed_size,
            compressed_size,
            local_header_offset,
            disk_start,
        ));
    }

    let mut pos = 0usize;
    let mut found_zip64 = false;
    while pos + 4 <= extra_bytes.len() {
        let tag = read_u16_le(extra_bytes, pos)?;
        let size = usize::from(read_u16_le(extra_bytes, pos + 2)?);
        pos += 4;
        if pos + size > extra_bytes.len() {
            return Err(ExtractError::Corrupt(String::from(
                "truncated ZIP extra field",
            )));
        }
        let data = &extra_bytes[pos..pos + size];
        pos += size;

        if tag == ZIP64_EXTRA_TAG {
            found_zip64 = true;
            let mut fpos = 0usize;
            if need_uncomp {
                if fpos + 8 > data.len() {
                    return Err(ExtractError::Corrupt(String::from(
                        "ZIP64 extra field missing uncompressed_size",
                    )));
                }
                uncompressed_size = read_u64_le(data, fpos)?;
                fpos += 8;
            }
            if need_comp {
                if fpos + 8 > data.len() {
                    return Err(ExtractError::Corrupt(String::from(
                        "ZIP64 extra field missing compressed_size",
                    )));
                }
                compressed_size = read_u64_le(data, fpos)?;
                fpos += 8;
            }
            if need_offset {
                if fpos + 8 > data.len() {
                    return Err(ExtractError::Corrupt(String::from(
                        "ZIP64 extra field missing local_header_offset",
                    )));
                }
                local_header_offset = read_u64_le(data, fpos)?;
                fpos += 8;
            }
            if need_disk {
                if fpos + 4 > data.len() {
                    return Err(ExtractError::Corrupt(String::from(
                        "ZIP64 extra field missing disk_start_number",
                    )));
                }
                disk_start = read_u32_le(data, fpos)?;
            }
            break;
        }
    }

    if !found_zip64 {
        return Err(ExtractError::Corrupt(String::from(
            "ZIP64 sentinel in Central Directory without 0x0001 extra field",
        )));
    }

    Ok((
        uncompressed_size,
        compressed_size,
        local_header_offset,
        disk_start,
    ))
}

fn read_local_header_data_start(
    source: &dyn RandomAccessSource,
    local_header_offset: u64,
    cd_offset: u64,
    file_len: u64,
    uncompressed_size: u64,
    limits: AntiBombLimits,
) -> Result<u64, ExtractError> {
    let lfh_end = local_header_offset
        .checked_add(LFH_FIXED_LEN as u64)
        .ok_or_else(|| ExtractError::Corrupt(String::from("ZIP local header offset overflow")))?;
    if lfh_end > file_len {
        return Err(ExtractError::Corrupt(String::from(
            "ZIP local file header extends past EOF",
        )));
    }
    if lfh_end > cd_offset {
        return Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected {
            expanded_bytes: uncompressed_size.max(lfh_end - cd_offset),
            compressed_bytes: cd_offset.max(1),
            max_expansion_ratio: limits.max_expansion_ratio,
        }));
    }
    let mut lfh = [0u8; LFH_FIXED_LEN];
    source.read_exact_at(local_header_offset, &mut lfh)?;
    if read_u32_le(&lfh, 0)? != LFH_SIG {
        return Err(ExtractError::Corrupt(String::from(
            "invalid ZIP local file header signature",
        )));
    }
    let lfh_name_len = u64::from(read_u16_le(&lfh, 26)?);
    let lfh_extra_len = u64::from(read_u16_le(&lfh, 28)?);
    let data_start = lfh_end
        .checked_add(lfh_name_len)
        .and_then(|v| v.checked_add(lfh_extra_len))
        .ok_or_else(|| ExtractError::Corrupt(String::from("ZIP local header length overflow")))?;
    if data_start > file_len {
        return Err(ExtractError::Corrupt(String::from(
            "ZIP local file header variable fields extend past EOF",
        )));
    }
    if data_start > cd_offset {
        return Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected {
            expanded_bytes: uncompressed_size.max(data_start - cd_offset),
            compressed_bytes: cd_offset.max(1),
            max_expansion_ratio: limits.max_expansion_ratio,
        }));
    }
    Ok(data_start)
}

fn verify_no_overlapping_entries(
    entries: &[ZipEntryMeta],
    cd_offset: u64,
    limits: AntiBombLimits,
) -> Result<(), ExtractError> {
    if entries.len() < 2 {
        return Ok(());
    }
    let mut spans: Vec<(u64, u64)> = entries
        .iter()
        .map(|entry| {
            (
                entry.local_header_offset,
                entry.data_start.saturating_add(entry.compressed_size),
            )
        })
        .collect();
    spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let total_uncompressed = entries.iter().fold(0u64, |acc, entry| {
        acc.saturating_add(entry.uncompressed_size)
    });

    for pair in spans.windows(2) {
        let (prev_start, prev_end) = pair[0];
        let (next_start, _next_end) = pair[1];
        if prev_end > next_start {
            let overlap = prev_end - next_start;
            let expanded_bytes = total_uncompressed.max(overlap).max(prev_end - prev_start);
            return Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected {
                expanded_bytes,
                compressed_bytes: cd_offset.max(1),
                max_expansion_ratio: limits.max_expansion_ratio,
            }));
        }
    }

    Ok(())
}

fn decode_zip_entry_name(bytes: &[u8], flags: u16) -> String {
    if (flags & ZIP_FLAG_UTF8) != 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_owned();
    }
    bytes.iter().map(|&b| cp437_to_char(b)).collect()
}

const HIGH_CP437: [char; 128] = [
    '\u{00C7}', '\u{00FC}', '\u{00E9}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E5}', '\u{00E7}',
    '\u{00EA}', '\u{00EB}', '\u{00E8}', '\u{00EF}', '\u{00EE}', '\u{00EC}', '\u{00C4}', '\u{00C5}',
    '\u{00C9}', '\u{00E6}', '\u{00C6}', '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00FB}', '\u{00F9}',
    '\u{00FF}', '\u{00D6}', '\u{00DC}', '\u{00A2}', '\u{00A3}', '\u{00A5}', '\u{20A7}', '\u{0192}',
    '\u{00E1}', '\u{00ED}', '\u{00F3}', '\u{00FA}', '\u{00F1}', '\u{00D1}', '\u{00AA}', '\u{00BA}',
    '\u{00BF}', '\u{2310}', '\u{00AC}', '\u{00BD}', '\u{00BC}', '\u{00A1}', '\u{00AB}', '\u{00BB}',
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}',
    '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{255C}', '\u{255B}', '\u{2510}',
    '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{255E}', '\u{255F}',
    '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{2567}',
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256B}',
    '\u{256A}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{258C}', '\u{2590}', '\u{2580}',
    '\u{03B1}', '\u{00DF}', '\u{0393}', '\u{03C0}', '\u{03A3}', '\u{03C3}', '\u{00B5}', '\u{03C4}',
    '\u{03A6}', '\u{0398}', '\u{03A9}', '\u{03B4}', '\u{221E}', '\u{03C6}', '\u{03B5}', '\u{2229}',
    '\u{2261}', '\u{00B1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{00F7}', '\u{2248}',
    '\u{00B0}', '\u{2219}', '\u{00B7}', '\u{221A}', '\u{207F}', '\u{00B2}', '\u{25A0}', '\u{00A0}',
];

const fn cp437_to_char(b: u8) -> char {
    if b < 0x80 {
        return b as char;
    }
    HIGH_CP437[(b - 0x80) as usize]
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, ExtractError> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| ExtractError::Corrupt(String::from("unexpected EOF reading u16")))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, ExtractError> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| ExtractError::Corrupt(String::from("unexpected EOF reading u32")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, ExtractError> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| ExtractError::Corrupt(String::from("unexpected EOF reading u64")))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

//! Pure-Rust OLE2 Compound Binary File (`D0 CF 11 E0 A1 B1 1A E1`) detector
//! identifying encrypted OOXML (`EncryptedPackage`) without C/C++ dependencies.

use std::collections::HashSet;
use std::io::{self, Read};

use ads_sink::SkipReason;

use crate::archive::{
    CONTAINER_PROBE_PRIORITY, ContainerQuotaState, acquire_root_admission_if_needed,
};
use crate::context::{CancelToken, ExtractContext};
use crate::contracts::{
    EscalateReason, ExtractError, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::office::is_ole2_magic;
use crate::source::{ExtractInput, ProbeInfo, RandomAccessSource};

const OLE2_HEADER_MIN_LEN: usize = 512;
const MAXREGSECT: u32 = 0xFFFF_FFFA;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const MAX_DIR_SECTORS: usize = 4096;
const MAX_DIFAT_SECTORS: usize = 256;
const ENCRYPTED_PACKAGE_ASCII: &[u8] = b"EncryptedPackage";

/// Pure-Rust OLE2 container extractor (`builtin.ole2`) detecting encrypted OOXML packages.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ole2Extractor;

impl Ole2Extractor {
    /// Creates a new [`Ole2Extractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for Ole2Extractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new(
            "builtin.ole2",
            "legacy_office",
            ExtractorTier::BuiltinStandard,
        )
        .with_priority(CONTAINER_PROBE_PRIORITY)
        .with_container(true)
        .with_extensions(["doc", "xls", "ppt", "msg"])
        .with_mime_types([
            "application/msword",
            "application/vnd.ms-excel",
            "application/vnd.ms-powerpoint",
            "application/x-ole-storage",
        ])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if is_ole2_magic(info.head) {
            ProbeMatch::Magic
        } else {
            ProbeMatch::None
        }
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        _emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        ctx.check_cancelled()?;
        let _admission_permit = acquire_root_admission_if_needed(ctx)?;
        let _quota = ContainerQuotaState::from_context(ctx)?;
        if ole2_has_encrypted_package(input, ctx)? {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }
        Ok(ExtractOutcome::Escalate(EscalateReason::FormatSpecific {
            code: String::from("legacy_office"),
            detail: String::from(
                "unencrypted OLE2 compound document requires legacy-office plugin",
            ),
        }))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadRangeOutcome {
    Complete,
    Eof(usize),
    CapExceeded,
}

enum Ole2ByteSource<'a, 'b> {
    RandomAccess {
        input: &'a ExtractInput<'b>,
        file_len: u64,
    },
    Sequential {
        input: &'a mut ExtractInput<'b>,
        buf: Vec<u8>,
        eof: bool,
        cap: usize,
    },
}

impl<'a, 'b> Ole2ByteSource<'a, 'b> {
    fn from_input(input: &'a mut ExtractInput<'b>) -> Self {
        if let Some(cap) = input.sequential_replay_cap() {
            Self::Sequential {
                input,
                buf: Vec::new(),
                eof: false,
                cap,
            }
        } else {
            let file_len = input.known_len().unwrap_or(0);
            Self::RandomAccess { input, file_len }
        }
    }

    fn known_file_len(&self) -> Option<u64> {
        match self {
            Self::RandomAccess { file_len, .. } => Some(*file_len),
            Self::Sequential {
                input, buf, eof, ..
            } => {
                if *eof {
                    Some(u64::try_from(buf.len()).unwrap_or(u64::MAX))
                } else {
                    input.known_len()
                }
            }
        }
    }

    fn read_into(
        &mut self,
        offset: u64,
        dst: &mut [u8],
        cancel: Option<CancelToken<'_>>,
    ) -> Result<ReadRangeOutcome, ExtractError> {
        if dst.is_empty() {
            return Ok(ReadRangeOutcome::Complete);
        }
        match self {
            Self::RandomAccess { input, file_len } => {
                if offset >= *file_len {
                    return Ok(ReadRangeOutcome::Eof(0));
                }
                let avail = usize::try_from(*file_len - offset)
                    .unwrap_or(dst.len())
                    .min(dst.len());
                input.read_exact_at(offset, &mut dst[..avail])?;
                if avail < dst.len() {
                    Ok(ReadRangeOutcome::Eof(avail))
                } else {
                    Ok(ReadRangeOutcome::Complete)
                }
            }
            Self::Sequential {
                input,
                buf,
                eof,
                cap,
            } => {
                let Some(end_u64) =
                    offset.checked_add(u64::try_from(dst.len()).unwrap_or(u64::MAX))
                else {
                    return Ok(ReadRangeOutcome::CapExceeded);
                };
                let Ok(end) = usize::try_from(end_u64) else {
                    return Ok(ReadRangeOutcome::CapExceeded);
                };
                if end > *cap && !*eof {
                    return Ok(ReadRangeOutcome::CapExceeded);
                }

                let target_end = end.min(*cap);
                let mut tmp = [0u8; 8192];
                while buf.len() < target_end && !*eof {
                    if cancel.is_some_and(CancelToken::is_cancelled) {
                        return Err(ExtractError::Cancelled);
                    }
                    let to_read = (target_end - buf.len()).min(tmp.len());
                    match input.read(&mut tmp[..to_read]) {
                        Ok(0) => *eof = true,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(err) => return Err(err.into()),
                    }
                }

                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= buf.len() {
                    return Ok(ReadRangeOutcome::Eof(0));
                }
                let avail = (buf.len() - start).min(dst.len());
                dst[..avail].copy_from_slice(&buf[start..start + avail]);
                if avail < dst.len() {
                    Ok(ReadRangeOutcome::Eof(avail))
                } else {
                    Ok(ReadRangeOutcome::Complete)
                }
            }
        }
    }
}

/// Returns `true` when `source` is an OLE2 Compound Binary File containing an `EncryptedPackage`
/// stream (standard MS-OFFCRYPTO encrypted OOXML wrapper).
pub fn ole2_source_has_encrypted_package(
    source: &dyn RandomAccessSource,
) -> Result<bool, ExtractError> {
    let file_len = source.len();
    if file_len < OLE2_HEADER_MIN_LEN as u64 {
        return Err(ExtractError::Corrupt(String::from(
            "OLE2 file is smaller than 512-byte header",
        )));
    }
    let mut header = [0u8; OLE2_HEADER_MIN_LEN];
    source.read_exact_at(0, &mut header)?;
    if !is_ole2_magic(&header) {
        return Ok(false);
    }
    ole2_has_encrypted_package_with_source(&mut RandomAccessOnlySource(source, file_len), None)
}

trait Ole2ReadSource {
    fn known_file_len(&self) -> Option<u64>;
    fn read_into(
        &mut self,
        offset: u64,
        dst: &mut [u8],
        cancel: Option<CancelToken<'_>>,
    ) -> Result<ReadRangeOutcome, ExtractError>;
}

struct RandomAccessOnlySource<'a>(&'a dyn RandomAccessSource, u64);

impl Ole2ReadSource for RandomAccessOnlySource<'_> {
    fn known_file_len(&self) -> Option<u64> {
        Some(self.1)
    }

    fn read_into(
        &mut self,
        offset: u64,
        dst: &mut [u8],
        _cancel: Option<CancelToken<'_>>,
    ) -> Result<ReadRangeOutcome, ExtractError> {
        if dst.is_empty() {
            return Ok(ReadRangeOutcome::Complete);
        }
        if offset >= self.1 {
            return Ok(ReadRangeOutcome::Eof(0));
        }
        let avail = usize::try_from(self.1 - offset)
            .unwrap_or(dst.len())
            .min(dst.len());
        self.0.read_exact_at(offset, &mut dst[..avail])?;
        if avail < dst.len() {
            Ok(ReadRangeOutcome::Eof(avail))
        } else {
            Ok(ReadRangeOutcome::Complete)
        }
    }
}

impl Ole2ReadSource for Ole2ByteSource<'_, '_> {
    fn known_file_len(&self) -> Option<u64> {
        self.known_file_len()
    }

    fn read_into(
        &mut self,
        offset: u64,
        dst: &mut [u8],
        cancel: Option<CancelToken<'_>>,
    ) -> Result<ReadRangeOutcome, ExtractError> {
        self.read_into(offset, dst, cancel)
    }
}

fn ole2_has_encrypted_package(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
) -> Result<bool, ExtractError> {
    let mut source = Ole2ByteSource::from_input(input);
    ole2_has_encrypted_package_with_source(&mut source, ctx.cancel)
}

fn ole2_has_encrypted_package_with_source<S: Ole2ReadSource>(
    source: &mut S,
    cancel: Option<CancelToken<'_>>,
) -> Result<bool, ExtractError> {
    if let Some(file_len) = source.known_file_len()
        && file_len < OLE2_HEADER_MIN_LEN as u64
    {
        return Err(ExtractError::Corrupt(String::from(
            "OLE2 file is smaller than 512-byte header",
        )));
    }
    let mut header = [0u8; OLE2_HEADER_MIN_LEN];
    match source.read_into(0, &mut header, cancel)? {
        ReadRangeOutcome::Complete => {}
        ReadRangeOutcome::CapExceeded => return Ok(false),
        ReadRangeOutcome::Eof(_) => {
            return Err(ExtractError::Corrupt(String::from(
                "OLE2 file is smaller than 512-byte header",
            )));
        }
    }
    if !is_ole2_magic(&header) {
        return Err(ExtractError::Corrupt(String::from(
            "invalid OLE2 Compound Binary File signature",
        )));
    }

    let sector_shift = u16::from_le_bytes([header[30], header[31]]);
    if !(7..=16).contains(&sector_shift) {
        return Err(ExtractError::Corrupt(format!(
            "invalid OLE2 sector shift {sector_shift}"
        )));
    }
    let sector_size = 1usize << usize::from(sector_shift);
    let first_dir_sector = u32::from_le_bytes([header[48], header[49], header[50], header[51]]);
    let first_difat_sector = u32::from_le_bytes([header[68], header[69], header[70], header[71]]);
    let num_difat_sectors = u32::from_le_bytes([header[72], header[73], header[74], header[75]]);

    if first_dir_sector > MAXREGSECT {
        return Ok(false);
    }

    let mut visited = HashSet::new();
    let mut dir_sector = first_dir_sector;
    let mut sector_buf = vec![0u8; sector_size];

    for _ in 0..MAX_DIR_SECTORS {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ExtractError::Cancelled);
        }
        if dir_sector > MAXREGSECT || !visited.insert(dir_sector) {
            break;
        }
        let Some(offset) = sector_byte_offset(dir_sector, sector_size) else {
            break;
        };
        let avail = match source.read_into(offset, &mut sector_buf, cancel)? {
            ReadRangeOutcome::Complete => sector_size,
            ReadRangeOutcome::Eof(0) | ReadRangeOutcome::CapExceeded => break,
            ReadRangeOutcome::Eof(n) => n,
        };

        for entry in sector_buf[..avail].chunks_exact(128) {
            let object_type = entry[66];
            if object_type == 0 {
                continue;
            }
            let name_bytes_len = usize::from(u16::from_le_bytes([entry[64], entry[65]])).min(64);
            if matches_utf16le_name(&entry[..name_bytes_len], ENCRYPTED_PACKAGE_ASCII) {
                return Ok(true);
            }
        }

        let Some(next) = read_next_fat_sector(
            source,
            &header,
            first_difat_sector,
            num_difat_sectors,
            sector_size,
            dir_sector,
            cancel,
        )?
        else {
            break;
        };
        if next == ENDOFCHAIN {
            break;
        }
        dir_sector = next;
    }

    Ok(false)
}

fn sector_byte_offset(sector_id: u32, sector_size: usize) -> Option<u64> {
    u64::from(sector_id)
        .checked_add(1)?
        .checked_mul(u64::try_from(sector_size).ok()?)
}

fn matches_utf16le_name(name_bytes: &[u8], expected_ascii: &[u8]) -> bool {
    let mut code_units = name_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut len = 0usize;
    let mut matched = true;
    for unit in &mut code_units {
        if unit == 0 {
            break;
        }
        if len >= expected_ascii.len() {
            return false;
        }
        if unit > 0x7F || u8::try_from(unit) != Ok(expected_ascii[len]) {
            matched = false;
            break;
        }
        len += 1;
    }
    matched && len == expected_ascii.len()
}

fn read_next_fat_sector<S: Ole2ReadSource>(
    source: &mut S,
    header: &[u8; OLE2_HEADER_MIN_LEN],
    first_difat_sector: u32,
    num_difat_sectors: u32,
    sector_size: usize,
    sector_id: u32,
    cancel: Option<CancelToken<'_>>,
) -> Result<Option<u32>, ExtractError> {
    let entries_per_fat = u32::try_from(sector_size / 4).unwrap_or(128);
    let fat_index = sector_id / entries_per_fat;
    let entry_index = usize::try_from(sector_id % entries_per_fat).unwrap_or(0);

    let Some(fat_sector_id) = resolve_fat_sector_id(
        source,
        header,
        first_difat_sector,
        num_difat_sectors,
        sector_size,
        fat_index,
        cancel,
    )?
    else {
        return Ok(None);
    };
    if fat_sector_id > MAXREGSECT {
        return Ok(None);
    }
    let Some(fat_base) = sector_byte_offset(fat_sector_id, sector_size) else {
        return Ok(None);
    };
    let entry_off = fat_base.saturating_add(u64::try_from(entry_index * 4).unwrap_or(u64::MAX));
    let mut raw = [0u8; 4];
    if source.read_into(entry_off, &mut raw, cancel)? != ReadRangeOutcome::Complete {
        return Ok(None);
    }
    Ok(Some(u32::from_le_bytes(raw)))
}

fn resolve_fat_sector_id<S: Ole2ReadSource>(
    source: &mut S,
    header: &[u8; OLE2_HEADER_MIN_LEN],
    first_difat_sector: u32,
    num_difat_sectors: u32,
    sector_size: usize,
    fat_index: u32,
    cancel: Option<CancelToken<'_>>,
) -> Result<Option<u32>, ExtractError> {
    if fat_index < 109 {
        let off = 76 + usize::try_from(fat_index).unwrap_or(0) * 4;
        return Ok(Some(u32::from_le_bytes([
            header[off],
            header[off + 1],
            header[off + 2],
            header[off + 3],
        ])));
    }

    let difat_slots_per_sector = u32::try_from((sector_size / 4).saturating_sub(1)).unwrap_or(127);
    if difat_slots_per_sector == 0 {
        return Ok(None);
    }
    let mut remaining = fat_index - 109;
    let mut difat_sec = first_difat_sector;
    let max_hops = usize::try_from(num_difat_sectors)
        .unwrap_or(MAX_DIFAT_SECTORS)
        .min(MAX_DIFAT_SECTORS);
    let mut visited = HashSet::new();

    for _ in 0..max_hops {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ExtractError::Cancelled);
        }
        if difat_sec > MAXREGSECT || !visited.insert(difat_sec) {
            return Ok(None);
        }
        let Some(base) = sector_byte_offset(difat_sec, sector_size) else {
            return Ok(None);
        };
        if let Some(file_len) = source.known_file_len()
            && base.saturating_add(u64::try_from(sector_size).unwrap_or(u64::MAX)) > file_len
        {
            return Ok(None);
        }
        if remaining < difat_slots_per_sector {
            let slot_off = base.saturating_add(u64::from(remaining) * 4);
            let mut raw = [0u8; 4];
            if source.read_into(slot_off, &mut raw, cancel)? != ReadRangeOutcome::Complete {
                return Ok(None);
            }
            return Ok(Some(u32::from_le_bytes(raw)));
        }
        remaining -= difat_slots_per_sector;
        let next_off = base.saturating_add(u64::try_from(sector_size - 4).unwrap_or(0));
        let mut raw = [0u8; 4];
        if source.read_into(next_off, &mut raw, cancel)? != ReadRangeOutcome::Complete {
            return Ok(None);
        }
        difat_sec = u32::from_le_bytes(raw);
    }

    Ok(None)
}

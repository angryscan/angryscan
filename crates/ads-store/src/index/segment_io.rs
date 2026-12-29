//! Binary CRC32C persistence for [`FrozenSegment`] (`index/seg_{nnnn:04}.bin`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ads_sink::{ErrorKind, ObjectStatus, SinkError, SkipReason};
use ads_types::{DetectorId, ObjectFlags, Severity};
use roaring::RoaringBitmap;
use tempfile::NamedTempFile;

use super::codec::{PayloadCursor, write_crc};
use super::segment::{FrozenSegment, SEGMENT_CAPACITY, insert_object_flags};
use crate::distinct::{persist_temp_file, sync_dir};

const SEGMENT_MAGIC: &[u8; 8] = b"ADSISEG1";
const SEGMENT_VERSION: u32 = 1;
const SEGMENT_HEADER_LEN: usize = 24;
const MAX_BITMAP_BYTES: u32 = 32 * 1024 * 1024;
const MAX_SKIP_REASON_CBOR_BYTES: u32 = 16 * 1024 * 1024;

impl FrozenSegment {
    /// Atomically serializes this segment to `path` with CRC32C verification, returning the payload CRC32C.
    pub fn serialize_to_file(&self, path: &Path) -> Result<u32, SinkError> {
        self.serialize_to_file_impl(path, true)
    }

    pub(crate) fn serialize_to_file_no_dir_sync(&self, path: &Path) -> Result<u32, SinkError> {
        self.serialize_to_file_impl(path, false)
    }

    fn serialize_to_file_impl(&self, path: &Path, sync_parent: bool) -> Result<u32, SinkError> {
        let parent = path
            .parent()
            .ok_or_else(|| SinkError::Io(String::from("segment path has no parent")))?;
        let tmp = NamedTempFile::new_in(parent)?;
        let mut writer = BufWriter::new(tmp);
        writer.write_all(&[0u8; SEGMENT_HEADER_LEN])?;

        let mut crc = 0u32;
        self.write_columns_to(&mut writer, &mut crc)?;
        self.write_facets_to(&mut writer, &mut crc)?;

        writer.flush()?;
        let mut tmp = writer
            .into_inner()
            .map_err(|err| SinkError::Io(err.error().to_string()))?;

        let mut header = [0u8; SEGMENT_HEADER_LEN];
        header[0..8].copy_from_slice(SEGMENT_MAGIC);
        header[8..12].copy_from_slice(&SEGMENT_VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&self.seg_idx.to_le_bytes());
        header[16..20].copy_from_slice(&self.len.to_le_bytes());
        header[20..24].copy_from_slice(&crc.to_le_bytes());

        tmp.as_file_mut().seek(SeekFrom::Start(0))?;
        tmp.as_file_mut().write_all(&header)?;
        persist_temp_file(tmp, path)?;
        if sync_parent {
            sync_dir(parent);
        }
        Ok(crc)
    }

    fn write_columns_to<W: Write>(&self, writer: &mut W, crc: &mut u32) -> Result<(), SinkError> {
        let len_usize = self.len as usize;

        for &id in &self.object_ids {
            write_crc(writer, crc, &id.to_le_bytes())?;
        }
        for &off in &self.uri_offsets {
            write_crc(writer, crc, &off.to_le_bytes())?;
        }
        let uri_bytes_len = u32::try_from(self.uri_bytes.len())
            .map_err(|_| SinkError::Io(String::from("segment uri_bytes exceeds u32")))?;
        write_crc(writer, crc, &uri_bytes_len.to_le_bytes())?;
        write_crc(writer, crc, &self.uri_bytes)?;

        for &dir_id in &self.dir_ids {
            write_crc(writer, crc, &dir_id.to_le_bytes())?;
        }
        for &sz in &self.sizes {
            write_crc(writer, crc, &sz.to_le_bytes())?;
        }
        for &fc in &self.finding_counts {
            write_crc(writer, crc, &fc.to_le_bytes())?;
        }
        for &st in &self.statuses {
            write_crc(writer, crc, &[encode_status(st)])?;
        }
        for &sev in &self.max_severities {
            write_crc(writer, crc, &[encode_opt_severity(sev)])?;
        }
        for &fid in &self.format_ids {
            write_crc(writer, crc, &fid.to_le_bytes())?;
        }
        for &sid in &self.source_ids {
            write_crc(writer, crc, &sid.to_le_bytes())?;
        }
        for &flags in &self.object_flags {
            write_crc(writer, crc, &flags.bits().to_le_bytes())?;
        }
        for &ek in &self.error_kinds {
            write_crc(writer, crc, &[encode_opt_error_kind(ek)])?;
        }

        let sparse_skips: Vec<(u32, &SkipReason)> = self
            .skip_reasons
            .iter()
            .take(len_usize)
            .enumerate()
            .filter_map(|(i, sr)| sr.as_ref().map(|r| (u32::try_from(i).unwrap_or(0), r)))
            .collect();
        let mut skips_buf = Vec::new();
        ciborium::into_writer(&sparse_skips, &mut skips_buf)
            .map_err(|err| SinkError::Io(err.to_string()))?;
        let skips_len = u32::try_from(skips_buf.len())
            .map_err(|_| SinkError::Io(String::from("skip_reasons CBOR exceeds u32")))?;
        write_crc(writer, crc, &skips_len.to_le_bytes())?;
        write_crc(writer, crc, &skips_buf)?;

        for &off in &self.detector_offsets {
            write_crc(writer, crc, &off.to_le_bytes())?;
        }
        let det_count = u32::try_from(self.detector_ids.len())
            .map_err(|_| SinkError::Io(String::from("segment detector_ids exceeds u32")))?;
        write_crc(writer, crc, &det_count.to_le_bytes())?;
        for &det in &self.detector_ids {
            write_crc(writer, crc, &det.0.to_le_bytes())?;
        }
        Ok(())
    }

    fn write_facets_to<W: Write>(&self, writer: &mut W, crc: &mut u32) -> Result<(), SinkError> {
        let mut bmp_scratch = Vec::with_capacity(512);
        write_u16_bitmap_map(
            writer,
            crc,
            self.by_detector.iter().map(|(k, v)| (k.0, v)),
            &mut bmp_scratch,
        )?;
        write_u16_bitmap_map(
            writer,
            crc,
            self.by_category.iter().map(|(&k, v)| (k, v)),
            &mut bmp_scratch,
        )?;
        for bm in &self.by_severity {
            write_bitmap(writer, crc, bm, &mut bmp_scratch)?;
        }
        write_u16_bitmap_map(
            writer,
            crc,
            self.by_max_severity.iter().map(|(k, v)| (k.as_u16(), v)),
            &mut bmp_scratch,
        )?;
        write_u16_bitmap_map(
            writer,
            crc,
            self.by_format.iter().map(|(&k, v)| (k, v)),
            &mut bmp_scratch,
        )?;
        write_u16_bitmap_map(
            writer,
            crc,
            self.by_source.iter().map(|(&k, v)| (k, v)),
            &mut bmp_scratch,
        )?;

        let status_count = u32::try_from(self.by_status.len())
            .map_err(|_| SinkError::Io(String::from("by_status count exceeds u32")))?;
        write_crc(writer, crc, &status_count.to_le_bytes())?;
        for (&st, bm) in &self.by_status {
            write_crc(writer, crc, &[encode_status(st)])?;
            write_bitmap(writer, crc, bm, &mut bmp_scratch)?;
        }

        let dir_count = u32::try_from(self.by_dir.len())
            .map_err(|_| SinkError::Io(String::from("by_dir count exceeds u32")))?;
        write_crc(writer, crc, &dir_count.to_le_bytes())?;
        for (&dir_id, bm) in &self.by_dir {
            write_crc(writer, crc, &dir_id.to_le_bytes())?;
            write_bitmap(writer, crc, bm, &mut bmp_scratch)?;
        }
        Ok(())
    }

    /// Reads and verifies a segment file (`seg_{nnnn:04}.bin`) with CRC32C, returning `(FrozenSegment, crc32c)`.
    pub fn deserialize_from_file(path: &Path) -> Result<(Self, u32), SinkError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < SEGMENT_HEADER_LEN as u64 {
            return Err(SinkError::Io(String::from(
                "index segment shorter than header",
            )));
        }

        let mut reader = BufReader::new(file);
        let mut header = [0u8; SEGMENT_HEADER_LEN];
        reader.read_exact(&mut header)?;
        if &header[0..8] != SEGMENT_MAGIC {
            return Err(SinkError::Io(String::from("invalid index segment magic")));
        }
        let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        if version != SEGMENT_VERSION {
            return Err(SinkError::Io(format!(
                "unsupported index segment version {version}"
            )));
        }
        let seg_idx = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let len = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
        let expected_crc = u32::from_le_bytes([header[20], header[21], header[22], header[23]]);

        if len as usize > SEGMENT_CAPACITY {
            return Err(SinkError::Io(format!(
                "index segment len {len} exceeds SEGMENT_CAPACITY ({SEGMENT_CAPACITY})"
            )));
        }

        let mut payload = Vec::new();
        reader.read_to_end(&mut payload)?;
        let actual_crc = crc32c::crc32c(&payload);
        if actual_crc != expected_crc {
            return Err(SinkError::Io(format!(
                "index segment {seg_idx} CRC32C mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
            )));
        }

        let mut c = PayloadCursor::new(&payload);
        let mut seg = Self::decode_columns(&mut c, seg_idx, len)?;
        seg.decode_facets(&mut c, len)?;

        if c.remaining() != 0 {
            return Err(SinkError::Io(String::from(
                "trailing unparsed bytes in index segment",
            )));
        }

        Ok((seg, actual_crc))
    }

    fn decode_columns(
        c: &mut PayloadCursor<'_>,
        seg_idx: u32,
        len: u32,
    ) -> Result<Self, SinkError> {
        let len_usize = len as usize;

        let object_ids = read_vec(c, len_usize, PayloadCursor::read_u64)?;
        let (uri_offsets, uri_bytes) = decode_uri_arena(c, len_usize)?;
        let dir_ids = read_vec(c, len_usize, PayloadCursor::read_u32)?;
        let sizes = read_vec(c, len_usize, PayloadCursor::read_u64)?;
        let finding_counts = read_vec(c, len_usize, PayloadCursor::read_u64)?;
        let statuses = read_vec(c, len_usize, |cur| decode_status(cur.read_u8()?))?;
        let max_severities = read_vec(c, len_usize, |cur| decode_opt_severity(cur.read_u8()?))?;
        let format_ids = read_vec(c, len_usize, PayloadCursor::read_u16)?;
        let source_ids = read_vec(c, len_usize, PayloadCursor::read_u16)?;
        let object_flags = read_vec(c, len_usize, |cur| {
            Ok(ObjectFlags::from_bits_retain(cur.read_u32()?))
        })?;
        let mut by_object_flags = [
            RoaringBitmap::new(),
            RoaringBitmap::new(),
            RoaringBitmap::new(),
            RoaringBitmap::new(),
        ];
        for (idx, &flags) in object_flags.iter().enumerate() {
            insert_object_flags(&mut by_object_flags, flags, u32::try_from(idx).unwrap_or(0));
        }
        let error_kinds = read_vec(c, len_usize, |cur| decode_opt_error_kind(cur.read_u8()?))?;
        let skip_reasons = decode_skip_reasons(c, len_usize)?;

        let detector_offsets = read_monotonic_offsets(c, len_usize)?;
        let det_count = c.read_u32()? as usize;
        if detector_offsets[len_usize] as usize != det_count {
            return Err(SinkError::Io(String::from(
                "segment detector_offsets tail mismatches detector_ids length",
            )));
        }
        if det_count > c.remaining() / 2 {
            return Err(SinkError::Io(String::from(
                "segment detector_ids length exceeds remaining payload",
            )));
        }
        let detector_ids = read_vec(c, det_count, |cur| Ok(DetectorId(cur.read_u16()?)))?;

        Ok(Self {
            seg_idx,
            len,
            object_ids,
            uri_bytes,
            uri_offsets,
            dir_ids,
            sizes,
            finding_counts,
            statuses,
            max_severities,
            format_ids,
            source_ids,
            object_flags,
            error_kinds,
            skip_reasons,
            detector_ids,
            detector_offsets,
            by_detector: BTreeMap::new(),
            by_category: BTreeMap::new(),
            by_severity: [
                RoaringBitmap::new(),
                RoaringBitmap::new(),
                RoaringBitmap::new(),
                RoaringBitmap::new(),
            ],
            by_max_severity: BTreeMap::new(),
            by_format: BTreeMap::new(),
            by_source: BTreeMap::new(),
            by_status: BTreeMap::new(),
            by_dir: BTreeMap::new(),
            by_object_flags,
        })
    }

    fn decode_facets(&mut self, c: &mut PayloadCursor<'_>, len: u32) -> Result<(), SinkError> {
        let by_detector_raw = read_u16_bitmap_map(c, len)?;
        self.by_detector = by_detector_raw
            .into_iter()
            .map(|(id, bm)| (DetectorId(id), bm))
            .collect();
        self.by_category = read_u16_bitmap_map(c, len)?;
        self.by_severity = [
            read_bitmap(c, len)?,
            read_bitmap(c, len)?,
            read_bitmap(c, len)?,
            read_bitmap(c, len)?,
        ];
        let by_max_severity_raw = read_u16_bitmap_map(c, len)?;
        for (k, bm) in by_max_severity_raw {
            let sev = Severity::from_u16(k)
                .ok_or_else(|| SinkError::Io(format!("invalid severity key {k} in segment")))?;
            self.by_max_severity.insert(sev, bm);
        }
        self.by_format = read_u16_bitmap_map(c, len)?;
        self.by_source = read_u16_bitmap_map(c, len)?;

        let status_count = c.read_u32()? as usize;
        if status_count > c.remaining() / 5 {
            return Err(SinkError::Io(String::from(
                "segment by_status count exceeds remaining payload",
            )));
        }
        for _ in 0..status_count {
            let st = decode_status(c.read_u8()?)?;
            let bm = read_bitmap(c, len)?;
            self.by_status.insert(st, bm);
        }

        let dir_count = c.read_u32()? as usize;
        if dir_count > c.remaining() / 8 {
            return Err(SinkError::Io(String::from(
                "segment by_dir count exceeds remaining payload",
            )));
        }
        for _ in 0..dir_count {
            let dir_id = c.read_u32()?;
            let bm = read_bitmap(c, len)?;
            self.by_dir.insert(dir_id, bm);
        }
        Ok(())
    }
}

const fn encode_status(status: ObjectStatus) -> u8 {
    match status {
        ObjectStatus::Affected => 0,
        ObjectStatus::Clean => 1,
        ObjectStatus::Skipped => 2,
        ObjectStatus::Errored => 3,
    }
}

fn decode_status(v: u8) -> Result<ObjectStatus, SinkError> {
    match v {
        0 => Ok(ObjectStatus::Affected),
        1 => Ok(ObjectStatus::Clean),
        2 => Ok(ObjectStatus::Skipped),
        3 => Ok(ObjectStatus::Errored),
        _ => Err(SinkError::Io(format!("invalid ObjectStatus byte {v}"))),
    }
}

const fn encode_opt_severity(sev: Option<Severity>) -> u8 {
    match sev {
        None => 0,
        Some(Severity::Low) => 1,
        Some(Severity::Medium) => 2,
        Some(Severity::High) => 3,
        Some(Severity::Critical) => 4,
    }
}

fn decode_opt_severity(v: u8) -> Result<Option<Severity>, SinkError> {
    match v {
        0 => Ok(None),
        1 => Ok(Some(Severity::Low)),
        2 => Ok(Some(Severity::Medium)),
        3 => Ok(Some(Severity::High)),
        4 => Ok(Some(Severity::Critical)),
        _ => Err(SinkError::Io(format!("invalid Severity byte {v}"))),
    }
}

const fn encode_opt_error_kind(ek: Option<ErrorKind>) -> u8 {
    match ek {
        None => 0,
        Some(ErrorKind::StallTimeout) => 1,
        Some(ErrorKind::PermissionDenied) => 2,
        Some(ErrorKind::Io) => 3,
        Some(ErrorKind::CorruptFormat) => 4,
        Some(ErrorKind::QuotaExceeded) => 5,
        Some(ErrorKind::PluginError) => 6,
    }
}

fn decode_opt_error_kind(v: u8) -> Result<Option<ErrorKind>, SinkError> {
    match v {
        0 => Ok(None),
        1 => Ok(Some(ErrorKind::StallTimeout)),
        2 => Ok(Some(ErrorKind::PermissionDenied)),
        3 => Ok(Some(ErrorKind::Io)),
        4 => Ok(Some(ErrorKind::CorruptFormat)),
        5 => Ok(Some(ErrorKind::QuotaExceeded)),
        6 => Ok(Some(ErrorKind::PluginError)),
        _ => Err(SinkError::Io(format!("invalid ErrorKind byte {v}"))),
    }
}

fn write_bitmap<W: Write>(
    writer: &mut W,
    crc: &mut u32,
    bm: &RoaringBitmap,
    scratch: &mut Vec<u8>,
) -> Result<(), SinkError> {
    scratch.clear();
    bm.serialize_into(&mut *scratch)?;
    let len = u32::try_from(scratch.len())
        .map_err(|_| SinkError::Io(String::from("RoaringBitmap exceeds u32")))?;
    write_crc(writer, crc, &len.to_le_bytes())?;
    write_crc(writer, crc, scratch)
}

fn write_u16_bitmap_map<'a, W: Write, I>(
    writer: &mut W,
    crc: &mut u32,
    iter: I,
    scratch: &mut Vec<u8>,
) -> Result<(), SinkError>
where
    I: ExactSizeIterator<Item = (u16, &'a RoaringBitmap)>,
{
    let count = u32::try_from(iter.len())
        .map_err(|_| SinkError::Io(String::from("bitmap map count exceeds u32")))?;
    write_crc(writer, crc, &count.to_le_bytes())?;
    for (key, bm) in iter {
        write_crc(writer, crc, &key.to_le_bytes())?;
        write_bitmap(writer, crc, bm, scratch)?;
    }
    Ok(())
}

fn read_vec<'a, T>(
    c: &mut PayloadCursor<'a>,
    count: usize,
    mut read_one: impl FnMut(&mut PayloadCursor<'a>) -> Result<T, SinkError>,
) -> Result<Vec<T>, SinkError> {
    let mut out = Vec::with_capacity(count.min(c.remaining()));
    for _ in 0..count {
        out.push(read_one(c)?);
    }
    Ok(out)
}

fn decode_uri_arena(
    c: &mut PayloadCursor<'_>,
    len_usize: usize,
) -> Result<(Vec<u32>, Vec<u8>), SinkError> {
    let uri_offsets = read_monotonic_offsets(c, len_usize)?;
    let uri_bytes_len = c.read_u32()? as usize;
    if uri_offsets[len_usize] as usize != uri_bytes_len {
        return Err(SinkError::Io(String::from(
            "segment uri_offsets tail mismatches uri_bytes length",
        )));
    }
    let uri_bytes = c.take(uri_bytes_len)?.to_vec();
    let uri_str = std::str::from_utf8(&uri_bytes)
        .map_err(|_| SinkError::Io(String::from("invalid UTF-8 in segment uri_bytes")))?;
    if !uri_offsets
        .iter()
        .all(|&off| uri_str.is_char_boundary(off as usize))
    {
        return Err(SinkError::Io(String::from(
            "segment uri_offsets split a multi-byte UTF-8 character",
        )));
    }
    Ok((uri_offsets, uri_bytes))
}

fn decode_skip_reasons(
    c: &mut PayloadCursor<'_>,
    len_usize: usize,
) -> Result<Vec<Option<SkipReason>>, SinkError> {
    let skips_len = c.read_u32()?;
    if skips_len > MAX_SKIP_REASON_CBOR_BYTES {
        return Err(SinkError::Io(String::from(
            "segment skip_reasons payload exceeds limit",
        )));
    }
    let skips_slice = c.take(skips_len as usize)?;
    let sparse_skips: Vec<(u32, SkipReason)> =
        ciborium::from_reader(skips_slice).map_err(|err| SinkError::Io(err.to_string()))?;
    let mut skip_reasons = vec![None; len_usize];
    for (row, reason) in sparse_skips {
        let idx = row as usize;
        if idx >= len_usize {
            return Err(SinkError::Io(String::from(
                "skip_reason row index out of segment bounds",
            )));
        }
        skip_reasons[idx] = Some(reason);
    }
    Ok(skip_reasons)
}

fn read_monotonic_offsets(c: &mut PayloadCursor<'_>, len: usize) -> Result<Vec<u32>, SinkError> {
    if len.saturating_add(1) > c.remaining() / 4 {
        return Err(SinkError::Io(String::from(
            "segment offset array exceeds remaining payload",
        )));
    }
    let mut offsets = Vec::with_capacity(len + 1);
    let mut prev = 0u32;
    for i in 0..=len {
        let v = c.read_u32()?;
        if i == 0 && v != 0 {
            return Err(SinkError::Io(String::from(
                "segment offset array must start at 0",
            )));
        }
        if v < prev {
            return Err(SinkError::Io(String::from(
                "segment offset array must be monotonically non-decreasing",
            )));
        }
        prev = v;
        offsets.push(v);
    }
    Ok(offsets)
}

fn read_bitmap(c: &mut PayloadCursor<'_>, seg_len: u32) -> Result<RoaringBitmap, SinkError> {
    let len = c.read_u32()?;
    if len > MAX_BITMAP_BYTES {
        return Err(SinkError::Io(format!(
            "segment bitmap length {len} exceeds limit"
        )));
    }
    let slice = c.take(len as usize)?;
    let bm = RoaringBitmap::deserialize_from(slice)
        .map_err(|err| SinkError::Io(format!("corrupt RoaringBitmap in segment: {err}")))?;
    if let Some(max_row) = bm.max()
        && max_row >= seg_len
    {
        return Err(SinkError::Io(format!(
            "segment bitmap row {max_row} >= segment len {seg_len}"
        )));
    }
    Ok(bm)
}

fn read_u16_bitmap_map(
    c: &mut PayloadCursor<'_>,
    seg_len: u32,
) -> Result<BTreeMap<u16, RoaringBitmap>, SinkError> {
    let count = c.read_u32()? as usize;
    if count > c.remaining() / 6 {
        return Err(SinkError::Io(String::from(
            "segment bitmap map count exceeds remaining payload",
        )));
    }
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let key = c.read_u16()?;
        let bm = read_bitmap(c, seg_len)?;
        map.insert(key, bm);
    }
    Ok(map)
}

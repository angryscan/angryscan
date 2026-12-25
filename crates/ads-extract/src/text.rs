//! Encoding-aware plain-text extractor with 1:1 `0x1A` UTF-8 sanitization and exact reverse offset mapping.

use std::borrow::Cow;

use ads_sink::SkipReason;
use ads_types::{ByteWindow, LocatorSegment};
use chardetng::EncodingDetector;
use encoding_rs::{Encoding, KOI8_R, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_1251, WINDOWS_1252};

use crate::context::ExtractContext;
use crate::contracts::{
    ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities, ExtractorTier,
    FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{
    ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo, fast_scan_byte_cap, read_chunk, read_up_to,
};

/// Default streaming chunk size (`256 KiB`) for `TextExtractor`.
pub const TEXT_CHUNK_BYTES: usize = 256 * 1024;

/// Single-byte ASCII SUB replacement marker (`0x1A`) used for invalid UTF-8 bytes
/// so decoded UTF-8 byte offsets remain 1:1 with raw file byte offsets.
pub const UTF8_BAD_BYTE_MARKER: u8 = 0x1A;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
const UTF16LE_BOM: [u8; 2] = [0xFF, 0xFE];
const UTF16BE_BOM: [u8; 2] = [0xFE, 0xFF];
const UTF32LE_BOM: [u8; 4] = [0xFF, 0xFE, 0x00, 0x00];

const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "log", "md", "markdown", "text", "conf", "cfg", "ini", "env", "rst", "adoc", "sql",
];

/// Detected character encoding supported by [`TextExtractor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    /// UTF-8 (strict or sanitized 1:1 with `0x1A`).
    Utf8,
    /// Little-endian UTF-16.
    Utf16Le,
    /// Big-endian UTF-16.
    Utf16Be,
    /// Windows-1251 (`CP1251` Cyrillic).
    Windows1251,
    /// `KOI8-R` Cyrillic.
    Koi8R,
    /// Windows-1252 Western European.
    Windows1252,
    /// Another `encoding_rs` encoding identified by `chardetng`.
    Other(&'static Encoding),
}

impl TextEncoding {
    /// Maps an `encoding_rs::Encoding` into [`TextEncoding`].
    #[must_use]
    pub fn from_encoding_rs(encoding: &'static Encoding) -> Self {
        if encoding == UTF_8 {
            Self::Utf8
        } else if encoding == UTF_16LE {
            Self::Utf16Le
        } else if encoding == UTF_16BE {
            Self::Utf16Be
        } else if encoding == WINDOWS_1251 {
            Self::Windows1251
        } else if encoding == KOI8_R {
            Self::Koi8R
        } else if encoding == WINDOWS_1252 {
            Self::Windows1252
        } else {
            Self::Other(encoding)
        }
    }

    /// Returns the underlying `encoding_rs::Encoding`.
    #[must_use]
    pub const fn encoding_rs(self) -> &'static Encoding {
        match self {
            Self::Utf8 => UTF_8,
            Self::Utf16Le => UTF_16LE,
            Self::Utf16Be => UTF_16BE,
            Self::Windows1251 => WINDOWS_1251,
            Self::Koi8R => KOI8_R,
            Self::Windows1252 => WINDOWS_1252,
            Self::Other(enc) => enc,
        }
    }

    /// Returns the canonical IANA encoding name.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.encoding_rs().name()
    }

    /// Returns `true` if this encoding is UTF-8.
    #[must_use]
    pub const fn is_utf8(self) -> bool {
        matches!(self, Self::Utf8)
    }

    /// Returns `true` if this encoding is UTF-16LE or UTF-16BE.
    #[must_use]
    pub const fn is_utf16(self) -> bool {
        matches!(self, Self::Utf16Le | Self::Utf16Be)
    }

    /// Parses an encoding label (`"utf-8"`, `"cp1251"`, `"koi8-r"`, `"utf-16le"`, `"utf-16be"`, etc.)
    /// into a single-byte, UTF-8, or UTF-16 [`TextEncoding`].
    pub fn from_label(label: &str) -> Result<Self, String> {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return Err(String::from("empty encoding label"));
        }
        let normalized = match trimmed.to_ascii_lowercase().as_str() {
            "cp-1251" | "cp_1251" | "cp1251" => "windows-1251",
            "cp-1252" | "cp_1252" | "cp1252" => "windows-1252",
            "koi8r" | "koi8_r" => "koi8-r",
            "utf16le" | "utf-16-le" | "utf_16le" | "utf_16_le" => "utf-16le",
            "utf16be" | "utf-16-be" | "utf_16be" | "utf_16_be" => "utf-16be",
            "utf8" | "utf_8" => "utf-8",
            _ => trimmed,
        };
        let enc = Encoding::for_label(normalized.as_bytes())
            .ok_or_else(|| format!("unsupported encoding: {label}"))?;
        if enc == UTF_8 {
            Ok(Self::Utf8)
        } else if enc == UTF_16LE {
            Ok(Self::Utf16Le)
        } else if enc == UTF_16BE {
            Ok(Self::Utf16Be)
        } else if enc == WINDOWS_1251 {
            Ok(Self::Windows1251)
        } else if enc == KOI8_R {
            Ok(Self::Koi8R)
        } else if enc == WINDOWS_1252 {
            Ok(Self::Windows1252)
        } else if enc.is_single_byte() {
            Ok(Self::Other(enc))
        } else {
            Err(format!("unsupported encoding: {label}"))
        }
    }

    /// Returns the leading byte-order mark length (`0`, `2`, or `3`) matching `self` in `head`.
    #[must_use]
    pub fn bom_len(self, head: &[u8]) -> usize {
        match self {
            Self::Utf8 if head.starts_with(&UTF8_BOM) => UTF8_BOM.len(),
            Self::Utf16Le if head.starts_with(&UTF16LE_BOM) => UTF16LE_BOM.len(),
            Self::Utf16Be if head.starts_with(&UTF16BE_BOM) => UTF16BE_BOM.len(),
            _ => 0,
        }
    }

    /// Decodes `bytes` into UTF-8 under `self` without stripping a leading BOM.
    #[must_use]
    pub fn decode_without_bom(self, bytes: &[u8]) -> String {
        match self {
            Self::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
            _ => self
                .encoding_rs()
                .decode_without_bom_handling(bytes)
                .0
                .into_owned(),
        }
    }

    /// Encodes a UTF-8 string into this encoding without BOM, returning `None` if any character
    /// cannot be represented losslessly.
    #[must_use]
    pub fn encode_str(self, s: &str) -> Option<Vec<u8>> {
        match self {
            Self::Utf8 => Some(s.as_bytes().to_vec()),
            Self::Utf16Le => {
                let mut out = Vec::with_capacity(s.len().saturating_mul(2));
                for unit in s.encode_utf16() {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                Some(out)
            }
            Self::Utf16Be => {
                let mut out = Vec::with_capacity(s.len().saturating_mul(2));
                for unit in s.encode_utf16() {
                    out.extend_from_slice(&unit.to_be_bytes());
                }
                Some(out)
            }
            Self::Windows1251 | Self::Koi8R | Self::Windows1252 | Self::Other(_) => {
                let (cow, _, had_errors) = self.encoding_rs().encode(s);
                if had_errors {
                    None
                } else {
                    Some(cow.into_owned())
                }
            }
        }
    }
}

/// Outcome of inspecting a leading byte sample for text vs binary and character encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedSample {
    /// Sample is text in `encoding`, optionally preceded by a BOM of `bom_len` bytes.
    Text {
        /// Detected text encoding.
        encoding: TextEncoding,
        /// Byte length of the leading BOM (`0`, `2`, or `3`).
        bom_len: usize,
    },
    /// Sample appears to be binary (non-text) data.
    Binary,
}

/// Single piecewise-linear run inside an [`OffsetMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffsetRun {
    /// Inclusive UTF-8 byte start offset in the decoded buffer.
    pub utf8_start: usize,
    /// Exclusive UTF-8 byte end offset in the decoded buffer.
    pub utf8_end: usize,
    /// Inclusive raw byte start offset in the source object.
    pub raw_start: u64,
    /// Raw bytes consumed per character in this run.
    pub raw_unit_len: u8,
    /// UTF-8 bytes emitted per character in this run.
    pub utf8_unit_len: u8,
}

/// Piecewise-linear reverse byte-offset map from decoded UTF-8 offsets back to raw file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffsetMap {
    /// Strict 1:1 mapping (`raw = raw_start + utf8_offset`), used for UTF-8 and `0x1A`-sanitized UTF-8.
    Identity {
        /// Inclusive raw byte start offset of the chunk.
        raw_start: u64,
        /// Byte length of both UTF-8 text and raw input slice.
        len: usize,
    },
    /// Compressed run-length mapping for transcoded encodings (`CP1251`, `KOI8-R`, `Windows-1252`, `UTF-16LE/BE`).
    Runs {
        /// Inclusive raw byte start offset of the chunk.
        raw_start: u64,
        /// Exclusive raw byte end offset of the chunk.
        raw_end: u64,
        /// Total decoded UTF-8 byte length.
        utf8_len: usize,
        /// Sorted contiguous runs covering `[0, utf8_len)`.
        runs: Vec<OffsetRun>,
    },
}

impl OffsetMap {
    /// Returns the total raw byte range `(raw_start, raw_end)` covered by this chunk.
    #[must_use]
    pub fn raw_range(&self) -> (u64, u64) {
        match self {
            Self::Identity { raw_start, len } => {
                let len_u64 = u64::try_from(*len).unwrap_or(u64::MAX);
                (*raw_start, raw_start.saturating_add(len_u64))
            }
            Self::Runs {
                raw_start, raw_end, ..
            } => (*raw_start, *raw_end),
        }
    }

    /// Returns the total decoded UTF-8 byte length covered by this map.
    #[must_use]
    pub const fn utf8_len(&self) -> usize {
        match self {
            Self::Identity { len, .. } => *len,
            Self::Runs { utf8_len, .. } => *utf8_len,
        }
    }

    /// Maps a UTF-8 byte span `[utf8_start, utf8_end)` inside the decoded text to raw file byte
    /// offsets `(raw_start, raw_end)`.
    ///
    /// Out-of-bounds offsets are clamped to `[0, utf8_len]`.
    #[must_use]
    pub fn map_utf8_span_to_raw(&self, utf8_start: usize, utf8_end: usize) -> (u64, u64) {
        let clamped_start = utf8_start.min(self.utf8_len());
        let clamped_end = utf8_end.clamp(clamped_start, self.utf8_len());
        let raw_start = self.map_utf8_offset(clamped_start, false);
        let raw_end = if clamped_end == clamped_start {
            raw_start
        } else {
            self.map_utf8_offset(clamped_end, true)
        };
        (raw_start, raw_end)
    }

    /// Checked version of [`OffsetMap::map_utf8_span_to_raw`] returning `None` if
    /// `utf8_start > utf8_end` or `utf8_end > self.utf8_len()`.
    #[must_use]
    pub fn try_map_utf8_span_to_raw(
        &self,
        utf8_start: usize,
        utf8_end: usize,
    ) -> Option<(u64, u64)> {
        if utf8_start > utf8_end || utf8_end > self.utf8_len() {
            return None;
        }
        Some(self.map_utf8_span_to_raw(utf8_start, utf8_end))
    }

    /// Maps a UTF-8 span `[utf8_start, utf8_end)` into a [`LocatorSegment::FileByteRange`].
    #[must_use]
    pub fn file_byte_range(&self, utf8_start: usize, utf8_end: usize) -> LocatorSegment {
        let (start, end) = self.map_utf8_span_to_raw(utf8_start, utf8_end);
        LocatorSegment::FileByteRange { start, end }
    }

    /// Returns `true` if `utf8_offset` lies on a clean character/unit boundary of this map.
    #[must_use]
    pub fn is_clean_utf8_boundary(&self, utf8_offset: usize) -> bool {
        if utf8_offset > self.utf8_len() {
            return false;
        }
        match self {
            Self::Identity { .. } => true,
            Self::Runs { utf8_len, runs, .. } => {
                if utf8_offset == 0 || utf8_offset == *utf8_len {
                    return true;
                }
                let idx = runs.partition_point(|run| run.utf8_end <= utf8_offset);
                let Some(run) = runs.get(idx) else {
                    return false;
                };
                if utf8_offset < run.utf8_start {
                    return false;
                }
                let unit = usize::from(run.utf8_unit_len.max(1));
                (utf8_offset - run.utf8_start) % unit == 0
            }
        }
    }

    /// Aligns `utf8_offset` leftward (`<= utf8_offset`) to the nearest clean character/unit boundary.
    #[must_use]
    pub fn floor_utf8_boundary(&self, utf8_offset: usize) -> usize {
        let clamped = utf8_offset.min(self.utf8_len());
        match self {
            Self::Identity { .. } => clamped,
            Self::Runs { utf8_len, runs, .. } => {
                if clamped == 0 || clamped >= *utf8_len {
                    return clamped;
                }
                let idx = runs.partition_point(|run| run.utf8_end <= clamped);
                let Some(run) = runs.get(idx) else {
                    return runs.last().map_or(0, |r| r.utf8_end).min(clamped);
                };
                if clamped < run.utf8_start {
                    return idx
                        .checked_sub(1)
                        .map_or(0, |prev| runs[prev].utf8_end)
                        .min(clamped);
                }
                if clamped == run.utf8_start {
                    return run.utf8_start;
                }
                let unit = usize::from(run.utf8_unit_len.max(1));
                let rel = clamped - run.utf8_start;
                run.utf8_start + (rel / unit) * unit
            }
        }
    }

    /// Aligns `utf8_offset` rightward (`>= utf8_offset`) to the nearest clean character/unit boundary.
    #[must_use]
    pub fn ceil_utf8_boundary(&self, utf8_offset: usize) -> usize {
        let clamped = utf8_offset.min(self.utf8_len());
        match self {
            Self::Identity { .. } => clamped,
            Self::Runs { utf8_len, runs, .. } => {
                if clamped == 0 || clamped >= *utf8_len {
                    return clamped;
                }
                let idx = runs.partition_point(|run| run.utf8_end <= clamped);
                let Some(run) = runs.get(idx) else {
                    return *utf8_len;
                };
                if clamped <= run.utf8_start {
                    return run.utf8_start;
                }
                let unit = usize::from(run.utf8_unit_len.max(1));
                let rel = clamped - run.utf8_start;
                run.utf8_start
                    .saturating_add(rel.div_ceil(unit).saturating_mul(unit))
                    .min(run.utf8_end)
                    .min(*utf8_len)
            }
        }
    }

    /// Slices this [`OffsetMap`] to UTF-8 subrange `[utf8_start, utf8_end)`.
    ///
    /// Returns `None` if `utf8_start > utf8_end`, `utf8_end > self.utf8_len()`, or either bound
    /// splits an [`OffsetRun`] unit.
    #[must_use]
    pub fn slice(&self, utf8_start: usize, utf8_end: usize) -> Option<Self> {
        if utf8_start > utf8_end
            || utf8_end > self.utf8_len()
            || !self.is_clean_utf8_boundary(utf8_start)
            || !self.is_clean_utf8_boundary(utf8_end)
        {
            return None;
        }
        match self {
            Self::Identity { raw_start, .. } => Some(Self::Identity {
                raw_start: raw_start.saturating_add(u64::try_from(utf8_start).unwrap_or(u64::MAX)),
                len: utf8_end - utf8_start,
            }),
            Self::Runs {
                raw_end,
                utf8_len,
                runs,
                ..
            } => {
                if utf8_start == utf8_end {
                    let pos = self.map_utf8_offset(utf8_start, false);
                    return Some(Self::Runs {
                        raw_start: pos,
                        raw_end: pos,
                        utf8_len: 0,
                        runs: Vec::new(),
                    });
                }
                let new_raw_start = self.map_utf8_offset(utf8_start, false);
                let new_raw_end = if utf8_end == *utf8_len {
                    *raw_end
                } else {
                    self.map_utf8_offset(utf8_end, true)
                };
                let mut sliced_runs = Vec::new();
                let mut idx = runs.partition_point(|run| run.utf8_end <= utf8_start);
                while let Some(run) = runs.get(idx) {
                    if run.utf8_start >= utf8_end {
                        break;
                    }
                    let ov_start = run.utf8_start.max(utf8_start);
                    let ov_end = run.utf8_end.min(utf8_end);
                    if ov_start < ov_end {
                        let unit = usize::from(run.utf8_unit_len.max(1));
                        let chars_skipped = (ov_start - run.utf8_start) / unit;
                        let raw_delta = u64::try_from(chars_skipped)
                            .unwrap_or(u64::MAX)
                            .saturating_mul(u64::from(run.raw_unit_len));
                        sliced_runs.push(OffsetRun {
                            utf8_start: ov_start - utf8_start,
                            utf8_end: ov_end - utf8_start,
                            raw_start: run.raw_start.saturating_add(raw_delta).min(*raw_end),
                            raw_unit_len: run.raw_unit_len,
                            utf8_unit_len: run.utf8_unit_len,
                        });
                    }
                    idx += 1;
                }
                Some(Self::Runs {
                    raw_start: new_raw_start,
                    raw_end: new_raw_end,
                    utf8_len: utf8_end - utf8_start,
                    runs: sliced_runs,
                })
            }
        }
    }

    /// Concatenates `self` with a contiguous subsequent `next` map where
    /// `self.raw_range().1 == next.raw_range().0`.
    #[must_use]
    pub fn concat(&self, next: &Self) -> Option<Self> {
        let (a_raw_start, a_raw_end) = self.raw_range();
        let (b_raw_start, b_raw_end) = next.raw_range();
        if a_raw_end != b_raw_start {
            return None;
        }
        let a_utf8_len = self.utf8_len();
        let b_utf8_len = next.utf8_len();
        let total_utf8_len = a_utf8_len.checked_add(b_utf8_len)?;

        if let (Self::Identity { .. }, Self::Identity { .. }) = (self, next) {
            return Some(Self::Identity {
                raw_start: a_raw_start,
                len: total_utf8_len,
            });
        }

        let mut merged_runs = Vec::new();
        append_offset_map_runs(self, 0, &mut merged_runs);
        append_offset_map_runs(next, a_utf8_len, &mut merged_runs);

        Some(Self::Runs {
            raw_start: a_raw_start,
            raw_end: b_raw_end,
            utf8_len: total_utf8_len,
            runs: merged_runs,
        })
    }

    fn map_utf8_offset(&self, offset: usize, round_up: bool) -> u64 {
        match self {
            Self::Identity { raw_start, len } => {
                let clamped = offset.min(*len);
                let delta = u64::try_from(clamped).unwrap_or(u64::MAX);
                raw_start.saturating_add(delta)
            }
            Self::Runs {
                raw_start,
                raw_end,
                utf8_len,
                runs,
            } => {
                if offset == 0 {
                    return *raw_start;
                }
                if offset >= *utf8_len {
                    return *raw_end;
                }
                let idx = runs.partition_point(|run| run.utf8_end <= offset);
                let Some(run) = runs.get(idx) else {
                    return *raw_end;
                };
                let rel = offset.saturating_sub(run.utf8_start);
                let utf8_unit = usize::from(run.utf8_unit_len.max(1));
                let char_idx = if round_up {
                    rel.div_ceil(utf8_unit)
                } else {
                    rel / utf8_unit
                };
                let byte_delta = u64::try_from(char_idx)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(u64::from(run.raw_unit_len));
                run.raw_start.saturating_add(byte_delta).min(*raw_end)
            }
        }
    }
}

fn append_offset_map_runs(map: &OffsetMap, utf8_shift: usize, out: &mut Vec<OffsetRun>) {
    match map {
        OffsetMap::Identity { raw_start, len } => {
            if *len == 0 {
                return;
            }
            push_shifted_run(
                out,
                OffsetRun {
                    utf8_start: utf8_shift,
                    utf8_end: utf8_shift + *len,
                    raw_start: *raw_start,
                    raw_unit_len: 1,
                    utf8_unit_len: 1,
                },
            );
        }
        OffsetMap::Runs { runs, .. } => {
            for run in runs {
                push_shifted_run(
                    out,
                    OffsetRun {
                        utf8_start: run.utf8_start + utf8_shift,
                        utf8_end: run.utf8_end + utf8_shift,
                        raw_start: run.raw_start,
                        raw_unit_len: run.raw_unit_len,
                        utf8_unit_len: run.utf8_unit_len,
                    },
                );
            }
        }
    }
}

fn push_shifted_run(out: &mut Vec<OffsetRun>, run: OffsetRun) {
    if run.utf8_start >= run.utf8_end {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.raw_unit_len == run.raw_unit_len
        && last.utf8_unit_len == run.utf8_unit_len
        && last.utf8_end == run.utf8_start
    {
        let last_unit = usize::from(last.utf8_unit_len.max(1));
        if (last.utf8_end - last.utf8_start) % last_unit == 0 {
            let last_chars = (last.utf8_end - last.utf8_start) / last_unit;
            let last_raw_end = last.raw_start.saturating_add(
                u64::try_from(last_chars)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(u64::from(last.raw_unit_len)),
            );
            if last_raw_end == run.raw_start {
                last.utf8_end = run.utf8_end;
                return;
            }
        }
    }
    out.push(run);
}

/// Decoded UTF-8 text chunk paired with its exact reverse byte-offset map [`OffsetMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTextChunk {
    /// Decoded UTF-8 text.
    pub text: String,
    /// Detected or configured source encoding.
    pub encoding: TextEncoding,
    /// Exact mapping from UTF-8 byte offsets in `text` to raw byte offsets in the source object.
    pub offset_map: OffsetMap,
}

impl DecodedTextChunk {
    /// Maps a UTF-8 byte span `[utf8_start, utf8_end)` inside `self.text` to raw file byte
    /// offsets `(start, end)`.
    #[must_use]
    pub fn map_utf8_span_to_raw(&self, utf8_start: usize, utf8_end: usize) -> (u64, u64) {
        self.offset_map.map_utf8_span_to_raw(utf8_start, utf8_end)
    }

    /// Maps a UTF-8 byte span `[utf8_start, utf8_end)` inside `self.text` to
    /// [`LocatorSegment::FileByteRange`].
    #[must_use]
    pub fn file_byte_range(&self, utf8_start: usize, utf8_end: usize) -> LocatorSegment {
        self.offset_map.file_byte_range(utf8_start, utf8_end)
    }
}

/// Sanitizes `raw` bytes as UTF-8, replacing each invalid byte with single-byte `0x1A` (ASCII SUB)
/// so `sanitized.len() == raw.len()` and byte offsets remain 1:1 with the raw stream.
#[must_use]
pub fn sanitize_utf8_with_sub(raw: &[u8]) -> Cow<'_, str> {
    if let Ok(valid) = simdutf8::basic::from_utf8(raw) {
        return Cow::Borrowed(valid);
    }

    let mut out = Vec::with_capacity(raw.len());
    for chunk in raw.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
        let bad_len = chunk.invalid().len();
        if bad_len > 0 {
            out.resize(out.len() + bad_len, UTF8_BAD_BYTE_MARKER);
        }
    }
    let text = String::from_utf8(out)
        .unwrap_or_else(|_| std::iter::repeat_n(UTF8_BAD_BYTE_MARKER as char, raw.len()).collect());
    Cow::Owned(text)
}

/// Decodes a complete `raw` byte slice starting at `raw_base_offset` using `encoding`,
/// producing a [`DecodedTextChunk`] with exact reverse raw byte offsets.
#[must_use]
pub fn decode_slice_with_map(
    raw: &[u8],
    raw_base_offset: u64,
    encoding: TextEncoding,
) -> DecodedTextChunk {
    let (chunk, _) = decode_chunk_with_map(raw, raw_base_offset, encoding, true);
    chunk
}

/// Decodes `raw` bytes starting at `raw_base_offset` using `encoding` and returns
/// `(DecodedTextChunk, consumed_raw_bytes)`.
///
/// When `is_eof` is `false`, any incomplete trailing multi-byte character (up to 3 bytes for UTF-8,
/// odd byte or trailing high surrogate for UTF-16, or buffered encoder state for other encodings)
/// is left unconsumed so the caller can carry it into the next chunk.
#[must_use]
pub fn decode_chunk_with_map(
    raw: &[u8],
    raw_base_offset: u64,
    encoding: TextEncoding,
    is_eof: bool,
) -> (DecodedTextChunk, usize) {
    match encoding {
        TextEncoding::Utf8 => {
            let consume_len = if is_eof {
                raw.len()
            } else {
                raw.len().saturating_sub(incomplete_utf8_tail_len(raw))
            };
            let slice = &raw[..consume_len];
            let text = sanitize_utf8_with_sub(slice).into_owned();
            let offset_map = OffsetMap::Identity {
                raw_start: raw_base_offset,
                len: consume_len,
            };
            (
                DecodedTextChunk {
                    text,
                    encoding,
                    offset_map,
                },
                consume_len,
            )
        }
        TextEncoding::Utf16Le => {
            decode_utf16_with_map(raw, raw_base_offset, encoding, false, is_eof)
        }
        TextEncoding::Utf16Be => {
            decode_utf16_with_map(raw, raw_base_offset, encoding, true, is_eof)
        }
        _ if encoding.encoding_rs().is_single_byte() => {
            let text = decode_single_byte_string(raw, encoding.encoding_rs());
            let runs = build_runs_for_single_byte(&text, raw_base_offset);
            let raw_end =
                raw_base_offset.saturating_add(u64::try_from(raw.len()).unwrap_or(u64::MAX));
            let utf8_len = text.len();
            (
                DecodedTextChunk {
                    text,
                    encoding,
                    offset_map: OffsetMap::Runs {
                        raw_start: raw_base_offset,
                        raw_end,
                        utf8_len,
                        runs,
                    },
                },
                raw.len(),
            )
        }
        _ => decode_generic_with_map(raw, raw_base_offset, encoding, is_eof),
    }
}

fn decode_single_byte_string(raw: &[u8], encoding: &'static Encoding) -> String {
    let mut decoder = encoding.new_decoder_without_bom_handling();
    let max_len = decoder
        .max_utf8_buffer_length(raw.len())
        .unwrap_or(raw.len().saturating_mul(3).saturating_add(4));
    let mut out = String::with_capacity(max_len);
    let (_result, _read, _had_errors) = decoder.decode_to_string(raw, &mut out, true);
    out
}

fn build_runs_for_single_byte(text: &str, raw_base_offset: u64) -> Vec<OffsetRun> {
    let mut runs = Vec::new();
    let mut utf8_pos = 0usize;
    let mut raw_pos = raw_base_offset;

    for ch in text.chars() {
        let ulen = u8::try_from(ch.len_utf8()).unwrap_or(1);
        push_run(&mut runs, &mut utf8_pos, &mut raw_pos, 1, ulen);
    }

    runs
}

fn decode_utf16_with_map(
    raw: &[u8],
    raw_base_offset: u64,
    encoding: TextEncoding,
    big_endian: bool,
    is_eof: bool,
) -> (DecodedTextChunk, usize) {
    let even_len = raw.len() & !1;
    let mut consume_len = even_len;

    if !is_eof && even_len >= 2 {
        let last_unit = read_u16_at(raw, even_len - 2, big_endian);
        if is_high_surrogate(last_unit) {
            // Hold back a trailing high surrogate so it can pair with its low surrogate in the next chunk.
            consume_len = even_len - 2;
        }
    }
    if is_eof {
        consume_len = raw.len();
    }

    let mut text = String::with_capacity(consume_len);
    let mut runs = Vec::new();
    let mut utf8_pos = 0usize;
    let mut raw_pos = raw_base_offset;

    let mut i = 0usize;
    let pairs_end = consume_len & !1;
    while i < pairs_end {
        let unit = read_u16_at(raw, i, big_endian);
        if is_high_surrogate(unit) {
            if i + 4 <= pairs_end {
                let next = read_u16_at(raw, i + 2, big_endian);
                if is_low_surrogate(next) {
                    let hi = u32::from(unit - 0xD800);
                    let lo = u32::from(next - 0xDC00);
                    let cp = 0x1_0000 + ((hi << 10) | lo);
                    let ch = char::from_u32(cp).unwrap_or(char::REPLACEMENT_CHARACTER);
                    text.push(ch);
                    let ulen = u8::try_from(ch.len_utf8()).unwrap_or(4);
                    push_run(&mut runs, &mut utf8_pos, &mut raw_pos, 4, ulen);
                    i += 4;
                    continue;
                }
            }
            text.push(char::REPLACEMENT_CHARACTER);
            push_run(&mut runs, &mut utf8_pos, &mut raw_pos, 2, 3);
            i += 2;
        } else if is_low_surrogate(unit) {
            text.push(char::REPLACEMENT_CHARACTER);
            push_run(&mut runs, &mut utf8_pos, &mut raw_pos, 2, 3);
            i += 2;
        } else {
            let ch = char::from_u32(u32::from(unit)).unwrap_or(char::REPLACEMENT_CHARACTER);
            text.push(ch);
            let ulen = u8::try_from(ch.len_utf8()).unwrap_or(3);
            push_run(&mut runs, &mut utf8_pos, &mut raw_pos, 2, ulen);
            i += 2;
        }
    }

    if is_eof && (consume_len & 1) == 1 {
        text.push(char::REPLACEMENT_CHARACTER);
        push_run(&mut runs, &mut utf8_pos, &mut raw_pos, 1, 3);
    }

    let raw_end = raw_base_offset.saturating_add(u64::try_from(consume_len).unwrap_or(u64::MAX));
    let utf8_len = text.len();
    (
        DecodedTextChunk {
            text,
            encoding,
            offset_map: OffsetMap::Runs {
                raw_start: raw_base_offset,
                raw_end,
                utf8_len,
                runs,
            },
        },
        consume_len,
    )
}

struct GenericDecodeOut {
    text: String,
    runs: Vec<OffsetRun>,
    utf8_pos: usize,
    raw_pos: u64,
}

struct GenericStreamDecoder {
    encoding: TextEncoding,
    decoder: encoding_rs::Decoder,
    allow_ascii_fast: bool,
    pending_raw_start: u64,
    current_raw_pos: u64,
    after_error: bool,
}

impl GenericStreamDecoder {
    fn new(encoding: TextEncoding, initial_raw_offset: u64) -> Self {
        let enc = encoding.encoding_rs();
        Self {
            encoding,
            decoder: enc.new_decoder_without_bom_handling(),
            allow_ascii_fast: enc != encoding_rs::ISO_2022_JP,
            pending_raw_start: initial_raw_offset,
            current_raw_pos: initial_raw_offset,
            after_error: false,
        }
    }

    fn finish_step(&mut self, out: &mut GenericDecodeOut, decoded_bytes: &[u8], had_errors: bool) {
        if had_errors {
            self.after_error = true;
        } else if !decoded_bytes.is_empty() {
            self.after_error = false;
        }
        if !decoded_bytes.is_empty() {
            let decoded_slice = std::str::from_utf8(decoded_bytes).unwrap_or("");
            out.text.push_str(decoded_slice);
            let total_raw =
                usize::try_from(self.current_raw_pos.saturating_sub(self.pending_raw_start))
                    .unwrap_or(usize::MAX);
            record_generic_step(
                &mut out.runs,
                &mut out.utf8_pos,
                &mut out.raw_pos,
                decoded_slice,
                total_raw,
            );
            // Force-sync raw_pos after >255 consecutive zero-output escape bytes where u8 raw_unit_len saturates.
            out.raw_pos = self.current_raw_pos;
            self.pending_raw_start = self.current_raw_pos;
        }
    }

    fn decode_next(&mut self, raw: &[u8], is_eof: bool) -> DecodedTextChunk {
        let chunk_raw_start = self.pending_raw_start;
        let mut out = GenericDecodeOut {
            text: String::with_capacity(raw.len()),
            runs: Vec::new(),
            utf8_pos: 0,
            raw_pos: self.pending_raw_start,
        };
        let mut scratch = [0u8; 32];
        let mut pos = 0usize;

        while pos < raw.len() {
            if self.allow_ascii_fast
                && !self.after_error
                && self.pending_raw_start == self.current_raw_pos
            {
                let ascii_len = Encoding::ascii_valid_up_to(&raw[pos..]);
                if ascii_len > 0 {
                    if let Ok(ascii_str) = std::str::from_utf8(&raw[pos..pos + ascii_len]) {
                        out.text.push_str(ascii_str);
                        push_multi_ascii_run(
                            &mut out.runs,
                            &mut out.utf8_pos,
                            &mut out.raw_pos,
                            ascii_len,
                        );
                        pos += ascii_len;
                        let delta = u64::try_from(ascii_len).unwrap_or(u64::MAX);
                        self.current_raw_pos = self.current_raw_pos.saturating_add(delta);
                        self.pending_raw_start = self.current_raw_pos;
                        out.raw_pos = self.current_raw_pos;
                        continue;
                    }
                }
            }

            let byte_in = &raw[pos..=pos];
            let mut byte_consumed = 0usize;
            loop {
                let (result, read, written, had_errors) =
                    self.decoder
                        .decode_to_utf8(&byte_in[byte_consumed..], &mut scratch, false);
                byte_consumed += read;
                pos += read;
                self.current_raw_pos = self
                    .current_raw_pos
                    .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
                self.finish_step(&mut out, &scratch[..written], had_errors);
                match result {
                    encoding_rs::CoderResult::InputEmpty => break,
                    encoding_rs::CoderResult::OutputFull => {
                        if read == 0 && written == 0 {
                            break;
                        }
                    }
                }
            }
            if byte_consumed == 0 {
                break;
            }
        }

        if is_eof {
            loop {
                let (result, _read, written, had_errors) =
                    self.decoder.decode_to_utf8(&[], &mut scratch, true);
                self.finish_step(&mut out, &scratch[..written], had_errors);
                match result {
                    encoding_rs::CoderResult::InputEmpty => break,
                    encoding_rs::CoderResult::OutputFull => {
                        if written == 0 {
                            break;
                        }
                    }
                }
            }
            self.pending_raw_start = self.current_raw_pos;
        }

        let utf8_len = out.text.len();
        DecodedTextChunk {
            text: out.text,
            encoding: self.encoding,
            offset_map: OffsetMap::Runs {
                raw_start: chunk_raw_start,
                raw_end: self.pending_raw_start,
                utf8_len,
                runs: out.runs,
            },
        }
    }
}

trait ChunkDecoder {
    fn decode_chunk(
        &mut self,
        raw: &[u8],
        raw_base_offset: u64,
        is_eof: bool,
    ) -> (DecodedTextChunk, usize);
}

enum TextStreamDecoder {
    Stateless(TextEncoding),
    Generic(GenericStreamDecoder),
}

impl TextStreamDecoder {
    fn new(encoding: TextEncoding, initial_raw_offset: u64) -> Self {
        match encoding {
            TextEncoding::Other(_) => {
                Self::Generic(GenericStreamDecoder::new(encoding, initial_raw_offset))
            }
            _ => Self::Stateless(encoding),
        }
    }
}

impl ChunkDecoder for TextStreamDecoder {
    fn decode_chunk(
        &mut self,
        raw: &[u8],
        raw_base_offset: u64,
        is_eof: bool,
    ) -> (DecodedTextChunk, usize) {
        match self {
            Self::Stateless(encoding) => {
                decode_chunk_with_map(raw, raw_base_offset, *encoding, is_eof)
            }
            Self::Generic(decoder) => {
                let chunk = decoder.decode_next(raw, is_eof);
                (chunk, raw.len())
            }
        }
    }
}

#[cfg(test)]
type DecodeChunkFn = fn(&[u8], u64, TextEncoding, bool) -> (DecodedTextChunk, usize);

#[cfg(test)]
struct FnChunkDecoder {
    encoding: TextEncoding,
    func: DecodeChunkFn,
}

#[cfg(test)]
impl ChunkDecoder for FnChunkDecoder {
    fn decode_chunk(
        &mut self,
        raw: &[u8],
        raw_base_offset: u64,
        is_eof: bool,
    ) -> (DecodedTextChunk, usize) {
        (self.func)(raw, raw_base_offset, self.encoding, is_eof)
    }
}

fn decode_generic_with_map(
    raw: &[u8],
    raw_base_offset: u64,
    encoding: TextEncoding,
    is_eof: bool,
) -> (DecodedTextChunk, usize) {
    let mut decoder = GenericStreamDecoder::new(encoding, raw_base_offset);
    let chunk = decoder.decode_next(raw, is_eof);
    let (_, raw_end) = chunk.offset_map.raw_range();
    let consumed = usize::try_from(raw_end.saturating_sub(raw_base_offset)).unwrap_or(raw.len());
    (chunk, consumed)
}

fn push_multi_ascii_run(
    runs: &mut Vec<OffsetRun>,
    utf8_pos: &mut usize,
    raw_pos: &mut u64,
    ascii_len: usize,
) {
    let delta_u64 = u64::try_from(ascii_len).unwrap_or(u64::MAX);
    if let Some(last) = runs.last_mut()
        && last.raw_unit_len == 1
        && last.utf8_unit_len == 1
        && last.utf8_end == *utf8_pos
        && last
            .raw_start
            .saturating_add(u64::try_from(last.utf8_end - last.utf8_start).unwrap_or(u64::MAX))
            == *raw_pos
    {
        last.utf8_end += ascii_len;
    } else {
        runs.push(OffsetRun {
            utf8_start: *utf8_pos,
            utf8_end: *utf8_pos + ascii_len,
            raw_start: *raw_pos,
            raw_unit_len: 1,
            utf8_unit_len: 1,
        });
    }
    *utf8_pos += ascii_len;
    *raw_pos = raw_pos.saturating_add(delta_u64);
}

fn record_generic_step(
    runs: &mut Vec<OffsetRun>,
    utf8_pos: &mut usize,
    raw_pos: &mut u64,
    decoded_slice: &str,
    total_raw: usize,
) {
    let char_count = decoded_slice.chars().count();
    if char_count == 1 {
        let ch = decoded_slice
            .chars()
            .next()
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        let ulen = u8::try_from(ch.len_utf8()).unwrap_or(1);
        let rlen = if total_raw == 0 {
            0
        } else {
            u8::try_from(total_raw.clamp(1, usize::from(u8::MAX))).unwrap_or(1)
        };
        push_run(runs, utf8_pos, raw_pos, rlen, ulen);
        return;
    }

    // When a buffered lead byte fails upon encountering the trailing byte (e.g. `\u{FFFD}` + ASCII),
    // attribute `1` raw byte to the final scalar and `total_raw - 1` to the leading replacement.
    let mut remaining_raw = total_raw;
    for (idx, ch) in decoded_slice.chars().enumerate() {
        let ulen = u8::try_from(ch.len_utf8()).unwrap_or(1);
        let rlen_usize = if idx + 1 == char_count {
            remaining_raw
        } else {
            let rest_chars = char_count - 1 - idx;
            let take = if remaining_raw > rest_chars {
                remaining_raw - rest_chars
            } else {
                remaining_raw.min(1)
            };
            remaining_raw = remaining_raw.saturating_sub(take);
            take
        };
        let rlen = u8::try_from(rlen_usize.min(usize::from(u8::MAX))).unwrap_or(1);
        push_run(runs, utf8_pos, raw_pos, rlen, ulen);
    }
}

fn push_run(
    runs: &mut Vec<OffsetRun>,
    utf8_pos: &mut usize,
    raw_pos: &mut u64,
    raw_unit_len: u8,
    utf8_unit_len: u8,
) {
    let u_len = usize::from(utf8_unit_len);
    let r_len = u64::from(raw_unit_len);
    if let Some(last) = runs.last_mut()
        && last.raw_unit_len == raw_unit_len
        && last.utf8_unit_len == utf8_unit_len
        && last.utf8_end == *utf8_pos
        && last.raw_start.saturating_add(
            u64::try_from((last.utf8_end - last.utf8_start) / usize::from(last.utf8_unit_len))
                .unwrap_or(u64::MAX)
                .saturating_mul(u64::from(last.raw_unit_len)),
        ) == *raw_pos
    {
        last.utf8_end += u_len;
    } else {
        runs.push(OffsetRun {
            utf8_start: *utf8_pos,
            utf8_end: *utf8_pos + u_len,
            raw_start: *raw_pos,
            raw_unit_len,
            utf8_unit_len,
        });
    }
    *utf8_pos += u_len;
    *raw_pos = raw_pos.saturating_add(r_len);
}

#[inline]
const fn read_u16_at(bytes: &[u8], idx: usize, big_endian: bool) -> u16 {
    let pair = [bytes[idx], bytes[idx + 1]];
    if big_endian {
        u16::from_be_bytes(pair)
    } else {
        u16::from_le_bytes(pair)
    }
}

#[inline]
const fn is_high_surrogate(unit: u16) -> bool {
    unit >= 0xD800 && unit <= 0xDBFF
}

#[inline]
const fn is_low_surrogate(unit: u16) -> bool {
    unit >= 0xDC00 && unit <= 0xDFFF
}

/// Detects character encoding (or binary payload) from a leading sample (`<= 8 KiB`).
#[must_use]
pub fn detect_text_encoding(sample: &[u8], has_more_bytes: bool) -> DetectedSample {
    if sample.starts_with(&UTF8_BOM) {
        return DetectedSample::Text {
            encoding: TextEncoding::Utf8,
            bom_len: UTF8_BOM.len(),
        };
    }
    if sample.starts_with(&UTF16LE_BOM) && !sample.starts_with(&UTF32LE_BOM) {
        return DetectedSample::Text {
            encoding: TextEncoding::Utf16Le,
            bom_len: UTF16LE_BOM.len(),
        };
    }
    if sample.starts_with(&UTF16BE_BOM) {
        return DetectedSample::Text {
            encoding: TextEncoding::Utf16Be,
            bom_len: UTF16BE_BOM.len(),
        };
    }

    if sample.is_empty() {
        return DetectedSample::Text {
            encoding: TextEncoding::Utf8,
            bom_len: 0,
        };
    }

    if let Some(utf16_enc) = detect_utf16_without_bom(sample) {
        return DetectedSample::Text {
            encoding: utf16_enc,
            bom_len: 0,
        };
    }

    if is_binary_sample(sample) {
        return DetectedSample::Binary;
    }

    let utf8_check_slice = if has_more_bytes {
        let trim = incomplete_utf8_tail_len(sample);
        &sample[..sample.len().saturating_sub(trim)]
    } else {
        sample
    };

    if simdutf8::basic::from_utf8(utf8_check_slice).is_ok() {
        if memchr::memchr(0x1B, utf8_check_slice).is_some() {
            let mut detector = EncodingDetector::new();
            detector.feed(sample, !has_more_bytes);
            let (guessed, _assessed) = detector.guess_assess(None, true);
            if guessed == encoding_rs::ISO_2022_JP {
                return DetectedSample::Text {
                    encoding: TextEncoding::Other(encoding_rs::ISO_2022_JP),
                    bom_len: 0,
                };
            }
        }
        return DetectedSample::Text {
            encoding: TextEncoding::Utf8,
            bom_len: 0,
        };
    }

    let (valid_multibyte_bytes, invalid_bytes, has_utf8_impossible_byte) =
        analyze_utf8_sample(utf8_check_slice);

    // Predominantly valid multi-byte UTF-8 with isolated bad bytes (dirty UTF-8).
    if valid_multibyte_bytes > 0 && valid_multibyte_bytes >= invalid_bytes.saturating_mul(2) {
        return DetectedSample::Text {
            encoding: TextEncoding::Utf8,
            bom_len: 0,
        };
    }

    let mut detector = EncodingDetector::new();
    detector.feed(sample, !has_more_bytes);
    let (guessed, assessed) = detector.guess_assess(None, true);

    // Pure ASCII with isolated impossible UTF-8 bytes (e.g. `0xFF` before a card number) where
    // `chardetng` has no confident legacy encoding -> treat as dirty UTF-8.
    if valid_multibyte_bytes == 0
        && invalid_bytes <= 4
        && sample.len() >= invalid_bytes.saturating_mul(4)
        && guessed == WINDOWS_1252
        && (!assessed || has_utf8_impossible_byte || has_isolated_non_word_high_byte(sample))
    {
        return DetectedSample::Text {
            encoding: TextEncoding::Utf8,
            bom_len: 0,
        };
    }

    // `chardetng` folds Russian `KOI8-R` into `KOI8-U` (which shares all Russian Cyrillic code
    // points). Normalize back to `KOI8-R` unless Ukrainian-only letters appear.
    let resolved = if guessed == encoding_rs::KOI8_U
        && !sample
            .iter()
            .any(|b| matches!(b, 0xA4 | 0xA6 | 0xA7 | 0xAD | 0xB4 | 0xB6 | 0xB7 | 0xBD))
    {
        KOI8_R
    } else {
        guessed
    };

    DetectedSample::Text {
        encoding: TextEncoding::from_encoding_rs(resolved),
        bom_len: 0,
    }
}

fn analyze_utf8_sample(sample: &[u8]) -> (usize, usize, bool) {
    let mut valid_multibyte_bytes = 0usize;
    let mut invalid_bytes = 0usize;
    let mut has_impossible = false;

    for chunk in sample.utf8_chunks() {
        for ch in chunk.valid().chars() {
            let len = ch.len_utf8();
            if len >= 2 {
                valid_multibyte_bytes += len;
            }
        }
        let inv = chunk.invalid();
        invalid_bytes += inv.len();
        for &b in inv {
            if matches!(
                b,
                0xC0 | 0xC1 | 0xF5..=0xFE | 0x81 | 0x8D | 0x8F | 0x90 | 0x9D
            ) {
                has_impossible = true;
            }
        }
    }

    (valid_multibyte_bytes, invalid_bytes, has_impossible)
}

fn has_isolated_non_word_high_byte(sample: &[u8]) -> bool {
    for (idx, &b) in sample.iter().enumerate() {
        if matches!(b, 0xC0 | 0xC1 | 0xF5..=0xFF) {
            let prev_is_alpha = idx > 0 && sample[idx - 1].is_ascii_alphabetic();
            let next_is_alpha = idx + 1 < sample.len() && sample[idx + 1].is_ascii_alphabetic();
            if !(prev_is_alpha && next_is_alpha) {
                return true;
            }
        }
    }
    false
}

fn detect_utf16_without_bom(sample: &[u8]) -> Option<TextEncoding> {
    let even_len = sample.len() & !1;
    if even_len < 4 {
        return None;
    }

    let total_pairs = even_len / 2;
    let mut even_nul = 0usize;
    let mut odd_nul = 0usize;
    let mut both_nul = 0usize;

    for pair in sample[..even_len].chunks_exact(2) {
        match (pair[0] == 0, pair[1] == 0) {
            (true, true) => both_nul += 1,
            (true, false) => even_nul += 1,
            (false, true) => odd_nul += 1,
            (false, false) => {}
        }
    }

    if both_nul > 0 {
        return None;
    }

    if odd_nul.saturating_mul(2) >= total_pairs
        && even_nul == 0
        && is_plausible_utf16_units(&sample[..even_len], false)
    {
        return Some(TextEncoding::Utf16Le);
    }
    if even_nul.saturating_mul(2) >= total_pairs
        && odd_nul == 0
        && is_plausible_utf16_units(&sample[..even_len], true)
    {
        return Some(TextEncoding::Utf16Be);
    }

    None
}

fn is_plausible_utf16_units(even_bytes: &[u8], big_endian: bool) -> bool {
    let total_pairs = even_bytes.len() / 2;
    let mut ctrl_count = 0usize;
    let mut i = 0usize;

    while i + 1 < even_bytes.len() {
        let unit = read_u16_at(even_bytes, i, big_endian);
        if is_high_surrogate(unit) {
            if i + 3 < even_bytes.len()
                && is_low_surrogate(read_u16_at(even_bytes, i + 2, big_endian))
            {
                i += 4;
                continue;
            }
            return false;
        }
        if is_low_surrogate(unit) {
            return false;
        }
        if unit < 0x20
            && !matches!(
                unit,
                0x0009 | 0x000A | 0x000D | 0x000B | 0x000C | 0x001A | 0x001B
            )
        {
            ctrl_count += 1;
        }
        i += 2;
    }

    ctrl_count.saturating_mul(10) <= total_pairs
        && !(total_pairs >= 8 && ctrl_count > 2 && ctrl_count.saturating_mul(20) > total_pairs)
}

/// Fast binary-file heuristic for non-UTF-16 samples.
#[must_use]
pub fn is_binary_sample(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }

    let mut ctrl_count = 0usize;
    for &b in sample {
        if b == 0 {
            return true;
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0B | 0x0C | 0x1A | 0x1B) {
            ctrl_count += 1;
        }
    }

    ctrl_count.saturating_mul(10) > sample.len()
        || (sample.len() >= 16 && ctrl_count > 4 && ctrl_count.saturating_mul(20) > sample.len())
}

#[inline]
const fn is_utf8_continuation(byte: u8) -> bool {
    (byte & 0b1100_0000) == 0b1000_0000
}

pub(crate) fn incomplete_utf8_tail_len(buf: &[u8]) -> usize {
    let len = buf.len();
    if len == 0 {
        return 0;
    }

    let mut cont = 0usize;
    while cont < 3 && cont < len && is_utf8_continuation(buf[len - 1 - cont]) {
        cont += 1;
    }
    if cont == len {
        return 0;
    }

    let lead = buf[len - 1 - cont];
    let expected_len = match lead {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return 0,
    };
    let actual_len = cont + 1;
    if actual_len < expected_len {
        actual_len
    } else {
        0
    }
}

fn leading_continuation_bytes(buf: &[u8]) -> usize {
    let mut count = 0usize;
    while count < 3 && count < buf.len() && is_utf8_continuation(buf[count]) {
        count += 1;
    }
    count
}

fn is_text_extension(ext: &str) -> bool {
    TEXT_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
}

fn is_text_mime(mime: &str) -> bool {
    let base = mime.split(';').next().unwrap_or(mime).trim();
    base.eq_ignore_ascii_case("text/plain") || base.eq_ignore_ascii_case("text/markdown")
}

/// Pure-Rust encoding-aware plain-text extractor (`builtin.text`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TextExtractor;

impl TextExtractor {
    /// Creates a new [`TextExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for TextExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.text", "text", ExtractorTier::BuiltinStandard)
            .with_priority(200)
            .with_random_access_striping(true)
            .with_fast_scan(true)
            .with_extensions(TEXT_EXTENSIONS.iter().copied())
            .with_mime_types(["text/plain", "text/markdown"])
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"%PDF-") {
            return ProbeMatch::None;
        }

        let ext = info.effective_extension();
        let ext_is_text = ext.is_some_and(is_text_extension);
        let mime_is_text = info.mime_hint.is_some_and(is_text_mime);

        if info.head.is_empty() {
            return if ext_is_text || mime_is_text {
                ProbeMatch::ExtensionOnly
            } else {
                ProbeMatch::None
            };
        }

        let has_more = info
            .total_len
            .is_some_and(|len| len > u64::try_from(info.head.len()).unwrap_or(u64::MAX));
        match detect_text_encoding(info.head, has_more) {
            DetectedSample::Binary => ProbeMatch::None,
            DetectedSample::Text { .. } => ProbeMatch::ExtensionOnly,
        }
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        ctx.check_cancelled()?;

        if input.is_random_access() {
            extract_random_access(input, ctx, emitter)
        } else {
            extract_sequential(input, ctx, emitter)
        }
    }
}

fn read_probe_head_random_access(
    input: &ExtractInput<'_>,
    total_len: u64,
) -> Result<Vec<u8>, ExtractError> {
    let head_len =
        usize::try_from(total_len.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)))
            .unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        input.read_exact_at(0, &mut head)?;
    }
    Ok(head)
}

fn extract_random_access(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    let total_len = input.known_len().unwrap_or(0);
    let head = if let Some(slice) = input.as_slice() {
        let end = slice.len().min(PROBE_HEAD_MAX_BYTES);
        slice[..end].to_vec()
    } else {
        read_probe_head_random_access(input, total_len)?
    };

    let has_more = total_len > u64::try_from(head.len()).unwrap_or(u64::MAX);
    let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(&head, has_more) else {
        return Ok(ExtractOutcome::Skipped(SkipReason::BinaryUnsupported));
    };

    let planned = ctx
        .read_plan
        .plan(total_len)
        .map_err(|err| ExtractError::Corrupt(err.to_string()))?;
    let estimated = planned.estimated;
    let bom_len_u64 = u64::try_from(bom_len).unwrap_or(u64::MAX);
    let enc_name = encoding.name();

    emitter.mark_committed()?;

    if total_len <= bom_len_u64 {
        if total_len > 0 {
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: total_len,
                structural: None,
            })?;
        }
        return Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: Some(enc_name.to_string()),
            detected_format: None,
        });
    }

    if bom_len_u64 > 0 {
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: bom_len_u64,
            structural: None,
        })?;
    }

    for window in planned.windows {
        ctx.check_cancelled()?;
        emit_random_access_window(
            input,
            ctx,
            emitter,
            window,
            bom_len_u64,
            total_len,
            encoding,
            enc_name,
        )?;
    }

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(enc_name.to_string()),
        detected_format: None,
    })
}

fn clamp_window_bounds(
    window: ByteWindow,
    bom_len: u64,
    total_len: u64,
    encoding: TextEncoding,
) -> (u64, u64) {
    let mut start = window.start.max(bom_len);
    let mut end = window.end.min(total_len);

    if encoding.is_utf16() {
        let rel_start = start - bom_len;
        if (rel_start & 1) == 1 {
            start = start.saturating_add(1);
        }
        let rel_end = end.saturating_sub(bom_len);
        if end < total_len && (rel_end & 1) == 1 {
            end = end.saturating_sub(1);
        }
    }

    (start, end)
}

#[allow(clippy::too_many_arguments)]
fn emit_random_access_window(
    input: &ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    window: ByteWindow,
    bom_len: u64,
    total_len: u64,
    encoding: TextEncoding,
    enc_name: &str,
) -> Result<(), ExtractError> {
    let (start, _) = clamp_window_bounds(window, bom_len, total_len, encoding);
    let mut decoder = TextStreamDecoder::new(encoding, start);
    emit_random_access_window_with(
        input,
        ctx,
        emitter,
        window,
        bom_len,
        total_len,
        encoding,
        enc_name,
        &mut decoder,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_random_access_window_with(
    input: &ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    window: ByteWindow,
    bom_len: u64,
    total_len: u64,
    encoding: TextEncoding,
    enc_name: &str,
    chunk_decoder: &mut dyn ChunkDecoder,
) -> Result<(), ExtractError> {
    let (start, end) = clamp_window_bounds(window, bom_len, total_len, encoding);

    if start >= end {
        return Ok(());
    }

    if let Some(full_slice) = input.as_slice() {
        return emit_slice_window_with(
            full_slice,
            start,
            end,
            window.start > bom_len,
            end == total_len,
            encoding,
            enc_name,
            ctx,
            emitter,
            chunk_decoder,
        );
    }

    let mut pos = start;
    let mut carry = Vec::<u8>::new();
    let mut carry_offset = start;
    let mut buf = vec![0u8; TEXT_CHUNK_BYTES];
    let mut skipped_leading_cont = window.start <= bom_len;

    while pos < end {
        ctx.check_cancelled()?;
        let remaining =
            usize::try_from((end - pos).min(u64::try_from(TEXT_CHUNK_BYTES).unwrap_or(u64::MAX)))
                .unwrap_or(TEXT_CHUNK_BYTES);
        input.read_exact_at(pos, &mut buf[..remaining])?;

        let (chunk_raw, chunk_base) = if carry.is_empty() {
            (&buf[..remaining], pos)
        } else {
            carry.extend_from_slice(&buf[..remaining]);
            (carry.as_slice(), carry_offset)
        };

        let mut emit_start_rel = 0usize;
        if !skipped_leading_cont && encoding.is_utf8() {
            emit_start_rel = leading_continuation_bytes(chunk_raw);
            skipped_leading_cont = true;
        }
        let active_raw = &chunk_raw[emit_start_rel..];
        let active_base =
            chunk_base.saturating_add(u64::try_from(emit_start_rel).unwrap_or(u64::MAX));
        let is_window_eof = pos + u64::try_from(remaining).unwrap_or(u64::MAX) == end;
        let is_true_eof = is_window_eof && end == total_len;

        if active_raw.is_empty() {
            carry.clear();
            pos += u64::try_from(remaining).unwrap_or(u64::MAX);
            continue;
        }

        let (decoded, consumed) =
            chunk_decoder.decode_chunk(active_raw, active_base, is_window_eof && is_true_eof);
        if consumed > 0 {
            emit_decoded_chunk(emitter, decoded, enc_name)?;
            let leftover = &active_raw[consumed..];
            if leftover.is_empty() {
                carry.clear();
            } else {
                carry_offset =
                    active_base.saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
                carry = leftover.to_vec();
            }
        } else if active_raw.len() >= TEXT_CHUNK_BYTES || (is_window_eof && is_true_eof) {
            let forced = decode_slice_with_map(active_raw, active_base, encoding);
            let (_, emit_end) = forced.offset_map.raw_range();
            emit_decoded_chunk(emitter, forced, enc_name)?;
            carry.clear();
            carry_offset = emit_end;
        } else {
            carry_offset = active_base;
            carry = active_raw.to_vec();
        }

        pos += u64::try_from(remaining).unwrap_or(u64::MAX);
    }

    if !carry.is_empty() && end == total_len {
        let decoded = decode_slice_with_map(&carry, carry_offset, encoding);
        emit_decoded_chunk(emitter, decoded, enc_name)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_slice_window_with(
    full_slice: &[u8],
    start: u64,
    end: u64,
    trim_leading_cont: bool,
    is_true_eof: bool,
    encoding: TextEncoding,
    enc_name: &str,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    chunk_decoder: &mut dyn ChunkDecoder,
) -> Result<(), ExtractError> {
    let mut start_idx = usize::try_from(start).unwrap_or(full_slice.len());
    let mut end_idx = usize::try_from(end)
        .unwrap_or(full_slice.len())
        .min(full_slice.len());
    if start_idx >= end_idx {
        return Ok(());
    }

    if trim_leading_cont && encoding.is_utf8() {
        start_idx += leading_continuation_bytes(&full_slice[start_idx..end_idx]);
    }
    if !is_true_eof {
        end_idx = trim_incomplete_tail(full_slice, start_idx, end_idx, encoding);
    }
    if start_idx >= end_idx {
        return Ok(());
    }

    let mut pos = start_idx;
    while pos < end_idx {
        ctx.check_cancelled()?;
        let mut chunk_end = (pos + TEXT_CHUNK_BYTES).min(end_idx);
        let is_final = chunk_end == end_idx;

        if matches!(encoding, TextEncoding::Other(_)) {
            let slice = &full_slice[pos..chunk_end];
            let raw_start = u64::try_from(pos).unwrap_or(u64::MAX);
            let (decoded, consumed) =
                chunk_decoder.decode_chunk(slice, raw_start, is_final && is_true_eof);
            if consumed > 0 {
                emit_decoded_chunk(emitter, decoded, enc_name)?;
                pos += consumed;
            } else if is_final && !is_true_eof {
                break;
            } else {
                let forced = decode_slice_with_map(slice, raw_start, encoding);
                emit_decoded_chunk(emitter, forced, enc_name)?;
                pos = chunk_end;
            }
            continue;
        }

        if !is_final {
            chunk_end = trim_incomplete_tail(full_slice, pos, chunk_end, encoding);
        }

        let slice = &full_slice[pos..chunk_end];
        let raw_start = u64::try_from(pos).unwrap_or(u64::MAX);
        let raw_end = u64::try_from(chunk_end).unwrap_or(u64::MAX);

        if encoding.is_utf8() {
            let text = sanitize_utf8_with_sub(slice);
            emitter.emit(ExtractEvent::TextChunk {
                text,
                locator_segments: vec![LocatorSegment::FileByteRange {
                    start: raw_start,
                    end: raw_end,
                }],
                base_offset: Some(raw_start),
                encoding: Some(enc_name.to_string()),
                offset_map: None,
            })?;
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: raw_end - raw_start,
                structural: None,
            })?;
        } else {
            let decoded = decode_slice_with_map(slice, raw_start, encoding);
            emit_decoded_chunk(emitter, decoded, enc_name)?;
        }

        pos = chunk_end;
    }

    Ok(())
}

fn trim_incomplete_tail(
    slice: &[u8],
    pos: usize,
    mut chunk_end: usize,
    encoding: TextEncoding,
) -> usize {
    if encoding.is_utf8() {
        let tail = incomplete_utf8_tail_len(&slice[pos..chunk_end]);
        if tail > 0 && chunk_end - pos >= tail {
            chunk_end -= tail;
        }
    } else if encoding.is_utf16() {
        let len = chunk_end - pos;
        if (len & 1) == 1 {
            chunk_end -= 1;
        }
        if chunk_end - pos >= 2 {
            let last_unit = read_u16_at(
                slice,
                chunk_end - 2,
                matches!(encoding, TextEncoding::Utf16Be),
            );
            if is_high_surrogate(last_unit) {
                chunk_end -= 2;
            }
        }
    }
    chunk_end
}

fn emit_decoded_chunk(
    emitter: &mut AttemptEmitter<'_>,
    decoded: DecodedTextChunk,
    enc_name: &str,
) -> Result<(), ExtractError> {
    let (raw_start, raw_end) = decoded.offset_map.raw_range();
    if raw_end <= raw_start {
        return Ok(());
    }
    if !decoded.text.is_empty() {
        let offset_map = (!decoded.encoding.is_utf8()).then_some(decoded.offset_map);
        emitter.emit(ExtractEvent::TextChunk {
            text: Cow::Owned(decoded.text),
            locator_segments: vec![LocatorSegment::FileByteRange {
                start: raw_start,
                end: raw_end,
            }],
            base_offset: Some(raw_start),
            encoding: Some(enc_name.to_string()),
            offset_map,
        })?;
    }
    emitter.emit(ExtractEvent::Progress {
        scanned_bytes_delta: raw_end - raw_start,
        structural: None,
    })?;
    Ok(())
}

fn extract_sequential(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
) -> Result<ExtractOutcome, ExtractError> {
    extract_sequential_with(input, ctx, emitter, None)
}

fn extract_sequential_with(
    input: &mut ExtractInput<'_>,
    ctx: &ExtractContext<'_>,
    emitter: &mut AttemptEmitter<'_>,
    custom_decoder: Option<&mut dyn ChunkDecoder>,
) -> Result<ExtractOutcome, ExtractError> {
    let known_len = input.known_len();
    let max_bytes = fast_scan_byte_cap(ctx.read_plan)?;

    let sample_cap = match max_bytes {
        Some(cap) => {
            usize::try_from(cap.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)))
                .unwrap_or(PROBE_HEAD_MAX_BYTES)
        }
        None => PROBE_HEAD_MAX_BYTES,
    };

    let mut initial = Vec::with_capacity(sample_cap.min(PROBE_HEAD_MAX_BYTES));
    let eof_reached = read_up_to(input, sample_cap, &mut initial, ctx)?;

    let has_more = !eof_reached
        || known_len.is_some_and(|len| len > u64::try_from(initial.len()).unwrap_or(u64::MAX));
    let DetectedSample::Text { encoding, bom_len } = detect_text_encoding(&initial, has_more)
    else {
        return Ok(ExtractOutcome::Skipped(SkipReason::BinaryUnsupported));
    };

    let enc_name = encoding.name();
    emitter.mark_committed()?;
    input.commit_stream();

    let bom_len_u64 = u64::try_from(bom_len).unwrap_or(u64::MAX);
    if bom_len_u64 > 0 {
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: bom_len_u64,
            structural: None,
        })?;
    }

    let mut owned_decoder = TextStreamDecoder::new(encoding, bom_len_u64);
    let chunk_decoder: &mut dyn ChunkDecoder = match custom_decoder {
        Some(dec) => dec,
        None => &mut owned_decoder,
    };

    let mut total_read = u64::try_from(initial.len()).unwrap_or(u64::MAX);
    let mut carry = if bom_len < initial.len() {
        initial[bom_len..].to_vec()
    } else {
        Vec::new()
    };
    let mut carry_offset = bom_len_u64;
    let mut read_buf = vec![0u8; TEXT_CHUNK_BYTES];
    let mut stream_eof = eof_reached;
    let mut hit_cap = max_bytes.is_some_and(|cap| total_read >= cap);

    loop {
        ctx.check_cancelled()?;
        let prev_len = carry.len();
        if !stream_eof && !hit_cap && carry.len() < TEXT_CHUNK_BYTES {
            fill_sequential_buffer(
                input,
                &mut read_buf,
                &mut carry,
                max_bytes,
                &mut total_read,
                &mut stream_eof,
                &mut hit_cap,
            )?;
        }

        if carry.is_empty() {
            if stream_eof || hit_cap {
                let (decoded, _) = chunk_decoder.decode_chunk(&[], carry_offset, true);
                emit_decoded_chunk(emitter, decoded, enc_name)?;
                break;
            }
            continue;
        }

        let at_end = stream_eof || hit_cap;
        let (decoded, consumed) = chunk_decoder.decode_chunk(&carry, carry_offset, at_end);
        if consumed > 0 {
            emit_decoded_chunk(emitter, decoded, enc_name)?;
            carry_offset = carry_offset.saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            carry.drain(..consumed);
        } else if at_end || carry.len() >= TEXT_CHUNK_BYTES || carry.len() == prev_len {
            let decoded = decode_slice_with_map(&carry, carry_offset, encoding);
            emit_decoded_chunk(emitter, decoded, enc_name)?;
            carry_offset =
                carry_offset.saturating_add(u64::try_from(carry.len()).unwrap_or(u64::MAX));
            carry.clear();
            if at_end {
                break;
            }
        }

        if at_end && carry.is_empty() {
            break;
        }
    }

    let estimated = max_bytes
        .is_some_and(|cap| hit_cap && !stream_eof && known_len.is_none_or(|len| len > cap));

    Ok(ExtractOutcome::Completed {
        estimated,
        encoding: Some(enc_name.to_string()),
        detected_format: None,
    })
}

fn fill_sequential_buffer(
    input: &mut ExtractInput<'_>,
    read_buf: &mut [u8],
    carry: &mut Vec<u8>,
    max_bytes: Option<u64>,
    total_read: &mut u64,
    stream_eof: &mut bool,
    hit_cap: &mut bool,
) -> Result<(), ExtractError> {
    let allowed = match max_bytes {
        Some(cap) => usize::try_from(
            (cap - *total_read).min(u64::try_from(read_buf.len()).unwrap_or(u64::MAX)),
        )
        .unwrap_or(read_buf.len()),
        None => read_buf.len(),
    };
    if allowed == 0 {
        *hit_cap = true;
        return Ok(());
    }
    let n = read_chunk(input, &mut read_buf[..allowed])?;
    *stream_eof = n == 0;
    if n > 0 {
        *total_read = total_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        carry.extend_from_slice(&read_buf[..n]);
        if max_bytes.is_some_and(|cap| *total_read >= cap) {
            *hit_cap = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::Arc;

    use ads_mem::{MemoryGovernor, MemoryProfile};

    use super::*;
    use crate::emitter::ExtractSink;
    use crate::source::RandomAccessSource;

    #[derive(Default)]
    struct TestSink {
        text: String,
        chunk_ranges: Vec<(u64, u64)>,
        scanned_bytes: u64,
    }

    impl ExtractSink for TestSink {
        fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
            match event {
                ExtractEvent::TextChunk {
                    text,
                    locator_segments,
                    ..
                } => {
                    self.text.push_str(&text);
                    if let Some(LocatorSegment::FileByteRange { start, end }) =
                        locator_segments.first()
                    {
                        self.chunk_ranges.push((*start, *end));
                    }
                }
                ExtractEvent::Progress {
                    scanned_bytes_delta,
                    ..
                } => {
                    self.scanned_bytes += scanned_bytes_delta;
                }
                ExtractEvent::RecordBatch { .. } | ExtractEvent::ChildStream { .. } => {}
            }
            Ok(())
        }
    }

    struct VecSource(Vec<u8>);

    impl RandomAccessSource for VecSource {
        fn len(&self) -> u64 {
            u64::try_from(self.0.len()).unwrap_or(u64::MAX)
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let Ok(start) = usize::try_from(offset) else {
                return Ok(0);
            };
            if start >= self.0.len() || buf.is_empty() {
                return Ok(0);
            }
            let avail = &self.0[start..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
    }

    fn stalling_decoder(
        raw: &[u8],
        raw_base_offset: u64,
        encoding: TextEncoding,
        is_eof: bool,
    ) -> (DecodedTextChunk, usize) {
        if !is_eof {
            return (
                DecodedTextChunk {
                    text: String::new(),
                    encoding,
                    offset_map: OffsetMap::Identity {
                        raw_start: raw_base_offset,
                        len: 0,
                    },
                },
                0,
            );
        }
        decode_chunk_with_map(raw, raw_base_offset, encoding, true)
    }

    #[test]
    fn record_generic_step_preserves_total_raw_when_chars_exceed_raw_bytes() {
        let mut runs = Vec::new();
        let mut utf8_pos = 0usize;
        let mut raw_pos = 10u64;
        record_generic_step(&mut runs, &mut utf8_pos, &mut raw_pos, "ab", 1);
        assert_eq!(raw_pos, 11);

        let mut runs3 = Vec::new();
        let mut utf8_pos3 = 0usize;
        let mut raw_pos3 = 0u64;
        record_generic_step(&mut runs3, &mut utf8_pos3, &mut raw_pos3, "\u{FFFD}a", 3);
        assert_eq!(raw_pos3, 3);
    }

    #[test]
    fn forward_progress_guards_recover_when_decoder_returns_zero_consumed() {
        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let ctx = ExtractContext::new(gov);
        let (iso_prefix, _, err1) = encoding_rs::ISO_2022_JP.encode("日本語テスト ");
        assert!(!err1);
        let (iso_tail, _, err2) = encoding_rs::ISO_2022_JP.encode("末尾 5555666677778888\n");
        assert!(!err2);

        let mut raw = Vec::new();
        raw.extend_from_slice(iso_prefix.as_ref());
        while raw.len() < 2 * TEXT_CHUNK_BYTES + 32_768 {
            raw.extend_from_slice(b"aaaa");
        }
        raw.extend_from_slice(iso_tail.as_ref());
        let expected_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        let enc = TextEncoding::Other(encoding_rs::ISO_2022_JP);

        // 1. Sequential forward-progress guard (`carry.len() >= TEXT_CHUNK_BYTES` when `consumed == 0`)
        let mut seq_sink = TestSink::default();
        let mut cursor = Cursor::new(raw.clone());
        let mut seq_input = ExtractInput::from_sequential(&mut cursor, Some(expected_len));
        let mut seq_emitter = AttemptEmitter::new(&mut seq_sink, None);
        let mut seq_staller = FnChunkDecoder {
            encoding: enc,
            func: stalling_decoder,
        };
        let seq_out = extract_sequential_with(
            &mut seq_input,
            &ctx,
            &mut seq_emitter,
            Some(&mut seq_staller),
        )
        .unwrap();
        assert!(matches!(seq_out, ExtractOutcome::Completed { .. }));
        assert_eq!(seq_sink.scanned_bytes, expected_len);
        assert!(seq_sink.chunk_ranges.len() >= 3);
        assert_eq!(seq_sink.chunk_ranges.first().map(|r| r.0), Some(0));
        assert_eq!(
            seq_sink.chunk_ranges.last().map(|r| r.1),
            Some(expected_len)
        );
        assert!(seq_sink.text.contains("日本語テスト"));
        assert!(seq_sink.text.contains("末尾 5555666677778888"));

        // 2. RandomAccessSource forward-progress guard (`active_raw.len() >= TEXT_CHUNK_BYTES`)
        let mut ra_sink = TestSink::default();
        let ra_input = ExtractInput::from_random_access(Arc::new(VecSource(raw.clone())));
        let mut ra_emitter = AttemptEmitter::new(&mut ra_sink, None);
        ra_emitter.mark_committed().unwrap();
        let mut ra_staller = FnChunkDecoder {
            encoding: enc,
            func: stalling_decoder,
        };
        emit_random_access_window_with(
            &ra_input,
            &ctx,
            &mut ra_emitter,
            ByteWindow {
                start: 0,
                end: expected_len,
            },
            0,
            expected_len,
            enc,
            "ISO-2022-JP",
            &mut ra_staller,
        )
        .unwrap();
        assert_eq!(ra_sink.scanned_bytes, expected_len);
        assert!(ra_sink.chunk_ranges.len() >= 3);
        assert!(ra_sink.text.contains("末尾 5555666677778888"));

        // 3. Slice window forward-progress guard (`emit_slice_window_with` `consumed == 0` fallback)
        let mut slice_sink = TestSink::default();
        let slice_input = ExtractInput::from_slice(&raw);
        let mut slice_emitter = AttemptEmitter::new(&mut slice_sink, None);
        slice_emitter.mark_committed().unwrap();
        let mut slice_staller = FnChunkDecoder {
            encoding: enc,
            func: stalling_decoder,
        };
        emit_random_access_window_with(
            &slice_input,
            &ctx,
            &mut slice_emitter,
            ByteWindow {
                start: 0,
                end: expected_len,
            },
            0,
            expected_len,
            enc,
            "ISO-2022-JP",
            &mut slice_staller,
        )
        .unwrap();
        assert_eq!(slice_sink.scanned_bytes, expected_len);
        assert!(slice_sink.chunk_ranges.len() >= 3);
        assert!(slice_sink.text.contains("末尾 5555666677778888"));
    }

    #[test]
    fn generic_stream_decoder_preserves_state_and_exact_offset_map_across_small_splits() {
        let enc = TextEncoding::Other(encoding_rs::ISO_2022_JP);
        let mut dec = GenericStreamDecoder::new(enc, 0);

        // 1. Split inside `ESC | $ B`, then inside 2-byte kanji `あ` (`0x24 0x22`),
        //    then second kanji `い` (`0x24 0x24`), then `ESC ( B` + ASCII tail `xy`, then EOF.
        // Byte layout:
        // [0..3]:   1B 24 42       (`ESC $ B`)
        // [3..5]:   24 22          (`あ`)
        // [5..7]:   24 24          (`い`)
        // [7..10]:  1B 28 42       (`ESC ( B`)
        // [10..12]: 78 79          (`xy`)
        let c1 = dec.decode_next(&[0x1B], false);
        assert_eq!(c1.text, "");
        assert_eq!(c1.offset_map.raw_range(), (0, 0));

        let c2 = dec.decode_next(b"$B\x24", false);
        assert_eq!(c2.text, "");
        assert_eq!(c2.offset_map.raw_range(), (0, 0));

        // Byte 4 (`0x22`) completes `あ`; bytes `[0..5)` belong to `あ`.
        // Byte 5 (`0x24`) is held pending for `い`.
        let c3 = dec.decode_next(&[0x22, 0x24], false);
        assert_eq!(c3.text, "あ");
        assert_eq!(c3.offset_map.raw_range(), (0, 5));
        assert_eq!(c3.map_utf8_span_to_raw(0, "あ".len()), (0, 5));

        // Byte 6 (`0x24`) completes `い` at `[5..7)`.
        // Trailing `ESC ( B` (`[7..10)`) is buffered with no output yet.
        let c4 = dec.decode_next(b"\x24\x1B(B", false);
        assert_eq!(c4.text, "い");
        assert_eq!(c4.offset_map.raw_range(), (5, 7));
        assert_eq!(c4.map_utf8_span_to_raw(0, "い".len()), (5, 7));

        // ASCII tail `xy` (`[10..12)`) absorbs pending `ESC ( B` (`[7..10)` -> `[7..12)`),
        // with `x` mapped from `[7..11)` and `y` mapped from `[11..12)`.
        let c5 = dec.decode_next(b"xy", false);
        assert_eq!(c5.text, "xy");
        assert_eq!(c5.offset_map.raw_range(), (7, 12));
        assert_eq!(c5.map_utf8_span_to_raw(0, 1), (7, 11));
        assert_eq!(c5.map_utf8_span_to_raw(1, 2), (11, 12));

        let c6 = dec.decode_next(&[], true);
        assert_eq!(c6.text, "");
        assert_eq!(c6.offset_map.raw_range(), (12, 12));

        // 2. Trailing `ESC ( B` at the very end of the stream followed by `decode_next(&[], true)`:
        let mut dec_eof = GenericStreamDecoder::new(enc, 0);
        let d1 = dec_eof.decode_next(b"\x1B$B\x24\x22\x1B(B", false);
        assert_eq!(d1.text, "あ");
        assert_eq!(d1.offset_map.raw_range(), (0, 5));

        let d2 = dec_eof.decode_next(&[], true);
        assert_eq!(d2.text, "");
        assert_eq!(d2.offset_map.raw_range(), (5, 8));
    }

    #[test]
    fn offset_map_slice_and_concat_preserve_utf16_surrogates_and_exact_raw_offsets() {
        // Mix ASCII (1u8 -> 2 raw), Cyrillic 'П' (2u8 -> 2 raw), and emoji '😀' (4u8 -> 4 raw).
        let text = "A😀П😀B";
        let mut raw = Vec::new();
        for unit in text.encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        let base = 100u64;
        let full = decode_slice_with_map(&raw, base, TextEncoding::Utf16Le);
        assert_eq!(full.text, text);

        // Inside the first emoji '😀' (bytes 1..5 in UTF-8): offsets 2, 3, 4 are NOT clean boundaries.
        assert!(full.offset_map.is_clean_utf8_boundary(1));
        assert!(!full.offset_map.is_clean_utf8_boundary(2));
        assert!(!full.offset_map.is_clean_utf8_boundary(3));
        assert!(!full.offset_map.is_clean_utf8_boundary(4));
        assert!(full.offset_map.is_clean_utf8_boundary(5));

        assert_eq!(full.offset_map.floor_utf8_boundary(3), 1);
        assert_eq!(full.offset_map.ceil_utf8_boundary(3), 5);
        assert!(full.offset_map.slice(0, 3).is_none());

        let left = full.offset_map.slice(0, 5).expect("clean left slice");
        let right = full
            .offset_map
            .slice(5, text.len())
            .expect("clean right slice");
        assert_eq!(left.raw_range(), (100, 106));
        assert_eq!(right.raw_range(), (106, 114));

        let rejoined = left.concat(&right).expect("contiguous concat");
        assert_eq!(rejoined, full.offset_map);
        assert_eq!(
            rejoined.try_map_utf8_span_to_raw(1, 5),
            Some((102, 106)),
            "first surrogate pair raw span"
        );
        assert_eq!(
            rejoined.try_map_utf8_span_to_raw(5, 7),
            Some((106, 108)),
            "Cyrillic BMP char raw span"
        );
        assert_eq!(
            rejoined.try_map_utf8_span_to_raw(7, 11),
            Some((108, 112)),
            "second surrogate pair raw span"
        );

        // Non-contiguous raw_range must reject concat.
        let shifted = decode_slice_with_map(&raw, 999, TextEncoding::Utf16Le);
        assert!(left.concat(&shifted.offset_map).is_none());

        // Gapped/incomplete Runs must strictly uphold floor_utf8_boundary(x) <= x.
        let gapped = OffsetMap::Runs {
            raw_start: 0,
            raw_end: 20,
            utf8_len: 12,
            runs: vec![
                OffsetRun {
                    utf8_start: 2,
                    utf8_end: 4,
                    raw_start: 0,
                    raw_unit_len: 2,
                    utf8_unit_len: 2,
                },
                OffsetRun {
                    utf8_start: 7,
                    utf8_end: 10,
                    raw_start: 4,
                    raw_unit_len: 3,
                    utf8_unit_len: 3,
                },
            ],
        };
        for offset in 0..=15 {
            assert!(
                gapped.floor_utf8_boundary(offset) <= offset,
                "floor_utf8_boundary({offset}) exceeded input"
            );
        }
        assert_eq!(gapped.floor_utf8_boundary(1), 0);
        assert_eq!(gapped.floor_utf8_boundary(5), 4);
        assert_eq!(gapped.floor_utf8_boundary(11), 10);
        assert_eq!(gapped.floor_utf8_boundary(12), 12);
    }
}

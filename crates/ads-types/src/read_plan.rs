//! `ReadPlan` (`Full` and `FastScan`) and UTF-8 overlap window calculation for parallel chunking.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

/// Errors produced when building a [`PlannedReads`] schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadPlanError {
    /// `num_windows == 0` or `window_size == 0` in [`ReadPlan::FastScan`].
    InvalidFastScanParams,
}

impl fmt::Display for ReadPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFastScanParams => {
                f.write_str("FastScan requires both num_windows > 0 and window_size > 0")
            }
        }
    }
}

impl core::error::Error for ReadPlanError {}

/// Half-open byte interval `[start, end)` scheduled for reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ByteWindow {
    /// Inclusive start byte offset.
    pub start: u64,
    /// Exclusive end byte offset.
    pub end: u64,
}

impl ByteWindow {
    /// Returns the window size in bytes.
    #[must_use]
    pub const fn len(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if `start >= end`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// Output of [`ReadPlan::plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedReads {
    /// Ordered, non-overlapping byte windows to read.
    pub windows: Vec<ByteWindow>,
    /// `true` when sampling skipped portions of the object (`FastScan`), `false` for full coverage.
    pub estimated: bool,
}

/// Strategy for selecting byte ranges to read from an object of known byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadPlan {
    /// Read the entire object `[0, total_len)`.
    Full,
    /// Deterministic stratified sampling using canonical `SplitMix64(seed)`.
    FastScan {
        /// Deterministic PRNG seed.
        seed: u64,
        /// Number of non-overlapping strata / sampled windows.
        num_windows: usize,
        /// Byte length of each sampled window.
        window_size: u64,
    },
}

impl ReadPlan {
    /// Computes the non-overlapping read windows for an object of `total_len` bytes.
    pub fn plan(self, total_len: u64) -> Result<PlannedReads, ReadPlanError> {
        match self {
            Self::Full => Ok(full_reads(total_len)),
            Self::FastScan {
                seed,
                num_windows,
                window_size,
            } => {
                if num_windows == 0 || window_size == 0 {
                    return Err(ReadPlanError::InvalidFastScanParams);
                }

                let num_windows_u64 = u64::try_from(num_windows).unwrap_or(u64::MAX);
                let coverage = num_windows_u64.saturating_mul(window_size);
                if total_len <= coverage {
                    return Ok(full_reads(total_len));
                }

                let stratum_len = total_len / num_windows_u64;
                let range = stratum_len - window_size + 1;
                let mut rng = SplitMix64::new(seed);
                let mut windows = Vec::with_capacity(num_windows);

                for k in 0..num_windows_u64 {
                    let offset_k = k * stratum_len + (rng.next_u64() % range);
                    windows.push(ByteWindow {
                        start: offset_k,
                        end: offset_k + window_size,
                    });
                }

                Ok(PlannedReads {
                    windows,
                    estimated: true,
                })
            }
        }
    }
}

fn full_reads(total_len: u64) -> PlannedReads {
    let windows = if total_len == 0 {
        Vec::new()
    } else {
        vec![ByteWindow {
            start: 0,
            end: total_len,
        }]
    };
    PlannedReads {
        windows,
        estimated: false,
    }
}

/// Canonical `SplitMix64` PRNG for deterministic `FastScan` window offsets.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Core ownership stripe `[start, end)` inside an in-memory UTF-8 buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CoreRange {
    /// Inclusive core start byte offset.
    pub start: usize,
    /// Exclusive core end byte offset.
    pub end: usize,
}

impl CoreRange {
    /// Returns the core stripe length in bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if `start >= end`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }
}

/// UTF-8-aligned overlap window covering a [`CoreRange`] plus left/right context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CoreOverlapWindow {
    /// Inclusive core ownership start offset in the source buffer.
    pub core_start: usize,
    /// Exclusive core ownership end offset in the source buffer.
    pub core_end: usize,
    /// Inclusive UTF-8-aligned window start offset in the source buffer.
    pub window_start: usize,
    /// Exclusive UTF-8-aligned window end offset in the source buffer.
    pub window_end: usize,
    /// `true` iff `window_start == 0` (true beginning of buffer; `window_start > 0` is NOT `BOF`).
    pub is_bof: bool,
    /// `true` iff `window_end == data.len()` (true end of buffer; `window_end < len` is NOT `EOF`).
    pub is_eof: bool,
}

impl CoreOverlapWindow {
    /// Returns the window subslice `&data[window_start..window_end]`.
    #[must_use]
    pub fn window_slice<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.window_start..self.window_end]
    }

    /// Returns `(core_start - window_start, core_end - window_start)` relative to `window_slice`.
    #[must_use]
    pub const fn core_range_in_window(&self) -> (usize, usize) {
        (
            self.core_start - self.window_start,
            self.core_end - self.window_start,
        )
    }

    /// Returns `true` if an absolute match start offset belongs to this stripe (`core_start <= abs_start < core_end`).
    #[must_use]
    pub const fn contains_match_start(&self, abs_start: usize) -> bool {
        abs_start >= self.core_start && abs_start < self.core_end
    }
}

const fn is_utf8_continuation(byte: u8) -> bool {
    (byte & 0b1100_0000) == 0b1000_0000
}

fn align_utf8_start_left(data: &[u8], raw_start: usize) -> usize {
    let mut pos = raw_start.min(data.len());
    let mut steps = 0usize;
    while pos > 0 && pos < data.len() && is_utf8_continuation(data[pos]) && steps < 3 {
        pos -= 1;
        steps += 1;
    }
    pos
}

fn align_utf8_end_right(data: &[u8], raw_end: usize) -> usize {
    let mut pos = raw_end.min(data.len());
    let mut steps = 0usize;
    while pos < data.len() && is_utf8_continuation(data[pos]) && steps < 3 {
        pos += 1;
        steps += 1;
    }
    pos
}

/// Computes the UTF-8-aligned overlap window for `core_range` inside `data`.
///
/// For `core_start > 0`, ensures at least 1 byte of left overlap (`left_overlap = left_ctx.max(1)`)
/// and expands outward up to 3 bytes on each side so multi-byte UTF-8 code points are never split.
#[must_use]
pub fn compute_core_overlap_window(
    data: &[u8],
    core_range: CoreRange,
    left_ctx: usize,
    max_match_bytes: usize,
    right_ctx: usize,
) -> CoreOverlapWindow {
    let len = data.len();
    let core_start = core_range.start.min(len);
    let core_end = core_range.end.clamp(core_start, len);

    let window_start = if core_start == 0 {
        0
    } else {
        let left_overlap = left_ctx.max(1);
        let raw_start = core_start.saturating_sub(left_overlap);
        align_utf8_start_left(data, raw_start)
    };

    let raw_end = core_end
        .saturating_add(max_match_bytes)
        .saturating_add(right_ctx)
        .min(len);
    let window_end = align_utf8_end_right(data, raw_end);

    CoreOverlapWindow {
        core_start,
        core_end,
        window_start,
        window_end,
        is_bof: window_start == 0,
        is_eof: window_end == len,
    }
}

/// Splits `data` into contiguous non-empty [`CoreRange`] stripes of approximately
/// `target_chunk_bytes`, aligned outward to UTF-8 code point boundaries.
#[must_use]
pub fn split_utf8_core_ranges(data: &[u8], target_chunk_bytes: usize) -> Vec<CoreRange> {
    if data.is_empty() {
        return Vec::new();
    }

    let step = target_chunk_bytes.max(1);
    let mut ranges = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let raw_end = pos.saturating_add(step).min(data.len());
        let end = align_utf8_end_right(data, raw_end);
        ranges.push(CoreRange { start: pos, end });
        pos = end;
    }

    ranges
}

/// Splits `data` into UTF-8-aligned [`CoreRange`] stripes and computes each stripe's
/// [`CoreOverlapWindow`].
#[must_use]
pub fn split_utf8_overlap_windows(
    data: &[u8],
    target_chunk_bytes: usize,
    left_ctx: usize,
    max_match_bytes: usize,
    right_ctx: usize,
) -> Vec<CoreOverlapWindow> {
    split_utf8_core_ranges(data, target_chunk_bytes)
        .into_iter()
        .map(|core| {
            compute_core_overlap_window(data, core, left_ctx, max_match_bytes, right_ctx)
        })
        .collect()
}

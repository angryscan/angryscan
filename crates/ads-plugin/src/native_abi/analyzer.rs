//! Analyzer plugin C-ABI v1 chunk input, span finding, and operations vtable.

use std::ffi::{c_char, c_void};
use std::mem::size_of;

use super::types::AdsSlice;

/// `ADS_SPAN_SIGNAL_BOOST_ONLY = 1 << 0`
pub const ADS_SPAN_SIGNAL_BOOST_ONLY: u8 = 1 << 0;

/// Input chunk passed to an analyzer plugin matching `ads_chunk_input_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsChunkInputV1 {
    /// Monotonic chunk identifier.
    pub chunk_id: u64,
    /// Borrowed chunk bytes.
    pub data: AdsSlice,
    /// Optional UTF-8 field name pointer (`NULL` when absent).
    pub field_name_utf8: *const c_char,
    /// Byte length of `field_name_utf8`.
    pub field_name_len: usize,
}

/// Span finding emitted by an analyzer plugin matching `ads_span_finding_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsSpanFindingV1 {
    /// Chunk identifier matching the input [`AdsChunkInputV1`].
    pub chunk_id: u64,
    /// Canonical detector key UTF-8 pointer.
    pub detector_key_utf8: *const c_char,
    /// Byte length of `detector_key_utf8`.
    pub detector_key_len: usize,
    /// Inclusive UTF-8 byte start offset in the chunk.
    pub start: u32,
    /// Exclusive UTF-8 byte end offset in the chunk.
    pub end: u32,
    /// Confidence score in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Non-zero when `external_llr` is populated.
    pub has_external_llr: u8,
    /// Bitflags controlling how the host interprets this span signal (`ADS_SPAN_SIGNAL_*`).
    pub signal_flags: u8,
    /// Explicit alignment padding (must be zeroed).
    pub reserved: [u8; 4],
    /// External log-likelihood ratio contribution (valid when `has_external_llr != 0`).
    pub external_llr: f64,
}

/// Analyzer operations vtable matching `ads_analyzer_ops_v1_t` in `spec/c/ads_plugin.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct AdsAnalyzerOpsV1 {
    /// Size of the operations struct (`>= ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE`).
    pub struct_size: u32,
    /// Batched chunk analysis entrypoint.
    pub analyze_batch: Option<
        unsafe extern "C" fn(
            state: *mut c_void,
            chunks: *const AdsChunkInputV1,
            chunk_count: usize,
            out_findings: *mut *mut AdsSpanFindingV1,
            out_count: *mut usize,
        ) -> i32,
    >,
    /// Releases findings buffer returned by `analyze_batch`.
    pub free_findings: Option<
        unsafe extern "C" fn(state: *mut c_void, findings: *mut AdsSpanFindingV1, count: usize),
    >,
}

/// Minimum required `struct_size` for `ads_analyzer_ops_v1_t`.
#[allow(clippy::cast_possible_truncation)]
pub const ADS_ANALYZER_OPS_MIN_V1_STRUCT_SIZE: u32 = size_of::<AdsAnalyzerOpsV1>() as u32;

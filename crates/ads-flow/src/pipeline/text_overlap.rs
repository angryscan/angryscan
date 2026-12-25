//! Sliding `TextChunk` overlap buffer (`PendingTailState`) and continuity tracking.

use std::collections::{BTreeMap, BTreeSet};

use ads_detect::{
    DetectError, DetectionScratch, StreamCandidate, StreamFinding, WindowSlice,
    resolve_closed_stream_components_before, scan_window_candidates_with_analyzers_and_core,
};
use ads_extract::OffsetMap;
use ads_sink::SinkError;
use ads_types::{DetectorId, FindingFlags, LocatorSegment, StreamOverlapWindow};

use super::config::{ContextStorePolicy, MAX_STORED_CONTEXT_BYTES, PipelineShared};
use super::context::{ContextSpan, ContextSpanIndex, build_sanitized_context_with_index};
use super::extract_sink::{
    FindingsStageTarget, build_finding_record_with_buf, is_utf8_span_leaf,
    is_xml_element_range_locator,
};

const HTML_MAX_MERGED_RANGE_BYTES: u64 = 256 * 1024;
const PENDING_TAIL_MIN_BYTES: usize = 512;
const PENDING_TAIL_MAX_BYTES: usize = 8192;

pub(crate) fn compute_text_overlap_bytes(shared: &PipelineShared<'_>) -> usize {
    let sanitized_margin = match shared.config.context_store_policy {
        ContextStorePolicy::Off => 0,
        ContextStorePolicy::SanitizedAllFindings { radius_chars } => radius_chars
            .min(MAX_STORED_CONTEXT_BYTES)
            .saturating_mul(4)
            .saturating_add(shared.plan.max_match_bytes()),
    };
    let analyzer_right_pad = if shared.config.analyzer_backends.is_empty() {
        0
    } else {
        128usize.max(shared.plan.max_standalone_match_bytes())
    };
    let match_plus_right = shared
        .plan
        .max_match_bytes()
        .saturating_add(shared.plan.max_right_ctx());
    let context_margin = shared
        .plan
        .max_left_ctx()
        .max(match_plus_right)
        .max(sanitized_margin)
        .max(analyzer_right_pad);
    match_plus_right
        .max(context_margin)
        .clamp(PENDING_TAIL_MIN_BYTES, PENDING_TAIL_MAX_BYTES)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HtmlRangePiece {
    pub(crate) utf8_start: usize,
    pub(crate) utf8_end: usize,
    pub(crate) file_start: u64,
    pub(crate) file_end: u64,
    pub(crate) exact_raw_start: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) enum StreamLocatorMeta {
    /// Mode A (`base_offset.is_some()`): `TextExtractor`, `office.rs`, etc.
    RawOffset {
        prefix_segments: Vec<LocatorSegment>,
        has_trailing_file_range: bool,
        offset_map: OffsetMap,
        utf8_base_offset: u64,
    },
    /// Mode B1 (`base_offset.is_none()`): `JsonExtractor` / `YamlExtractor` trailing `JsonPath`.
    LogicalJsonPath {
        full_locator: Vec<LocatorSegment>,
        utf8_base_offset: u64,
    },
    /// Mode B2 (`base_offset.is_none()`): `HtmlExtractor` / `XmlExtractor` prose with trailing `FileByteRange`.
    LogicalFileRange {
        prefix_segments: Vec<LocatorSegment>,
        pieces: Vec<HtmlRangePiece>,
        utf8_base_offset: u64,
    },
    /// Non-continuous stream (`DocumentPage`, empty locators, `SpreadsheetCell`, etc.).
    Isolated,
}

fn strip_trailing_file_range(segs: &[LocatorSegment]) -> (&[LocatorSegment], Option<(u64, u64)>) {
    match segs.split_last() {
        Some((LocatorSegment::FileByteRange { start, end }, prefix)) => {
            (prefix, Some((*start, *end)))
        }
        _ => (segs, None),
    }
}

fn has_non_prose_boundary_segment(prefix: &[LocatorSegment]) -> bool {
    prefix.iter().any(|s| {
        matches!(
            s,
            LocatorSegment::SpreadsheetCell { .. } | LocatorSegment::DocumentPage { .. }
        )
    })
}

pub(crate) fn classify_chunk_meta(
    text_len: usize,
    locator_segments: &[LocatorSegment],
    base_offset: Option<u64>,
    offset_map: Option<&OffsetMap>,
) -> StreamLocatorMeta {
    if let Some(base) = base_offset {
        let (prefix, trailing_range) = strip_trailing_file_range(locator_segments);
        if has_non_prose_boundary_segment(prefix) {
            return StreamLocatorMeta::Isolated;
        }
        if offset_map.is_none()
            && trailing_range.is_some_and(|(s, e)| {
                s != base || e.saturating_sub(s) != u64::try_from(text_len).unwrap_or(u64::MAX)
            })
        {
            return StreamLocatorMeta::Isolated;
        }
        let map = match offset_map {
            Some(m) if m.utf8_len() == text_len => m.clone(),
            Some(_) => return StreamLocatorMeta::Isolated,
            None => OffsetMap::Identity {
                raw_start: base,
                len: text_len,
            },
        };
        if map.raw_range().0 != base {
            return StreamLocatorMeta::Isolated;
        }
        return StreamLocatorMeta::RawOffset {
            prefix_segments: prefix.to_vec(),
            has_trailing_file_range: trailing_range.is_some(),
            offset_map: map,
            utf8_base_offset: if offset_map.is_none() { base } else { 0 },
        };
    }

    if matches!(
        locator_segments.last(),
        Some(LocatorSegment::JsonPath { .. })
    ) {
        return StreamLocatorMeta::LogicalJsonPath {
            full_locator: locator_segments.to_vec(),
            utf8_base_offset: 0,
        };
    }

    if let (prefix, Some((start, end))) = strip_trailing_file_range(locator_segments)
        && !has_non_prose_boundary_segment(prefix)
        && start <= end
    {
        let exact_raw_start = (end.saturating_sub(start)
            == u64::try_from(text_len).unwrap_or(u64::MAX))
        .then_some(start);
        return StreamLocatorMeta::LogicalFileRange {
            prefix_segments: prefix.to_vec(),
            pieces: vec![HtmlRangePiece {
                utf8_start: 0,
                utf8_end: text_len,
                file_start: start,
                file_end: end,
                exact_raw_start,
            }],
            utf8_base_offset: 0,
        };
    }

    StreamLocatorMeta::Isolated
}

fn can_merge_html_pieces(last: &HtmlRangePiece, next: &HtmlRangePiece) -> bool {
    if last.utf8_end != next.utf8_start
        || last.file_start != next.file_start
        || last.file_end != next.file_end
    {
        return false;
    }
    match (last.exact_raw_start, next.exact_raw_start) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.saturating_add(u64::try_from(last.utf8_end - last.utf8_start).unwrap_or(u64::MAX))
                == b
        }
        _ => false,
    }
}

fn merge_html_pieces(
    a_pieces: &[HtmlRangePiece],
    a_len: usize,
    b_pieces: &[HtmlRangePiece],
) -> Vec<HtmlRangePiece> {
    let mut out: Vec<HtmlRangePiece> = Vec::with_capacity(a_pieces.len() + b_pieces.len());
    let mut push_piece = |piece: HtmlRangePiece| {
        if piece.utf8_start >= piece.utf8_end {
            return;
        }
        if let Some(last) = out.last_mut()
            && can_merge_html_pieces(last, &piece)
        {
            last.utf8_end = piece.utf8_end;
            return;
        }
        out.push(piece);
    };
    for p in a_pieces {
        push_piece(p.clone());
    }
    for p in b_pieces {
        push_piece(HtmlRangePiece {
            utf8_start: p.utf8_start + a_len,
            utf8_end: p.utf8_end + a_len,
            file_start: p.file_start,
            file_end: p.file_end,
            exact_raw_start: p.exact_raw_start,
        });
    }
    out
}

fn slice_html_pieces(pieces: &[HtmlRangePiece], start: usize, end: usize) -> Vec<HtmlRangePiece> {
    let mut out = Vec::new();
    for p in pieces {
        let ov_s = p.utf8_start.max(start);
        let ov_e = p.utf8_end.min(end);
        if ov_s < ov_e {
            let exact_raw_start = p.exact_raw_start.map(|rs| {
                rs.saturating_add(u64::try_from(ov_s - p.utf8_start).unwrap_or(u64::MAX))
            });
            out.push(HtmlRangePiece {
                utf8_start: ov_s - start,
                utf8_end: ov_e - start,
                file_start: p.file_start,
                file_end: p.file_end,
                exact_raw_start,
            });
        }
    }
    out
}

fn align_split_floor(buf: &str, offset_map: Option<&OffsetMap>, target: usize) -> usize {
    let mut pos = target.min(buf.len());
    loop {
        while pos > 0 && !buf.is_char_boundary(pos) {
            pos -= 1;
        }
        if let Some(map) = offset_map {
            let aligned = map.floor_utf8_boundary(pos);
            if aligned < pos {
                pos = aligned;
                continue;
            }
        }
        return pos;
    }
}

fn align_split_ceil(buf: &str, offset_map: Option<&OffsetMap>, target: usize) -> usize {
    let mut pos = target.min(buf.len());
    loop {
        while pos < buf.len() && !buf.is_char_boundary(pos) {
            pos += 1;
        }
        if let Some(map) = offset_map {
            let aligned = map.ceil_utf8_boundary(pos);
            if aligned > pos {
                pos = aligned.min(buf.len());
                continue;
            }
        }
        return pos;
    }
}

impl StreamLocatorMeta {
    fn offset_map(&self) -> Option<&OffsetMap> {
        match self {
            Self::RawOffset { offset_map, .. } => Some(offset_map),
            _ => None,
        }
    }

    pub(crate) fn is_continuous_with(&self, next: &Self, next_base_offset: Option<u64>) -> bool {
        match (self, next) {
            (
                Self::RawOffset {
                    prefix_segments: a_pref,
                    has_trailing_file_range: a_has,
                    offset_map: a_map,
                    ..
                },
                Self::RawOffset {
                    prefix_segments: b_pref,
                    has_trailing_file_range: b_has,
                    offset_map: b_map,
                    ..
                },
            ) => {
                a_pref == b_pref
                    && a_has == b_has
                    && a_map.raw_range().1 == b_map.raw_range().0
                    && next_base_offset == Some(a_map.raw_range().1)
            }
            (
                Self::LogicalJsonPath {
                    full_locator: a, ..
                },
                Self::LogicalJsonPath {
                    full_locator: b, ..
                },
            ) => a == b,
            (
                Self::LogicalFileRange {
                    prefix_segments: a_pref,
                    pieces: a_pieces,
                    ..
                },
                Self::LogicalFileRange {
                    prefix_segments: b_pref,
                    pieces: b_pieces,
                    ..
                },
            ) => {
                if a_pref != b_pref {
                    return false;
                }
                let (Some(first_a), Some(last_a), Some(first_b), Some(last_b)) = (
                    a_pieces.first(),
                    a_pieces.last(),
                    b_pieces.first(),
                    b_pieces.last(),
                ) else {
                    return false;
                };
                last_a.file_end <= first_b.file_start
                    && last_b.file_end.saturating_sub(first_a.file_start)
                        <= HTML_MAX_MERGED_RANGE_BYTES
            }
            _ => false,
        }
    }

    fn concat_window(&self, a_len: usize, next: &Self) -> Option<Self> {
        match (self, next) {
            (
                Self::RawOffset {
                    prefix_segments,
                    has_trailing_file_range,
                    offset_map: a_map,
                    utf8_base_offset,
                },
                Self::RawOffset {
                    offset_map: b_map, ..
                },
            ) => Some(Self::RawOffset {
                prefix_segments: prefix_segments.clone(),
                has_trailing_file_range: *has_trailing_file_range,
                offset_map: a_map.concat(b_map)?,
                utf8_base_offset: *utf8_base_offset,
            }),
            (
                Self::LogicalJsonPath {
                    full_locator,
                    utf8_base_offset,
                },
                Self::LogicalJsonPath { .. },
            ) => Some(Self::LogicalJsonPath {
                full_locator: full_locator.clone(),
                utf8_base_offset: *utf8_base_offset,
            }),
            (
                Self::LogicalFileRange {
                    prefix_segments,
                    pieces: a_pieces,
                    utf8_base_offset,
                },
                Self::LogicalFileRange {
                    pieces: b_pieces, ..
                },
            ) => Some(Self::LogicalFileRange {
                prefix_segments: prefix_segments.clone(),
                pieces: merge_html_pieces(a_pieces, a_len, b_pieces),
                utf8_base_offset: *utf8_base_offset,
            }),
            _ => None,
        }
    }

    fn slice(&self, start: usize, end: usize) -> Option<Self> {
        let start_u64 = u64::try_from(start).unwrap_or(u64::MAX);
        match self {
            Self::RawOffset {
                prefix_segments,
                has_trailing_file_range,
                offset_map,
                utf8_base_offset,
            } => Some(Self::RawOffset {
                prefix_segments: prefix_segments.clone(),
                has_trailing_file_range: *has_trailing_file_range,
                offset_map: offset_map.slice(start, end)?,
                utf8_base_offset: utf8_base_offset.saturating_add(start_u64),
            }),
            Self::LogicalJsonPath {
                full_locator,
                utf8_base_offset,
            } => Some(Self::LogicalJsonPath {
                full_locator: full_locator.clone(),
                utf8_base_offset: utf8_base_offset.saturating_add(start_u64),
            }),
            Self::LogicalFileRange {
                prefix_segments,
                pieces,
                utf8_base_offset,
            } => Some(Self::LogicalFileRange {
                prefix_segments: prefix_segments.clone(),
                pieces: slice_html_pieces(pieces, start, end),
                utf8_base_offset: utf8_base_offset.saturating_add(start_u64),
            }),
            Self::Isolated => None,
        }
    }

    fn build_segments(
        &self,
        rel_start: usize,
        rel_end: usize,
        flags: FindingFlags,
    ) -> Vec<LocatorSegment> {
        let is_external = flags.contains(FindingFlags::EXTERNAL_ANALYZER);
        let rel_start_u64 = u64::try_from(rel_start).unwrap_or(u64::MAX);
        let rel_end_u64 = u64::try_from(rel_end).unwrap_or(u64::MAX);
        match self {
            Self::RawOffset {
                prefix_segments,
                has_trailing_file_range,
                offset_map,
                utf8_base_offset,
            } => {
                let mut segs = prefix_segments.clone();
                if *has_trailing_file_range {
                    let (start, end) = offset_map
                        .try_map_utf8_span_to_raw(rel_start, rel_end)
                        .unwrap_or_else(|| offset_map.raw_range());
                    segs.push(LocatorSegment::FileByteRange { start, end });
                } else if is_external && is_utf8_span_leaf(segs.last()) {
                    segs.push(LocatorSegment::Utf8Span {
                        start: utf8_base_offset.saturating_add(rel_start_u64),
                        end: utf8_base_offset.saturating_add(rel_end_u64),
                    });
                }
                segs
            }
            Self::LogicalJsonPath {
                full_locator,
                utf8_base_offset,
            } => {
                let mut segs = full_locator.clone();
                if is_external && is_utf8_span_leaf(segs.last()) {
                    segs.push(LocatorSegment::Utf8Span {
                        start: utf8_base_offset.saturating_add(rel_start_u64),
                        end: utf8_base_offset.saturating_add(rel_end_u64),
                    });
                }
                segs
            }
            Self::LogicalFileRange {
                prefix_segments,
                pieces,
                utf8_base_offset,
            } => {
                let mut segs = prefix_segments.clone();
                let is_xml = matches!(segs.last(), Some(LocatorSegment::JsonPath { .. }));
                if !is_xml
                    && let Some(p) = pieces
                        .iter()
                        .find(|p| p.utf8_start <= rel_start && rel_end <= p.utf8_end)
                    && let Some(rs) = p.exact_raw_start
                {
                    let start = rs.saturating_add(
                        u64::try_from(rel_start - p.utf8_start).unwrap_or(u64::MAX),
                    );
                    let end = rs
                        .saturating_add(u64::try_from(rel_end - p.utf8_start).unwrap_or(u64::MAX));
                    segs.push(LocatorSegment::FileByteRange { start, end });
                    return segs;
                }
                let mut min_start = None::<u64>;
                let mut max_end = None::<u64>;
                for p in pieces {
                    let overlaps = if rel_start < rel_end {
                        p.utf8_end > rel_start && p.utf8_start < rel_end
                    } else {
                        p.utf8_start <= rel_start && rel_start <= p.utf8_end
                    };
                    if overlaps {
                        min_start = Some(min_start.map_or(p.file_start, |m| m.min(p.file_start)));
                        max_end = Some(max_end.map_or(p.file_end, |m| m.max(p.file_end)));
                    }
                }
                if let (Some(start), Some(end)) = (min_start, max_end) {
                    segs.push(LocatorSegment::FileByteRange { start, end });
                } else if let (Some(first), Some(last)) = (pieces.first(), pieces.last()) {
                    segs.push(LocatorSegment::FileByteRange {
                        start: first.file_start,
                        end: last.file_end,
                    });
                }
                if is_external && is_xml_element_range_locator(&segs) {
                    segs.push(LocatorSegment::Utf8Span {
                        start: utf8_base_offset.saturating_add(rel_start_u64),
                        end: utf8_base_offset.saturating_add(rel_end_u64),
                    });
                }
                segs
            }
            Self::Isolated => Vec::new(),
        }
    }
}

#[derive(Clone)]
struct PendingCandidateMeta {
    matched_raw: String,
    sanitized_context: Option<String>,
    segments: Vec<LocatorSegment>,
}

#[derive(Default)]
pub(crate) struct PendingTailState {
    prefix_start_stream: u64,
    tail_prefix: String,
    prefix_meta: Option<StreamLocatorMeta>,
    pending_tail: String,
    tail_meta: Option<StreamLocatorMeta>,
    pending_candidates: Vec<StreamCandidate>,
    pending_meta: BTreeMap<(u64, u64, DetectorId), PendingCandidateMeta>,
}

#[derive(Debug)]
pub(crate) enum PendingFlushError {
    FatalDetect(DetectError),
    QuotaDetect,
    Sink(SinkError),
}

impl PendingTailState {
    pub(crate) fn clear(&mut self) {
        self.prefix_start_stream = 0;
        self.tail_prefix.clear();
        self.prefix_meta = None;
        self.pending_tail.clear();
        self.tail_meta = None;
        self.pending_candidates.clear();
        self.pending_meta.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pending_tail.is_empty() && self.pending_candidates.is_empty()
    }

    fn is_continuous_with(
        &self,
        next_meta: &StreamLocatorMeta,
        next_base_offset: Option<u64>,
    ) -> bool {
        let Some(tail_meta) = &self.tail_meta else {
            return false;
        };
        tail_meta.is_continuous_with(next_meta, next_base_offset)
    }

    fn append_without_scan(&mut self, curr_text: &str, curr_meta: &StreamLocatorMeta) -> bool {
        if self.pending_tail.is_empty() {
            self.pending_tail.push_str(curr_text);
            self.tail_meta = Some(curr_meta.clone());
            return true;
        }
        let Some(tail_meta) = &self.tail_meta else {
            return false;
        };
        let Some(next_meta) = tail_meta.concat_window(self.pending_tail.len(), curr_meta) else {
            return false;
        };
        self.pending_tail.push_str(curr_text);
        self.tail_meta = Some(next_meta);
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_and_maybe_scan(
        &mut self,
        object_id: u64,
        source_uri: &str,
        curr_text: &str,
        curr_meta: StreamLocatorMeta,
        curr_base_offset: Option<u64>,
        overlap_bytes: usize,
        shared: &PipelineShared<'_>,
        scratch: &mut DetectionScratch,
        target: &mut FindingsStageTarget<'_, '_>,
    ) -> Result<(), PendingFlushError> {
        let overlap_bytes = if shared.config.analyzer_backends.is_empty() {
            overlap_bytes
        } else {
            overlap_bytes
                .max(128usize.max(shared.plan.max_standalone_match_bytes()))
                .min(PENDING_TAIL_MAX_BYTES)
        };

        if !self.is_empty() && !self.is_continuous_with(&curr_meta, curr_base_offset) {
            self.flush(object_id, source_uri, shared, scratch, target)?;
        }

        if self.pending_tail.len().saturating_add(curr_text.len()) <= overlap_bytes {
            if self.append_without_scan(curr_text, &curr_meta) {
                return Ok(());
            }
            self.flush(object_id, source_uri, shared, scratch, target)?;
            self.pending_tail.push_str(curr_text);
            self.tail_meta = Some(curr_meta);
            return Ok(());
        }

        let Some((window_buf, window_meta, prefix_len)) =
            self.build_window_with_curr(curr_text, &curr_meta)
        else {
            self.flush(object_id, source_uri, shared, scratch, target)?;
            if curr_text.len() <= overlap_bytes {
                self.pending_tail.push_str(curr_text);
                self.tail_meta = Some(curr_meta);
                return Ok(());
            }
            self.clear();
            return self.scan_and_advance_window(
                object_id,
                source_uri,
                curr_text,
                &curr_meta,
                0,
                overlap_bytes,
                shared,
                scratch,
                target,
            );
        };

        self.scan_and_advance_window(
            object_id,
            source_uri,
            &window_buf,
            &window_meta,
            prefix_len,
            overlap_bytes,
            shared,
            scratch,
            target,
        )
    }

    fn build_window_with_curr(
        &self,
        curr_text: &str,
        curr_meta: &StreamLocatorMeta,
    ) -> Option<(String, StreamLocatorMeta, usize)> {
        let prefix_len = self.tail_prefix.len();
        let tail_len = self.pending_tail.len();
        let Some(tail_meta) = &self.tail_meta else {
            if !self.tail_prefix.is_empty() || !self.pending_tail.is_empty() {
                return None;
            }
            let mut buf = String::with_capacity(curr_text.len());
            buf.push_str(curr_text);
            return Some((buf, curr_meta.clone(), 0));
        };

        let prefix_and_tail_meta = if prefix_len > 0 {
            self.prefix_meta
                .as_ref()?
                .concat_window(prefix_len, tail_meta)?
        } else {
            tail_meta.clone()
        };

        let full_meta = prefix_and_tail_meta.concat_window(prefix_len + tail_len, curr_meta)?;

        let mut buf = String::with_capacity(prefix_len + tail_len + curr_text.len());
        buf.push_str(&self.tail_prefix);
        buf.push_str(&self.pending_tail);
        buf.push_str(curr_text);
        Some((buf, full_meta, prefix_len))
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_and_advance_window(
        &mut self,
        object_id: u64,
        source_uri: &str,
        window_buf: &str,
        window_meta: &StreamLocatorMeta,
        prefix_len: usize,
        overlap_bytes: usize,
        shared: &PipelineShared<'_>,
        scratch: &mut DetectionScratch,
        target: &mut FindingsStageTarget<'_, '_>,
    ) -> Result<(), PendingFlushError> {
        let map_ref = window_meta.offset_map();
        let target_split = window_buf.len().saturating_sub(overlap_bytes);
        let mut split_rel = if overlap_bytes >= PENDING_TAIL_MAX_BYTES {
            align_split_ceil(window_buf, map_ref, target_split)
        } else {
            align_split_floor(window_buf, map_ref, target_split)
        };
        if split_rel <= prefix_len {
            split_rel = align_split_ceil(window_buf, map_ref, prefix_len.saturating_add(1));
        }
        if split_rel >= window_buf.len() {
            let next_tail_start = prefix_len;
            if let Some(new_tail_meta) = window_meta.slice(next_tail_start, window_buf.len()) {
                self.pending_tail = String::from(&window_buf[next_tail_start..]);
                self.tail_meta = Some(new_tail_meta);
                return Ok(());
            }
            split_rel = window_buf.len();
        }

        let is_eof = split_rel == window_buf.len();
        self.scan_window_core(
            object_id,
            source_uri,
            window_buf,
            window_meta,
            prefix_len,
            split_rel,
            is_eof,
            shared,
            scratch,
            target,
        )?;

        if is_eof {
            self.clear();
            return Ok(());
        }

        let raw_prefix_start = split_rel.saturating_sub(overlap_bytes);
        let new_prefix_rel = align_split_ceil(window_buf, map_ref, raw_prefix_start).min(split_rel);
        let new_prefix_meta = window_meta.slice(new_prefix_rel, split_rel);
        let new_tail_meta = window_meta.slice(split_rel, window_buf.len());
        match (new_prefix_meta, new_tail_meta) {
            (Some(p_meta), Some(t_meta)) => {
                self.prefix_start_stream = self
                    .prefix_start_stream
                    .saturating_add(u64::try_from(new_prefix_rel).unwrap_or(u64::MAX));
                self.tail_prefix = String::from(&window_buf[new_prefix_rel..split_rel]);
                self.prefix_meta = Some(p_meta);
                self.pending_tail = String::from(&window_buf[split_rel..]);
                self.tail_meta = Some(t_meta);
            }
            _ => {
                self.clear();
            }
        }
        Ok(())
    }

    pub(crate) fn flush(
        &mut self,
        object_id: u64,
        source_uri: &str,
        shared: &PipelineShared<'_>,
        scratch: &mut DetectionScratch,
        target: &mut FindingsStageTarget<'_, '_>,
    ) -> Result<(), PendingFlushError> {
        if self.is_empty() {
            self.clear();
            return Ok(());
        }
        let Some((window_buf, window_meta, prefix_len)) = self.build_flush_window() else {
            self.clear();
            return Ok(());
        };
        let core_end_rel = window_buf.len();
        let res = self.scan_window_core(
            object_id,
            source_uri,
            &window_buf,
            &window_meta,
            prefix_len,
            core_end_rel,
            true,
            shared,
            scratch,
            target,
        );
        self.clear();
        res
    }

    fn build_flush_window(&self) -> Option<(String, StreamLocatorMeta, usize)> {
        let prefix_len = self.tail_prefix.len();
        let Some(tail_meta) = &self.tail_meta else {
            if !self.pending_candidates.is_empty()
                && self.tail_prefix.is_empty()
                && self.pending_tail.is_empty()
            {
                return Some((String::new(), StreamLocatorMeta::Isolated, 0));
            }
            return None;
        };
        let window_meta = if prefix_len > 0 {
            self.prefix_meta
                .as_ref()?
                .concat_window(prefix_len, tail_meta)?
        } else {
            tail_meta.clone()
        };
        let mut buf = String::with_capacity(prefix_len + self.pending_tail.len());
        buf.push_str(&self.tail_prefix);
        buf.push_str(&self.pending_tail);
        Some((buf, window_meta, prefix_len))
    }

    fn build_window_span_index(
        candidates: &[StreamCandidate],
        prefix_start_stream: u64,
        window_end_stream: u64,
        window_buf_len: usize,
        shared: &PipelineShared<'_>,
    ) -> Option<ContextSpanIndex> {
        let ContextStorePolicy::SanitizedAllFindings { .. } = shared.config.context_store_policy
        else {
            return None;
        };
        let mut all_cands = candidates.to_vec();
        let resolved_ctx = resolve_closed_stream_components_before(&mut all_cands, None, |id| {
            shared.plan.detector_key(id)
        });
        let mut spans = Vec::with_capacity(resolved_ctx.findings.len());
        for f in resolved_ctx.findings {
            if f.start >= prefix_start_stream && f.end <= window_end_stream {
                let s = usize::try_from(f.start - prefix_start_stream).unwrap_or(0);
                let e = usize::try_from(f.end - prefix_start_stream).unwrap_or(s);
                if s < e && e <= window_buf_len {
                    spans.push(ContextSpan {
                        start: s,
                        end: e,
                        detector_id: f.detector_id,
                    });
                }
            }
        }
        Some(ContextSpanIndex::new(spans))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_window_candidate_meta(
        window_buf: &str,
        window_meta: &StreamLocatorMeta,
        rel_s: usize,
        rel_e: usize,
        detector_id: DetectorId,
        flags: FindingFlags,
        span_index: Option<&ContextSpanIndex>,
        shared: &PipelineShared<'_>,
    ) -> PendingCandidateMeta {
        let matched_raw = String::from(&window_buf[rel_s..rel_e]);
        let sanitized_context = match (shared.config.context_store_policy, span_index) {
            (ContextStorePolicy::SanitizedAllFindings { radius_chars }, Some(index)) => {
                Some(build_sanitized_context_with_index(
                    window_buf,
                    rel_s,
                    rel_e,
                    detector_id,
                    index,
                    radius_chars,
                    &shared.plan,
                ))
            }
            _ => None,
        };
        let segments = window_meta.build_segments(rel_s, rel_e, flags);
        PendingCandidateMeta {
            matched_raw,
            sanitized_context,
            segments,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn retain_pending_candidate_meta(
        &mut self,
        window_buf: &str,
        window_meta: &StreamLocatorMeta,
        prefix_start_stream: u64,
        window_end_stream: u64,
        span_index: Option<&ContextSpanIndex>,
        shared: &PipelineShared<'_>,
    ) {
        if self.pending_candidates.is_empty() {
            self.pending_meta.clear();
            return;
        }
        let mut still_needed = BTreeSet::new();
        for cand in &self.pending_candidates {
            let key = (cand.start, cand.end, cand.detector_id);
            still_needed.insert(key);
            if cand.start >= prefix_start_stream && cand.end <= window_end_stream {
                let rel_s = usize::try_from(cand.start - prefix_start_stream).unwrap_or(0);
                let rel_e = usize::try_from(cand.end - prefix_start_stream).unwrap_or(rel_s);
                let meta = Self::build_window_candidate_meta(
                    window_buf,
                    window_meta,
                    rel_s,
                    rel_e,
                    cand.detector_id,
                    cand.flags,
                    span_index,
                    shared,
                );
                self.pending_meta.insert(key, meta);
            }
        }
        self.pending_meta
            .retain(|key, _| still_needed.contains(key));
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_flushed_findings(
        &mut self,
        object_id: u64,
        source_uri: &str,
        window_buf: &str,
        window_meta: &StreamLocatorMeta,
        prefix_start_stream: u64,
        window_end_stream: u64,
        flushed: Vec<StreamFinding>,
        span_index: Option<&ContextSpanIndex>,
        shared: &PipelineShared<'_>,
        target: &mut FindingsStageTarget<'_, '_>,
    ) -> Result<(), PendingFlushError> {
        let hits = u64::try_from(flushed.len()).unwrap_or(u64::MAX);
        target.add_preliminary_hits(hits);

        let mut norm_buf = String::new();
        for f in flushed {
            let meta = if f.start >= prefix_start_stream && f.end <= window_end_stream {
                let rel_s = usize::try_from(f.start - prefix_start_stream).unwrap_or(0);
                let rel_e = usize::try_from(f.end - prefix_start_stream).unwrap_or(rel_s);
                Self::build_window_candidate_meta(
                    window_buf,
                    window_meta,
                    rel_s,
                    rel_e,
                    f.detector_id,
                    f.flags,
                    span_index,
                    shared,
                )
            } else if let Some(saved) = self.pending_meta.remove(&(f.start, f.end, f.detector_id)) {
                saved
            } else {
                continue;
            };
            let record = build_finding_record_with_buf(
                object_id,
                source_uri,
                meta.segments,
                &meta.matched_raw,
                f.detector_id,
                &f.detector_key,
                f.severity,
                f.flags,
                f.confidence_bp,
                meta.sanitized_context,
                shared,
                &mut norm_buf,
            );
            target
                .push_finding(record)
                .map_err(PendingFlushError::Sink)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_window_core(
        &mut self,
        object_id: u64,
        source_uri: &str,
        window_buf: &str,
        window_meta: &StreamLocatorMeta,
        core_start_rel: usize,
        core_end_rel: usize,
        is_eof: bool,
        shared: &PipelineShared<'_>,
        scratch: &mut DetectionScratch,
        target: &mut FindingsStageTarget<'_, '_>,
    ) -> Result<(), PendingFlushError> {
        let prefix_start_stream = self.prefix_start_stream;
        let window_len_u64 = u64::try_from(window_buf.len()).unwrap_or(u64::MAX);
        let window_end_stream = prefix_start_stream.saturating_add(window_len_u64);
        let core_start_stream =
            prefix_start_stream.saturating_add(u64::try_from(core_start_rel).unwrap_or(u64::MAX));
        let core_end_stream =
            prefix_start_stream.saturating_add(u64::try_from(core_end_rel).unwrap_or(u64::MAX));

        let full_window = StreamOverlapWindow {
            core_start: prefix_start_stream,
            core_end: window_end_stream,
            window_start: prefix_start_stream,
            window_end: window_end_stream,
            is_bof: prefix_start_stream == 0,
            is_eof,
        };

        let output = match scan_window_candidates_with_analyzers_and_core(
            &shared.plan,
            scratch,
            WindowSlice {
                bytes: window_buf,
                window: full_window,
            },
            Some(core_start_rel..core_end_rel),
            shared.config.scan_profile,
            shared.config.custom_validator_ref(),
            &shared.config.analyzer_backends,
        ) {
            Ok(out) => out,
            Err(err @ DetectError::PlanMismatch { .. }) => {
                return Err(PendingFlushError::FatalDetect(err));
            }
            Err(_) => {
                return Err(PendingFlushError::QuotaDetect);
            }
        };

        if !output.plugin_faults.is_empty() {
            target
                .push_faults(output.plugin_faults)
                .map_err(PendingFlushError::Sink)?;
        }

        let span_index = Self::build_window_span_index(
            &output.candidates,
            prefix_start_stream,
            window_end_stream,
            window_buf.len(),
            shared,
        );

        for cand in &output.candidates {
            let in_core = (cand.start >= core_start_stream && cand.start < core_end_stream)
                || (is_eof
                    && cand.start == cand.end
                    && cand.start == core_end_stream
                    && (core_start_stream < core_end_stream || prefix_start_stream == 0));
            if in_core {
                self.pending_candidates.push(*cand);
            }
        }

        let cutoff = (!is_eof).then_some(core_end_stream);
        let flushed =
            resolve_closed_stream_components_before(&mut self.pending_candidates, cutoff, |id| {
                shared.plan.detector_key(id)
            });

        self.emit_flushed_findings(
            object_id,
            source_uri,
            window_buf,
            window_meta,
            prefix_start_stream,
            window_end_stream,
            flushed.findings,
            span_index.as_ref(),
            shared,
            target,
        )?;

        self.retain_pending_candidate_meta(
            window_buf,
            window_meta,
            prefix_start_stream,
            window_end_stream,
            span_index.as_ref(),
            shared,
        );

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn insert_test_pending_zero_len_pair(
        &mut self,
        offset: u64,
        d0: DetectorId,
        d1: DetectorId,
    ) {
        use ads_types::{FindingFlags, Severity};
        use ads_validate::ValidatorStrength;

        for (det, ctx) in [(d0, "mask_d0"), (d1, "mask_d1")] {
            self.pending_candidates.push(StreamCandidate {
                detector_id: det,
                severity: Severity::High,
                field_index: None,
                flags: FindingFlags::EMPTY,
                validator_strength: ValidatorStrength::None,
                start: offset,
                end: offset,
                confidence: 0.9,
                confidence_bp: 9000,
            });
            self.pending_meta.insert(
                (offset, offset, det),
                PendingCandidateMeta {
                    matched_raw: String::new(),
                    sanitized_context: Some(String::from(ctx)),
                    segments: vec![LocatorSegment::FileByteRange {
                        start: offset,
                        end: offset,
                    }],
                },
            );
        }
    }
}

#[cfg(test)]
pub(crate) fn build_test_segments(
    meta: &StreamLocatorMeta,
    rel_start: usize,
    rel_end: usize,
) -> Vec<LocatorSegment> {
    meta.build_segments(rel_start, rel_end, FindingFlags::EMPTY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn stream_locator_meta_utf8_span_for_logical_json_path_and_raw_offset() {
        let json_loc = vec![LocatorSegment::JsonPath {
            path: String::from("$.bio"),
        }];
        let j1 = classify_chunk_meta(100, &json_loc, None, None);
        let j2 = classify_chunk_meta(80, &json_loc, None, None);
        assert!(j1.is_continuous_with(&j2, None));
        let j_concat = j1.concat_window(100, &j2).expect("concat json");
        let j_sliced = j_concat.slice(60, 180).expect("slice json");

        assert_eq!(
            j_sliced.build_segments(10, 25, FindingFlags::EXTERNAL_ANALYZER),
            vec![
                LocatorSegment::JsonPath {
                    path: String::from("$.bio"),
                },
                LocatorSegment::Utf8Span { start: 70, end: 85 },
            ]
        );
        assert_eq!(
            j_sliced.build_segments(10, 25, FindingFlags::EMPTY),
            json_loc
        );

        // RawOffset without trailing FileByteRange (e.g. ArchiveEntry)
        let arch_loc = vec![LocatorSegment::ArchiveEntry {
            path: String::from("member.txt"),
        }];
        let r1 = classify_chunk_meta(100, &arch_loc, Some(50), None);
        let r2 = classify_chunk_meta(80, &arch_loc, Some(150), None);
        assert!(r1.is_continuous_with(&r2, Some(150)));
        let r_concat = r1.concat_window(100, &r2).expect("concat raw");
        let r_sliced = r_concat.slice(40, 180).expect("slice raw");

        assert_eq!(
            r_sliced.build_segments(12, 30, FindingFlags::EXTERNAL_ANALYZER),
            vec![
                LocatorSegment::ArchiveEntry {
                    path: String::from("member.txt"),
                },
                LocatorSegment::Utf8Span {
                    start: 102,
                    end: 120,
                },
            ]
        );
        assert_eq!(
            r_sliced.build_segments(12, 30, FindingFlags::EMPTY),
            arch_loc
        );

        // RawOffset WITH trailing FileByteRange narrows FileByteRange without extra Utf8Span
        let flat_loc = vec![LocatorSegment::FileByteRange {
            start: 10,
            end: 110,
        }];
        let f1 = classify_chunk_meta(100, &flat_loc, Some(10), None);
        assert_eq!(
            f1.build_segments(5, 20, FindingFlags::EXTERNAL_ANALYZER),
            vec![LocatorSegment::FileByteRange { start: 15, end: 30 }]
        );

        // LogicalFileRange for XML [JsonPath, FileByteRange]: EXTERNAL_ANALYZER appends Utf8Span
        let xml_loc_1 = vec![
            LocatorSegment::JsonPath {
                path: String::from("$.doc.p[0]"),
            },
            LocatorSegment::FileByteRange {
                start: 15,
                end: 120,
            },
        ];
        let xml_loc_2 = vec![
            LocatorSegment::JsonPath {
                path: String::from("$.doc.p[0]"),
            },
            LocatorSegment::FileByteRange {
                start: 120,
                end: 210,
            },
        ];
        let x1 = classify_chunk_meta(100, &xml_loc_1, None, None);
        let x2 = classify_chunk_meta(80, &xml_loc_2, None, None);
        assert!(x1.is_continuous_with(&x2, None));
        let x_concat = x1.concat_window(100, &x2).expect("concat xml");
        let x_sliced = x_concat.slice(60, 180).expect("slice xml");
        assert_eq!(
            x_sliced.build_segments(10, 25, FindingFlags::EXTERNAL_ANALYZER),
            vec![
                LocatorSegment::JsonPath {
                    path: String::from("$.doc.p[0]"),
                },
                LocatorSegment::FileByteRange {
                    start: 15,
                    end: 120,
                },
                LocatorSegment::Utf8Span { start: 70, end: 85 },
            ]
        );
        assert_eq!(
            x_sliced.build_segments(10, 25, FindingFlags::EMPTY),
            vec![
                LocatorSegment::JsonPath {
                    path: String::from("$.doc.p[0]"),
                },
                LocatorSegment::FileByteRange {
                    start: 15,
                    end: 120,
                },
            ]
        );
    }
}

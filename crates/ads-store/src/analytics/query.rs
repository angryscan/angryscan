//! High-performance Stage A operators over [`IndexSnapshot`] (`RoaringBitmap` + `DirRegistry`).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use ads_sink::ObjectStatus;
use ads_types::{DetectorId, ObjectFlags, Severity};
use roaring::RoaringBitmap;

use crate::index::{DirCounters, DirRegistry, FrozenSegment, IndexSnapshot, IndexedRowRef};
use crate::meta::DetectorManifestEntry;

use super::types::{
    CooccurrenceMatrix, CooccurrencePair, DEFAULT_INTERSECTION_SAMPLE_LIMIT, DetectorFormatHeatmap,
    FacetCounts, HeatmapCell, IntersectionResult, ObjectFilter, ObjectPageRequest,
    ObjectPageResponse, ObjectRow, ObjectSort, TreemapNode, TreemapResult,
};

const ALL_SEVERITIES: [Severity; 4] = [
    Severity::Low,
    Severity::Medium,
    Severity::High,
    Severity::Critical,
];

#[derive(Clone)]
enum SegmentMask<'a> {
    All(u32),
    Empty,
    Borrowed(&'a RoaringBitmap),
    Owned(RoaringBitmap),
}

impl<'a> SegmentMask<'a> {
    const fn as_bitmap(&self) -> Option<&RoaringBitmap> {
        match self {
            Self::All(_) | Self::Empty => None,
            Self::Borrowed(b) => Some(b),
            Self::Owned(b) => Some(b),
        }
    }

    fn clone_shallow(&self) -> Self {
        match self {
            Self::All(len) => Self::All(*len),
            Self::Empty => Self::Empty,
            Self::Borrowed(b) => Self::Borrowed(b),
            Self::Owned(b) => Self::Owned(b.clone()),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::All(len) => *len == 0,
            Self::Empty => true,
            Self::Borrowed(b) => b.is_empty(),
            Self::Owned(b) => b.is_empty(),
        }
    }

    fn len(&self) -> u64 {
        match self {
            Self::All(len) => u64::from(*len),
            Self::Empty => 0,
            Self::Borrowed(b) => b.len(),
            Self::Owned(b) => b.len(),
        }
    }

    fn intersection_len(&self, other: &RoaringBitmap) -> u64 {
        match self {
            Self::All(_) => other.len(),
            Self::Empty => 0,
            Self::Borrowed(b) => b.intersection_len(other),
            Self::Owned(b) => b.intersection_len(other),
        }
    }

    fn intersect(&self, other: &SegmentMask<'a>) -> SegmentMask<'a> {
        match (self, other) {
            (Self::Empty, _) | (_, Self::Empty) => Self::Empty,
            (Self::All(_), x) | (x, Self::All(_)) => x.clone_shallow(),
            _ => {
                let Some(a) = self.as_bitmap() else {
                    return Self::Empty;
                };
                let Some(b) = other.as_bitmap() else {
                    return Self::Empty;
                };
                let res = a & b;
                if res.is_empty() {
                    Self::Empty
                } else {
                    Self::Owned(res)
                }
            }
        }
    }

    fn intersect_opt(&self, other: Option<&SegmentMask<'a>>) -> SegmentMask<'a> {
        match other {
            Some(rhs) => self.intersect(rhs),
            None => self.clone_shallow(),
        }
    }

    fn intersect_in_place(&mut self, other: &SegmentMask<'a>) {
        match (&*self, other) {
            (Self::Empty, _) | (_, Self::All(_)) => {}
            (_, Self::Empty) => *self = Self::Empty,
            (Self::All(_), _) => {
                *self = match other.as_bitmap() {
                    Some(b) if !b.is_empty() => Self::Owned(b.clone()),
                    _ => Self::Empty,
                };
            }
            (Self::Borrowed(a), _) => {
                let res = other
                    .as_bitmap()
                    .map_or_else(RoaringBitmap::new, |b| *a & b);
                *self = if res.is_empty() {
                    Self::Empty
                } else {
                    Self::Owned(res)
                };
            }
            (Self::Owned(_), _) => {
                let Some(b) = other.as_bitmap() else {
                    return;
                };
                if let Self::Owned(a) = self {
                    *a &= b;
                    if a.is_empty() {
                        *self = Self::Empty;
                    }
                }
            }
        }
    }

    fn for_each_local_row<F: FnMut(u32)>(&self, mut f: F) {
        match self {
            Self::All(len) => {
                for row in 0..*len {
                    f(row);
                }
            }
            Self::Empty => {}
            Self::Borrowed(b) => {
                for row in *b {
                    f(row);
                }
            }
            Self::Owned(b) => {
                for row in b {
                    f(row);
                }
            }
        }
    }
}

enum DirSubtreeFilter {
    All,
    Empty,
    SubtreeDirs(Vec<u32>),
}

struct ResolvedFilter<'a> {
    filter: &'a ObjectFilter,
    category_ids: Option<Vec<u16>>,
    format_ids: Option<Vec<u16>>,
    source_ids: Option<Vec<u16>>,
    dir_filter: DirSubtreeFilter,
    uri_substring: Option<&'a str>,
    object_flags_all: Option<ObjectFlags>,
    value_hmac_rows: Option<&'a RoaringBitmap>,
    object_ids: Option<HashSet<u64>>,
    excluded_object_ids: Option<HashSet<u64>>,
}

impl<'a> ResolvedFilter<'a> {
    fn new(
        snapshot: &IndexSnapshot,
        filter: &'a ObjectFilter,
        value_hmac_rows: Option<&'a RoaringBitmap>,
    ) -> Self {
        let category_ids = if filter.categories.is_empty() {
            None
        } else {
            Some(
                filter
                    .categories
                    .iter()
                    .filter_map(|c| snapshot.category_dict.id_of(c))
                    .collect(),
            )
        };
        let format_ids = if filter.formats.is_empty() {
            None
        } else {
            Some(
                filter
                    .formats
                    .iter()
                    .filter_map(|f| snapshot.format_dict.id_of(f))
                    .collect(),
            )
        };
        let source_ids = if filter.sources.is_empty() {
            None
        } else {
            Some(
                filter
                    .sources
                    .iter()
                    .filter_map(|s| snapshot.source_dict.id_of(s))
                    .collect(),
            )
        };
        let dir_filter = resolve_dir_filter(&snapshot.dir_registry, filter);
        let uri_substring = filter.uri_substring.as_deref().filter(|s| !s.is_empty());
        let object_flags_all = filter.object_flags_all.filter(|f| !f.is_empty());
        let object_ids = filter
            .object_ids
            .as_ref()
            .map(|ids| ids.iter().copied().collect());
        let excluded_object_ids = if filter.excluded_object_ids.is_empty() {
            None
        } else {
            Some(filter.excluded_object_ids.iter().copied().collect())
        };

        Self {
            filter,
            category_ids,
            format_ids,
            source_ids,
            dir_filter,
            uri_substring,
            object_flags_all,
            value_hmac_rows,
            object_ids,
            excluded_object_ids,
        }
    }
}

fn lookup_dir_id_by_path(registry: &DirRegistry, raw_path: &str) -> Option<u32> {
    if let Some(id) = registry.find_by_path(raw_path) {
        return Some(id);
    }
    let normalized = raw_path.replace('\\', "/");
    let stripped = normalized
        .strip_prefix("file://localhost")
        .or_else(|| normalized.strip_prefix("file://"))
        .unwrap_or(&normalized);
    let trimmed = if stripped.len() > 1 {
        stripped.trim_end_matches('/')
    } else {
        stripped
    };
    let bytes = trimmed.as_bytes();
    let final_path = if bytes.len() >= 3
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2] == b':'
    {
        &trimmed[1..]
    } else {
        trimmed
    };
    registry.find_by_path(final_path)
}

fn resolve_dir_filter(registry: &DirRegistry, filter: &ObjectFilter) -> DirSubtreeFilter {
    let by_id = match filter.dir_id {
        Some(id) => match registry.get(id) {
            Some(node) => Some(node),
            None => return DirSubtreeFilter::Empty,
        },
        None => None,
    };

    let by_path = match filter.dir_path.as_deref().filter(|p| !p.is_empty()) {
        Some(path) => match lookup_dir_id_by_path(registry, path).and_then(|id| registry.get(id)) {
            Some(node) => Some(node),
            None => return DirSubtreeFilter::Empty,
        },
        None => None,
    };

    let effective = match (by_id, by_path) {
        (None, None) => return DirSubtreeFilter::All,
        (Some(n), None) | (None, Some(n)) => n,
        (Some(a), Some(b)) => {
            if a.contains_subtree(b) {
                b
            } else if b.contains_subtree(a) {
                a
            } else {
                return DirSubtreeFilter::Empty;
            }
        }
    };

    if effective.dir_id == 0 {
        return DirSubtreeFilter::All;
    }

    let mut dirs = Vec::new();
    let mut stack = vec![effective.dir_id];
    while let Some(dir_id) = stack.pop() {
        dirs.push(dir_id);
        if let Some(node) = registry.get(dir_id) {
            stack.extend_from_slice(&node.children);
        }
    }
    DirSubtreeFilter::SubtreeDirs(dirs)
}

fn union_bitmaps<'a, I>(mut iter: I) -> SegmentMask<'a>
where
    I: Iterator<Item = &'a RoaringBitmap>,
{
    let Some(first) = iter.next() else {
        return SegmentMask::Empty;
    };
    let Some(second) = iter.next() else {
        return if first.is_empty() {
            SegmentMask::Empty
        } else {
            SegmentMask::Borrowed(first)
        };
    };
    let mut acc = first | second;
    for next in iter {
        acc |= next;
    }
    if acc.is_empty() {
        SegmentMask::Empty
    } else {
        SegmentMask::Owned(acc)
    }
}

fn compute_dir_mask<'a>(seg: &'a FrozenSegment, dir_filter: &DirSubtreeFilter) -> SegmentMask<'a> {
    match dir_filter {
        DirSubtreeFilter::All => SegmentMask::All(seg.len),
        DirSubtreeFilter::Empty => SegmentMask::Empty,
        DirSubtreeFilter::SubtreeDirs(dirs) => {
            union_bitmaps(dirs.iter().filter_map(|d| seg.by_dir.get(d)))
        }
    }
}

fn compute_base_mask<'a>(seg: &'a FrozenSegment, resolved: &ResolvedFilter<'_>) -> SegmentMask<'a> {
    let mut mask = compute_dir_mask(seg, &resolved.dir_filter);
    if mask.is_empty() {
        return SegmentMask::Empty;
    }

    if let Some(flags) = resolved.object_flags_all {
        let bits = flags.bits();
        for (bit, bmp) in seg.by_object_flags.iter().enumerate() {
            if (bits & (1u32 << bit)) != 0 {
                mask.intersect_in_place(&SegmentMask::Borrowed(bmp));
                if mask.is_empty() {
                    return SegmentMask::Empty;
                }
            }
        }
        if (bits & !0b1111) != 0 {
            let mut bmp = RoaringBitmap::new();
            mask.for_each_local_row(|local| {
                if seg.object_flags[local as usize].contains(flags) {
                    bmp.insert(local);
                }
            });
            if bmp.is_empty() {
                return SegmentMask::Empty;
            }
            mask = SegmentMask::Owned(bmp);
        }
    }

    if resolved.filter.value_hmac.is_some() {
        let Some(global_rows) = resolved.value_hmac_rows else {
            return SegmentMask::Empty;
        };
        if global_rows.is_empty() {
            return SegmentMask::Empty;
        }
        let seg_start = seg.global_row_id(0);
        let seg_end = seg_start.saturating_add(seg.len);
        let mut bmp = RoaringBitmap::new();
        for row_id in global_rows.range(seg_start..seg_end) {
            bmp.insert(row_id - seg_start);
        }
        if bmp.is_empty() {
            return SegmentMask::Empty;
        }
        mask.intersect_in_place(&SegmentMask::Owned(bmp));
        if mask.is_empty() {
            return SegmentMask::Empty;
        }
    }

    if let Some(allowed_ids) = &resolved.object_ids {
        if allowed_ids.is_empty() {
            return SegmentMask::Empty;
        }
        let mut bmp = RoaringBitmap::new();
        mask.for_each_local_row(|local| {
            if allowed_ids.contains(&seg.object_ids[local as usize]) {
                bmp.insert(local);
            }
        });
        if bmp.is_empty() {
            return SegmentMask::Empty;
        }
        mask = SegmentMask::Owned(bmp);
    }

    if let Some(excluded_ids) = &resolved.excluded_object_ids {
        let mut bmp = RoaringBitmap::new();
        mask.for_each_local_row(|local| {
            if !excluded_ids.contains(&seg.object_ids[local as usize]) {
                bmp.insert(local);
            }
        });
        if bmp.is_empty() {
            return SegmentMask::Empty;
        }
        mask = SegmentMask::Owned(bmp);
    }

    let Some(sub) = resolved.uri_substring else {
        return mask;
    };
    let mut bmp = RoaringBitmap::new();
    mask.for_each_local_row(|local| {
        if seg.uri(local as usize).is_some_and(|uri| uri.contains(sub)) {
            bmp.insert(local);
        }
    });
    if bmp.is_empty() {
        SegmentMask::Empty
    } else {
        SegmentMask::Owned(bmp)
    }
}

fn compute_detector_mask<'a>(
    seg: &'a FrozenSegment,
    detectors: &[DetectorId],
    match_all: bool,
) -> Option<SegmentMask<'a>> {
    if detectors.is_empty() {
        return None;
    }
    if !match_all {
        return Some(union_bitmaps(
            detectors.iter().filter_map(|d| seg.by_detector.get(d)),
        ));
    }
    let mut bitmaps: Vec<&'a RoaringBitmap> = Vec::with_capacity(detectors.len());
    for det in detectors {
        let Some(b) = seg.by_detector.get(det) else {
            return Some(SegmentMask::Empty);
        };
        if b.is_empty() {
            return Some(SegmentMask::Empty);
        }
        bitmaps.push(b);
    }
    bitmaps.sort_unstable_by_key(|b| b.len());
    let mut iter = bitmaps.into_iter();
    let Some(first) = iter.next() else {
        return Some(SegmentMask::Empty);
    };
    let Some(second) = iter.next() else {
        return Some(SegmentMask::Borrowed(first));
    };
    let mut acc = first & second;
    for b in iter {
        if acc.is_empty() {
            return Some(SegmentMask::Empty);
        }
        acc &= b;
    }
    if acc.is_empty() {
        Some(SegmentMask::Empty)
    } else {
        Some(SegmentMask::Owned(acc))
    }
}

fn compute_axis_masks<'a>(
    seg: &'a FrozenSegment,
    resolved: &ResolvedFilter<'_>,
) -> [Option<SegmentMask<'a>>; 7] {
    let f = resolved.filter;

    let m_det = compute_detector_mask(seg, &f.detectors, f.detector_match_all);
    let m_cat = resolved
        .category_ids
        .as_ref()
        .map(|ids| union_bitmaps(ids.iter().filter_map(|id| seg.by_category.get(id))));
    let m_sev = if f.severities.is_empty() {
        None
    } else {
        Some(union_bitmaps(
            f.severities.iter().map(|s| seg.by_severity(*s)),
        ))
    };
    let m_max_sev = if f.max_severities.is_empty() {
        None
    } else {
        Some(union_bitmaps(
            f.max_severities
                .iter()
                .filter_map(|s| seg.by_max_severity.get(s)),
        ))
    };
    let m_fmt = resolved
        .format_ids
        .as_ref()
        .map(|ids| union_bitmaps(ids.iter().filter_map(|id| seg.by_format.get(id))));
    let m_src = resolved
        .source_ids
        .as_ref()
        .map(|ids| union_bitmaps(ids.iter().filter_map(|id| seg.by_source.get(id))));
    let m_stat = if f.statuses.is_empty() {
        None
    } else {
        Some(union_bitmaps(
            f.statuses.iter().filter_map(|s| seg.by_status.get(s)),
        ))
    };

    [m_det, m_cat, m_sev, m_max_sev, m_fmt, m_src, m_stat]
}

fn compute_segment_full_mask<'a>(
    seg: &'a FrozenSegment,
    resolved: &ResolvedFilter<'_>,
) -> SegmentMask<'a> {
    let mut mask = compute_base_mask(seg, resolved);
    if mask.is_empty() {
        return SegmentMask::Empty;
    }
    for axis in compute_axis_masks(seg, resolved).into_iter().flatten() {
        mask.intersect_in_place(&axis);
        if mask.is_empty() {
            return SegmentMask::Empty;
        }
    }
    mask
}

fn compute_segment_mask_opt<'a>(
    seg: &'a FrozenSegment,
    resolved: Option<&ResolvedFilter<'_>>,
) -> SegmentMask<'a> {
    match resolved {
        None => SegmentMask::All(seg.len),
        Some(res) => compute_segment_full_mask(seg, res),
    }
}

#[derive(Default)]
struct FacetAccumulator {
    detector: HashMap<DetectorId, u64>,
    category: HashMap<u16, u64>,
    severity: [u64; 4],
    max_severity: HashMap<Severity, u64>,
    format: HashMap<u16, u64>,
    source: HashMap<u16, u64>,
    status: HashMap<ObjectStatus, u64>,
}

impl FacetAccumulator {
    fn accumulate_segment(
        &mut self,
        seg: &FrozenSegment,
        base_mask: &SegmentMask<'_>,
        axes: &[Option<SegmentMask<'_>>; 7],
    ) {
        if base_mask.is_empty() {
            return;
        }

        let mut prefix: [SegmentMask<'_>; 7] = std::array::from_fn(|_| SegmentMask::Empty);
        prefix[0] = base_mask.clone_shallow();
        for i in 0..6 {
            prefix[i + 1] = prefix[i].intersect_opt(axes[i].as_ref());
        }
        let full = prefix[6].intersect_opt(axes[6].as_ref());

        let mut suffix: [SegmentMask<'_>; 7] = std::array::from_fn(|_| SegmentMask::Empty);
        suffix[6] = SegmentMask::All(seg.len);
        for i in (0..6).rev() {
            suffix[i] = suffix[i + 1].intersect_opt(axes[i + 1].as_ref());
        }

        let mut loo_owned: [Option<SegmentMask<'_>>; 7] = std::array::from_fn(|_| None);
        for i in 0..7 {
            if axes[i].is_some() {
                loo_owned[i] = Some(prefix[i].intersect(&suffix[i]));
            }
        }
        let loo = |idx: usize| -> &SegmentMask<'_> { loo_owned[idx].as_ref().unwrap_or(&full) };

        let m_det = loo(0);
        if !m_det.is_empty() {
            for (&det_id, bmp) in &seg.by_detector {
                let count = m_det.intersection_len(bmp);
                if count > 0 {
                    *self.detector.entry(det_id).or_insert(0) += count;
                }
            }
        }

        let m_cat = loo(1);
        if !m_cat.is_empty() {
            for (&cat_id, bmp) in &seg.by_category {
                let count = m_cat.intersection_len(bmp);
                if count > 0 {
                    *self.category.entry(cat_id).or_insert(0) += count;
                }
            }
        }

        let m_sev = loo(2);
        if !m_sev.is_empty() {
            for (slot, _) in ALL_SEVERITIES.iter().enumerate() {
                let count = m_sev.intersection_len(&seg.by_severity[slot]);
                if count > 0 {
                    self.severity[slot] += count;
                }
            }
        }

        let m_max_sev = loo(3);
        if !m_max_sev.is_empty() {
            for (&sev, bmp) in &seg.by_max_severity {
                let count = m_max_sev.intersection_len(bmp);
                if count > 0 {
                    *self.max_severity.entry(sev).or_insert(0) += count;
                }
            }
        }

        let m_fmt = loo(4);
        if !m_fmt.is_empty() {
            for (&fmt_id, bmp) in &seg.by_format {
                let count = m_fmt.intersection_len(bmp);
                if count > 0 {
                    *self.format.entry(fmt_id).or_insert(0) += count;
                }
            }
        }

        let m_src = loo(5);
        if !m_src.is_empty() {
            for (&src_id, bmp) in &seg.by_source {
                let count = m_src.intersection_len(bmp);
                if count > 0 {
                    *self.source.entry(src_id).or_insert(0) += count;
                }
            }
        }

        let m_stat = loo(6);
        if !m_stat.is_empty() {
            for (&status, bmp) in &seg.by_status {
                let count = m_stat.intersection_len(bmp);
                if count > 0 {
                    *self.status.entry(status).or_insert(0) += count;
                }
            }
        }
    }

    fn finish(self, snapshot: &IndexSnapshot) -> FacetCounts {
        let by_detector: BTreeMap<DetectorId, u64> = self.detector.into_iter().collect();
        let mut by_category = BTreeMap::new();
        for (cat_id, count) in self.category {
            if let Some(name) = snapshot.category_dict.get(cat_id) {
                by_category.insert(String::from(name), count);
            }
        }
        let mut by_severity = BTreeMap::new();
        for (slot, &sev) in ALL_SEVERITIES.iter().enumerate() {
            let count = self.severity[slot];
            if count > 0 {
                by_severity.insert(sev, count);
            }
        }
        let by_max_severity: BTreeMap<Severity, u64> = self.max_severity.into_iter().collect();
        let mut by_format = BTreeMap::new();
        for (fmt_id, count) in self.format {
            if let Some(name) = snapshot.format_dict.get(fmt_id) {
                by_format.insert(String::from(name), count);
            }
        }
        let mut by_source = BTreeMap::new();
        for (src_id, count) in self.source {
            if let Some(name) = snapshot.source_dict.get(src_id) {
                by_source.insert(String::from(name), count);
            }
        }
        let by_status: BTreeMap<ObjectStatus, u64> = self.status.into_iter().collect();

        FacetCounts {
            by_detector,
            by_category,
            by_severity,
            by_max_severity,
            by_format,
            by_source,
            by_status,
        }
    }
}

pub(crate) fn materialize_row(
    row: &IndexedRowRef<'_>,
    snapshot: &IndexSnapshot,
    remediation_count: u64,
) -> ObjectRow {
    ObjectRow {
        row_id: row.row_id,
        object_id: row.object_id,
        uri: String::from(row.uri),
        dir_id: row.dir_id,
        size: row.size,
        finding_count: row.finding_count,
        status: row.status,
        max_severity: row.max_severity,
        format: snapshot.format_dict.get(row.format_id).map(String::from),
        source_id: snapshot.source_dict.get(row.source_id).map(String::from),
        object_flags: row.object_flags,
        error_kind: row.error_kind,
        skip_reason: row.skip_reason.cloned(),
        detector_ids: row.detector_ids.to_vec(),
        remediation_count,
    }
}

#[derive(Clone, Copy)]
struct NumericSortItem {
    primary: u64,
    object_id: u64,
    row_id: u32,
}

#[derive(Clone, Copy)]
struct UriSortItem<'a> {
    uri: &'a [u8],
    object_id: u64,
    row_id: u32,
}

#[inline]
const fn severity_rank(sev: Option<Severity>) -> u64 {
    match sev {
        None => 0,
        Some(Severity::Low) => 1,
        Some(Severity::Medium) => 2,
        Some(Severity::High) => 3,
        Some(Severity::Critical) => 4,
    }
}

fn select_page_items<T: Copy, F>(
    items: &mut Vec<T>,
    target_item: Option<T>,
    fallback_offset: usize,
    limit: usize,
    mut cmp: F,
) -> (Vec<T>, usize, Option<usize>)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let total = items.len();
    if let Some(target) = target_item {
        let anchor_idx = items
            .iter()
            .filter(|item| cmp(item, &target) == Ordering::Less)
            .count();
        if limit == 0 {
            return (Vec::new(), anchor_idx, Some(anchor_idx));
        }
        items.retain(|item| cmp(item, &target) != Ordering::Less);
        let take_len = limit.min(items.len());
        if take_len < items.len() {
            items.select_nth_unstable_by(take_len - 1, &mut cmp);
        }
        items[..take_len].sort_unstable_by(&mut cmp);
        return (items[..take_len].to_vec(), anchor_idx, Some(anchor_idx));
    }

    if fallback_offset >= total || limit == 0 {
        return (Vec::new(), fallback_offset, None);
    }
    let end = fallback_offset.saturating_add(limit).min(total);
    if end < total {
        items.select_nth_unstable_by(end - 1, &mut cmp);
    }
    if fallback_offset > 0 {
        items[..end].select_nth_unstable_by(fallback_offset, &mut cmp);
    }
    items[fallback_offset..end].sort_unstable_by(&mut cmp);
    (items[fallback_offset..end].to_vec(), fallback_offset, None)
}

fn select_uri_page(
    seg_masks: &[(&FrozenSegment, SegmentMask<'_>)],
    total_usize: usize,
    request: &ObjectPageRequest,
) -> (Vec<u32>, usize, Option<usize>) {
    let anchor_id = request.anchor_object_id;
    let mut items = Vec::with_capacity(total_usize);
    let mut target_item = None;
    for &(seg, ref mask) in seg_masks {
        let uri_bytes = seg.uri_bytes.as_slice();
        let uri_offsets = seg.uri_offsets.as_slice();
        let object_ids = seg.object_ids.as_slice();
        mask.for_each_local_row(|local| {
            let idx = local as usize;
            let start = uri_offsets[idx] as usize;
            let end = uri_offsets[idx + 1] as usize;
            let object_id = object_ids[idx];
            let item = UriSortItem {
                uri: &uri_bytes[start..end],
                object_id,
                row_id: seg.global_row_id(local),
            };
            if anchor_id == Some(object_id) {
                target_item = Some(item);
            }
            items.push(item);
        });
    }

    let desc = matches!(request.sort, ObjectSort::UriDesc);
    let (page_items, eff_off, anch_idx) = select_page_items(
        &mut items,
        target_item,
        request.offset,
        request.limit,
        |a, b| {
            let ord = if desc {
                b.uri.cmp(a.uri)
            } else {
                a.uri.cmp(b.uri)
            };
            ord.then_with(|| a.object_id.cmp(&b.object_id))
        },
    );
    let row_ids = page_items.into_iter().map(|it| it.row_id).collect();
    (row_ids, eff_off, anch_idx)
}

fn select_numeric_page(
    seg_masks: &[(&FrozenSegment, SegmentMask<'_>)],
    total_usize: usize,
    request: &ObjectPageRequest,
) -> (Vec<u32>, usize, Option<usize>) {
    let anchor_id = request.anchor_object_id;
    let sort = request.sort;
    let mut items = Vec::with_capacity(total_usize);
    let mut target_item = None;
    for &(seg, ref mask) in seg_masks {
        mask.for_each_local_row(|local| {
            let idx = local as usize;
            let object_id = seg.object_ids[idx];
            let primary = match sort {
                ObjectSort::FindingsDesc | ObjectSort::FindingsAsc => seg.finding_counts[idx],
                ObjectSort::SizeDesc | ObjectSort::SizeAsc => seg.sizes[idx],
                ObjectSort::SeverityDesc => {
                    let rank = severity_rank(seg.max_severities[idx]);
                    let count_clamped = seg.finding_counts[idx].min((1u64 << 56) - 1);
                    (rank << 56) | count_clamped
                }
                ObjectSort::ObjectIdAsc => object_id,
                ObjectSort::UriAsc | ObjectSort::UriDesc => 0,
            };
            let item = NumericSortItem {
                primary,
                object_id,
                row_id: seg.global_row_id(local),
            };
            if anchor_id == Some(object_id) {
                target_item = Some(item);
            }
            items.push(item);
        });
    }

    let descending = matches!(
        sort,
        ObjectSort::FindingsDesc | ObjectSort::SizeDesc | ObjectSort::SeverityDesc
    );
    let (page_items, eff_off, anch_idx) = select_page_items(
        &mut items,
        target_item,
        request.offset,
        request.limit,
        |a, b| {
            let ord = if descending {
                b.primary.cmp(&a.primary)
            } else {
                a.primary.cmp(&b.primary)
            };
            ord.then_with(|| a.object_id.cmp(&b.object_id))
        },
    );
    let row_ids = page_items.into_iter().map(|it| it.row_id).collect();
    (row_ids, eff_off, anch_idx)
}

/// Executes a filtered, sorted, paginated Stage A query with optional scroll anchor and disjunctive facets.
#[must_use]
pub fn query_objects_in_snapshot(
    snapshot: &IndexSnapshot,
    request: &ObjectPageRequest,
) -> ObjectPageResponse {
    query_objects_in_snapshot_with_context(snapshot, request, None, |_| 0)
}

pub(crate) fn query_objects_in_snapshot_with_context<F>(
    snapshot: &IndexSnapshot,
    request: &ObjectPageRequest,
    value_hmac_rows: Option<&RoaringBitmap>,
    mut remediation_count_for: F,
) -> ObjectPageResponse
where
    F: FnMut(u64) -> u64,
{
    let resolved = if request.filter.is_empty() {
        None
    } else {
        Some(ResolvedFilter::new(
            snapshot,
            &request.filter,
            value_hmac_rows,
        ))
    };

    let mut facet_acc = request.include_facets.then(FacetAccumulator::default);
    let mut seg_masks: Vec<(&FrozenSegment, SegmentMask<'_>)> =
        Vec::with_capacity(snapshot.segment_count());
    let mut total_matches_u64 = 0u64;

    for (_, seg) in snapshot.iter_segments() {
        let mask = match &resolved {
            None => {
                let m = SegmentMask::All(seg.len);
                if let Some(acc) = facet_acc.as_mut() {
                    let no_axes = std::array::from_fn(|_| None);
                    acc.accumulate_segment(seg, &m, &no_axes);
                }
                m
            }
            Some(res) => {
                let base_mask = compute_base_mask(seg, res);
                if base_mask.is_empty() {
                    SegmentMask::Empty
                } else {
                    let axes = compute_axis_masks(seg, res);
                    if let Some(acc) = facet_acc.as_mut() {
                        acc.accumulate_segment(seg, &base_mask, &axes);
                    }
                    let mut m = base_mask;
                    for axis in axes.into_iter().flatten() {
                        m.intersect_in_place(&axis);
                        if m.is_empty() {
                            m = SegmentMask::Empty;
                            break;
                        }
                    }
                    m
                }
            }
        };

        let seg_count = mask.len();
        if seg_count > 0 {
            total_matches_u64 = total_matches_u64.saturating_add(seg_count);
            seg_masks.push((seg.as_ref(), mask));
        }
    }

    let facets = facet_acc.map(|acc| acc.finish(snapshot));
    let total_usize = usize::try_from(total_matches_u64).unwrap_or(usize::MAX);

    let (selected_row_ids, effective_offset, anchor_index) = match request.sort {
        ObjectSort::UriAsc | ObjectSort::UriDesc => {
            select_uri_page(&seg_masks, total_usize, request)
        }
        _ => select_numeric_page(&seg_masks, total_usize, request),
    };

    let rows = selected_row_ids
        .into_iter()
        .filter_map(|row_id| snapshot.get_row(row_id))
        .map(|row_ref| {
            let rem_count = remediation_count_for(row_ref.object_id);
            materialize_row(&row_ref, snapshot, rem_count)
        })
        .collect();

    ObjectPageResponse {
        rows,
        total_matches: total_matches_u64,
        offset: effective_offset,
        limit: request.limit,
        anchor_index,
        facets,
        snapshot_generation: snapshot.generation,
    }
}

fn add_counters(dst: &mut DirCounters, src: &DirCounters) {
    dst.total_objects = dst.total_objects.saturating_add(src.total_objects);
    dst.affected_objects = dst.affected_objects.saturating_add(src.affected_objects);
    dst.clean_objects = dst.clean_objects.saturating_add(src.clean_objects);
    dst.skipped_objects = dst.skipped_objects.saturating_add(src.skipped_objects);
    dst.errored_objects = dst.errored_objects.saturating_add(src.errored_objects);
    dst.total_bytes = dst.total_bytes.saturating_add(src.total_bytes);
    dst.total_findings = dst.total_findings.saturating_add(src.total_findings);
}

fn add_row_to_counters(dst: &mut DirCounters, status: ObjectStatus, size: u64, findings: u64) {
    dst.total_objects = dst.total_objects.saturating_add(1);
    match status {
        ObjectStatus::Affected => dst.affected_objects = dst.affected_objects.saturating_add(1),
        ObjectStatus::Clean => dst.clean_objects = dst.clean_objects.saturating_add(1),
        ObjectStatus::Skipped => dst.skipped_objects = dst.skipped_objects.saturating_add(1),
        ObjectStatus::Errored => dst.errored_objects = dst.errored_objects.saturating_add(1),
    }
    dst.total_bytes = dst.total_bytes.saturating_add(size);
    dst.total_findings = dst.total_findings.saturating_add(findings);
}

fn aggregate_filtered_dir_counters(
    snapshot: &IndexSnapshot,
    filter: &ObjectFilter,
    value_hmac_rows: Option<&RoaringBitmap>,
) -> (Vec<DirCounters>, Vec<DirCounters>) {
    let registry = &snapshot.dir_registry;
    let resolved = ResolvedFilter::new(snapshot, filter, value_hmac_rows);
    let mut direct = vec![DirCounters::default(); registry.len()];

    for (_, seg) in snapshot.iter_segments() {
        let mask = compute_segment_full_mask(seg, &resolved);
        mask.for_each_local_row(|local| {
            let idx = local as usize;
            let dir_id = seg.dir_ids[idx] as usize;
            if let Some(slot) = direct.get_mut(dir_id) {
                add_row_to_counters(
                    slot,
                    seg.statuses[idx],
                    seg.sizes[idx],
                    seg.finding_counts[idx],
                );
            }
        });
    }

    let mut subtree = direct.clone();
    let nodes = registry.nodes();
    for id in (1..nodes.len()).rev() {
        if let Some(pid) = nodes[id].parent_id {
            let child_counters = subtree[id];
            add_counters(&mut subtree[pid as usize], &child_counters);
        }
    }
    (direct, subtree)
}

/// Computes a directory treemap from `root_dir_id` (default `0`) up to `max_depth`.
#[must_use]
pub fn query_treemap_in_snapshot(
    snapshot: &IndexSnapshot,
    root_dir_id: Option<u32>,
    max_depth: usize,
    limit: Option<usize>,
    filter: Option<&ObjectFilter>,
) -> TreemapResult {
    query_treemap_in_snapshot_with_hmac_rows(snapshot, root_dir_id, max_depth, limit, filter, None)
}

pub(crate) fn query_treemap_in_snapshot_with_hmac_rows(
    snapshot: &IndexSnapshot,
    root_dir_id: Option<u32>,
    max_depth: usize,
    limit: Option<usize>,
    filter: Option<&ObjectFilter>,
    value_hmac_rows: Option<&RoaringBitmap>,
) -> TreemapResult {
    let root_id = root_dir_id.unwrap_or(0);
    let registry = &snapshot.dir_registry;
    let Some(root_node) = registry.get(root_id) else {
        return TreemapResult {
            root_dir_id: root_id,
            max_depth,
            nodes: Vec::new(),
            snapshot_generation: snapshot.generation,
        };
    };

    let active_filter = filter.filter(|f| !f.is_empty());
    let (direct_slice, subtree_slice) = active_filter.map_or((None, None), |f| {
        let (d, s) = aggregate_filtered_dir_counters(snapshot, f, value_hmac_rows);
        (Some(d), Some(s))
    });

    let mut result_nodes = Vec::new();
    let max_nodes = limit.unwrap_or(usize::MAX);
    if max_nodes == 0 {
        return TreemapResult {
            root_dir_id: root_id,
            max_depth,
            nodes: result_nodes,
            snapshot_generation: snapshot.generation,
        };
    }

    let get_counters = |dir_id: u32| -> (DirCounters, DirCounters) {
        if let (Some(dir_vec), Some(sub_vec)) = (&direct_slice, &subtree_slice) {
            let idx = dir_id as usize;
            (dir_vec[idx], sub_vec[idx])
        } else {
            let node = &registry.nodes()[dir_id as usize];
            let sub = DirCounters {
                total_objects: node.total_objects,
                affected_objects: node.affected_objects,
                clean_objects: node.clean_objects,
                skipped_objects: node.skipped_objects,
                errored_objects: node.errored_objects,
                total_bytes: node.total_bytes,
                total_findings: node.total_findings,
            };
            (node.direct, sub)
        }
    };

    let mut stack: Vec<(u32, usize)> = vec![(root_node.dir_id, 0)];
    while let Some((dir_id, depth)) = stack.pop() {
        let Some(node) = registry.get(dir_id) else {
            continue;
        };
        let (direct, subtree) = get_counters(dir_id);
        if active_filter.is_some() && dir_id != root_id && subtree.total_objects == 0 {
            continue;
        }
        result_nodes.push(TreemapNode {
            dir_id: node.dir_id,
            parent_id: node.parent_id,
            depth,
            name: node.name.clone(),
            full_path: node.full_path.clone(),
            direct,
            subtree,
        });
        if result_nodes.len() >= max_nodes {
            break;
        }
        if depth < max_depth && !node.children.is_empty() {
            let mut children: Vec<(u32, DirCounters)> = node
                .children
                .iter()
                .map(|&cid| (cid, get_counters(cid).1))
                .filter(|&(cid, sub)| {
                    active_filter.is_none() || cid == root_id || sub.total_objects > 0
                })
                .collect();
            children.sort_unstable_by(|a, b| {
                b.1.total_findings
                    .cmp(&a.1.total_findings)
                    .then_with(|| b.1.total_bytes.cmp(&a.1.total_bytes))
                    .then_with(|| b.1.total_objects.cmp(&a.1.total_objects))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (cid, _) in children.into_iter().rev() {
                stack.push((cid, depth + 1));
            }
        }
    }

    TreemapResult {
        root_dir_id: root_id,
        max_depth,
        nodes: result_nodes,
        snapshot_generation: snapshot.generation,
    }
}

fn manifest_key_map(manifest: &[DetectorManifestEntry]) -> HashMap<DetectorId, &str> {
    manifest
        .iter()
        .map(|entry| (entry.detector_id, entry.key.as_str()))
        .collect()
}

/// Computes a non-zero `detector x format` heatmap using per-segment `RoaringBitmap::intersection_len`.
#[must_use]
pub fn query_detector_format_heatmap_in_snapshot(
    snapshot: &IndexSnapshot,
    manifest: &[DetectorManifestEntry],
    filter: Option<&ObjectFilter>,
) -> DetectorFormatHeatmap {
    query_detector_format_heatmap_in_snapshot_with_hmac_rows(snapshot, manifest, filter, None)
}

pub(crate) fn query_detector_format_heatmap_in_snapshot_with_hmac_rows(
    snapshot: &IndexSnapshot,
    manifest: &[DetectorManifestEntry],
    filter: Option<&ObjectFilter>,
    value_hmac_rows: Option<&RoaringBitmap>,
) -> DetectorFormatHeatmap {
    let resolved = filter
        .filter(|f| !f.is_empty())
        .map(|f| ResolvedFilter::new(snapshot, f, value_hmac_rows));
    let mut counts: HashMap<(DetectorId, u16), u64> = HashMap::new();

    for (_, seg) in snapshot.iter_segments() {
        let base_mask = compute_segment_mask_opt(seg, resolved.as_ref());
        if base_mask.is_empty() {
            continue;
        }
        if seg.by_detector.is_empty() || seg.by_format.is_empty() {
            continue;
        }

        if matches!(base_mask, SegmentMask::All(_)) {
            for (&det_id, det_bmp) in &seg.by_detector {
                for (&fmt_id, fmt_bmp) in &seg.by_format {
                    let count = det_bmp.intersection_len(fmt_bmp);
                    if count > 0 {
                        *counts.entry((det_id, fmt_id)).or_insert(0) += count;
                    }
                }
            }
        } else {
            let masked_formats: Vec<(u16, RoaringBitmap)> = seg
                .by_format
                .iter()
                .filter_map(|(&fmt_id, fmt_bmp)| {
                    let m = base_mask.intersect(&SegmentMask::Borrowed(fmt_bmp));
                    match m {
                        SegmentMask::Owned(b) if !b.is_empty() => Some((fmt_id, b)),
                        SegmentMask::Borrowed(b) if !b.is_empty() => Some((fmt_id, b.clone())),
                        _ => None,
                    }
                })
                .collect();

            if masked_formats.is_empty() {
                continue;
            }
            for (&det_id, det_bmp) in &seg.by_detector {
                if base_mask.intersection_len(det_bmp) == 0 {
                    continue;
                }
                for (fmt_id, fmt_masked) in &masked_formats {
                    let count = det_bmp.intersection_len(fmt_masked);
                    if count > 0 {
                        *counts.entry((det_id, *fmt_id)).or_insert(0) += count;
                    }
                }
            }
        }
    }

    let keys = manifest_key_map(manifest);
    let mut cells: Vec<HeatmapCell> = counts
        .into_iter()
        .filter_map(|((detector_id, fmt_id), object_count)| {
            let format = snapshot.format_dict.get(fmt_id).map(String::from)?;
            let detector_key = keys.get(&detector_id).copied().map(String::from);
            Some(HeatmapCell {
                detector_id,
                detector_key,
                format,
                object_count,
            })
        })
        .collect();

    cells.sort_unstable_by(|a, b| {
        b.object_count
            .cmp(&a.object_count)
            .then_with(|| a.detector_id.cmp(&b.detector_id))
            .then_with(|| a.format.cmp(&b.format))
    });

    DetectorFormatHeatmap {
        cells,
        snapshot_generation: snapshot.generation,
    }
}

/// Computes the exact intersection (`AND`) of `detectors` across all segments.
#[must_use]
pub fn query_detector_intersection_in_snapshot(
    snapshot: &IndexSnapshot,
    detectors: &[DetectorId],
    filter: Option<&ObjectFilter>,
    sample_limit: usize,
) -> IntersectionResult {
    query_detector_intersection_in_snapshot_with_hmac_rows(
        snapshot,
        detectors,
        filter,
        sample_limit,
        None,
    )
}

pub(crate) fn query_detector_intersection_in_snapshot_with_hmac_rows(
    snapshot: &IndexSnapshot,
    detectors: &[DetectorId],
    filter: Option<&ObjectFilter>,
    sample_limit: usize,
    value_hmac_rows: Option<&RoaringBitmap>,
) -> IntersectionResult {
    if detectors.is_empty() {
        return IntersectionResult {
            detectors: Vec::new(),
            object_count: 0,
            sample_row_ids: Vec::new(),
            sample_object_ids: Vec::new(),
            snapshot_generation: snapshot.generation,
        };
    }

    let resolved = filter
        .filter(|f| !f.is_empty())
        .map(|f| ResolvedFilter::new(snapshot, f, value_hmac_rows));
    let mut object_count = 0u64;
    let mut sample_row_ids =
        Vec::with_capacity(sample_limit.min(DEFAULT_INTERSECTION_SAMPLE_LIMIT));
    let mut sample_object_ids =
        Vec::with_capacity(sample_limit.min(DEFAULT_INTERSECTION_SAMPLE_LIMIT));

    for (_, seg) in snapshot.iter_segments() {
        let Some(det_mask) = compute_detector_mask(seg, detectors, true) else {
            continue;
        };
        if det_mask.is_empty() {
            continue;
        }
        let base_mask = compute_segment_mask_opt(seg, resolved.as_ref());
        let combined = det_mask.intersect(&base_mask);
        let seg_count = combined.len();
        if seg_count == 0 {
            continue;
        }
        object_count = object_count.saturating_add(seg_count);

        if sample_row_ids.len() < sample_limit {
            combined.for_each_local_row(|local| {
                if sample_row_ids.len() < sample_limit {
                    sample_row_ids.push(seg.global_row_id(local));
                    sample_object_ids.push(seg.object_ids[local as usize]);
                }
            });
        }
    }

    IntersectionResult {
        detectors: detectors.to_vec(),
        object_count,
        sample_row_ids,
        sample_object_ids,
        snapshot_generation: snapshot.generation,
    }
}

/// Computes top-`top_k` co-occurring pairs `(detector_a, detector_b)` (`detector_a < detector_b`).
#[must_use]
pub fn query_cooccurrence_matrix_in_snapshot(
    snapshot: &IndexSnapshot,
    manifest: &[DetectorManifestEntry],
    filter: Option<&ObjectFilter>,
    top_k: usize,
) -> CooccurrenceMatrix {
    query_cooccurrence_matrix_in_snapshot_with_hmac_rows(snapshot, manifest, filter, top_k, None)
}

pub(crate) fn query_cooccurrence_matrix_in_snapshot_with_hmac_rows(
    snapshot: &IndexSnapshot,
    manifest: &[DetectorManifestEntry],
    filter: Option<&ObjectFilter>,
    top_k: usize,
    value_hmac_rows: Option<&RoaringBitmap>,
) -> CooccurrenceMatrix {
    if top_k == 0 {
        return CooccurrenceMatrix {
            pairs: Vec::new(),
            snapshot_generation: snapshot.generation,
        };
    }

    let resolved = filter
        .filter(|f| !f.is_empty())
        .map(|f| ResolvedFilter::new(snapshot, f, value_hmac_rows));
    let mut pair_counts: HashMap<(DetectorId, DetectorId), u64> = HashMap::new();

    for (_, seg) in snapshot.iter_segments() {
        let base_mask = compute_segment_mask_opt(seg, resolved.as_ref());
        if base_mask.is_empty() || seg.by_detector.len() < 2 {
            continue;
        }

        let active: Vec<(DetectorId, Cow<'_, RoaringBitmap>)> =
            if matches!(base_mask, SegmentMask::All(_)) {
                seg.by_detector
                    .iter()
                    .filter(|(_, b)| !b.is_empty())
                    .map(|(&d, b)| (d, Cow::Borrowed(b)))
                    .collect()
            } else {
                seg.by_detector
                    .iter()
                    .filter_map(
                        |(&d, b)| match base_mask.intersect(&SegmentMask::Borrowed(b)) {
                            SegmentMask::Owned(m) if !m.is_empty() => Some((d, Cow::Owned(m))),
                            SegmentMask::Borrowed(m) if !m.is_empty() => {
                                Some((d, Cow::Borrowed(m)))
                            }
                            _ => None,
                        },
                    )
                    .collect()
            };

        for i in 0..active.len() {
            let (det_a, ref bmp_a) = active[i];
            for (det_b, bmp_b) in active.iter().skip(i + 1) {
                let count = bmp_a.intersection_len(bmp_b);
                if count > 0 {
                    *pair_counts.entry((det_a, *det_b)).or_insert(0) += count;
                }
            }
        }
    }

    let keys = manifest_key_map(manifest);
    let mut raw_pairs: Vec<(DetectorId, DetectorId, u64)> = pair_counts
        .into_iter()
        .map(|((a, b), c)| (a, b, c))
        .collect();

    let cmp = |x: &(DetectorId, DetectorId, u64), y: &(DetectorId, DetectorId, u64)| {
        y.2.cmp(&x.2)
            .then_with(|| x.0.cmp(&y.0))
            .then_with(|| x.1.cmp(&y.1))
    };

    if top_k < raw_pairs.len() {
        raw_pairs.select_nth_unstable_by(top_k - 1, cmp);
        raw_pairs.truncate(top_k);
    }
    raw_pairs.sort_unstable_by(cmp);

    let pairs = raw_pairs
        .into_iter()
        .map(|(detector_a, detector_b, object_count)| CooccurrencePair {
            detector_a,
            detector_b,
            detector_key_a: keys.get(&detector_a).copied().map(String::from),
            detector_key_b: keys.get(&detector_b).copied().map(String::from),
            object_count,
        })
        .collect();

    CooccurrenceMatrix {
        pairs,
        snapshot_generation: snapshot.generation,
    }
}

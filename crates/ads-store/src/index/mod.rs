//! Live segmented `LiveObjectIndex` (`FrozenSegment` + `DirRegistry` + `ArcSwap`) and `index/` persistence.

mod codec;
pub mod dir_registry;
pub mod persist;
pub mod segment;
mod segment_io;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ads_sink::{ObjectScanSummary, SinkError};
use ads_types::{DetectorId, Severity};

use crate::meta::DetectorManifestEntry;
use crate::wal::WalRecord;

pub use dir_registry::{DirCounters, DirNode, DirRegistry};
pub use persist::{INDEX_MANIFEST_SCHEMA_VERSION, IndexManifest, PersistedStoreSummary};
pub use segment::{FrozenSegment, IndexedRowRef, SEGMENT_CAPACITY, StringDict, UNSET_DICT_ID};

use segment::SegmentBuilder;

/// Default batched publication interval for `ArcSwap<IndexSnapshot>` (`50 ms`).
pub const LIVE_PUBLISH_INTERVAL: Duration = Duration::from_millis(50);

/// Immutable point-in-time snapshot of the live segmented index published via `ArcSwap`.
#[derive(Debug, Clone)]
pub struct IndexSnapshot {
    /// Immutable full segments of `65 536` rows (only `Arc` pointers are cloned on publish).
    pub frozen_segments: Vec<Arc<FrozenSegment>>,
    /// Optional trailing partial segment (`< 65 536` rows).
    pub active_tail: Option<Arc<FrozenSegment>>,
    /// Compressed directory tree with Euler intervals and direct/subtree counters.
    pub dir_registry: Arc<DirRegistry>,
    /// Dictionary of format strings (`format_id` -> string).
    pub format_dict: Arc<StringDict>,
    /// Dictionary of source strings (`source_id` -> string).
    pub source_dict: Arc<StringDict>,
    /// Dictionary of detector category strings (`category_id` -> string).
    pub category_dict: Arc<StringDict>,
    /// Total number of indexed rows (`Affected | Skipped | Errored`) across all segments.
    pub total_rows: u32,
    /// Monotonically increasing snapshot publication generation.
    pub generation: u64,
}

impl Default for IndexSnapshot {
    fn default() -> Self {
        Self::empty()
    }
}

impl IndexSnapshot {
    /// Creates an empty [`IndexSnapshot`] with generation `0`.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            frozen_segments: Vec::new(),
            active_tail: None,
            dir_registry: Arc::new(DirRegistry::new()),
            format_dict: Arc::new(StringDict::new()),
            source_dict: Arc::new(StringDict::new()),
            category_dict: Arc::new(StringDict::new()),
            total_rows: 0,
            generation: 0,
        }
    }

    /// Returns the total number of non-empty segments (`frozen_segments + active_tail`).
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.frozen_segments.len() + usize::from(self.active_tail.is_some())
    }

    /// Returns a reference to segment `seg_idx`, if present.
    #[must_use]
    pub fn segment(&self, seg_idx: usize) -> Option<&Arc<FrozenSegment>> {
        match seg_idx.cmp(&self.frozen_segments.len()) {
            std::cmp::Ordering::Less => Some(&self.frozen_segments[seg_idx]),
            std::cmp::Ordering::Equal => self.active_tail.as_ref(),
            std::cmp::Ordering::Greater => None,
        }
    }

    /// Iterates `(seg_idx, segment)` across all frozen segments and the optional active tail.
    pub fn iter_segments(&self) -> impl Iterator<Item = (usize, &Arc<FrozenSegment>)> {
        self.frozen_segments.iter().enumerate().chain(
            self.active_tail
                .iter()
                .map(|t| (self.frozen_segments.len(), t)),
        )
    }

    /// Looks up a single indexed row by its global `row_id: u32` in O(1).
    #[must_use]
    pub fn get_row(&self, row_id: u32) -> Option<IndexedRowRef<'_>> {
        let idx = row_id as usize;
        let seg_idx = idx / SEGMENT_CAPACITY;
        let local_row = idx % SEGMENT_CAPACITY;
        self.segment(seg_idx)?.row(local_row)
    }
}

/// Incremental writer-side builder maintaining frozen segments and the mutable tail.
#[derive(Debug)]
pub(crate) struct LiveIndexBuilder {
    frozen_segments: Vec<Arc<FrozenSegment>>,
    tail: SegmentBuilder,
    dir_registry: DirRegistry,
    format_dict: StringDict,
    source_dict: StringDict,
    category_dict: StringDict,
    detector_meta: HashMap<DetectorId, (u16, Severity)>,
    total_rows: u32,
    generation: u64,
    dirty: bool,
    last_publish_at: Instant,
}

impl LiveIndexBuilder {
    pub(crate) fn new(detector_manifest: &[DetectorManifestEntry]) -> Result<Self, SinkError> {
        let mut category_dict = StringDict::new();
        let detector_meta = build_detector_meta(detector_manifest, &mut category_dict)?;
        Ok(Self {
            frozen_segments: Vec::new(),
            tail: SegmentBuilder::new(0),
            dir_registry: DirRegistry::new(),
            format_dict: StringDict::new(),
            source_dict: StringDict::new(),
            category_dict,
            detector_meta,
            total_rows: 0,
            generation: 0,
            dirty: false,
            last_publish_at: Instant::now(),
        })
    }

    pub(crate) fn from_snapshot(
        snapshot: &IndexSnapshot,
        detector_manifest: &[DetectorManifestEntry],
    ) -> Result<Self, SinkError> {
        let mut category_dict = (*snapshot.category_dict).clone();
        let detector_meta = build_detector_meta(detector_manifest, &mut category_dict)?;
        let frozen_segments = snapshot.frozen_segments.clone();
        let tail = match &snapshot.active_tail {
            Some(tail) => SegmentBuilder::from_frozen(tail),
            None => SegmentBuilder::new(
                u32::try_from(frozen_segments.len())
                    .map_err(|_| SinkError::Io(String::from("segment count exceeds u32")))?,
            ),
        };
        Ok(Self {
            frozen_segments,
            tail,
            dir_registry: (*snapshot.dir_registry).clone(),
            format_dict: (*snapshot.format_dict).clone(),
            source_dict: (*snapshot.source_dict).clone(),
            category_dict,
            detector_meta,
            total_rows: snapshot.total_rows,
            generation: snapshot.generation,
            dirty: false,
            last_publish_at: Instant::now(),
        })
    }

    pub(crate) fn rebuild_from_wal_records(
        records: &[WalRecord],
        detector_manifest: &[DetectorManifestEntry],
    ) -> Result<Self, SinkError> {
        let mut builder = Self::new(detector_manifest)?;
        let mut seen_indexed_objects = HashSet::new();
        for record in records {
            builder.apply_wal_record(record, &mut seen_indexed_objects)?;
        }
        Ok(builder)
    }

    pub(crate) fn apply_wal_record(
        &mut self,
        record: &WalRecord,
        seen_indexed_objects: &mut HashSet<u64>,
    ) -> Result<(), SinkError> {
        if let WalRecord::ObjectCheckpoint { summary, .. } = record {
            if summary.status.is_indexed() {
                if seen_indexed_objects.insert(summary.object_id) {
                    let _ = self.push_object(summary)?;
                }
            } else if !seen_indexed_objects.contains(&summary.object_id) {
                let _ = self.push_object(summary)?;
            }
        }
        Ok(())
    }

    /// Validates that `summary` can be pushed without exceeding dictionary or segment limits,
    /// without allocating any temporary `HashSet`s.
    pub(crate) fn validate_push_object(
        &self,
        summary: &ObjectScanSummary,
    ) -> Result<(), SinkError> {
        if !summary.status.is_indexed() {
            return Ok(());
        }
        if let Some(fmt) = summary.format.as_deref() {
            self.format_dict.ensure_can_intern(fmt)?;
        }
        if let Some(src) = summary.source_id.as_deref() {
            self.source_dict.ensure_can_intern(src)?;
        }
        let cur_len = self.tail.len();
        if cur_len >= SEGMENT_CAPACITY {
            return Err(SinkError::Io(String::from(
                "SegmentBuilder is already full",
            )));
        }
        self.tail
            .uri_bytes_len()
            .checked_add(summary.uri.len())
            .filter(|&n| u32::try_from(n).is_ok())
            .ok_or_else(|| SinkError::Io(String::from("segment uri_bytes exceeded u32::MAX")))?;
        self.tail
            .detector_ids_len()
            .checked_add(summary.detector_ids.len())
            .filter(|&n| u32::try_from(n).is_ok())
            .ok_or_else(|| SinkError::Io(String::from("segment detector_ids exceeded u32::MAX")))?;
        if cur_len + 1 >= SEGMENT_CAPACITY {
            let frozen_count = self
                .frozen_segments
                .len()
                .checked_add(1)
                .ok_or_else(|| SinkError::Io(String::from("segment count exceeds u32")))?;
            u32::try_from(frozen_count)
                .map_err(|_| SinkError::Io(String::from("segment count exceeds u32")))?;
        }
        Ok(())
    }

    /// Cumulatively validates that all newly indexed summaries in a batch can be pushed
    /// without exceeding `StringDict` or `SegmentBuilder` limits (including segment rollover).
    pub(crate) fn validate_push_batch<'a, I>(&self, summaries: I) -> Result<(), SinkError>
    where
        I: IntoIterator<Item = &'a ObjectScanSummary>,
    {
        let mut new_formats: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut new_sources: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut cur_len = self.tail.len();
        let mut cur_uri_bytes = self.tail.uri_bytes_len();
        let mut cur_det_ids = self.tail.detector_ids_len();
        let mut frozen_count = self.frozen_segments.len();

        for summary in summaries {
            if !summary.status.is_indexed() {
                continue;
            }
            if let Some(fmt) = summary.format.as_deref()
                && self.format_dict.id_of(fmt).is_none()
                && new_formats.insert(fmt)
                && self.format_dict.as_slice().len() + new_formats.len()
                    > usize::from(UNSET_DICT_ID)
            {
                return Err(SinkError::Io(String::from(
                    "StringDict capacity exceeded (max 65535 distinct values)",
                )));
            }
            if let Some(src) = summary.source_id.as_deref()
                && self.source_dict.id_of(src).is_none()
                && new_sources.insert(src)
                && self.source_dict.as_slice().len() + new_sources.len()
                    > usize::from(UNSET_DICT_ID)
            {
                return Err(SinkError::Io(String::from(
                    "StringDict capacity exceeded (max 65535 distinct values)",
                )));
            }
            if cur_len >= SEGMENT_CAPACITY {
                return Err(SinkError::Io(String::from(
                    "SegmentBuilder is already full",
                )));
            }
            let next_uri_bytes = cur_uri_bytes
                .checked_add(summary.uri.len())
                .filter(|&n| u32::try_from(n).is_ok())
                .ok_or_else(|| {
                    SinkError::Io(String::from("segment uri_bytes exceeded u32::MAX"))
                })?;
            let next_det_ids = cur_det_ids
                .checked_add(summary.detector_ids.len())
                .filter(|&n| u32::try_from(n).is_ok())
                .ok_or_else(|| {
                    SinkError::Io(String::from("segment detector_ids exceeded u32::MAX"))
                })?;
            cur_len += 1;
            cur_uri_bytes = next_uri_bytes;
            cur_det_ids = next_det_ids;
            if cur_len >= SEGMENT_CAPACITY {
                frozen_count = frozen_count
                    .checked_add(1)
                    .ok_or_else(|| SinkError::Io(String::from("segment count exceeds u32")))?;
                u32::try_from(frozen_count)
                    .map_err(|_| SinkError::Io(String::from("segment count exceeds u32")))?;
                cur_len = 0;
                cur_uri_bytes = 0;
                cur_det_ids = 0;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn format_dict_intern_for_test(&mut self, value: &str) -> Result<u16, SinkError> {
        self.format_dict.intern(value)
    }

    /// Records a newly committed [`ObjectScanSummary`].
    ///
    /// Returns `Ok(true)` if a new `IndexSnapshot` should be published now (either because
    /// a `65 536`-row segment just froze or because [`LIVE_PUBLISH_INTERVAL`] elapsed).
    pub(crate) fn push_object(&mut self, summary: &ObjectScanSummary) -> Result<bool, SinkError> {
        self.validate_push_object(summary)?;
        self.push_object_validated(summary)
    }

    /// Records a [`ObjectScanSummary`] whose batch has already passed cumulative pre-validation.
    pub(crate) fn push_object_validated(
        &mut self,
        summary: &ObjectScanSummary,
    ) -> Result<bool, SinkError> {
        let dir_id = self.dir_registry.record_object(
            &summary.uri,
            summary.status,
            summary.total_bytes,
            summary.occurrence_count,
        );
        self.dirty = true;

        let mut froze_segment = false;
        if summary.status.is_indexed() {
            let format_id = match summary.format.as_deref() {
                Some(fmt) => self.format_dict.intern(fmt)?,
                None => UNSET_DICT_ID,
            };
            let source_id = match summary.source_id.as_deref() {
                Some(src) => self.source_dict.intern(src)?,
                None => UNSET_DICT_ID,
            };

            let _row_id =
                self.tail
                    .push_row(summary, dir_id, format_id, source_id, &self.detector_meta)?;
            self.total_rows = self.total_rows.saturating_add(1);

            if self.tail.is_full() {
                let next_seg_idx = u32::try_from(self.frozen_segments.len() + 1)
                    .map_err(|_| SinkError::Io(String::from("segment count exceeds u32")))?;
                let full_tail =
                    std::mem::replace(&mut self.tail, SegmentBuilder::new(next_seg_idx));
                self.frozen_segments.push(Arc::new(full_tail.freeze()));
                froze_segment = true;
            }
        }

        Ok(froze_segment || self.last_publish_at.elapsed() >= LIVE_PUBLISH_INTERVAL)
    }

    #[must_use]
    pub(crate) const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub(crate) const fn current_generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn build_snapshot(&mut self) -> IndexSnapshot {
        self.dir_registry.ensure_euler();
        self.generation = self.generation.saturating_add(1);
        self.dirty = false;
        self.last_publish_at = Instant::now();

        let active_tail = if self.tail.is_empty() {
            None
        } else {
            Some(Arc::new(self.tail.to_frozen_snapshot()))
        };

        IndexSnapshot {
            frozen_segments: self.frozen_segments.clone(),
            active_tail,
            dir_registry: Arc::new(self.dir_registry.clone()),
            format_dict: Arc::new(self.format_dict.clone()),
            source_dict: Arc::new(self.source_dict.clone()),
            category_dict: Arc::new(self.category_dict.clone()),
            total_rows: self.total_rows,
            generation: self.generation,
        }
    }
}

fn build_detector_meta(
    detector_manifest: &[DetectorManifestEntry],
    category_dict: &mut StringDict,
) -> Result<HashMap<DetectorId, (u16, Severity)>, SinkError> {
    let mut map = HashMap::with_capacity(detector_manifest.len());
    for entry in detector_manifest {
        let cat_id = if entry.category.is_empty() {
            UNSET_DICT_ID
        } else {
            category_dict.intern(&entry.category)?
        };
        map.insert(entry.detector_id, (cat_id, entry.severity));
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use ads_sink::{ObjectScanSummary, ObjectStatus};

    use super::*;

    #[test]
    fn push_object_validates_before_mutating_dir_registry_dicts_or_dirty() {
        let mut builder = LiveIndexBuilder::new(&[]).expect("builder");
        for i in 0..u16::MAX as usize {
            builder
                .source_dict
                .intern(&format!("src_{i}"))
                .expect("intern source");
        }
        assert!(!builder.is_dirty());
        let initial_nodes = builder.dir_registry.len();
        let initial_objects = builder.dir_registry.root().total_objects;
        let initial_formats = builder.format_dict.len();
        let initial_sources = builder.source_dict.len();

        let mut summary =
            ObjectScanSummary::new(1, "file:///atomic/fail/a.txt", ObjectStatus::Affected);
        summary.format = Some(String::from("new_format_must_not_intern"));
        summary.source_id = Some(String::from("src_overflow"));

        assert!(builder.validate_push_object(&summary).is_err());
        assert!(builder.push_object(&summary).is_err());

        assert!(!builder.is_dirty());
        assert_eq!(builder.dir_registry.len(), initial_nodes);
        assert_eq!(builder.dir_registry.root().total_objects, initial_objects);
        assert_eq!(builder.format_dict.len(), initial_formats);
        assert_eq!(builder.source_dict.len(), initial_sources);
        assert_eq!(builder.total_rows, 0);

        // Existing source_id still validates and succeeds.
        summary.source_id = Some(String::from("src_0"));
        assert!(builder.validate_push_object(&summary).is_ok());
        assert!(builder.push_object(&summary).is_ok());
        assert!(builder.is_dirty());
        assert_eq!(builder.total_rows, 1);
    }
}

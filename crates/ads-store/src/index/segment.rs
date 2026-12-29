//! Segmented `SoA` + `RoaringBitmap` storage (`FrozenSegment`, `SEGMENT_CAPACITY = 65_536`) and string dictionaries.

use std::collections::{BTreeMap, HashMap};

use ads_sink::{ErrorKind, ObjectScanSummary, ObjectStatus, SinkError, SkipReason};
use ads_types::{DetectorId, ObjectFlags, Severity};
use roaring::RoaringBitmap;

/// Fixed row capacity of each frozen segment (`65 536` rows).
///
/// Global `row_id: u32 = seg_idx * 65_536 + local_row`, matching `StoredDistinctValue.object_row_ids` 1:1.
pub const SEGMENT_CAPACITY: usize = 65_536;

/// Sentinel dictionary ID representing `None` / absent string attribute (`u16::MAX`).
pub const UNSET_DICT_ID: u16 = u16::MAX;

/// Dense string interner mapping `String <-> u16` (`0..=65_534`, reserving `u16::MAX` as unset).
#[derive(Debug, Clone, Default)]
pub struct StringDict {
    strings: Vec<String>,
    lookup: HashMap<String, u16>,
}

impl PartialEq for StringDict {
    fn eq(&self, other: &Self) -> bool {
        self.strings == other.strings
    }
}

impl Eq for StringDict {}

impl StringDict {
    /// Creates an empty [`StringDict`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconstructs a [`StringDict`] from persisted dictionary strings.
    pub fn from_vec(strings: Vec<String>) -> Result<Self, SinkError> {
        if strings.len() > usize::from(UNSET_DICT_ID) {
            return Err(SinkError::Io(String::from(
                "StringDict exceeds maximum 65535 entries",
            )));
        }
        let mut lookup = HashMap::with_capacity(strings.len());
        for (idx, s) in strings.iter().enumerate() {
            let id = u16::try_from(idx)
                .map_err(|_| SinkError::Io(String::from("StringDict index exceeds u16")))?;
            if lookup.insert(s.clone(), id).is_some() {
                return Err(SinkError::Io(format!(
                    "duplicate entry '{s}' in StringDict"
                )));
            }
        }
        Ok(Self { strings, lookup })
    }

    /// Checks whether `value` can be interned without exceeding `StringDict` capacity.
    pub(crate) fn ensure_can_intern(&self, value: &str) -> Result<(), SinkError> {
        if !self.lookup.contains_key(value) && self.strings.len() >= usize::from(UNSET_DICT_ID) {
            return Err(SinkError::Io(String::from(
                "StringDict capacity exceeded (max 65535 distinct values)",
            )));
        }
        Ok(())
    }

    /// Interns `value`, returning its dense `u16` identifier.
    pub fn intern(&mut self, value: &str) -> Result<u16, SinkError> {
        if let Some(&id) = self.lookup.get(value) {
            return Ok(id);
        }
        self.ensure_can_intern(value)?;
        let id = u16::try_from(self.strings.len())
            .map_err(|_| SinkError::Io(String::from("StringDict index exceeds u16")))?;
        let owned = String::from(value);
        self.strings.push(owned.clone());
        self.lookup.insert(owned, id);
        Ok(id)
    }

    /// Returns the string for `id`, or `None` if `id == UNSET_DICT_ID` or out of bounds.
    #[must_use]
    pub fn get(&self, id: u16) -> Option<&str> {
        if id == UNSET_DICT_ID {
            return None;
        }
        self.strings.get(usize::from(id)).map(String::as_str)
    }

    /// Looks up the dictionary ID for `value`, if present.
    #[must_use]
    pub fn id_of(&self, value: &str) -> Option<u16> {
        self.lookup.get(value).copied()
    }

    /// Returns all interned strings in ID order (`0..len`).
    #[must_use]
    pub fn as_slice(&self) -> &[String] {
        &self.strings
    }

    /// Returns the number of interned strings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.strings.len()
    }

    /// Returns `true` if the dictionary is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }
}

/// Borrowed view of a single indexed row inside a [`FrozenSegment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRowRef<'a> {
    /// Global dense `RowId` (`u32`).
    pub row_id: u32,
    /// Runtime `object_id`.
    pub object_id: u64,
    /// Canonical object URI.
    pub uri: &'a str,
    /// Directory node ID in [`crate::DirRegistry`].
    pub dir_id: u32,
    /// Object size in bytes.
    pub size: u64,
    /// Total finding occurrences in this object.
    pub finding_count: u64,
    /// Terminal status (`Affected | Skipped | Errored`).
    pub status: ObjectStatus,
    /// Highest severity observed in this object, if any.
    pub max_severity: Option<Severity>,
    /// Dictionary ID in `IndexSnapshot::format_dict` (`UNSET_DICT_ID` if absent).
    pub format_id: u16,
    /// Dictionary ID in `IndexSnapshot::source_dict` (`UNSET_DICT_ID` if absent).
    pub source_id: u16,
    /// Object flags (`FAST_SCANNED`, `LOCATORS_TRUNCATED`, ...).
    pub object_flags: ObjectFlags,
    /// Error kind if `status == ObjectStatus::Errored`.
    pub error_kind: Option<ErrorKind>,
    /// Skip reason if `status == ObjectStatus::Skipped`.
    pub skip_reason: Option<&'a SkipReason>,
    /// Detector IDs that matched this object.
    pub detector_ids: &'a [DetectorId],
}

/// Immutable `SoA` + per-segment `RoaringBitmap` segment of up to `65 536` indexed objects.
#[derive(Debug, Clone, PartialEq)]
pub struct FrozenSegment {
    /// Zero-based segment index (`global_row_id = seg_idx * 65_536 + local_row`).
    pub seg_idx: u32,
    /// Number of rows stored in this segment (`<= 65_536`).
    pub len: u32,
    /// Runtime `object_id` column.
    pub object_ids: Vec<u64>,
    /// Flat UTF-8 arena containing concatenated URIs.
    pub uri_bytes: Vec<u8>,
    /// Byte offsets into `uri_bytes` (length `len + 1`).
    pub uri_offsets: Vec<u32>,
    /// Directory IDs into `DirRegistry` (length `len`).
    pub dir_ids: Vec<u32>,
    /// Object sizes in bytes (length `len`).
    pub sizes: Vec<u64>,
    /// Finding occurrence counts per object (length `len`).
    pub finding_counts: Vec<u64>,
    /// Terminal statuses (`Affected | Skipped | Errored`, length `len`).
    pub statuses: Vec<ObjectStatus>,
    /// Maximum severity per object (length `len`).
    pub max_severities: Vec<Option<Severity>>,
    /// Format dictionary IDs (`UNSET_DICT_ID` when absent, length `len`).
    pub format_ids: Vec<u16>,
    /// Source dictionary IDs (`UNSET_DICT_ID` when absent, length `len`).
    pub source_ids: Vec<u16>,
    /// Object flags per row (length `len`).
    pub object_flags: Vec<ObjectFlags>,
    /// Error kinds per row (length `len`).
    pub error_kinds: Vec<Option<ErrorKind>>,
    /// Skip reasons per row (length `len`).
    pub skip_reasons: Vec<Option<SkipReason>>,
    /// Flat concatenated detector lists across all rows in this segment.
    pub detector_ids: Vec<DetectorId>,
    /// Offsets into `detector_ids` (length `len + 1`).
    pub detector_offsets: Vec<u32>,
    /// Local row (`0..len`) bitmap indexed by `DetectorId` (supports `0..65_535`).
    pub by_detector: BTreeMap<DetectorId, RoaringBitmap>,
    /// Local row (`0..len`) bitmap indexed by `category_dict` ID.
    pub by_category: BTreeMap<u16, RoaringBitmap>,
    /// Local row (`0..len`) bitmaps indexed by all severities present (`[Low, Medium, High, Critical]`).
    pub by_severity: [RoaringBitmap; 4],
    /// Local row (`0..len`) bitmap indexed by `max_severity`.
    pub by_max_severity: BTreeMap<Severity, RoaringBitmap>,
    /// Local row (`0..len`) bitmap indexed by `format_dict` ID.
    pub by_format: BTreeMap<u16, RoaringBitmap>,
    /// Local row (`0..len`) bitmap indexed by `source_dict` ID.
    pub by_source: BTreeMap<u16, RoaringBitmap>,
    /// Local row (`0..len`) bitmap indexed by `ObjectStatus`.
    pub by_status: BTreeMap<ObjectStatus, RoaringBitmap>,
    /// Local row (`0..len`) bitmap indexed by `dir_id`.
    pub by_dir: BTreeMap<u32, RoaringBitmap>,
    /// In-memory local row (`0..len`) bitmaps indexed by `ObjectFlags` bits `0..4`
    /// (`LOCATORS_TRUNCATED`, `FAST_SCANNED`, `HAS_UNVERIFIED_FINDINGS`, `DIGITALLY_SIGNED`).
    pub by_object_flags: [RoaringBitmap; 4],
}

impl FrozenSegment {
    fn new_empty(seg_idx: u32) -> Self {
        Self {
            seg_idx,
            len: 0,
            object_ids: Vec::new(),
            uri_bytes: Vec::new(),
            uri_offsets: vec![0],
            dir_ids: Vec::new(),
            sizes: Vec::new(),
            finding_counts: Vec::new(),
            statuses: Vec::new(),
            max_severities: Vec::new(),
            format_ids: Vec::new(),
            source_ids: Vec::new(),
            object_flags: Vec::new(),
            error_kinds: Vec::new(),
            skip_reasons: Vec::new(),
            detector_ids: Vec::new(),
            detector_offsets: vec![0],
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
            by_object_flags: [
                RoaringBitmap::new(),
                RoaringBitmap::new(),
                RoaringBitmap::new(),
                RoaringBitmap::new(),
            ],
        }
    }

    /// Number of indexed rows in this segment (`<= 65_536`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns `true` if this segment contains zero rows.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Computes the global `row_id: u32` for a `local_row` within this segment.
    #[must_use]
    pub const fn global_row_id(&self, local_row: u32) -> u32 {
        #[allow(clippy::cast_possible_truncation)]
        let cap = SEGMENT_CAPACITY as u32;
        self.seg_idx.saturating_mul(cap).saturating_add(local_row)
    }

    /// Returns the URI slice for `local_row`, or `None` if out of bounds.
    #[must_use]
    pub fn uri(&self, local_row: usize) -> Option<&str> {
        if local_row >= self.len as usize {
            return None;
        }
        let start = self.uri_offsets[local_row] as usize;
        let end = self.uri_offsets[local_row + 1] as usize;
        std::str::from_utf8(&self.uri_bytes[start..end]).ok()
    }

    /// Returns the slice of [`DetectorId`]s for `local_row`.
    #[must_use]
    pub fn detectors(&self, local_row: usize) -> &[DetectorId] {
        if local_row >= self.len as usize {
            return &[];
        }
        let start = self.detector_offsets[local_row] as usize;
        let end = self.detector_offsets[local_row + 1] as usize;
        &self.detector_ids[start..end]
    }

    /// Returns the per-segment [`RoaringBitmap`] for a given [`Severity`].
    #[must_use]
    pub const fn by_severity(&self, severity: Severity) -> &RoaringBitmap {
        &self.by_severity[severity_slot(severity)]
    }

    /// Returns a borrowed view of row `local_row`, or `None` if out of bounds.
    #[must_use]
    pub fn row(&self, local_row: usize) -> Option<IndexedRowRef<'_>> {
        if local_row >= self.len as usize {
            return None;
        }
        let local_u32 = u32::try_from(local_row).ok()?;
        let uri = self.uri(local_row)?;
        Some(IndexedRowRef {
            row_id: self.global_row_id(local_u32),
            object_id: self.object_ids[local_row],
            uri,
            dir_id: self.dir_ids[local_row],
            size: self.sizes[local_row],
            finding_count: self.finding_counts[local_row],
            status: self.statuses[local_row],
            max_severity: self.max_severities[local_row],
            format_id: self.format_ids[local_row],
            source_id: self.source_ids[local_row],
            object_flags: self.object_flags[local_row],
            error_kind: self.error_kinds[local_row],
            skip_reason: self.skip_reasons[local_row].as_ref(),
            detector_ids: self.detectors(local_row),
        })
    }
}

/// Mutable builder for the currently active tail segment (`< 65_536` rows).
#[derive(Debug, Clone)]
pub(crate) struct SegmentBuilder {
    inner: FrozenSegment,
}

impl SegmentBuilder {
    pub(crate) fn new(seg_idx: u32) -> Self {
        Self {
            inner: FrozenSegment::new_empty(seg_idx),
        }
    }

    pub(crate) fn from_frozen(frozen: &FrozenSegment) -> Self {
        Self {
            inner: frozen.clone(),
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.inner.len as usize
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.inner.len == 0
    }

    pub(crate) const fn is_full(&self) -> bool {
        self.inner.len as usize >= SEGMENT_CAPACITY
    }

    pub(crate) fn uri_bytes_len(&self) -> usize {
        self.inner.uri_bytes.len()
    }

    pub(crate) fn detector_ids_len(&self) -> usize {
        self.inner.detector_ids.len()
    }

    fn checked_row_ends(&self, summary: &ObjectScanSummary) -> Result<(u32, u32), SinkError> {
        if self.inner.len as usize >= SEGMENT_CAPACITY {
            return Err(SinkError::Io(String::from(
                "SegmentBuilder is already full",
            )));
        }
        let uri_end = self
            .inner
            .uri_bytes
            .len()
            .checked_add(summary.uri.len())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| SinkError::Io(String::from("segment uri_bytes exceeded u32::MAX")))?;
        let det_end = self
            .inner
            .detector_ids
            .len()
            .checked_add(summary.detector_ids.len())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| SinkError::Io(String::from("segment detector_ids exceeded u32::MAX")))?;
        Ok((uri_end, det_end))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_row(
        &mut self,
        summary: &ObjectScanSummary,
        dir_id: u32,
        format_id: u16,
        source_id: u16,
        detector_meta: &HashMap<DetectorId, (u16, Severity)>,
    ) -> Result<u32, SinkError> {
        let local_row = self.inner.len;
        let (new_uri_end, new_det_end) = self.checked_row_ends(summary)?;
        let uri_bytes = summary.uri.as_bytes();

        self.inner.object_ids.push(summary.object_id);
        self.inner.uri_bytes.extend_from_slice(uri_bytes);
        self.inner.uri_offsets.push(new_uri_end);
        self.inner.dir_ids.push(dir_id);
        self.inner.sizes.push(summary.total_bytes);
        self.inner.finding_counts.push(summary.occurrence_count);
        self.inner.statuses.push(summary.status);
        self.inner.max_severities.push(summary.max_severity);
        self.inner.format_ids.push(format_id);
        self.inner.source_ids.push(source_id);
        self.inner.object_flags.push(summary.object_flags);
        self.inner.error_kinds.push(summary.error_kind);
        self.inner.skip_reasons.push(summary.skip_reason.clone());
        self.inner
            .detector_ids
            .extend_from_slice(&summary.detector_ids);
        self.inner.detector_offsets.push(new_det_end);

        self.inner
            .by_status
            .entry(summary.status)
            .or_default()
            .insert(local_row);
        self.inner
            .by_dir
            .entry(dir_id)
            .or_default()
            .insert(local_row);

        insert_object_flags(
            &mut self.inner.by_object_flags,
            summary.object_flags,
            local_row,
        );

        if format_id != UNSET_DICT_ID {
            self.inner
                .by_format
                .entry(format_id)
                .or_default()
                .insert(local_row);
        }
        if source_id != UNSET_DICT_ID {
            self.inner
                .by_source
                .entry(source_id)
                .or_default()
                .insert(local_row);
        }
        if let Some(max_sev) = summary.max_severity {
            self.inner
                .by_max_severity
                .entry(max_sev)
                .or_default()
                .insert(local_row);
            self.inner.by_severity[severity_slot(max_sev)].insert(local_row);
        }

        for &det_id in &summary.detector_ids {
            self.inner
                .by_detector
                .entry(det_id)
                .or_default()
                .insert(local_row);
            if let Some(&(cat_id, sev)) = detector_meta.get(&det_id) {
                if cat_id != UNSET_DICT_ID {
                    self.inner
                        .by_category
                        .entry(cat_id)
                        .or_default()
                        .insert(local_row);
                }
                self.inner.by_severity[severity_slot(sev)].insert(local_row);
            }
        }

        self.inner.len = local_row + 1;
        Ok(self.inner.global_row_id(local_row))
    }

    /// Consumes the builder into an immutable [`FrozenSegment`] without copying data.
    pub(crate) fn freeze(self) -> FrozenSegment {
        self.inner
    }

    /// Clones the partial tail into a frozen snapshot.
    pub(crate) fn to_frozen_snapshot(&self) -> FrozenSegment {
        self.inner.clone()
    }
}

pub(crate) fn insert_object_flags(
    by_object_flags: &mut [RoaringBitmap; 4],
    flags: ObjectFlags,
    local_row: u32,
) {
    let bits = flags.bits();
    if bits != 0 {
        for (bit, bmp) in by_object_flags.iter_mut().enumerate() {
            if (bits & (1u32 << bit)) != 0 {
                bmp.insert(local_row);
            }
        }
    }
}

const fn severity_slot(sev: Severity) -> usize {
    match sev {
        Severity::Low => 0,
        Severity::Medium => 1,
        Severity::High => 2,
        Severity::Critical => 3,
    }
}

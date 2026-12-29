//! Built-in Stage A analytical operators (`< 5 ms` in release on `100 000` objects)
//! and cross-scan diff (`diff_scans`) over [`crate::IndexSnapshot`] and `distinct/`.

pub mod diff;
pub mod query;
pub mod types;

use ads_sink::{ScanLifecycleState, SinkError};
use ads_types::{DetectorId, Hmac256};
use roaring::RoaringBitmap;

use crate::index::IndexSnapshot;
use crate::store::ScanStore;

pub use diff::{diff_scans, diff_scans_with_options};
pub use query::{
    query_cooccurrence_matrix_in_snapshot, query_detector_format_heatmap_in_snapshot,
    query_detector_intersection_in_snapshot, query_objects_in_snapshot, query_treemap_in_snapshot,
};
pub use types::{
    CooccurrenceMatrix, CooccurrencePair, DEFAULT_INTERSECTION_SAMPLE_LIMIT, DetectorFormatHeatmap,
    DiffOptions, FacetCounts, HeatmapCell, IntersectionResult, ObjectFilter, ObjectPageRequest,
    ObjectPageResponse, ObjectRow, ObjectSort, PathDiff, PathDiffItem, PersistingLeakEntry,
    PersistingPathDiff, ScanDiff, TreemapNode, TreemapResult, ValueDiff, ValueDiffStatus,
    ValueLeakEntry,
};

impl ScanStore {
    fn resolve_value_hmac_rows(&self, filter: Option<&ObjectFilter>) -> Option<RoaringBitmap> {
        let hmac = filter?.value_hmac.as_ref()?;
        if self.meta().status != ScanLifecycleState::Completed {
            return Some(RoaringBitmap::new());
        }
        let Ok(entries) = self.lookup_distinct_value(hmac) else {
            return Some(RoaringBitmap::new());
        };
        let mut combined = RoaringBitmap::new();
        for entry in &entries {
            combined |= &entry.object_row_ids;
        }
        Some(combined)
    }

    /// Queries indexed objects with faceted filtering, partial top-K sorting, scroll anchoring,
    /// and optional disjunctive facet counts.
    #[must_use]
    pub fn query_objects(&self, request: &ObjectPageRequest) -> ObjectPageResponse {
        let snapshot = self.live_index_snapshot();
        let value_hmac_rows = self.resolve_value_hmac_rows(Some(&request.filter));
        if let Some(ref rows) = value_hmac_rows
            && rows.is_empty()
        {
            return ObjectPageResponse {
                rows: Vec::new(),
                total_matches: 0,
                offset: request.offset,
                limit: request.limit,
                anchor_index: None,
                facets: request.include_facets.then(FacetCounts::default),
                snapshot_generation: snapshot.generation,
            };
        }
        let remediation_counts = self.remediation_counts_snapshot();
        query::query_objects_in_snapshot_with_context(
            &snapshot,
            request,
            value_hmac_rows.as_ref(),
            |object_id| remediation_counts.get(&object_id).copied().unwrap_or(0),
        )
    }

    /// Computes a directory treemap from `root_dir_id` (default `0`) up to `max_depth`.
    ///
    /// When `filter` is `None` or empty, returns precomputed subtree counters from `DirRegistry`
    /// (including `Clean` objects). When `filter` is active, aggregates matching `LiveObjectIndex`
    /// rows and rolls them up through the directory tree.
    #[must_use]
    pub fn query_treemap(
        &self,
        root_dir_id: Option<u32>,
        max_depth: usize,
        filter: Option<&ObjectFilter>,
    ) -> TreemapResult {
        self.query_treemap_limited(root_dir_id, max_depth, None, filter)
    }

    /// Computes a directory treemap bounded by an optional maximum node `limit`.
    #[must_use]
    pub fn query_treemap_limited(
        &self,
        root_dir_id: Option<u32>,
        max_depth: usize,
        limit: Option<usize>,
        filter: Option<&ObjectFilter>,
    ) -> TreemapResult {
        let snapshot = self.live_index_snapshot();
        let value_hmac_rows = self.resolve_value_hmac_rows(filter);
        query::query_treemap_in_snapshot_with_hmac_rows(
            &snapshot,
            root_dir_id,
            max_depth,
            limit,
            filter,
            value_hmac_rows.as_ref(),
        )
    }

    /// Computes a non-zero `detector x format` object count heatmap.
    #[must_use]
    pub fn query_detector_format_heatmap(
        &self,
        filter: Option<&ObjectFilter>,
    ) -> DetectorFormatHeatmap {
        let snapshot = self.live_index_snapshot();
        let meta = self.meta();
        let value_hmac_rows = self.resolve_value_hmac_rows(filter);
        query::query_detector_format_heatmap_in_snapshot_with_hmac_rows(
            &snapshot,
            &meta.detector_manifest,
            filter,
            value_hmac_rows.as_ref(),
        )
    }

    /// Computes the exact `AND` intersection across `detectors` with default sample limit (`100`).
    #[must_use]
    pub fn query_detector_intersection(
        &self,
        detectors: &[DetectorId],
        filter: Option<&ObjectFilter>,
    ) -> IntersectionResult {
        self.query_detector_intersection_with_limit(
            detectors,
            filter,
            DEFAULT_INTERSECTION_SAMPLE_LIMIT,
        )
    }

    /// Computes the exact `AND` intersection across `detectors` with a custom `sample_limit`.
    #[must_use]
    pub fn query_detector_intersection_with_limit(
        &self,
        detectors: &[DetectorId],
        filter: Option<&ObjectFilter>,
        sample_limit: usize,
    ) -> IntersectionResult {
        let snapshot = self.live_index_snapshot();
        let value_hmac_rows = self.resolve_value_hmac_rows(filter);
        query::query_detector_intersection_in_snapshot_with_hmac_rows(
            &snapshot,
            detectors,
            filter,
            sample_limit,
            value_hmac_rows.as_ref(),
        )
    }

    /// Computes the top-`top_k` co-occurring detector pairs ordered by shared object count descending.
    #[must_use]
    pub fn query_cooccurrence_matrix(
        &self,
        filter: Option<&ObjectFilter>,
        top_k: usize,
    ) -> CooccurrenceMatrix {
        let snapshot = self.live_index_snapshot();
        let meta = self.meta();
        let value_hmac_rows = self.resolve_value_hmac_rows(filter);
        query::query_cooccurrence_matrix_in_snapshot_with_hmac_rows(
            &snapshot,
            &meta.detector_manifest,
            filter,
            top_k,
            value_hmac_rows.as_ref(),
        )
    }

    /// Looks up all indexed objects containing `value_hmac` via `distinct/p{00..63}.seg`
    /// and O(1) `RowId` indexing into [`crate::IndexSnapshot`].
    pub fn lookup_objects_by_value_hmac(
        &self,
        value_hmac: &Hmac256,
    ) -> Result<Vec<ObjectRow>, SinkError> {
        let distinct_entries = self.lookup_distinct_value(value_hmac)?;
        if distinct_entries.is_empty() {
            return Ok(Vec::new());
        }
        let snapshot = self.live_index_snapshot();
        let remediation_counts = self.remediation_counts_snapshot();
        if distinct_entries.len() == 1 {
            return Ok(materialize_bitmap_rows(
                &distinct_entries[0].object_row_ids,
                &snapshot,
                |object_id| remediation_counts.get(&object_id).copied().unwrap_or(0),
            ));
        }

        let mut combined = RoaringBitmap::new();
        for entry in &distinct_entries {
            combined |= &entry.object_row_ids;
        }
        Ok(materialize_bitmap_rows(&combined, &snapshot, |object_id| {
            remediation_counts.get(&object_id).copied().unwrap_or(0)
        }))
    }
}

fn materialize_bitmap_rows<F>(
    bitmap: &RoaringBitmap,
    snapshot: &IndexSnapshot,
    mut remediation_count_for: F,
) -> Vec<ObjectRow>
where
    F: FnMut(u64) -> u64,
{
    let cap = usize::try_from(bitmap.len())
        .unwrap_or(usize::MAX)
        .min(snapshot.total_rows as usize);
    let mut rows = Vec::with_capacity(cap);
    for row_id in bitmap
        .iter()
        .take_while(|&row_id| row_id < snapshot.total_rows)
    {
        if let Some(row_ref) = snapshot.get_row(row_id) {
            let rem_count = remediation_count_for(row_ref.object_id);
            rows.push(query::materialize_row(&row_ref, snapshot, rem_count));
        }
    }
    rows
}

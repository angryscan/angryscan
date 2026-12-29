//! Public Stage B streaming helpers and export DTOs (with default-off `value_hmac`) for
//! external and M3 [`PostScanExporter`](crate::PostScanExporter) implementations.

pub use crate::dto::{ExportDistinctValueDto, ExportFindingDto, RevealExportStatus};
pub use crate::post_scan::{
    ManifestMetaTable, ResolvedDetectorMeta, VisibleExportCounts, VisibleObjectStats,
    build_export_distinct_dto, build_export_finding_dto, completed_distinct_count,
    compute_visible_export_counts, for_each_affected_finding, for_each_affected_object,
    for_each_scanned_object,
};

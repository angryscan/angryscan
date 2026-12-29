//! Lightweight localized exporters (`JSONL`, `CSV`, `SARIF`, `HTML`, `XLSX`)
//! with external DTOs that structurally exclude `value_hmac`, and an O(1)-RAM
//! streaming [`StreamingExportSink`].

#![forbid(unsafe_code)]

pub mod dto;
pub mod error;
pub mod format_util;
pub mod post_scan;
pub mod stage_b;
pub mod streaming;

pub use dto::{ExportDistinctValueDto, ExportFindingDto, RevealExportStatus};
pub use error::{ExportError, ExportFormat, ExportFormatSelector, StreamExportFormat};
pub use format_util::{
    SarifArtifactLocation, SarifLocation, SarifLogicalLocation, SarifPhysicalLocation, SarifRegion,
    escape_csv_formula, format_locator, format_locator_segments, localized_severity,
    locator_to_sarif_location, percent_encode_sarif_uri, severity_to_sarif_level, write_csv_row,
};
pub use post_scan::{
    ExportGroupBy, ExporterRegistry, PostScanExportOptions, PostScanExporter,
    RevealOnExportContext, VisibleExportCounts, VisibleObjectStats, XLSX_MAX_ROWS_PER_SHEET,
    compute_visible_export_counts, export_scan_to_path, export_scan_to_writer,
};
pub use streaming::{StreamingExportConfig, StreamingExportSink};

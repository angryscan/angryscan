//! Extensible [`PostScanExporter`] trait and thread-safe [`ExporterRegistry`].

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use ads_sink::ScanLifecycleState;
use ads_store::{DistinctStreamError, ScanMeta, ScanStore};
use tempfile::NamedTempFile;

use crate::error::{ExportError, ExportFormatSelector};

use super::{
    ExportGroupBy, PostScanExportOptions, csv, html, jsonl, sarif, validate_export_preconditions,
    xlsx,
};

/// Extensible post-scan report exporter reading from [`ScanStore`].
pub trait PostScanExporter: Send + Sync {
    /// Canonical lowercase format identifier (e.g. `"jsonl"`, `"csv"`, `"parquet"`).
    fn format_id(&self) -> &str;

    /// Returns `true` if the exporter can stream sequentially to a non-seekable `Write` (e.g. stdout),
    /// or `false` when a seekable/file output (`--out <PATH>`) is required (e.g. `xlsx`, `parquet`).
    fn supports_streaming(&self) -> bool;

    /// Exports `store` into `writer` according to `options`.
    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError>;
}

/// Thread-safe registry of [`PostScanExporter`] implementations keyed by lowercase `format_id`.
#[derive(Clone)]
pub struct ExporterRegistry {
    exporters: BTreeMap<String, Arc<dyn PostScanExporter>>,
}

impl Default for ExporterRegistry {
    fn default() -> Self {
        Self::with_builtin_exporters()
    }
}

impl fmt::Debug for ExporterRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExporterRegistry")
            .field("formats", &self.available_formats())
            .finish()
    }
}

impl ExporterRegistry {
    /// Creates an [`ExporterRegistry`] pre-populated with all 5 built-in exporters
    /// (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    #[must_use]
    pub fn with_builtin_exporters() -> Self {
        let mut registry = Self::empty();
        registry.register(Arc::new(JsonlPostScanExporter));
        registry.register(Arc::new(CsvPostScanExporter));
        registry.register(Arc::new(SarifPostScanExporter));
        registry.register(Arc::new(HtmlPostScanExporter));
        registry.register(Arc::new(XlsxPostScanExporter));
        registry
    }

    /// Creates an empty [`ExporterRegistry`] with no registered exporters.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            exporters: BTreeMap::new(),
        }
    }

    /// Registers or replaces an exporter under its normalized lowercase [`PostScanExporter::format_id`].
    pub fn register(&mut self, exporter: Arc<dyn PostScanExporter>) {
        let key = normalize_format_id(exporter.format_id());
        self.exporters.insert(key, exporter);
    }

    /// Looks up a registered exporter by format identifier (case-insensitive).
    #[must_use]
    pub fn get(&self, format_id: &str) -> Option<&Arc<dyn PostScanExporter>> {
        let key = normalize_format_id(format_id);
        self.exporters.get(&key)
    }

    /// Returns the sorted list of registered format identifiers.
    #[must_use]
    pub fn available_formats(&self) -> Vec<String> {
        self.exporters.keys().cloned().collect()
    }

    /// Resolves `selector` and exports `store` into `writer`.
    pub fn export_to_writer(
        &self,
        store: &ScanStore,
        selector: &ExportFormatSelector,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let exporter = self.resolve_exporter(selector)?;
        let _meta = validate_registry_preconditions(store, exporter.format_id(), options)?;
        exporter.export_post_scan(store, writer, options)
    }

    /// Resolves `selector` and atomically exports `store` to `path`.
    pub fn export_to_path(
        &self,
        store: &ScanStore,
        selector: &ExportFormatSelector,
        path: &Path,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let exporter = self.resolve_exporter(selector)?;
        let _meta = validate_registry_preconditions(store, exporter.format_id(), options)?;

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }

        let tmp = NamedTempFile::new_in(parent)?;
        {
            let mut buf_writer = BufWriter::new(tmp.reopen()?);
            exporter.export_post_scan(store, &mut buf_writer, options)?;
            buf_writer.flush()?;
        }
        tmp.as_file().sync_all()?;
        tmp.persist(path)
            .map_err(|err| ExportError::Io(err.error))?;
        Ok(())
    }

    fn resolve_exporter(
        &self,
        selector: &ExportFormatSelector,
    ) -> Result<&Arc<dyn PostScanExporter>, ExportError> {
        let requested = selector.as_str();
        self.get(requested)
            .ok_or_else(|| ExportError::UnsupportedExportFormat {
                format: requested.to_owned(),
                available: self.available_formats(),
            })
    }
}

fn normalize_format_id(format_id: &str) -> String {
    format_id.trim().to_ascii_lowercase()
}

fn validate_registry_preconditions(
    store: &ScanStore,
    format_id: &str,
    options: &PostScanExportOptions<'_>,
) -> Result<ScanMeta, ExportError> {
    let mut check_opts = options.clone();
    // Preserve paused-distinct validation for built-in jsonl/csv while avoiding false
    // rejections when `PostScanExportOptions.format` retains its default value for plugins.
    check_opts.format = match format_id {
        "jsonl" => crate::ExportFormat::Jsonl,
        "csv" => crate::ExportFormat::Csv,
        "sarif" => crate::ExportFormat::Sarif,
        "html" => crate::ExportFormat::Html,
        "xlsx" => crate::ExportFormat::Xlsx,
        _ => {
            let meta = store.meta();
            if options.include_raw_values {
                let _ = validate_export_preconditions(
                    store,
                    &PostScanExportOptions {
                        format: crate::ExportFormat::Sarif,
                        ..check_opts
                    },
                )?;
            }
            if options.group_by == ExportGroupBy::Value
                && meta.status != ScanLifecycleState::Completed
            {
                return Err(ExportError::PausedDistinctUnavailable(
                    DistinctStreamError::NotFinalized,
                ));
            }
            return Ok(meta);
        }
    };
    validate_export_preconditions(store, &check_opts)
}

struct JsonlPostScanExporter;

impl PostScanExporter for JsonlPostScanExporter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn format_id(&self) -> &str {
        "jsonl"
    }

    fn supports_streaming(&self) -> bool {
        true
    }

    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let meta = store.meta();
        jsonl::write_post_scan_jsonl(store, &meta, writer, options)
    }
}

struct CsvPostScanExporter;

impl PostScanExporter for CsvPostScanExporter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn format_id(&self) -> &str {
        "csv"
    }

    fn supports_streaming(&self) -> bool {
        true
    }

    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let meta = store.meta();
        csv::write_post_scan_csv(store, &meta, writer, options)
    }
}

struct SarifPostScanExporter;

impl PostScanExporter for SarifPostScanExporter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn format_id(&self) -> &str {
        "sarif"
    }

    fn supports_streaming(&self) -> bool {
        true
    }

    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let meta = store.meta();
        sarif::write_post_scan_sarif(store, &meta, writer, options)
    }
}

struct HtmlPostScanExporter;

impl PostScanExporter for HtmlPostScanExporter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn format_id(&self) -> &str {
        "html"
    }

    fn supports_streaming(&self) -> bool {
        true
    }

    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let meta = store.meta();
        html::write_post_scan_html(store, &meta, writer, options)
    }
}

struct XlsxPostScanExporter;

impl PostScanExporter for XlsxPostScanExporter {
    #[allow(clippy::unnecessary_literal_bound)]
    fn format_id(&self) -> &str {
        "xlsx"
    }

    fn supports_streaming(&self) -> bool {
        false
    }

    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        let meta = store.meta();
        let tmp_file = tempfile::tempfile()?;
        let mut reader = tmp_file.try_clone()?;
        xlsx::write_post_scan_xlsx(store, &meta, tmp_file, options)?;
        reader.seek(SeekFrom::Start(0))?;
        io::copy(&mut reader, writer)?;
        writer.flush()?;
        Ok(())
    }
}

//! `PluginExporterAdapter`: bridges live Stage B v1.2 exporter runtimes into `ads_export::PostScanExporter`.

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ads_export::stage_b::{
    ManifestMetaTable, build_export_distinct_dto, build_export_finding_dto,
    compute_visible_export_counts, for_each_affected_finding, for_each_scanned_object,
};
use ads_export::{ExportError, PostScanExportOptions, PostScanExporter};
use ads_plugin::{ADS_ERR_RESOURCE_LIMIT, PluginError};
use ads_sink::{ObjectStatus, ScanLifecycleState, SkipReason};
use ads_store::ScanStore;

use crate::types::{
    RuntimeExportDistinct, RuntimeExportFinding, RuntimeExportObject, RuntimeExportObjectStatus,
    RuntimeExportSink,
};

use super::{ADS_ERR_CANCELLED_STATUS, ExporterRuntimeBackend, encode_reveal_status};

/// Adapts a live native/OOP Stage B v1.2 exporter plugin into [`ads_export::PostScanExporter`].
pub struct PluginExporterAdapter {
    format_id: String,
    supports_streaming: bool,
    backend: Arc<dyn ExporterRuntimeBackend>,
}

impl fmt::Debug for PluginExporterAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginExporterAdapter")
            .field("format_id", &self.format_id)
            .field("supports_streaming", &self.supports_streaming)
            .finish_non_exhaustive()
    }
}

impl PluginExporterAdapter {
    /// Creates a [`PluginExporterAdapter`] for `format_id`.
    #[must_use]
    pub fn new(
        format_id: impl Into<String>,
        supports_streaming: bool,
        backend: Arc<dyn ExporterRuntimeBackend>,
    ) -> Self {
        Self {
            format_id: format_id.into(),
            supports_streaming,
            backend,
        }
    }
}

/// Direct streaming sink forwarding plugin `write`/`flush` callbacks straight to `writer`
/// with zero intermediate `Vec<u8>` buffering (important for `finish()`-heavy formats like Parquet).
struct DirectWriteExportSink<'a> {
    writer: &'a mut dyn Write,
    cancel: Option<Arc<AtomicBool>>,
}

impl RuntimeExportSink for DirectWriteExportSink<'_> {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        if self.is_cancelled() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_CANCELLED_STATUS,
                message: String::from("export cancelled"),
            });
        }
        self.writer
            .write_all(data)
            .map_err(|err| PluginError::PluginInvocationFailed {
                status: ADS_ERR_RESOURCE_LIMIT,
                message: err.to_string(),
            })
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        if self.is_cancelled() {
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_CANCELLED_STATUS,
                message: String::from("export cancelled"),
            });
        }
        self.writer
            .flush()
            .map_err(|err| PluginError::PluginInvocationFailed {
                status: ADS_ERR_RESOURCE_LIMIT,
                message: err.to_string(),
            })
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }
}

fn is_export_cancelled(options: &PostScanExportOptions<'_>) -> bool {
    options
        .cancel
        .as_ref()
        .is_some_and(|c| c.load(Ordering::Relaxed))
}

fn cancelled_export_error() -> ExportError {
    ExportError::Io(io::Error::new(
        io::ErrorKind::Interrupted,
        "post-scan export cancelled",
    ))
}

#[allow(clippy::needless_pass_by_value)]
fn map_plugin_export_error(err: PluginError) -> ExportError {
    ExportError::Io(io::Error::other(err.to_string()))
}

impl PostScanExporter for PluginExporterAdapter {
    fn format_id(&self) -> &str {
        &self.format_id
    }

    fn supports_streaming(&self) -> bool {
        self.supports_streaming
    }

    #[allow(clippy::too_many_lines)]
    fn export_post_scan(
        &self,
        store: &ScanStore,
        writer: &mut dyn Write,
        options: &PostScanExportOptions<'_>,
    ) -> Result<(), ExportError> {
        if is_export_cancelled(options) {
            return Err(cancelled_export_error());
        }

        let meta = store.meta();
        let meta_json = serde_json::to_vec(&serde_json::json!({
            "scan_ulid": meta.scan_ulid,
            "tool_version": options.tool_version,
            "include_raw_values": options.include_raw_values,
            "include_value_hmac": options.include_value_hmac,
            "group_by": options.group_by.as_str(),
        }))
        .map_err(|e| ExportError::Io(io::Error::other(e.to_string())))?;

        let sink = Box::new(DirectWriteExportSink {
            writer,
            cancel: options.cancel.clone(),
        });
        let mut session = self
            .backend
            .begin_export(&meta_json, sink, options.cancel.as_deref())
            .map_err(map_plugin_export_error)?;

        let table = ManifestMetaTable::build(&meta, options);

        let body_res: Result<(), ExportError> = (|| {
            let visible = compute_visible_export_counts(store, &meta, &table, options)?;

            // 1. All scanned objects (`Affected`, `Clean`, `Skipped`, `Errored`)
            for_each_scanned_object(store, |row, summary| {
                if is_export_cancelled(options) {
                    return Err(cancelled_export_error());
                }
                let (status, finding_count, distinct_value_count) =
                    match (row.status, visible.as_ref()) {
                        (ObjectStatus::Affected, Some(vis)) => {
                            match vis.per_object.get(&row.object_id) {
                                Some(stats) => (
                                    RuntimeExportObjectStatus::Affected,
                                    stats.finding_count,
                                    stats.distinct_count,
                                ),
                                None => (RuntimeExportObjectStatus::Clean, 0, 0),
                            }
                        }
                        (ObjectStatus::Affected, None) => (
                            RuntimeExportObjectStatus::Affected,
                            row.finding_count,
                            summary.map_or(0, |s| s.distinct_value_count),
                        ),
                        (ObjectStatus::Clean, _) => (
                            RuntimeExportObjectStatus::Clean,
                            row.finding_count,
                            summary.map_or(0, |s| s.distinct_value_count),
                        ),
                        (ObjectStatus::Skipped, _) => (
                            RuntimeExportObjectStatus::Skipped,
                            row.finding_count,
                            summary.map_or(0, |s| s.distinct_value_count),
                        ),
                        (ObjectStatus::Errored, _) => (
                            RuntimeExportObjectStatus::Errored,
                            row.finding_count,
                            summary.map_or(0, |s| s.distinct_value_count),
                        ),
                    };
                let rt_obj = RuntimeExportObject {
                    status,
                    object_id: row.object_id,
                    source_uri: row.uri.clone(),
                    format: row.format.clone(),
                    total_bytes: row.size,
                    finding_count,
                    scanned_bytes: summary.map_or(0, |s| s.scanned_bytes),
                    distinct_value_count,
                    skip_reason: row.skip_reason.as_ref().map(SkipReason::reason_code),
                    error_message: summary.and_then(|s| s.error_message.clone()),
                };
                session
                    .write_object_owned(rt_obj)
                    .map_err(map_plugin_export_error)
            })?;

            // 2. All affected findings (with `value_hmac` strictly opt-in via `options.include_value_hmac`)
            for_each_affected_finding(store, |row, summary, finding| {
                if is_export_cancelled(options) {
                    return Err(cancelled_export_error());
                }
                let resolved = table.resolve(finding.detector_id, &finding.detector_key, options);
                let detector_key = if finding.detector_key.is_empty() {
                    resolved.key
                } else {
                    finding.detector_key.as_str()
                };
                if options.is_value_suppressed(
                    &finding.value_hmac,
                    (!detector_key.is_empty()).then_some(detector_key),
                ) {
                    return Ok(());
                }
                let mut dto =
                    build_export_finding_dto(&meta, row, summary, finding, &table, options);
                let rt_finding = RuntimeExportFinding {
                    severity: dto.severity.as_u16(),
                    confidence_bp: dto.confidence_bp,
                    object_id: dto.object_id,
                    source_uri: std::mem::take(&mut dto.source_uri),
                    format: dto.format.take(),
                    detector_key: std::mem::take(&mut dto.detector_key),
                    detector_name: std::mem::take(&mut dto.detector_name),
                    category: std::mem::take(&mut dto.category),
                    jurisdiction: dto.jurisdiction.take(),
                    masked_preview: std::mem::take(&mut dto.masked_preview),
                    locator: std::mem::take(&mut dto.locator),
                    sanitized_context: dto.sanitized_context.take(),
                    raw_value: dto.raw_value.take(),
                    reveal_status: encode_reveal_status(dto.reveal_status),
                    value_hmac: if options.include_value_hmac {
                        dto.value_hmac.take()
                    } else {
                        None
                    },
                };
                session
                    .write_finding_owned(rt_finding)
                    .map_err(map_plugin_export_error)
            })?;

            // 3. Distinct values (when scan is finalized/completed)
            if meta.status == ScanLifecycleState::Completed {
                let iter = store
                    .iter_distinct_values_streaming()
                    .map_err(ExportError::from)?;
                for item in iter {
                    if is_export_cancelled(options) {
                        return Err(cancelled_export_error());
                    }
                    let distinct = item.map_err(ExportError::from)?;
                    let resolved =
                        table.resolve(distinct.detector_id, &distinct.detector_key, options);
                    let detector_key = if distinct.detector_key.is_empty() {
                        resolved.key
                    } else {
                        distinct.detector_key.as_str()
                    };
                    if options.is_value_suppressed(
                        &distinct.value_hmac,
                        (!detector_key.is_empty()).then_some(detector_key),
                    ) {
                        continue;
                    }
                    let mut dto =
                        build_export_distinct_dto(store, &meta, &distinct, &table, options)?;
                    let rt_distinct = RuntimeExportDistinct {
                        severity: dto.severity.as_u16(),
                        total_count: dto.total_count,
                        affected_object_count: dto.affected_object_count,
                        detector_key: std::mem::take(&mut dto.detector_key),
                        detector_name: std::mem::take(&mut dto.detector_name),
                        category: std::mem::take(&mut dto.category),
                        masked_preview: std::mem::take(&mut dto.masked_preview),
                        raw_value: dto.raw_value.take(),
                        reveal_status: encode_reveal_status(dto.reveal_status),
                        value_hmac: if options.include_value_hmac {
                            dto.value_hmac.take()
                        } else {
                            None
                        },
                    };
                    session
                        .write_distinct_owned(rt_distinct)
                        .map_err(map_plugin_export_error)?;
                }
            }

            if is_export_cancelled(options) {
                return Err(cancelled_export_error());
            }
            Ok(())
        })();

        if let Err(err) = body_res {
            session.abort();
            return Err(err);
        }

        session.finish().map_err(map_plugin_export_error)?;
        writer.flush()?;
        Ok(())
    }
}

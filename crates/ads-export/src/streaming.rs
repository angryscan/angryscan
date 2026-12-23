//! O(1)-RAM streaming [`ResultSink`] implementation (`jsonl`, `csv`, `sarif`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{BufWriter, Write};
use std::sync::{Arc, Mutex, PoisonError};

use ads_config::Localizer;
use ads_detect::DetectionPlan;
use ads_mem::{MemoryGovernor, PoolError, PoolKind};
use ads_pack::Pack;
use ads_sink::{
    FindingBatch, FindingRecord, GiantFileCheckpoint, ObjectStatus, ResultSink, ScanLifecycleState,
    ScanProgressSnapshot, ScanSummary, SinkError, SkipReason, SourceCheckpoint, TelemetryTracker,
    WorkerResultWriter, aggregate_plugin_faults,
};
use ads_types::{DetectorId, PluginFaultSummary, Severity};

use crate::dto::ExportFindingDto;
use crate::error::{ExportError, ExportFormat, StreamExportFormat};
use crate::format_util::{
    SarifDefaultConfiguration, SarifMessage, SarifResult, SarifResultProperties, SarifRule,
    SarifRuleProperties, csv_context_header, format_hmac_hex, format_locator, localized_severity,
    locator_to_sarif_location, severity_to_sarif_level, write_csv_row, write_sarif_stream_prefix,
};

/// Configuration for [`StreamingExportSink`].
#[derive(Debug, Clone)]
pub struct StreamingExportConfig {
    /// Target streaming output format.
    pub format: StreamExportFormat,
    /// Project Fluent localizer (`en` / `ru`).
    pub localizer: Localizer,
    /// Whether raw matched values may be emitted (default `false`).
    pub include_raw_values: bool,
    /// Whether 64-character hex `value_hmac` may be emitted (default `false`).
    pub include_value_hmac: bool,
    /// Whether to prepend UTF-8 BOM `\u{FEFF}` to CSV output (default `false`).
    pub excel_bom: bool,
    /// Tool version string emitted in SARIF `tool.driver.version`.
    pub tool_version: String,
}

impl Default for StreamingExportConfig {
    fn default() -> Self {
        Self {
            format: StreamExportFormat::Jsonl,
            localizer: Localizer::default(),
            include_raw_values: false,
            include_value_hmac: false,
            excel_bom: false,
            tool_version: String::from(env!("CARGO_PKG_VERSION")),
        }
    }
}

#[derive(Debug, Clone)]
struct DetectorMeta {
    key: String,
    name: String,
    description: Option<String>,
    category: String,
    jurisdiction: Option<String>,
    severity: Severity,
}

#[derive(Debug)]
struct DetectorMetaTable {
    by_id: Vec<DetectorMeta>,
    by_key: HashMap<String, usize>,
}

impl DetectorMetaTable {
    fn build<P: std::borrow::Borrow<Pack>>(
        plan: &DetectionPlan,
        packs: &[P],
        localizer: &Localizer,
    ) -> Self {
        let pack_detectors = plan.detectors();
        let user_sigs = plan.user_signatures();
        let user_regexes = plan.user_regexes();
        let user_dicts = plan.user_dictionaries();
        let total = pack_detectors
            .len()
            .saturating_add(user_sigs.len())
            .saturating_add(user_regexes.len())
            .saturating_add(user_dicts.len());
        let mut by_id = Vec::with_capacity(total);
        let mut by_key = HashMap::with_capacity(total);

        for resolved in pack_detectors {
            let key = resolved.detector.key.clone();
            let name = resolved
                .source_pack
                .detector_name(localizer.locale(), &key)
                .or_else(|| {
                    packs
                        .iter()
                        .find_map(|pack| pack.borrow().detector_name(localizer.locale(), &key))
                })
                .unwrap_or_else(|| key.clone());
            let description = resolved
                .source_pack
                .detector_description(localizer.locale(), &key)
                .or_else(|| {
                    packs.iter().find_map(|pack| {
                        pack.borrow().detector_description(localizer.locale(), &key)
                    })
                });
            let jurisdiction = if resolved.detector.jurisdiction.is_empty() {
                None
            } else {
                Some(resolved.detector.jurisdiction.clone())
            };
            let idx = by_id.len();
            by_key.insert(key.clone(), idx);
            by_id.push(DetectorMeta {
                key,
                name,
                description,
                category: resolved.detector.category.clone(),
                jurisdiction,
                severity: resolved.detector.severity,
            });
        }

        for sig in user_sigs {
            let idx = by_id.len();
            by_key.insert(sig.key.clone(), idx);
            by_id.push(DetectorMeta {
                key: sig.key.clone(),
                name: sig.key.clone(),
                description: None,
                category: String::from("user_signature"),
                jurisdiction: None,
                severity: sig.severity,
            });
        }

        for compiled in user_regexes {
            let idx = by_id.len();
            by_key.insert(compiled.rule.key.clone(), idx);
            by_id.push(DetectorMeta {
                key: compiled.rule.key.clone(),
                name: compiled.rule.key.clone(),
                description: None,
                category: String::from("user_regex"),
                jurisdiction: None,
                severity: compiled.rule.severity,
            });
        }

        for compiled in user_dicts {
            let idx = by_id.len();
            by_key.insert(compiled.rule.key.clone(), idx);
            by_id.push(DetectorMeta {
                key: compiled.rule.key.clone(),
                name: compiled.rule.key.clone(),
                description: None,
                category: String::from("user_dictionary"),
                jurisdiction: None,
                severity: compiled.rule.severity,
            });
        }

        Self { by_id, by_key }
    }

    fn resolve<'a>(&'a self, id: DetectorId, key: &'a str) -> ResolvedMeta<'a> {
        if let Some(meta) = self.by_id.get(id.as_usize())
            && (key.is_empty() || meta.key == key)
        {
            return ResolvedMeta {
                key: &meta.key,
                name: &meta.name,
                category: &meta.category,
                jurisdiction: meta.jurisdiction.as_deref(),
            };
        }
        if !key.is_empty()
            && let Some(&idx) = self.by_key.get(key)
        {
            let meta = &self.by_id[idx];
            return ResolvedMeta {
                key: &meta.key,
                name: &meta.name,
                category: &meta.category,
                jurisdiction: meta.jurisdiction.as_deref(),
            };
        }
        ResolvedMeta {
            key,
            name: key,
            category: "",
            jurisdiction: None,
        }
    }
}

struct ResolvedMeta<'a> {
    key: &'a str,
    name: &'a str,
    category: &'a str,
    jurisdiction: Option<&'a str>,
}

struct SinkState {
    writer: BufWriter<Box<dyn Write + Send>>,
    closed: bool,
    sarif_has_results: bool,
    sarif_closed: bool,
    affected_objects: u64,
    clean_objects: u64,
    skipped_objects: u64,
    skipped_by_reason: BTreeMap<String, u64>,
    errored_objects: u64,
    findings_written: u64,
    summary_occurrences: u64,
    plugin_faults: BTreeMap<String, PluginFaultSummary>,
    hybrid_gave_up_count: u64,
}

impl fmt::Debug for SinkState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinkState")
            .field("closed", &self.closed)
            .field("sarif_has_results", &self.sarif_has_results)
            .field("sarif_closed", &self.sarif_closed)
            .field("affected_objects", &self.affected_objects)
            .field("clean_objects", &self.clean_objects)
            .field("skipped_objects", &self.skipped_objects)
            .field("errored_objects", &self.errored_objects)
            .field("findings_written", &self.findings_written)
            .field("summary_occurrences", &self.summary_occurrences)
            .finish_non_exhaustive()
    }
}

struct SinkCore {
    governor: Arc<MemoryGovernor>,
    telemetry: Arc<TelemetryTracker>,
    config: StreamingExportConfig,
    meta: DetectorMetaTable,
    state: Mutex<SinkState>,
}

impl fmt::Debug for SinkCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SinkCore")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn map_pool_error(err: &PoolError) -> SinkError {
    match *err {
        PoolError::ExceedsPoolCapacity {
            requested_bytes,
            capacity_bytes,
        } => SinkError::BatchExceedsPoolCapacity {
            batch_bytes: requested_bytes,
            pool_capacity_bytes: capacity_bytes,
        },
        PoolError::PoolExhausted {
            requested_bytes,
            available_bytes,
            ..
        } => SinkError::BackpressureFull {
            batch_bytes: requested_bytes,
            available_bytes,
        },
        PoolError::Closed
        | PoolError::InvalidAlignment { .. }
        | PoolError::TimedOut { .. }
        | PoolError::AllocationFailed { .. } => SinkError::Closed,
    }
}

fn write_csv_header<W: Write>(
    writer: &mut W,
    config: &StreamingExportConfig,
) -> Result<(), ExportError> {
    if config.excel_bom {
        writer.write_all(&[0xEF, 0xBB, 0xBF])?;
    }
    let l = &config.localizer;
    let mut headers = vec![
        l.t("report-col-object-id"),
        l.t("report-col-path"),
        l.t("report-col-detector-key"),
        l.t("report-col-detector"),
        l.t("report-col-category"),
        l.t("report-col-jurisdiction"),
        l.t("report-col-severity"),
        l.t("report-col-preview"),
        l.t("report-col-locator"),
        String::from(csv_context_header(l)),
    ];
    if config.include_raw_values {
        headers.push(l.t("report-col-value"));
    }
    if config.include_value_hmac {
        headers.push(l.t("report-col-value-hmac"));
    }
    write_csv_row(writer, &headers)?;
    Ok(())
}

fn write_sarif_prefix<W: Write>(
    writer: &mut W,
    meta: &DetectorMetaTable,
    config: &StreamingExportConfig,
) -> Result<(), ExportError> {
    let rules: Vec<SarifRule<'_>> = meta
        .by_id
        .iter()
        .map(|det| SarifRule {
            id: &det.key,
            name: &det.name,
            short_description: SarifMessage { text: &det.name },
            full_description: det.description.as_deref().map(|text| SarifMessage { text }),
            default_configuration: SarifDefaultConfiguration {
                level: severity_to_sarif_level(det.severity),
            },
            properties: SarifRuleProperties {
                category: &det.category,
                jurisdiction: det.jurisdiction.as_deref(),
                severity: det.severity,
            },
        })
        .collect();

    write_sarif_stream_prefix(writer, &config.tool_version, rules)
}

fn merge_fault_into(map: &mut BTreeMap<String, PluginFaultSummary>, fault: &PluginFaultSummary) {
    if let Some(existing) = map.get_mut(&fault.plugin_id) {
        existing.fault_count = existing.fault_count.saturating_add(fault.fault_count);
        existing.disabled_faulted |= fault.disabled_faulted;
        if let Some(err) = &fault.last_error {
            existing.last_error = Some(err.clone());
        }
    } else {
        map.insert(fault.plugin_id.clone(), fault.clone());
    }
}

impl SinkCore {
    fn is_closed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
    }

    fn write_finding(
        &self,
        state: &mut SinkState,
        finding: &FindingRecord,
        format: Option<String>,
    ) -> Result<(), SinkError> {
        let resolved = self
            .meta
            .resolve(finding.detector_id, &finding.detector_key);
        let detector_key = if finding.detector_key.is_empty() {
            resolved.key
        } else {
            finding.detector_key.as_str()
        };
        let raw_value = if self.config.include_raw_values {
            finding.raw_value.as_deref()
        } else {
            None
        };
        let value_hmac = self
            .config
            .include_value_hmac
            .then(|| format_hmac_hex(&finding.value_hmac));

        match self.config.format {
            StreamExportFormat::Jsonl => {
                let dto = ExportFindingDto {
                    object_id: finding.object_id,
                    source_uri: finding.locator.source_uri.clone(),
                    format,
                    detector_key: String::from(detector_key),
                    detector_name: String::from(resolved.name),
                    category: String::from(resolved.category),
                    jurisdiction: resolved.jurisdiction.map(String::from),
                    severity: finding.severity,
                    confidence_bp: finding.confidence_bp,
                    masked_preview: finding.masked_preview.as_str().to_owned(),
                    locator: format_locator(&finding.locator),
                    sanitized_context: finding.sanitized_context.clone(),
                    raw_value: raw_value.map(String::from),
                    reveal_status: None,
                    value_hmac,
                };
                serde_json::to_writer(&mut state.writer, &dto)
                    .map_err(|err| SinkError::Io(err.to_string()))?;
                state.writer.write_all(b"\n")?;
            }
            StreamExportFormat::Csv => {
                let obj_id = finding.object_id.to_string();
                let severity_label = localized_severity(&self.config.localizer, finding.severity);
                let locator_str = format_locator(&finding.locator);
                let jurisdiction = resolved.jurisdiction.unwrap_or("");
                let context = finding.sanitized_context.as_deref().unwrap_or("");
                let mut row: Vec<&str> = vec![
                    &obj_id,
                    &finding.locator.source_uri,
                    detector_key,
                    resolved.name,
                    resolved.category,
                    jurisdiction,
                    &severity_label,
                    finding.masked_preview.as_str(),
                    &locator_str,
                    context,
                ];
                if self.config.include_raw_values {
                    row.push(raw_value.unwrap_or(""));
                }
                if let Some(ref hmac) = value_hmac {
                    row.push(hmac.as_str());
                }
                write_csv_row(&mut state.writer, &row)?;
            }
            StreamExportFormat::Sarif => {
                if state.sarif_closed {
                    return Err(SinkError::Closed);
                }
                if state.sarif_has_results {
                    state.writer.write_all(b",")?;
                }
                let msg_text = format!("{}: {}", resolved.name, finding.masked_preview);
                let location = locator_to_sarif_location(&finding.locator);
                let sarif_result = SarifResult {
                    rule_id: detector_key,
                    level: severity_to_sarif_level(finding.severity),
                    message: SarifMessage { text: &msg_text },
                    locations: [location],
                    properties: SarifResultProperties {
                        object_id: finding.object_id,
                        category: resolved.category,
                        jurisdiction: resolved.jurisdiction,
                        confidence_bp: finding.confidence_bp,
                        masked_preview: finding.masked_preview.as_str(),
                        sanitized_context: finding.sanitized_context.as_deref(),
                        raw_value,
                        reveal_status: None,
                        value_hmac: value_hmac.as_deref(),
                    },
                };
                serde_json::to_writer(&mut state.writer, &sarif_result)
                    .map_err(|err| SinkError::Io(err.to_string()))?;
                state.sarif_has_results = true;
            }
        }

        state.findings_written = state.findings_written.saturating_add(1);
        Ok(())
    }

    fn process_batch(&self, batch: &FindingBatch) -> Result<(), SinkError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }

        for finding in &batch.findings {
            let format = batch
                .object_summaries
                .iter()
                .find(|s| s.object_id == finding.object_id)
                .and_then(|s| s.format.clone());
            self.write_finding(&mut state, finding, format)?;
        }

        for summary in &batch.object_summaries {
            match summary.status {
                ObjectStatus::Affected => {
                    state.affected_objects = state.affected_objects.saturating_add(1);
                }
                ObjectStatus::Clean => {
                    state.clean_objects = state.clean_objects.saturating_add(1);
                }
                ObjectStatus::Skipped => {
                    state.skipped_objects = state.skipped_objects.saturating_add(1);
                    let code = summary
                        .skip_reason
                        .as_ref()
                        .map_or_else(|| String::from("unknown"), SkipReason::reason_code);
                    let entry = state.skipped_by_reason.entry(code).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                ObjectStatus::Errored => {
                    state.errored_objects = state.errored_objects.saturating_add(1);
                }
            }
            state.summary_occurrences = state
                .summary_occurrences
                .saturating_add(summary.occurrence_count);
        }

        for fault in &batch.plugin_faults {
            merge_fault_into(&mut state.plugin_faults, fault);
        }

        Ok(())
    }

    fn try_emit_batch(&self, batch: &FindingBatch) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        let bytes = batch.byte_size();
        let lease = self
            .governor
            .try_acquire_lease(PoolKind::FindingsStream, bytes)
            .map_err(|e| map_pool_error(&e))?;
        let res = self.process_batch(batch);
        drop(lease);
        res
    }

    fn emit_batch(&self, batch: &FindingBatch) -> Result<(), SinkError> {
        if self.is_closed() {
            return Err(SinkError::Closed);
        }
        let bytes = batch.byte_size();
        let lease = self
            .governor
            .acquire_lease(PoolKind::FindingsStream, bytes)
            .map_err(|e| map_pool_error(&e))?;
        let res = self.process_batch(batch);
        drop(lease);
        res
    }

    fn flush_writer(&self) -> Result<(), SinkError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }
        state.writer.flush().map_err(SinkError::from)
    }
}

/// O(1)-RAM streaming [`ResultSink`] writing findings directly to `writer`.
#[derive(Debug, Clone)]
pub struct StreamingExportSink {
    core: Arc<SinkCore>,
}

impl StreamingExportSink {
    /// Creates a new [`StreamingExportSink`] with a fresh [`TelemetryTracker`].
    pub fn new(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[Pack],
        governor: Arc<MemoryGovernor>,
        config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        Self::with_telemetry(
            writer,
            plan,
            packs,
            governor,
            Arc::new(TelemetryTracker::new()),
            config,
        )
    }

    /// Creates a new [`StreamingExportSink`] with a fresh [`TelemetryTracker`] from any
    /// slice of [`Pack`]-borrowable items (e.g. `&[Pack]` or `&[Arc<Pack>]`).
    pub fn new_with_packs<P: std::borrow::Borrow<Pack>>(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[P],
        governor: Arc<MemoryGovernor>,
        config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        Self::with_telemetry_packs(
            writer,
            plan,
            packs,
            governor,
            Arc::new(TelemetryTracker::new()),
            config,
        )
    }

    /// Creates a new [`StreamingExportSink`] sharing an existing [`TelemetryTracker`].
    pub fn with_telemetry(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[Pack],
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        Self::with_telemetry_packs(writer, plan, packs, governor, telemetry, config)
    }

    /// Creates a new [`StreamingExportSink`] sharing an existing [`TelemetryTracker`] from any
    /// slice of [`Pack`]-borrowable items (e.g. `&[Pack]` or `&[Arc<Pack>]`).
    pub fn with_telemetry_packs<P: std::borrow::Borrow<Pack>>(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[P],
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        let meta = DetectorMetaTable::build(plan, packs, &config.localizer);
        let mut buf_writer = BufWriter::new(writer);

        match config.format {
            StreamExportFormat::Jsonl => {}
            StreamExportFormat::Csv => write_csv_header(&mut buf_writer, &config)?,
            StreamExportFormat::Sarif => write_sarif_prefix(&mut buf_writer, &meta, &config)?,
        }

        let state = SinkState {
            writer: buf_writer,
            closed: false,
            sarif_has_results: false,
            sarif_closed: false,
            affected_objects: 0,
            clean_objects: 0,
            skipped_objects: 0,
            skipped_by_reason: BTreeMap::new(),
            errored_objects: 0,
            findings_written: 0,
            summary_occurrences: 0,
            plugin_faults: BTreeMap::new(),
            hybrid_gave_up_count: 0,
        };

        Ok(Self {
            core: Arc::new(SinkCore {
                governor,
                telemetry,
                config,
                meta,
                state: Mutex::new(state),
            }),
        })
    }

    /// Creates a [`StreamingExportSink`] from any [`ExportFormat`], explicitly rejecting `Html`/`Xlsx`.
    pub fn from_export_format(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[Pack],
        governor: Arc<MemoryGovernor>,
        format: ExportFormat,
        config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        Self::from_export_format_with_telemetry(
            writer,
            plan,
            packs,
            governor,
            Arc::new(TelemetryTracker::new()),
            format,
            config,
        )
    }

    /// Creates a [`StreamingExportSink`] from any [`ExportFormat`] with a shared [`TelemetryTracker`].
    pub fn from_export_format_with_telemetry(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[Pack],
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        format: ExportFormat,
        config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        Self::from_export_format_with_telemetry_packs(
            writer, plan, packs, governor, telemetry, format, config,
        )
    }

    /// Creates a [`StreamingExportSink`] from any [`ExportFormat`] with a shared [`TelemetryTracker`]
    /// from any slice of [`Pack`]-borrowable items (e.g. `&[Pack]` or `&[Arc<Pack>]`).
    pub fn from_export_format_with_telemetry_packs<P: std::borrow::Borrow<Pack>>(
        writer: Box<dyn Write + Send>,
        plan: &DetectionPlan,
        packs: &[P],
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        format: ExportFormat,
        mut config: StreamingExportConfig,
    ) -> Result<Self, ExportError> {
        let stream_format = StreamExportFormat::try_from_with_localizer(format, &config.localizer)?;
        config.format = stream_format;
        Self::with_telemetry_packs(writer, plan, packs, governor, telemetry, config)
    }
}

impl ResultSink for StreamingExportSink {
    fn open_worker_writer(
        &self,
        worker_id: usize,
    ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
        if self.core.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(Box::new(StreamingExportWorkerWriter {
            worker_id,
            core: Arc::clone(&self.core),
        }))
    }

    fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
        let mut state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }
        merge_fault_into(&mut state.plugin_faults, &fault);
        Ok(())
    }

    fn progress_snapshot(&self) -> ScanProgressSnapshot {
        self.core.telemetry.snapshot()
    }

    fn finalize(&self) -> Result<ScanSummary, SinkError> {
        let snapshot = self.core.telemetry.snapshot();
        let mut state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }

        if self.core.config.format == StreamExportFormat::Sarif && !state.sarif_closed {
            state.writer.write_all(b"]}]}")?;
            state.sarif_closed = true;
        }
        state.writer.flush()?;

        Ok(ScanSummary {
            stats: snapshot.stats,
            affected_objects: state.affected_objects,
            clean_objects: state.clean_objects,
            skipped_objects: state.skipped_objects,
            skipped_by_reason: state.skipped_by_reason.clone(),
            errored_objects: state.errored_objects,
            total_occurrences: state.summary_occurrences.max(state.findings_written),
            plugin_faults: aggregate_plugin_faults(state.plugin_faults.values()),
            byte_progress_ratio: snapshot.byte_progress_ratio,
            hybrid_gave_up_count: state.hybrid_gave_up_count,
        })
    }

    fn close(&self) {
        {
            let mut state = self
                .core
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            let _ = state.writer.flush();
        }
        self.core.governor.close_pool(PoolKind::FindingsStream);
    }

    fn record_giant_file_checkpoint(
        &self,
        _checkpoint: &GiantFileCheckpoint,
    ) -> Result<(), SinkError> {
        if self.core.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn record_source_checkpoint(&self, _checkpoint: &SourceCheckpoint) -> Result<(), SinkError> {
        if self.core.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn discard_staged_object(&self, _object_id: u64) -> Result<(), SinkError> {
        if self.core.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn record_state_transition(&self, _state: ScanLifecycleState) -> Result<(), SinkError> {
        if self.core.is_closed() {
            return Err(SinkError::Closed);
        }
        Ok(())
    }

    fn report_hybrid_gave_up(&self, delta: u64) -> Result<(), SinkError> {
        let mut state = self
            .core
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(SinkError::Closed);
        }
        if delta > 0 {
            state.hybrid_gave_up_count = state.hybrid_gave_up_count.saturating_add(delta);
        }
        Ok(())
    }
}

/// Per-worker writer handle bound to [`StreamingExportSink`].
#[derive(Debug)]
pub struct StreamingExportWorkerWriter {
    worker_id: usize,
    core: Arc<SinkCore>,
}

impl StreamingExportWorkerWriter {
    /// Returns the logical worker ID associated with this writer.
    #[must_use]
    pub const fn worker_id(&self) -> usize {
        self.worker_id
    }
}

impl WorkerResultWriter for StreamingExportWorkerWriter {
    fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.core.try_emit_batch(&batch)
    }

    fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
        self.core.emit_batch(&batch)
    }

    fn flush(&mut self) -> Result<(), SinkError> {
        self.core.flush_writer()
    }
}

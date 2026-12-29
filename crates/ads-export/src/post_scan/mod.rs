//! Post-scan streaming exporters (`JSONL`, `CSV`, `SARIF`, `HTML`, `XLSX`) reading from [`ScanStore`].

pub mod csv;
pub mod html;
pub mod jsonl;
pub mod registry;
pub mod sarif;
pub mod xlsx;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_config::Localizer;
use ads_pack::Pack;
use ads_reveal::{
    DetectorCatalog, KeyLookup, LocatorResolver, ResolveLocatorRequest, ResolveOutcome,
    SourceLocatorProvider, SpanVerifyStatus, extract_flat_file_range, is_non_file_uri,
    parse_file_uri_to_path,
};
use ads_sink::{FindingRecord, ObjectScanSummary, ObjectStatus, ScanLifecycleState};
use ads_store::{
    DistinctStreamError, IndexSnapshot, IndexedRowRef, ObjectRow, ScanMeta, ScanStore,
    StoredDistinctValue,
};
use ads_types::{DetectorId, Hmac256, Locator, Severity};
use ads_validate::CustomValidator;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::dto::{ExportDistinctValueDto, ExportFindingDto, RevealExportStatus};
use crate::error::{ExportError, ExportFormat};
use crate::format_util::{
    SarifDefaultConfiguration, SarifMessage, SarifRule, SarifRuleProperties, format_hmac_hex,
    format_locator, hex_encode, severity_to_sarif_level,
};

pub use registry::{ExporterRegistry, PostScanExporter};
pub const XLSX_MAX_ROWS_PER_SHEET: u32 = 1_048_576;

const MAX_DISTINCT_REVEAL_ATTEMPTS: usize = 8;

/// Grouping mode for post-scan exports (`JSONL` and `CSV`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportGroupBy {
    /// Emit one record per finding occurrence (default).
    #[default]
    Occurrence,
    /// Emit one aggregated record per distinct normalized value (`--group-by value`).
    Value,
}

impl ExportGroupBy {
    /// Returns the canonical lowercase string identifier for this grouping mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Occurrence => "occurrence",
            Self::Value => "value",
        }
    }
}

impl fmt::Display for ExportGroupBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExportGroupBy {
    type Err = ExportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("occurrence") {
            Ok(Self::Occurrence)
        } else if trimmed.eq_ignore_ascii_case("value") {
            Ok(Self::Value)
        } else {
            Err(ExportError::InvalidFormat(format!("group-by '{trimmed}'")))
        }
    }
}

/// On-demand reveal dependencies passed when `--reveal-on-export` is enabled.
#[derive(Clone)]
pub struct RevealOnExportContext<'a> {
    /// Active detector and user-signature catalog.
    pub catalog: &'a dyn DetectorCatalog,
    /// Master key lookup backend used to verify `value_hmac`.
    pub keys: &'a dyn KeyLookup,
    /// Format-aware locator resolver (e.g. `FormatLocatorResolver` or `FlatFileLocatorResolver`).
    pub resolver: &'a dyn LocatorResolver,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional URI-agnostic source provider for non-`file://` URIs.
    pub source_provider: Option<Arc<dyn SourceLocatorProvider>>,
}

impl fmt::Debug for RevealOnExportContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealOnExportContext")
            .field("resolver", &self.resolver.resolver_name())
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_source_provider", &self.source_provider.is_some())
            .finish_non_exhaustive()
    }
}

/// Post-scan value suppression predicate `(value_hmac, detector_key) -> bool`.
pub type SuppressedValuePredicate<'a> = dyn Fn(&Hmac256, Option<&str>) -> bool + Send + Sync + 'a;

/// Configuration for post-scan exports (`export_scan_to_writer` / `export_scan_to_path`).
#[derive(Clone)]
pub struct PostScanExportOptions<'a> {
    /// Target export format (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    pub format: ExportFormat,
    /// Grouping mode (`Occurrence` or `Value` for `--group-by value`).
    pub group_by: ExportGroupBy,
    /// Project Fluent localizer (`en` / `ru`).
    pub localizer: Localizer,
    /// Loaded packs used to localize detector names and descriptions.
    pub packs: &'a [Pack],
    /// Optional shared `Arc<Pack>` slice used alongside/instead of `packs` to avoid cloning `Pack`s.
    pub shared_packs: &'a [Arc<Pack>],
    /// Prepend UTF-8 BOM `\u{FEFF}` to `CSV` output (for Excel compatibility).
    pub excel_bom: bool,
    /// Emit raw matched values (`false` by default — `0` raw PII).
    pub include_raw_values: bool,
    /// Emit 64-character hex `value_hmac` (`false` by default; works even when `include_raw_values == false`).
    pub include_value_hmac: bool,
    /// Optional live reveal context when `--reveal-on-export` is enabled.
    pub reveal_on_export: Option<RevealOnExportContext<'a>>,
    /// Maximum **total** rows per `XLSX` `Findings` worksheet, **including the 1 header row**.
    ///
    /// Clamped to `2..=XLSX_MAX_ROWS_PER_SHEET` (`1_048_576`). When reached, remaining findings
    /// continue automatically on `Findings (2)`, `Findings (3)`, ... with repeated headers.
    pub xlsx_max_rows_per_sheet: u32,
    /// Tool version string emitted in `SARIF` `tool.driver.version`.
    pub tool_version: String,
    /// Optional cooperative cancellation token checked by Stage B exporters (`check_cancelled` / `abort_export`).
    pub cancel: Option<Arc<AtomicBool>>,
    /// Optional post-scan value suppression predicate `(value_hmac, detector_key) -> bool`.
    ///
    /// When `Some(pred)` returns `true`, matching findings and distinct values are omitted from
    /// exported output without mutating `ScanStore`.
    pub suppressed_value_predicate: Option<&'a SuppressedValuePredicate<'a>>,
}

impl Default for PostScanExportOptions<'_> {
    fn default() -> Self {
        Self {
            format: ExportFormat::Jsonl,
            group_by: ExportGroupBy::Occurrence,
            localizer: Localizer::default(),
            packs: &[],
            shared_packs: &[],
            excel_bom: false,
            include_raw_values: false,
            include_value_hmac: false,
            reveal_on_export: None,
            xlsx_max_rows_per_sheet: XLSX_MAX_ROWS_PER_SHEET,
            tool_version: String::from(env!("CARGO_PKG_VERSION")),
            cancel: None,
            suppressed_value_predicate: None,
        }
    }
}

impl fmt::Debug for PostScanExportOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostScanExportOptions")
            .field("format", &self.format)
            .field("group_by", &self.group_by)
            .field("localizer", &self.localizer)
            .field("packs_len", &self.packs.len())
            .field("shared_packs_len", &self.shared_packs.len())
            .field("excel_bom", &self.excel_bom)
            .field("include_raw_values", &self.include_raw_values)
            .field("include_value_hmac", &self.include_value_hmac)
            .field("reveal_on_export", &self.reveal_on_export)
            .field("xlsx_max_rows_per_sheet", &self.xlsx_max_rows_per_sheet)
            .field("tool_version", &self.tool_version)
            .field("has_cancel", &self.cancel.is_some())
            .field(
                "has_suppressed_value_predicate",
                &self.suppressed_value_predicate.is_some(),
            )
            .finish()
    }
}

/// Exports a persisted scan from [`ScanStore`] to any `Write + Send` sink.
pub fn export_scan_to_writer<W: Write + Send>(
    store: &ScanStore,
    writer: W,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let meta = validate_export_preconditions(store, options)?;
    match options.format {
        ExportFormat::Jsonl => jsonl::write_post_scan_jsonl(store, &meta, writer, options),
        ExportFormat::Csv => csv::write_post_scan_csv(store, &meta, writer, options),
        ExportFormat::Sarif => sarif::write_post_scan_sarif(store, &meta, writer, options),
        ExportFormat::Html => html::write_post_scan_html(store, &meta, writer, options),
        ExportFormat::Xlsx => xlsx::write_post_scan_xlsx(store, &meta, writer, options),
    }
}

/// Atomically exports a persisted scan from [`ScanStore`] to `path`.
pub fn export_scan_to_path(
    store: &ScanStore,
    path: &Path,
    options: &PostScanExportOptions<'_>,
) -> Result<(), ExportError> {
    let _ = validate_export_preconditions(store, options)?;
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
        export_scan_to_writer(store, &mut buf_writer, options)?;
        buf_writer.flush()?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|err| ExportError::Io(err.error))?;
    Ok(())
}

fn validate_export_preconditions(
    store: &ScanStore,
    options: &PostScanExportOptions<'_>,
) -> Result<ScanMeta, ExportError> {
    let meta = store.meta();
    if options.include_raw_values {
        if !meta.include_raw_values && options.reveal_on_export.is_none() {
            return Err(ExportError::RawValuesNotPersisted(
                options.localizer.t("cli-hint-reveal-on-export"),
            ));
        }
        if let Some(ctx) = &options.reveal_on_export
            && ctx.keys.lookup_key(&meta.key_id).is_none()
        {
            return Err(ExportError::KeyUnavailable(hex_encode(&meta.key_id)));
        }
    }

    if matches!(options.format, ExportFormat::Jsonl | ExportFormat::Csv)
        && options.group_by == ExportGroupBy::Value
        && meta.status != ScanLifecycleState::Completed
    {
        return Err(ExportError::PausedDistinctUnavailable(
            DistinctStreamError::NotFinalized,
        ));
    }

    Ok(meta)
}

#[derive(Debug, Clone)]
pub(crate) struct ManifestDetectorMeta {
    pub(crate) key: String,
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    pub(crate) category: String,
    pub(crate) jurisdiction: Option<String>,
    pub(crate) severity: Severity,
}

/// Resolved detector metadata returned by [`ManifestMetaTable::resolve`].
#[derive(Debug, Clone)]
pub struct ResolvedDetectorMeta<'a> {
    /// Canonical detector key.
    pub key: &'a str,
    /// Localized detector display name.
    pub name: String,
    /// Logical detector category.
    pub category: &'a str,
    /// Optional jurisdiction tag.
    pub jurisdiction: Option<&'a str>,
}

/// Precomputed lookup table over [`ScanMeta::detector_manifest`] for Stage B exporters.
#[derive(Debug)]
pub struct ManifestMetaTable {
    entries: Vec<ManifestDetectorMeta>,
    by_id: HashMap<DetectorId, usize>,
    by_key: HashMap<String, usize>,
}

impl PostScanExportOptions<'_> {
    /// Returns `true` when `suppressed_value_predicate` is configured and matches
    /// `(value_hmac, detector_key)`.
    #[must_use]
    pub fn is_value_suppressed(&self, value_hmac: &Hmac256, detector_key: Option<&str>) -> bool {
        self.suppressed_value_predicate
            .is_some_and(|pred| pred(value_hmac, detector_key))
    }

    fn resolve_detector_name(&self, detector_key: &str) -> String {
        if let Some(name) = self
            .shared_packs
            .iter()
            .find_map(|pack| pack.detector_name(self.localizer.locale(), detector_key))
        {
            return name;
        }
        self.localizer.detector_name(self.packs, detector_key)
    }

    fn resolve_detector_description(&self, detector_key: &str) -> Option<String> {
        self.shared_packs
            .iter()
            .find_map(|pack| pack.detector_description(self.localizer.locale(), detector_key))
            .or_else(|| {
                self.localizer
                    .detector_description(self.packs, detector_key)
            })
    }
}

impl ManifestMetaTable {
    /// Builds a [`ManifestMetaTable`] from `meta.detector_manifest` using `options` localizer/packs.
    #[must_use]
    pub fn build(meta: &ScanMeta, options: &PostScanExportOptions<'_>) -> Self {
        let total = meta.detector_manifest.len();
        let mut entries = Vec::with_capacity(total);
        let mut by_id = HashMap::with_capacity(total);
        let mut by_key = HashMap::with_capacity(total);

        for det in &meta.detector_manifest {
            let idx = entries.len();
            let name = options.resolve_detector_name(&det.key);
            let description = options.resolve_detector_description(&det.key);
            by_id.insert(det.detector_id, idx);
            by_key.insert(det.key.clone(), idx);
            entries.push(ManifestDetectorMeta {
                key: det.key.clone(),
                name,
                description,
                category: det.category.clone(),
                jurisdiction: det.jurisdiction.clone(),
                severity: det.severity,
            });
        }

        Self {
            entries,
            by_id,
            by_key,
        }
    }

    pub(crate) fn sarif_rules(&self) -> Vec<SarifRule<'_>> {
        self.entries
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
            .collect()
    }

    /// Resolves detector display name, category, and jurisdiction from manifest entries.
    #[must_use]
    pub fn resolve<'a>(
        &'a self,
        detector_id: DetectorId,
        detector_key: &'a str,
        options: &PostScanExportOptions<'_>,
    ) -> ResolvedDetectorMeta<'a> {
        if !detector_key.is_empty()
            && let Some(&idx) = self.by_key.get(detector_key)
        {
            let entry = &self.entries[idx];
            return ResolvedDetectorMeta {
                key: &entry.key,
                name: entry.name.clone(),
                category: &entry.category,
                jurisdiction: entry.jurisdiction.as_deref(),
            };
        }
        if let Some(&idx) = self.by_id.get(&detector_id) {
            let entry = &self.entries[idx];
            if detector_key.is_empty() || entry.key == detector_key {
                return ResolvedDetectorMeta {
                    key: &entry.key,
                    name: entry.name.clone(),
                    category: &entry.category,
                    jurisdiction: entry.jurisdiction.as_deref(),
                };
            }
        }
        ResolvedDetectorMeta {
            key: detector_key,
            name: options.resolve_detector_name(detector_key),
            category: "",
            jurisdiction: None,
        }
    }
}

fn materialize_object_row(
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

fn object_row_from_summary(summary: &ObjectScanSummary, remediation_count: u64) -> ObjectRow {
    ObjectRow {
        row_id: 0,
        object_id: summary.object_id,
        uri: summary.uri.clone(),
        dir_id: 0,
        size: summary.total_bytes,
        finding_count: summary.occurrence_count,
        status: summary.status,
        max_severity: summary.max_severity,
        format: summary.format.clone(),
        source_id: summary.source_id.clone(),
        object_flags: summary.object_flags,
        error_kind: summary.error_kind,
        skip_reason: summary.skip_reason.clone(),
        detector_ids: summary.detector_ids.clone(),
        remediation_count,
    }
}

/// Streams every scanned [`ObjectRow`] (`Affected`, `Clean`, `Skipped`, `Errored`) and optional
/// [`ObjectScanSummary`] in deterministic `object_id` order.
pub fn for_each_scanned_object<F>(store: &ScanStore, mut f: F) -> Result<(), ExportError>
where
    F: FnMut(&ObjectRow, Option<&ObjectScanSummary>) -> Result<(), ExportError>,
{
    let snapshot = store.live_index_snapshot();
    let mut indexed_row_ids: HashMap<u64, u32> = HashMap::new();
    for (_seg_idx, seg) in snapshot.iter_segments() {
        indexed_row_ids.reserve(seg.object_ids.len());
        for (local_idx, &object_id) in seg.object_ids.iter().enumerate() {
            if let Ok(local_row) = u32::try_from(local_idx) {
                indexed_row_ids.insert(object_id, seg.global_row_id(local_row));
            }
        }
    }

    let remediation_counts = store.remediation_counts_snapshot();
    store.for_each_object_checkpoint(|summary| {
        let rem_count = remediation_counts
            .get(&summary.object_id)
            .copied()
            .unwrap_or(0);
        let row = if summary.status == ObjectStatus::Clean {
            object_row_from_summary(&summary, rem_count)
        } else {
            indexed_row_ids
                .get(&summary.object_id)
                .copied()
                .and_then(|row_id| snapshot.get_row(row_id))
                .map_or_else(
                    || object_row_from_summary(&summary, rem_count),
                    |row_ref| materialize_object_row(&row_ref, &snapshot, rem_count),
                )
        };
        f(&row, Some(&summary))
    })
}

fn collect_sorted_affected_rows(snapshot: &IndexSnapshot) -> Vec<(u64, u32)> {
    let mut affected: Vec<(u64, u32)> = Vec::new();
    for (_seg_idx, seg) in snapshot.iter_segments() {
        let Some(bitmap) = seg.by_status.get(&ObjectStatus::Affected) else {
            continue;
        };
        affected.reserve(usize::try_from(bitmap.len()).unwrap_or(0));
        for local_row in bitmap {
            let Some(idx) = usize::try_from(local_row).ok() else {
                continue;
            };
            if let Some(&object_id) = seg.object_ids.get(idx) {
                affected.push((object_id, seg.global_row_id(local_row)));
            }
        }
    }
    affected.sort_unstable();
    affected
}

/// Streams every affected [`ObjectRow`] and optional [`ObjectScanSummary`] in `object_id` order.
pub fn for_each_affected_object<F>(store: &ScanStore, mut f: F) -> Result<(), ExportError>
where
    F: FnMut(&ObjectRow, Option<&ObjectScanSummary>) -> Result<(), ExportError>,
{
    let snapshot = store.live_index_snapshot();
    let affected = collect_sorted_affected_rows(&snapshot);
    let remediation_counts = store.remediation_counts_snapshot();
    let mut session = store.occ_read_session()?;

    for (object_id, row_id) in affected {
        let Some(row_ref) = snapshot.get_row(row_id) else {
            continue;
        };
        let row = materialize_object_row(
            &row_ref,
            &snapshot,
            remediation_counts.get(&object_id).copied().unwrap_or(0),
        );
        let summary = session.object_summary(object_id);
        f(&row, summary.as_ref())?;
    }
    Ok(())
}

pub(crate) fn for_each_affected_object_findings<F>(
    store: &ScanStore,
    mut f: F,
) -> Result<(), ExportError>
where
    F: FnMut(&ObjectRow, Option<&ObjectScanSummary>, &[FindingRecord]) -> Result<(), ExportError>,
{
    let snapshot = store.live_index_snapshot();
    let affected = collect_sorted_affected_rows(&snapshot);
    let remediation_counts = store.remediation_counts_snapshot();
    let mut session = store.occ_read_session()?;
    let mut findings_buf = Vec::new();

    for (object_id, row_id) in affected {
        let Some(row_ref) = snapshot.get_row(row_id) else {
            continue;
        };
        let row = materialize_object_row(
            &row_ref,
            &snapshot,
            remediation_counts.get(&object_id).copied().unwrap_or(0),
        );
        let (summary, occ_refs) = session.object_checkpoint_with_refs(object_id);
        session.read_findings_into(object_id, &occ_refs, &mut findings_buf)?;
        f(&row, summary.as_ref(), &findings_buf)?;
    }
    Ok(())
}

/// Streams every [`FindingRecord`] of every affected object in deterministic `object_id` order.
pub fn for_each_affected_finding<F>(store: &ScanStore, mut f: F) -> Result<(), ExportError>
where
    F: FnMut(&ObjectRow, Option<&ObjectScanSummary>, &FindingRecord) -> Result<(), ExportError>,
{
    let snapshot = store.live_index_snapshot();
    let affected = collect_sorted_affected_rows(&snapshot);
    let remediation_counts = store.remediation_counts_snapshot();
    let mut session = store.occ_read_session()?;

    for (object_id, row_id) in affected {
        let Some(row_ref) = snapshot.get_row(row_id) else {
            continue;
        };
        let row = materialize_object_row(
            &row_ref,
            &snapshot,
            remediation_counts.get(&object_id).copied().unwrap_or(0),
        );
        let (summary, occ_refs) = session.object_checkpoint_with_refs(object_id);
        let summary_ref = summary.as_ref();
        session.try_for_each_finding(object_id, &occ_refs, |finding| {
            f(&row, summary_ref, &finding)
        })?;
    }
    Ok(())
}

/// Returns the finalized distinct-value count when `meta.status` is [`ScanLifecycleState::Completed`].
#[must_use]
pub fn completed_distinct_count(store: &ScanStore, meta: &ScanMeta) -> Option<u64> {
    if meta.status != ScanLifecycleState::Completed {
        return None;
    }
    store.distinct_stats().ok().map(|d| d.total_distinct_values)
}

/// Per-object unsuppressed finding statistics computed for post-scan exports.
#[derive(Debug, Default)]
pub struct VisibleObjectStats {
    /// Number of unsuppressed findings on this object.
    pub finding_count: u64,
    /// Highest severity among unsuppressed findings on this object.
    pub max_severity: Option<Severity>,
    /// Number of distinct unsuppressed `value_hmac` values on this object.
    pub distinct_count: u64,
}

/// Scan-wide and per-object unsuppressed counts computed when value suppression is active.
#[derive(Debug, Default)]
pub struct VisibleExportCounts {
    /// Total unsuppressed finding occurrences across all objects.
    pub total_findings: u64,
    /// Number of objects with at least one unsuppressed finding.
    pub affected_objects: u64,
    /// Total unsuppressed distinct values when the scan is finalized (`Completed`).
    pub distinct_values: Option<u64>,
    /// Unsuppressed per-object statistics keyed by `object_id`.
    pub per_object: HashMap<u64, VisibleObjectStats>,
}

/// Computes unsuppressed aggregate counts when `options.suppressed_value_predicate` is set;
/// returns `Ok(None)` in O(1) when no suppression predicate is active.
pub fn compute_visible_export_counts(
    store: &ScanStore,
    meta: &ScanMeta,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<Option<VisibleExportCounts>, ExportError> {
    if options.suppressed_value_predicate.is_none() {
        return Ok(None);
    }

    let mut counts = VisibleExportCounts::default();
    let mut current_obj_id: Option<u64> = None;
    let mut current_obj_distinct: HashSet<Hmac256> = HashSet::new();

    for_each_affected_finding(store, |_row, _summary, finding| {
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
        if current_obj_id != Some(finding.object_id) {
            current_obj_distinct.clear();
            current_obj_id = Some(finding.object_id);
        }
        counts.total_findings = counts.total_findings.saturating_add(1);
        let entry = counts.per_object.entry(finding.object_id).or_default();
        entry.finding_count = entry.finding_count.saturating_add(1);
        entry.max_severity = Some(
            entry
                .max_severity
                .map_or(finding.severity, |prev| prev.max(finding.severity)),
        );
        if current_obj_distinct.insert(finding.value_hmac) {
            entry.distinct_count = entry.distinct_count.saturating_add(1);
        }
        Ok(())
    })?;
    counts.affected_objects = counts.per_object.len() as u64;

    if meta.status == ScanLifecycleState::Completed {
        match store.iter_distinct_values_streaming() {
            Ok(stream) => {
                let mut distinct_total = 0u64;
                for item in stream {
                    let distinct = item?;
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
                    distinct_total = distinct_total.saturating_add(1);
                }
                counts.distinct_values = Some(distinct_total);
            }
            Err(DistinctStreamError::NotFinalized) => {
                counts.distinct_values = None;
            }
            Err(DistinctStreamError::Sink(err)) => return Err(ExportError::Sink(err)),
        }
    }

    Ok(Some(counts))
}

pub(crate) fn resolve_finding_raw_value(
    meta: &ScanMeta,
    obj_encoding: Option<&str>,
    detector_key: &str,
    finding: &FindingRecord,
    options: &PostScanExportOptions<'_>,
) -> (Option<Zeroizing<String>>, Option<RevealExportStatus>) {
    if !options.include_raw_values {
        return (None, None);
    }

    if meta.include_raw_values
        && let Some(raw) = &finding.raw_value
    {
        let status = options
            .reveal_on_export
            .as_ref()
            .map(|_| RevealExportStatus::Revealed);
        return (Some(Zeroizing::new(raw.clone())), status);
    }

    let Some(ctx) = &options.reveal_on_export else {
        return (None, None);
    };

    let parsed_path = parse_file_uri_to_path(&finding.locator.source_uri);
    let non_file_uri = is_non_file_uri(&finding.locator.source_uri);
    let provider_supports = ctx
        .source_provider
        .as_deref()
        .is_some_and(|p| p.supports(&finding.locator.source_uri, &finding.locator));
    if parsed_path.is_none()
        && (!non_file_uri || ctx.source_provider.is_none())
        && !provider_supports
    {
        return (None, Some(RevealExportStatus::UnsupportedLocator));
    }

    let empty_path = PathBuf::new();
    let path_ref = parsed_path.as_deref().unwrap_or(empty_path.as_path());
    let mut req = ResolveLocatorRequest::new(
        path_ref,
        &finding.locator,
        detector_key,
        meta.key_id,
        finding.value_hmac,
    );
    req.source_uri = Some(finding.locator.source_uri.as_str());
    req.source_provider.clone_from(&ctx.source_provider);
    req.finding_flags = finding.flags;
    req.encoding = obj_encoding.map(str::to_owned);
    req.context_radius_chars = 0;
    req.custom_validator = ctx.custom_validator;

    let outcome = ctx.resolver.resolve(&req, ctx.catalog, ctx.keys);
    let (raw, status) = map_resolve_outcome(outcome, parsed_path.as_deref(), &finding.locator);
    (raw, Some(status))
}

fn map_resolve_outcome(
    outcome: ResolveOutcome,
    path: Option<&Path>,
    locator: &Locator,
) -> (Option<Zeroizing<String>>, RevealExportStatus) {
    match outcome {
        ResolveOutcome::Resolved(span) => match span.status {
            SpanVerifyStatus::Verified => (Some(span.matched_value), RevealExportStatus::Revealed),
            SpanVerifyStatus::ValueChanged => (None, RevealExportStatus::ValueChanged),
            SpanVerifyStatus::BoundaryBroken => (None, RevealExportStatus::BoundaryBroken),
            SpanVerifyStatus::NotAMatch => {
                if let Some(p) = path
                    && let Some((start, end)) = extract_flat_file_range(locator)
                    && let Ok(meta) = fs::metadata(p)
                    && (start > end || end > meta.len())
                {
                    return (None, RevealExportStatus::OutOfBounds);
                }
                (None, RevealExportStatus::ValueChanged)
            }
            SpanVerifyStatus::UnverifiedPluginError => {
                (None, RevealExportStatus::UnsupportedDetector)
            }
            SpanVerifyStatus::Unverifiable => (None, RevealExportStatus::Unverifiable),
        },
        ResolveOutcome::UnsupportedLocator => (None, RevealExportStatus::UnsupportedLocator),
        ResolveOutcome::UnsupportedDetector | ResolveOutcome::DetectorNotFound => {
            (None, RevealExportStatus::UnsupportedDetector)
        }
        ResolveOutcome::KeyUnavailable => (None, RevealExportStatus::KeyUnavailable),
        ResolveOutcome::IoError(_) => match path.map(fs::metadata) {
            Some(Err(err)) if err.kind() == io::ErrorKind::NotFound => {
                (None, RevealExportStatus::SourceMissing)
            }
            _ => (None, RevealExportStatus::IoError),
        },
    }
}

pub(crate) fn resolve_distinct_raw_value(
    store: &ScanStore,
    meta: &ScanMeta,
    distinct: &StoredDistinctValue,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<(Option<Zeroizing<String>>, Option<RevealExportStatus>), ExportError> {
    if !options.include_raw_values {
        return Ok((None, None));
    }

    let mut fallback_status = None;
    let mut attempts = 0usize;
    for row_id in &distinct.object_row_ids {
        if attempts >= MAX_DISTINCT_REVEAL_ATTEMPTS {
            break;
        }
        let Some(object_id) = store.row_id_to_object_id(row_id) else {
            continue;
        };
        let (summary, occ_refs) = store.object_checkpoint_with_refs(object_id);
        let findings = store.read_findings_from_refs(object_id, &occ_refs)?;
        let encoding = summary.and_then(|s| s.encoding);

        let exact_matches = findings.iter().filter(|f| {
            f.value_hmac == distinct.value_hmac && f.detector_id == distinct.detector_id
        });
        let any_hmac_matches = findings
            .iter()
            .filter(|f| f.value_hmac == distinct.value_hmac);
        let candidates: Vec<&FindingRecord> = {
            let v: Vec<&FindingRecord> = exact_matches.collect();
            if v.is_empty() {
                any_hmac_matches.collect()
            } else {
                v
            }
        };

        for finding in candidates {
            if attempts >= MAX_DISTINCT_REVEAL_ATTEMPTS {
                break;
            }
            attempts += 1;
            let resolved = table.resolve(finding.detector_id, &finding.detector_key, options);
            let detector_key = if finding.detector_key.is_empty() {
                resolved.key
            } else {
                finding.detector_key.as_str()
            };
            let (raw, status) = resolve_finding_raw_value(
                meta,
                encoding.as_deref(),
                detector_key,
                finding,
                options,
            );
            if raw.is_some() {
                return Ok((raw, status));
            }
            if fallback_status.is_none() {
                fallback_status = status;
            }
            if options.reveal_on_export.is_none() {
                return Ok((None, None));
            }
            match status {
                Some(
                    RevealExportStatus::KeyUnavailable | RevealExportStatus::UnsupportedDetector,
                ) => return Ok((None, status)),
                Some(RevealExportStatus::SourceMissing | RevealExportStatus::IoError) => break,
                _ => {}
            }
        }
    }

    if options.reveal_on_export.is_some() {
        Ok((
            None,
            Some(fallback_status.unwrap_or(RevealExportStatus::SourceMissing)),
        ))
    } else {
        Ok((None, None))
    }
}

fn into_dto_raw_value(raw: Option<Zeroizing<String>>) -> Option<String> {
    raw.map(|mut z| std::mem::take(&mut *z))
}

/// Materializes an occurrence [`ExportFindingDto`] with `value_hmac == None` and
/// `raw_value == None` unless explicitly enabled and permitted by `options`.
#[must_use]
pub fn build_export_finding_dto(
    meta: &ScanMeta,
    row: &ObjectRow,
    summary: Option<&ObjectScanSummary>,
    finding: &FindingRecord,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> ExportFindingDto {
    let resolved = table.resolve(finding.detector_id, &finding.detector_key, options);
    let detector_key = if finding.detector_key.is_empty() {
        resolved.key
    } else {
        finding.detector_key.as_str()
    };
    let encoding = summary.and_then(|s| s.encoding.as_deref());
    let (raw_value, reveal_status) =
        resolve_finding_raw_value(meta, encoding, detector_key, finding, options);
    let value_hmac = options
        .include_value_hmac
        .then(|| format_hmac_hex(&finding.value_hmac));

    ExportFindingDto {
        object_id: finding.object_id,
        source_uri: finding.locator.source_uri.clone(),
        format: row.format.clone(),
        detector_key: String::from(detector_key),
        detector_name: resolved.name,
        category: String::from(resolved.category),
        jurisdiction: resolved.jurisdiction.map(String::from),
        severity: finding.severity,
        confidence_bp: finding.confidence_bp,
        masked_preview: finding.masked_preview.as_str().to_owned(),
        locator: format_locator(&finding.locator),
        sanitized_context: finding.sanitized_context.clone(),
        raw_value: into_dto_raw_value(raw_value),
        reveal_status,
        value_hmac,
    }
}

/// Materializes an aggregated [`ExportDistinctValueDto`] with `value_hmac == None` and
/// `raw_value == None` unless explicitly enabled and permitted by `options`.
pub fn build_export_distinct_dto(
    store: &ScanStore,
    meta: &ScanMeta,
    distinct: &StoredDistinctValue,
    table: &ManifestMetaTable,
    options: &PostScanExportOptions<'_>,
) -> Result<ExportDistinctValueDto, ExportError> {
    let resolved = table.resolve(distinct.detector_id, &distinct.detector_key, options);
    let detector_key = if distinct.detector_key.is_empty() {
        resolved.key
    } else {
        distinct.detector_key.as_str()
    };
    let (raw_value, reveal_status) =
        resolve_distinct_raw_value(store, meta, distinct, table, options)?;
    let value_hmac = options
        .include_value_hmac
        .then(|| format_hmac_hex(&distinct.value_hmac));

    Ok(ExportDistinctValueDto {
        detector_key: String::from(detector_key),
        detector_name: resolved.name,
        category: String::from(resolved.category),
        severity: distinct.severity,
        masked_preview: distinct.masked_preview.as_str().to_owned(),
        total_count: distinct.total_count,
        affected_object_count: distinct.affected_object_count,
        raw_value: into_dto_raw_value(raw_value),
        reveal_status,
        value_hmac,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::parse_file_uri_to_path;

    #[test]
    fn parse_file_uri_rejects_malformed_authorities_nul_and_bare_paths() {
        for rejected in [
            "",
            "file://",
            "file://localhost",
            "file://serveronly",
            "file:///tmp/foo\0bar",
            "file://localhost/tmp/foo\0bar",
            "file:relative/path",
            "../secret",
            "../foo",
            "relative/path.txt",
            "/tmp/bare_unix_path.txt",
            "s3://bucket/key.txt",
        ] {
            assert_eq!(
                parse_file_uri_to_path(rejected),
                None,
                "expected None for rejected URI: {rejected:?}"
            );
        }
    }

    #[test]
    fn parse_file_uri_accepts_canonical_root_and_localhost_forms() {
        #[cfg(not(windows))]
        {
            assert_eq!(
                parse_file_uri_to_path("file:///tmp/report #1.txt"),
                Some(PathBuf::from("/tmp/report #1.txt"))
            );
            assert_eq!(
                parse_file_uri_to_path("file://localhost/tmp/report #1.txt"),
                Some(PathBuf::from("/tmp/report #1.txt"))
            );
            assert_eq!(
                parse_file_uri_to_path("file://server/share/report.txt"),
                Some(PathBuf::from("//server/share/report.txt"))
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(
                parse_file_uri_to_path("file:///C:/Users/Alice/report #1.txt"),
                Some(PathBuf::from(r"C:\Users\Alice\report #1.txt"))
            );
            assert_eq!(
                parse_file_uri_to_path("file://localhost/C:/Users/Alice/report #1.txt"),
                Some(PathBuf::from(r"C:\Users\Alice\report #1.txt"))
            );
            assert_eq!(
                parse_file_uri_to_path("file://server/share/report.txt"),
                Some(PathBuf::from(r"\\server\share\report.txt"))
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn compute_visible_export_counts_deduplicates_same_hmac_across_detectors_per_object() {
        use std::sync::Arc;

        use ads_mem::{MemoryGovernor, MemoryProfile};
        use ads_sink::{FindingBatch, ResultSink};
        use ads_store::{DetectorManifestEntry, ScanStoreConfig};
        use ads_types::{FindingFlags, MaskedPreview, Normalizer, ReadPlan};
        use tempfile::TempDir;

        use super::*;

        let tmp = TempDir::new().expect("tempdir");
        let gov = Arc::new(MemoryGovernor::new(
            MemoryProfile::EmbeddedUdf {
                explicit_budget_bytes: Some(32 * 1024 * 1024),
            },
            32 * 1024 * 1024,
            None,
            1,
        ));
        let manifest = vec![
            DetectorManifestEntry {
                detector_id: DetectorId(1),
                key: String::from("det.a"),
                category: String::from("pii"),
                severity: Severity::High,
                jurisdiction: None,
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
            },
            DetectorManifestEntry {
                detector_id: DetectorId(2),
                key: String::from("det.b"),
                category: String::from("pii"),
                severity: Severity::Critical,
                jurisdiction: None,
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
            },
        ];
        let cfg = ScanStoreConfig {
            scan_ulid: Some(String::from("01JTESTVISCOUNT00000000001")),
            started_at_ns: 1,
            key_id: [0x11u8; 32],
            plan_fingerprint: [0x22u8; 32],
            read_plan: ReadPlan::Full,
            scan_profile: String::from("default"),
            include_raw_values: false,
            distinct_spill_threshold_bytes: 1_048_576,
            detector_manifest: manifest,
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: vec![String::from("/data")],
            job_id: None,
            trigger: ads_sink::ScanTrigger::default(),
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        };
        let store = ScanStore::create(tmp.path(), cfg, gov).expect("create store");
        let shared_hmac = Hmac256([0xABu8; 32]);
        let findings = vec![
            FindingRecord {
                object_id: 1,
                detector_id: DetectorId(1),
                severity: Severity::High,
                flags: FindingFlags::EMPTY,
                value_hmac: shared_hmac,
                masked_preview: MaskedPreview::new("12**78"),
                locator: Locator::new(String::from("file:///data/doc.txt"), Vec::new()),
                confidence_bp: 9_500,
                detector_key: String::from("det.a"),
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
                raw_value: None,
                sanitized_context: None,
            },
            FindingRecord {
                object_id: 1,
                detector_id: DetectorId(2),
                severity: Severity::Critical,
                flags: FindingFlags::EMPTY,
                value_hmac: shared_hmac,
                masked_preview: MaskedPreview::new("12**78"),
                locator: Locator::new(String::from("file:///data/doc.txt"), Vec::new()),
                confidence_bp: 9_500,
                detector_key: String::from("det.b"),
                normalizer: Normalizer::Raw,
                normalizer_version: 1,
                raw_value: None,
                sanitized_context: None,
            },
        ];
        let mut writer = store.open_worker_writer(0).expect("open writer");
        writer
            .emit_batch(FindingBatch {
                findings,
                object_summaries: vec![ObjectScanSummary {
                    object_id: 1,
                    uri: String::from("file:///data/doc.txt"),
                    source_id: Some(String::from("fs")),
                    status: ObjectStatus::Affected,
                    format: Some(String::from("txt")),
                    encoding: Some(String::from("utf-8")),
                    total_bytes: 32,
                    scanned_bytes: 32,
                    occurrence_count: 2,
                    distinct_value_count: 1,
                    max_severity: Some(Severity::Critical),
                    detector_ids: vec![DetectorId(1), DetectorId(2)],
                    object_flags: ads_types::ObjectFlags::EMPTY,
                    source_fingerprint: None,
                    error_kind: None,
                    error_message: None,
                    skip_reason: None,
                    estimated: false,
                }],
                plugin_faults: Vec::new(),
                batch_bytes: Some(64),
            })
            .expect("emit batch");
        writer.flush().expect("flush");
        let _ = store.finalize().expect("finalize");

        let meta = store.meta();
        let pred = |_hmac: &Hmac256, _det: Option<&str>| false;
        let opts = PostScanExportOptions {
            suppressed_value_predicate: Some(&pred),
            ..PostScanExportOptions::default()
        };
        let table = ManifestMetaTable::build(&meta, &opts);
        let visible = compute_visible_export_counts(&store, &meta, &table, &opts)
            .expect("compute_visible_export_counts")
            .expect("Some(VisibleExportCounts)");

        assert_eq!(visible.total_findings, 2);
        assert_eq!(visible.affected_objects, 1);
        let obj1 = visible.per_object.get(&1).expect("object 1 stats");
        assert_eq!(obj1.finding_count, 2);
        assert_eq!(
            obj1.distinct_count, 1,
            "per-object distinct_count must deduplicate identical value_hmac across detectors"
        );
        assert_eq!(
            obj1.distinct_count,
            store.object_summary(1).unwrap().distinct_value_count
        );
        assert_eq!(obj1.max_severity, Some(Severity::Critical));
    }
}

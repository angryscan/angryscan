//! Format-aware transactional masking facade (`MaskService`), multi-root `--out`
//! collision/traversal guards, and strict `--in-place` `RemediationEvent` WAL auditing.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ads_extract::default_mask_dispatcher;
use ads_mask::MaskConfig;
use ads_reveal::{DetectionPlanCatalog, MaskItem, MaskOptions, MaskOutcome};
use ads_sink::{FindingRecord, ObjectStatus};
use ads_store::{
    ObjectFilter, ObjectPageRequest, ObjectSort, RemediationEvent, ScanMeta, ScanStore,
};
use ads_types::{ObjectFlags, Severity};
use ads_validate::CustomValidator;
use tempfile::TempDir;

use crate::error::AppError;
use crate::fingerprint::resolve_detector_key;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::Workspace;

/// Mutually-exclusive execution mode for [`MaskService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskMode {
    /// Verify all targets and report counts without modifying files or writing WAL events.
    DryRun,
    /// Write masked copy to `path` without touching the source or writing WAL events.
    Out {
        /// Output file path (single-file) or directory path (trailing `/` / `\` or existing dir, or batch `--out <dir>`).
        path: PathBuf,
        /// Allow overwriting existing destination files (`false` enforces `persist_noclobber`).
        force: bool,
    },
    /// Atomically overwrite source file in place and append `RemediationEvent` to WAL on success.
    InPlace {
        /// Optional backup extension appended via `OsString` (e.g. `".bak"`).
        backup_ext: Option<String>,
    },
}

/// Options configuring single-file, object, or scan masking in [`MaskService`].
pub struct MaskRequestOptions<'a> {
    /// Execution mode (`DryRun`, `Out`, or `InPlace`).
    pub mode: MaskMode,
    /// Optional explicit mask configuration overriding detector defaults.
    pub mask_config: Option<MaskConfig>,
    /// Explicit opt-in allowing OOXML rewriters to strip digital signatures (`false` by default).
    ///
    /// Must NEVER be enabled automatically by `force`.
    pub strip_digital_signatures: bool,
    /// Preserve source file `modified` timestamp on masked outputs (`false` by default).
    pub preserve_timestamps: bool,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional detector-key filter (empty = mask all findings).
    pub detector_keys: Vec<String>,
    /// Optional severity filter (empty = mask all severities).
    pub severities: Vec<Severity>,
    /// Optional object ID filter for `mask_scan` (empty = all `Affected` objects).
    pub object_ids: Vec<u64>,
    /// Optional URI filter for `mask_scan` (empty = all `Affected` objects).
    pub uris: Vec<String>,
}

impl MaskRequestOptions<'_> {
    /// Creates default masking options for `mode` (`strip_digital_signatures = false`,
    /// `preserve_timestamps = false`).
    #[must_use]
    pub fn new(mode: MaskMode) -> Self {
        Self {
            mode,
            mask_config: None,
            strip_digital_signatures: false,
            preserve_timestamps: false,
            custom_validator: None,
            detector_keys: Vec::new(),
            severities: Vec::new(),
            object_ids: Vec::new(),
            uris: Vec::new(),
        }
    }
}

impl fmt::Debug for MaskRequestOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaskRequestOptions")
            .field("mode", &self.mode)
            .field("mask_config", &self.mask_config)
            .field("strip_digital_signatures", &self.strip_digital_signatures)
            .field("preserve_timestamps", &self.preserve_timestamps)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("detector_keys", &self.detector_keys)
            .field("severities", &self.severities)
            .field("object_ids", &self.object_ids)
            .field("uris", &self.uris)
            .finish()
    }
}

/// Disposition of a single object processed by [`MaskService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskObjectDisposition {
    /// No matching findings existed for this object after filtering.
    NoMatches,
    /// Transactional masking ran (or verified in `DryRun`) and returned `outcome`.
    Processed(MaskOutcome),
}

/// Per-object result returned by [`MaskService::mask_object_in_scan`] and [`MaskService::mask_scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskObjectResult {
    /// Runtime `object_id` from the scan.
    pub object_id: u64,
    /// Canonical source URI from the scan.
    pub source_uri: String,
    /// Resolved local source filesystem path.
    pub source_path: PathBuf,
    /// Planned destination path (`Some(...)` in `Out` mode, `None` in `DryRun` / `InPlace`).
    pub output_path: Option<PathBuf>,
    /// Masking disposition (`NoMatches` or `Processed(MaskOutcome)`).
    pub disposition: MaskObjectDisposition,
    /// Whether `ScanStore::append_remediation_event` was written (`true` strictly for `InPlace` + `Masked`).
    pub remediation_recorded: bool,
}

/// Summary report returned by [`MaskService::mask_scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskScanReport {
    /// Scan ULID.
    pub scan_ulid: String,
    /// Mode used for the batch run.
    pub mode: MaskMode,
    /// Per-object masking results in deterministic order.
    pub objects: Vec<MaskObjectResult>,
    /// Count of objects whose masking outcome was `MaskOutcome::Masked`.
    pub masked_objects: usize,
    /// Total number of spans replaced across masked objects.
    pub total_replaced: usize,
    /// Count of objects skipped due to `NoMatches`.
    pub no_match_objects: usize,
    /// Count of objects that returned any non-`Masked` abort/error `MaskOutcome`.
    pub aborted_objects: usize,
    /// Count of `RemediationEvent`s appended to `ledger/wal.seg`.
    pub remediation_events_recorded: usize,
}

/// Resolves single-file `--out <PATH>` destination:
/// - if `out_path` exists and is a directory, OR its string ends with `/` or `\`,
///   returns `out_path.join(source_file_name)`;
/// - otherwise returns `out_path` verbatim as the exact output file path.
pub fn resolve_single_out_path(source_path: &Path, out_path: &Path) -> Result<PathBuf, AppError> {
    if out_path.as_os_str().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "--out path must not be empty",
        )));
    }
    let raw = out_path.to_string_lossy();
    let ends_with_sep = raw.ends_with('/') || raw.ends_with('\\');
    if out_path.is_dir() || ends_with_sep {
        let file_name = source_path.file_name().ok_or_else(|| {
            AppError::InvalidInput(format!(
                "source path '{}' has no file name for directory output '{}'",
                source_path.display(),
                out_path.display()
            ))
        })?;
        Ok(out_path.join(file_name))
    } else {
        Ok(out_path.to_path_buf())
    }
}

/// Plans collision-free, traversal-safe `--out <dir>` destination paths for batch `mask_scan`,
/// enforcing deterministic multi-root prefixes and a case-insensitive preflight collision check
/// before any file is written.
pub fn plan_batch_output_paths(
    out_dir: &Path,
    targets: &[PathBuf],
    sources: &[(u64, PathBuf)],
) -> Result<Vec<(u64, PathBuf, PathBuf)>, AppError> {
    if out_dir.as_os_str().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "--out directory path must not be empty",
        )));
    }
    if out_dir.exists() && !out_dir.is_dir() {
        return Err(AppError::InvalidInput(format!(
            "batch --out target '{}' exists and is not a directory",
            out_dir.display()
        )));
    }

    let root_entries = build_root_entries(targets);
    let mut planned = Vec::with_capacity(sources.len());
    let mut seen_case_folded: HashMap<String, PathBuf> = HashMap::with_capacity(sources.len());

    for (object_id, src_path) in sources {
        let abs_src = absolutize_lexical(src_path);
        let rel_out = build_relative_output_path(&abs_src, &root_entries)?;
        ensure_safe_relative_path(&rel_out)?;

        let dest_path = out_dir.join(&rel_out);
        let abs_dest = absolutize_lexical(&dest_path);
        if abs_dest == abs_src {
            return Err(AppError::InvalidInput(format!(
                "batch --out destination '{}' matches source '{}'",
                dest_path.display(),
                src_path.display()
            )));
        }

        let norm_key = normalize_case_insensitive_key(&rel_out);
        if let Some(first) = seen_case_folded.get(&norm_key) {
            return Err(AppError::MaskOutputCollision {
                first: first.clone(),
                second: dest_path,
                normalized_key: norm_key,
            });
        }
        seen_case_folded.insert(norm_key, dest_path.clone());
        planned.push((*object_id, src_path.clone(), dest_path));
    }

    Ok(planned)
}

/// L2 facade for transactional format-aware masking via [`ads_extract::default_mask_dispatcher`].
#[derive(Debug, Clone, Copy)]
pub struct MaskService<'a> {
    workspace: &'a Workspace,
}

impl<'a> MaskService<'a> {
    /// Creates a [`MaskService`] bound to `workspace`.
    #[must_use]
    pub const fn new(workspace: &'a Workspace) -> Self {
        Self { workspace }
    }

    /// Masks an arbitrary standalone file on disk (never writes `RemediationEvent` to any WAL).
    pub fn mask_file(
        &self,
        file_path: &Path,
        items: &[MaskItem],
        object_flags: ObjectFlags,
        encoding: Option<String>,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskOutcome, AppError> {
        let resolved_out = match &options.mode {
            MaskMode::DryRun | MaskMode::InPlace { .. } => None,
            MaskMode::Out { path, .. } => Some(resolve_single_out_path(file_path, path)?),
        };
        let plan = self.workspace.plan();
        execute_mask_batch(
            self.workspace,
            &plan,
            file_path,
            items,
            object_flags,
            encoding,
            &options.mode,
            resolved_out.as_deref(),
            options,
        )
    }

    /// Masks findings for a single `(scan_ulid, object_id)` from `ScanStore`.
    ///
    /// Forwards `object_summary(object_id)?.encoding` to `MaskOptions` and records
    /// `RemediationEvent` strictly when `mode` is `MaskMode::InPlace` and the outcome is
    /// `MaskOutcome::Masked { replaced_count > 0, .. }`.
    pub fn mask_object_in_scan(
        &self,
        scan_ulid: &str,
        object_id: u64,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        let source_path = parse_file_uri_to_path(&summary.uri)?;
        let findings = store.read_object_findings(object_id)?;
        let plan = self.workspace.plan();

        let items = build_mask_items(&findings, &meta, &plan, options);
        let output_path = match &options.mode {
            MaskMode::DryRun | MaskMode::InPlace { .. } => None,
            MaskMode::Out { path, .. } => Some(resolve_single_out_path(&source_path, path)?),
        };

        if items.is_empty() {
            return Ok(MaskObjectResult {
                object_id,
                source_uri: summary.uri,
                source_path,
                output_path,
                disposition: MaskObjectDisposition::NoMatches,
                remediation_recorded: false,
            });
        }

        let (outcome, remediation_recorded) = mask_and_maybe_record_remediation(
            self.workspace,
            &scan_dir,
            &plan,
            object_id,
            &summary.uri,
            &source_path,
            &items,
            summary.object_flags,
            summary.encoding,
            &options.mode,
            output_path.as_deref(),
            options,
        )?;

        Ok(MaskObjectResult {
            object_id,
            source_uri: summary.uri,
            source_path,
            output_path,
            disposition: MaskObjectDisposition::Processed(outcome),
            remediation_recorded,
        })
    }

    /// Masks all matching `Affected` objects in `scan_ulid`.
    ///
    /// In `MaskMode::Out { path, force }`, treats `path` as the output directory `<dir>`, computes
    /// deterministic multi-root prefixes (`<idx>_<sanitized_root_label>/<rel_path>`), validates
    /// against path traversal, and executes a case-insensitive preflight collision check before
    /// writing any file.
    pub fn mask_scan(
        &self,
        scan_ulid: &str,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskScanReport, AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        let plan = self.workspace.plan();

        let affected_rows = collect_affected_rows(&store, options);
        let mut prepared_objects = Vec::with_capacity(affected_rows.len());
        for row in affected_rows {
            let summary = store
                .object_summary(row.object_id)
                .ok_or_else(|| AppError::ObjectNotFound {
                    scan_ulid: scan_ulid.to_owned(),
                    object_id: row.object_id,
                })?;
            let source_path = parse_file_uri_to_path(&summary.uri)?;
            let findings = store.read_object_findings(row.object_id)?;
            let items = build_mask_items(&findings, &meta, &plan, options);
            prepared_objects.push((summary, source_path, items));
        }

        let planned_out_map: HashMap<u64, PathBuf> = match &options.mode {
            MaskMode::Out { path, .. } => {
                let target_roots = self.load_target_roots(scan_ulid)?;
                let sources: Vec<(u64, PathBuf)> = prepared_objects
                    .iter()
                    .filter(|(_, _, items)| !items.is_empty())
                    .map(|(summary, src_path, _)| (summary.object_id, src_path.clone()))
                    .collect();
                let planned = plan_batch_output_paths(path, &target_roots, &sources)?;
                planned
                    .into_iter()
                    .map(|(id, _, dest)| (id, dest))
                    .collect()
            }
            MaskMode::DryRun | MaskMode::InPlace { .. } => HashMap::new(),
        };

        let mut results = Vec::with_capacity(prepared_objects.len());
        let mut masked_objects = 0usize;
        let mut total_replaced = 0usize;
        let mut no_match_objects = 0usize;
        let mut aborted_objects = 0usize;
        let mut remediation_events_recorded = 0usize;

        for (summary, source_path, items) in prepared_objects {
            let output_path = planned_out_map.get(&summary.object_id).cloned();
            if items.is_empty() {
                no_match_objects += 1;
                results.push(MaskObjectResult {
                    object_id: summary.object_id,
                    source_uri: summary.uri,
                    source_path,
                    output_path,
                    disposition: MaskObjectDisposition::NoMatches,
                    remediation_recorded: false,
                });
                continue;
            }

            let (outcome, remediation_recorded) = mask_and_maybe_record_remediation(
                self.workspace,
                &scan_dir,
                &plan,
                summary.object_id,
                &summary.uri,
                &source_path,
                &items,
                summary.object_flags,
                summary.encoding,
                &options.mode,
                output_path.as_deref(),
                options,
            )?;

            match &outcome {
                MaskOutcome::Masked { replaced_count, .. } => {
                    masked_objects += 1;
                    total_replaced = total_replaced.saturating_add(*replaced_count);
                }
                _ => {
                    aborted_objects += 1;
                }
            }
            if remediation_recorded {
                remediation_events_recorded += 1;
            }

            results.push(MaskObjectResult {
                object_id: summary.object_id,
                source_uri: summary.uri,
                source_path,
                output_path,
                disposition: MaskObjectDisposition::Processed(outcome),
                remediation_recorded,
            });
        }

        Ok(MaskScanReport {
            scan_ulid: scan_ulid.to_owned(),
            mode: options.mode.clone(),
            objects: results,
            masked_objects,
            total_replaced,
            no_match_objects,
            aborted_objects,
            remediation_events_recorded,
        })
    }

    fn load_target_roots(self, scan_ulid: &str) -> Result<Vec<PathBuf>, AppError> {
        let Some(entry) = self.workspace.store().get_scan(scan_ulid)? else {
            return Ok(Vec::new());
        };
        let mut roots = Vec::with_capacity(entry.targets.len());
        for raw in entry.targets {
            if raw.starts_with("file://") {
                if let Ok(path) = parse_file_uri_to_path(&raw) {
                    roots.push(path);
                }
            } else if !raw.contains("://") && !raw.is_empty() {
                roots.push(PathBuf::from(raw));
            }
        }
        Ok(roots)
    }
}

#[allow(clippy::too_many_arguments)]
fn mask_and_maybe_record_remediation(
    workspace: &Workspace,
    scan_dir: &Path,
    plan: &std::sync::Arc<ads_detect::DetectionPlan>,
    object_id: u64,
    source_uri: &str,
    source_path: &Path,
    items: &[MaskItem],
    object_flags: ObjectFlags,
    encoding: Option<String>,
    mode: &MaskMode,
    resolved_out_path: Option<&Path>,
    options: &MaskRequestOptions<'_>,
) -> Result<(MaskOutcome, bool), AppError> {
    let outcome = execute_mask_batch(
        workspace,
        plan,
        source_path,
        items,
        object_flags,
        encoding,
        mode,
        resolved_out_path,
        options,
    )?;

    let mut remediation_recorded = false;
    if matches!(mode, MaskMode::InPlace { .. })
        && let MaskOutcome::Masked {
            replaced_count,
            new_fingerprint,
            ..
        } = &outcome
        && *replaced_count > 0
    {
        let event = RemediationEvent {
            object_id,
            source_uri: source_uri.to_owned(),
            new_fingerprint: new_fingerprint.clone(),
            replaced_count: u64::try_from(*replaced_count).unwrap_or(u64::MAX),
            timestamp_ns: now_unix_ns(),
        };
        ScanStore::append_remediation_event(scan_dir, event)?;
        remediation_recorded = true;
    }

    Ok((outcome, remediation_recorded))
}

#[allow(clippy::too_many_arguments)]
fn execute_mask_batch(
    workspace: &Workspace,
    plan: &std::sync::Arc<ads_detect::DetectionPlan>,
    file_path: &Path,
    items: &[MaskItem],
    object_flags: ObjectFlags,
    encoding: Option<String>,
    mode: &MaskMode,
    resolved_out_path: Option<&Path>,
    options: &MaskRequestOptions<'_>,
) -> Result<MaskOutcome, AppError> {
    let dispatcher = default_mask_dispatcher();
    let catalog = DetectionPlanCatalog::new(std::sync::Arc::clone(plan));
    let keys = workspace.key_registry();

    let source_mtime = if options.preserve_timestamps {
        fs::metadata(file_path).and_then(|m| m.modified()).ok()
    } else {
        None
    };

    let _dry_run_guard: Option<TempDir>;
    let (output_path, backup_ext, overwrite_output) = match mode {
        MaskMode::DryRun => {
            let tmp = TempDir::new()?;
            let dry_out = tmp.path().join("dry_run_preview");
            _dry_run_guard = Some(tmp);
            (Some(dry_out), None, true)
        }
        MaskMode::Out { force, .. } => {
            _dry_run_guard = None;
            let dest = resolved_out_path.ok_or_else(|| {
                AppError::InvalidInput(String::from("missing resolved --out destination path"))
            })?;
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            (Some(dest.to_path_buf()), None, *force)
        }
        MaskMode::InPlace { backup_ext } => {
            _dry_run_guard = None;
            let bak = backup_ext.as_ref().map(OsString::from);
            (None, bak, false)
        }
    };

    let mask_opts = MaskOptions {
        object_flags,
        custom_validator: options.custom_validator,
        before_commit: None,
        streaming_chunk_bytes: None,
        streaming_mask_threshold_bytes: None,
        encoding,
        output_path,
        backup_ext,
        strip_digital_signatures: options.strip_digital_signatures,
        overwrite_output,
    };

    let mut outcome = dispatcher.mask_batch(file_path, items, &catalog, keys, &mask_opts);

    if let Some(mtime) = source_mtime
        && !matches!(mode, MaskMode::DryRun)
        && let MaskOutcome::Masked {
            resolved_path,
            new_fingerprint,
            ..
        } = &mut outcome
        && let Ok(file) = File::options().write(true).open(&*resolved_path)
        && file.set_modified(mtime).is_ok()
        && let Ok(meta) = fs::symlink_metadata(&*resolved_path)
        && let Ok(modified) = meta.modified()
    {
        new_fingerprint.mtime_ns = system_time_to_unix_ns(modified);
    }

    Ok(outcome)
}

fn collect_affected_rows(
    store: &ScanStore,
    options: &MaskRequestOptions<'_>,
) -> Vec<ads_store::ObjectRow> {
    let mut rows = Vec::new();
    let mut offset = 0usize;
    let page_size = 1024usize;
    loop {
        let page = store.query_objects(&ObjectPageRequest {
            filter: ObjectFilter {
                statuses: vec![ObjectStatus::Affected],
                ..ObjectFilter::default()
            },
            sort: ObjectSort::ObjectIdAsc,
            offset,
            limit: page_size,
            anchor_object_id: None,
            include_facets: false,
        });
        if page.rows.is_empty() {
            break;
        }
        let fetched = page.rows.len();
        for row in page.rows {
            if !options.object_ids.is_empty() && !options.object_ids.contains(&row.object_id) {
                continue;
            }
            if !options.uris.is_empty() && !options.uris.contains(&row.uri) {
                continue;
            }
            rows.push(row);
        }
        offset = offset.saturating_add(fetched);
        if u64::try_from(offset).unwrap_or(u64::MAX) >= page.total_matches {
            break;
        }
    }
    rows
}

fn build_mask_items(
    findings: &[FindingRecord],
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    options: &MaskRequestOptions<'_>,
) -> Vec<MaskItem> {
    let mut items = Vec::with_capacity(findings.len());
    for finding in findings {
        if !options.severities.is_empty() && !options.severities.contains(&finding.severity) {
            continue;
        }
        let detector_key = resolve_detector_key(
            &finding.detector_key,
            finding.detector_id,
            &meta.detector_manifest,
            plan,
        );
        if !options.detector_keys.is_empty()
            && !options.detector_keys.iter().any(|k| k == detector_key)
        {
            continue;
        }
        let mut item = MaskItem::new(
            finding.locator.clone(),
            detector_key,
            meta.key_id,
            finding.value_hmac,
        );
        if let Some(cfg) = options.mask_config {
            item = item.with_mask_config(cfg);
        }
        items.push(item);
    }
    items
}

#[derive(Debug, Clone)]
struct RootEntry {
    prefix_dir: String,
    abs_target: PathBuf,
    is_file_target: bool,
}

fn build_root_entries(targets: &[PathBuf]) -> Vec<RootEntry> {
    let mut entries = Vec::with_capacity(targets.len());
    for (idx, target) in targets.iter().enumerate() {
        let abs_target = absolutize_lexical(target);
        let is_file_target = abs_target.is_file();
        let label_source = if is_file_target {
            abs_target.parent().unwrap_or(&abs_target)
        } else {
            abs_target.as_path()
        };
        let label = sanitize_root_label(label_source);
        entries.push(RootEntry {
            prefix_dir: format!("{idx}_{label}"),
            abs_target,
            is_file_target,
        });
    }
    entries
}

fn build_relative_output_path(
    abs_src: &Path,
    roots: &[RootEntry],
) -> Result<PathBuf, AppError> {
    let best_match = roots
        .iter()
        .enumerate()
        .filter(|(_, entry)| abs_src.starts_with(&entry.abs_target))
        .max_by_key(|(idx, entry)| {
            (
                entry.abs_target.components().count(),
                std::cmp::Reverse(*idx),
            )
        })
        .map(|(_, entry)| entry);

    if let Some(entry) = best_match {
        if entry.is_file_target || abs_src == entry.abs_target {
            let file_name = abs_src.file_name().ok_or_else(|| {
                AppError::InvalidInput(format!("source '{}' has no file name", abs_src.display()))
            })?;
            return Ok(PathBuf::from(&entry.prefix_dir).join(file_name));
        }
        if let Ok(stripped) = abs_src.strip_prefix(&entry.abs_target)
            && !stripped.as_os_str().is_empty()
        {
            return Ok(PathBuf::from(&entry.prefix_dir).join(stripped));
        }
    }

    // Fallback when no target root matched (e.g., targets list empty or manual scan store)
    let mut rel = PathBuf::from("unrooted");
    for comp in abs_src.components() {
        match comp {
            Component::Prefix(prefix) => {
                rel.push(sanitize_component(&prefix.as_os_str().to_string_lossy()));
            }
            Component::RootDir => {
                rel.push("fs_root");
            }
            Component::Normal(seg) => rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(AppError::MaskPathTraversal {
                    path: abs_src.to_path_buf(),
                    reason: String::from("source path contains '..'"),
                });
            }
        }
    }
    Ok(rel)
}

fn ensure_safe_relative_path(rel: &Path) -> Result<(), AppError> {
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(AppError::MaskPathTraversal {
                        path: rel.to_path_buf(),
                        reason: String::from("empty relative path segment"),
                    });
                }
                has_normal = true;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return Err(AppError::MaskPathTraversal {
                    path: rel.to_path_buf(),
                    reason: String::from("relative output path must contain only normal components"),
                });
            }
        }
    }
    if !has_normal {
        return Err(AppError::MaskPathTraversal {
            path: rel.to_path_buf(),
            reason: String::from("relative output path is empty"),
        });
    }
    Ok(())
}

fn normalize_case_insensitive_key(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().to_lowercase());
        }
    }
    parts.join("/")
}

fn sanitize_root_label(path: &Path) -> String {
    for comp in path.components().rev() {
        match comp {
            Component::Normal(seg) => {
                return sanitize_component(&seg.to_string_lossy());
            }
            Component::Prefix(prefix) => {
                return sanitize_component(&prefix.as_os_str().to_string_lossy());
            }
            Component::RootDir | Component::CurDir | Component::ParentDir => {}
        }
    }
    String::from("root")
}

fn sanitize_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        String::from("root")
    } else {
        trimmed.to_owned()
    }
}

fn absolutize_lexical(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn system_time_to_unix_ns(time: SystemTime) -> Option<i64> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).ok(),
        Err(e) => i64::try_from(e.duration().as_nanos()).ok().map(|v| -v),
    }
}

fn now_unix_ns() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_safe_relative_path_blocks_traversal_and_roots() {
        assert!(ensure_safe_relative_path(Path::new("../escape.txt")).is_err());
        assert!(ensure_safe_relative_path(Path::new("a/../../escape.txt")).is_err());
        assert!(ensure_safe_relative_path(Path::new("/abs/path.txt")).is_err());
        assert!(ensure_safe_relative_path(Path::new("")).is_err());
        assert!(ensure_safe_relative_path(Path::new("0_root/sub/file.txt")).is_ok());
    }
}

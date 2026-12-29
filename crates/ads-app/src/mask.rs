//! Format-aware transactional masking facade (`MaskService`), multi-root `--out`
//! collision/traversal guards, and strict `--in-place` `RemediationEvent` WAL auditing.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ads_config::{ScanSpec, ScanSpecSource, WorkspacePaths};
use ads_extract_reveal::default_mask_dispatcher_with_governor;
use ads_mask::MaskConfig;
use ads_plugin::ConnectorCategory;
use ads_plugin_runtime::{ConnectorOpError, ConnectorWriteRequest};
use ads_reveal::{
    DetectionPlanCatalog, MaskItem, MaskOptions, MaskOutcome, MaskWarning, is_non_file_uri,
    uri_name_hint_path,
};
use ads_sink::{FindingRecord, ObjectScanSummary, ObjectStatus};
use ads_store::{RemediationEvent, ScanMeta, ScanStore};
use ads_types::{ObjectFlags, Severity, SourceFingerprint};
use ads_validate::CustomValidator;
use fs4::fs_std::FileExt;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::error::AppError;
use crate::fingerprint::resolve_detector_key;
use crate::plugins::OpenedConnection;
use crate::reveal::open_scan_connector;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::Workspace;

/// Default maximum byte size allowed when staging a remote connector object for masking (`512 MiB`).
pub const DEFAULT_MAX_REMOTE_STAGE_BYTES: u64 = 512 * 1024 * 1024;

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
        /// Optional local fallback output directory when remote write-back is unsupported or denied.
        fallback_out: Option<PathBuf>,
    },
}

/// Options configuring single-file, object, or scan masking in [`MaskService`].
pub struct MaskRequestOptions<'a> {
    /// Execution mode (`DryRun`, `Out`, or `InPlace`).
    pub mode: MaskMode,
    /// Optional explicit mask configuration overriding detector defaults.
    pub mask_config: Option<MaskConfig>,
    /// Optional replacement character override applied on top of `mask_config` or each
    /// detector's `mask_default` without altering `strategy`, `keep_first`, or `keep_last`.
    pub mask_char_override: Option<char>,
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
    /// Optional override for the remote staging size limit (defaults to [`DEFAULT_MAX_REMOTE_STAGE_BYTES`]).
    pub max_remote_stage_bytes: Option<u64>,
}

impl MaskRequestOptions<'_> {
    /// Creates default masking options for `mode` (`strip_digital_signatures = false`,
    /// `preserve_timestamps = false`).
    #[must_use]
    pub fn new(mode: MaskMode) -> Self {
        Self {
            mode,
            mask_config: None,
            mask_char_override: None,
            strip_digital_signatures: false,
            preserve_timestamps: false,
            custom_validator: None,
            detector_keys: Vec::new(),
            severities: Vec::new(),
            object_ids: Vec::new(),
            uris: Vec::new(),
            max_remote_stage_bytes: None,
        }
    }
}

impl fmt::Debug for MaskRequestOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaskRequestOptions")
            .field("mode", &self.mode)
            .field("mask_config", &self.mask_config)
            .field("mask_char_override", &self.mask_char_override)
            .field("strip_digital_signatures", &self.strip_digital_signatures)
            .field("preserve_timestamps", &self.preserve_timestamps)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("detector_keys", &self.detector_keys)
            .field("severities", &self.severities)
            .field("object_ids", &self.object_ids)
            .field("uris", &self.uris)
            .field("max_remote_stage_bytes", &self.max_remote_stage_bytes)
            .finish()
    }
}

/// Disposition of a single object processed by [`MaskService`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskObjectDisposition {
    /// No matching findings existed for this object after filtering.
    NoMatches,
    /// Source URI scheme is not `file://` and cannot be masked on the local filesystem.
    UnsupportedSource {
        /// Canonical source URI that was skipped.
        uri: String,
        /// Human-readable reason why masking was skipped.
        reason: String,
    },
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
    /// Resolved local source filesystem path (empty when `UnsupportedSource`).
    pub source_path: PathBuf,
    /// Planned or fallback local destination path (`Some(...)` in `Out` mode or when
    /// `InPlace` wrote locally via [`MaskWarning::FallbackWrittenLocally`]).
    pub output_path: Option<PathBuf>,
    /// Masking disposition (`NoMatches`, `UnsupportedSource`, or `Processed(MaskOutcome)`).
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
    /// Count of non-`file://` objects marked as [`MaskObjectDisposition::UnsupportedSource`].
    pub unsupported_sources: usize,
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

/// L2 facade for transactional format-aware masking via [`ads_extract_reveal::default_mask_dispatcher`].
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
        let plan_state = self.workspace.plan_state();
        execute_mask_batch(
            self.workspace,
            plan_state.catalog(),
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
        if is_non_file_uri(&summary.uri) {
            let mut lazy_conn = LazyScanConnector::new(self.workspace, scan_ulid);
            let findings = store.read_object_findings(object_id)?;
            let plan_state = self.workspace.plan_state();
            let items = build_mask_items(&findings, &meta, &plan_state.plan, options);
            return self.process_remote_object(
                &scan_dir,
                plan_state.catalog(),
                &summary,
                &items,
                None,
                options,
                &mut lazy_conn,
            );
        }
        let source_path = parse_file_uri_to_path(&summary.uri)?;
        let findings = store.read_object_findings(object_id)?;
        let plan_state = self.workspace.plan_state();

        let items = build_mask_items(&findings, &meta, &plan_state.plan, options);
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
            plan_state.catalog(),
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
        let plan_state = self.workspace.plan_state();

        let affected_ids = collect_affected_object_ids(&store, options);
        let detector_key_filter: Option<HashSet<&str>> = (!options.detector_keys.is_empty())
            .then(|| options.detector_keys.iter().map(String::as_str).collect());
        let severity_filter: Option<HashSet<Severity>> =
            (!options.severities.is_empty()).then(|| options.severities.iter().copied().collect());

        let mut lazy_conn = LazyScanConnector::new(self.workspace, scan_ulid);
        let planned_out_map: HashMap<u64, PathBuf> = match &options.mode {
            MaskMode::Out { path, .. } => self.plan_scan_out_map(
                scan_ulid,
                &store,
                &meta,
                &plan_state.plan,
                &affected_ids,
                path,
                true,
                options,
                detector_key_filter.as_ref(),
                severity_filter.as_ref(),
                &mut lazy_conn,
            )?,
            MaskMode::InPlace {
                fallback_out: Some(dir),
                ..
            } => self.plan_scan_out_map(
                scan_ulid,
                &store,
                &meta,
                &plan_state.plan,
                &affected_ids,
                dir,
                false,
                options,
                detector_key_filter.as_ref(),
                severity_filter.as_ref(),
                &mut lazy_conn,
            )?,
            MaskMode::DryRun
            | MaskMode::InPlace {
                fallback_out: None, ..
            } => HashMap::new(),
        };

        let mut results = Vec::with_capacity(affected_ids.len());
        let mut masked_objects = 0usize;
        let mut total_replaced = 0usize;
        let mut no_match_objects = 0usize;
        let mut aborted_objects = 0usize;
        let mut unsupported_sources = 0usize;
        let mut remediation_events_recorded = 0usize;

        for object_id in affected_ids {
            let obj_res = self.process_scan_object(
                scan_ulid,
                &scan_dir,
                &store,
                &meta,
                plan_state.catalog(),
                object_id,
                planned_out_map.get(&object_id).cloned(),
                options,
                detector_key_filter.as_ref(),
                severity_filter.as_ref(),
                &mut lazy_conn,
            )?;

            match &obj_res.disposition {
                MaskObjectDisposition::NoMatches => {
                    no_match_objects += 1;
                }
                MaskObjectDisposition::UnsupportedSource { .. } => {
                    unsupported_sources += 1;
                }
                MaskObjectDisposition::Processed(MaskOutcome::Masked {
                    replaced_count, ..
                }) => {
                    masked_objects += 1;
                    total_replaced = total_replaced.saturating_add(*replaced_count);
                }
                MaskObjectDisposition::Processed(_) => {
                    aborted_objects += 1;
                }
            }
            if obj_res.remediation_recorded {
                remediation_events_recorded += 1;
            }
            results.push(obj_res);
        }

        Ok(MaskScanReport {
            scan_ulid: scan_ulid.to_owned(),
            mode: options.mode.clone(),
            objects: results,
            masked_objects,
            total_replaced,
            no_match_objects,
            aborted_objects,
            unsupported_sources,
            remediation_events_recorded,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn process_scan_object(
        self,
        scan_ulid: &str,
        scan_dir: &Path,
        store: &ScanStore,
        meta: &ScanMeta,
        catalog: &DetectionPlanCatalog,
        object_id: u64,
        output_path: Option<PathBuf>,
        options: &MaskRequestOptions<'_>,
        detector_key_filter: Option<&HashSet<&str>>,
        severity_filter: Option<&HashSet<Severity>>,
        lazy_conn: &mut LazyScanConnector<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        let plan = catalog.plan();
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        if is_non_file_uri(&summary.uri) {
            let findings = store.read_object_findings(object_id)?;
            let items = build_mask_items_with_filters(
                &findings,
                meta,
                plan,
                options.mask_config,
                options.mask_char_override,
                detector_key_filter,
                severity_filter,
            );
            drop(findings);
            return self.process_remote_object(
                scan_dir,
                catalog,
                &summary,
                &items,
                output_path,
                options,
                lazy_conn,
            );
        }
        let source_path = parse_file_uri_to_path(&summary.uri)?;
        let findings = store.read_object_findings(object_id)?;
        let items = build_mask_items_with_filters(
            &findings,
            meta,
            plan,
            options.mask_config,
            options.mask_char_override,
            detector_key_filter,
            severity_filter,
        );
        drop(findings);

        if items.is_empty() {
            return Ok(MaskObjectResult {
                object_id: summary.object_id,
                source_uri: summary.uri,
                source_path,
                output_path,
                disposition: MaskObjectDisposition::NoMatches,
                remediation_recorded: false,
            });
        }

        let (outcome, remediation_recorded) = mask_and_maybe_record_remediation(
            self.workspace,
            scan_dir,
            catalog,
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

        Ok(MaskObjectResult {
            object_id: summary.object_id,
            source_uri: summary.uri,
            source_path,
            output_path,
            disposition: MaskObjectDisposition::Processed(outcome),
            remediation_recorded,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn process_remote_object(
        self,
        scan_dir: &Path,
        catalog: &DetectionPlanCatalog,
        summary: &ObjectScanSummary,
        items: &[MaskItem],
        planned_out_path: Option<PathBuf>,
        options: &MaskRequestOptions<'_>,
        lazy_conn: &mut LazyScanConnector<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        match lazy_conn.classify()? {
            RemoteConnectorClass::NoConnector => {
                return Ok(remote_unsupported_result(
                    summary,
                    "masking is only supported for local file:// sources",
                ));
            }
            RemoteConnectorClass::Tabular => {
                return Ok(remote_unsupported_result(
                    summary,
                    "masking is not supported for tabular database/record-stream connectors",
                ));
            }
            RemoteConnectorClass::FileObjectOrUnknown => {}
        }

        if items.is_empty() {
            return Ok(MaskObjectResult {
                object_id: summary.object_id,
                source_uri: summary.uri.clone(),
                source_path: PathBuf::new(),
                output_path: matches!(options.mode, MaskMode::Out { .. })
                    .then_some(planned_out_path)
                    .flatten(),
                disposition: MaskObjectDisposition::NoMatches,
                remediation_recorded: false,
            });
        }

        let Some(opened) = lazy_conn.get_or_open()? else {
            return Ok(remote_unsupported_result(
                summary,
                "masking is only supported for local file:// sources",
            ));
        };

        if is_opened_connector_tabular(opened) {
            return Ok(remote_unsupported_result(
                summary,
                "masking is not supported for tabular database/record-stream connectors",
            ));
        }

        let supports_write_back = opened.adapter.capabilities().supports_write_back();
        let virtual_path = uri_name_hint_path(&summary.uri);
        let max_stage_bytes = options
            .max_remote_stage_bytes
            .unwrap_or(DEFAULT_MAX_REMOTE_STAGE_BYTES);

        if let Some(early) = self.preflight_remote_object(
            summary,
            items,
            &virtual_path,
            supports_write_back,
            max_stage_bytes,
            options,
        ) {
            return Ok(early);
        }

        // Resolve single-object remote output/fallback path only after connector & can_handle checks.
        let effective_out_path = match planned_out_path {
            Some(path) => Some(path),
            None => resolve_single_remote_out_path(&summary.uri, &options.mode)?,
        };

        let staged = match download_remote_to_stage(
            self.workspace.paths(),
            opened,
            &summary.uri,
            &virtual_path,
            max_stage_bytes,
        )? {
            Ok(staged) => staged,
            Err(outcome) => return Ok(remote_processed_result(summary, *outcome)),
        };

        self.execute_remote_mode(
            scan_dir,
            catalog,
            opened,
            summary,
            items,
            &virtual_path,
            &staged,
            effective_out_path,
            supports_write_back,
            options,
        )
    }

    fn preflight_remote_object(
        self,
        summary: &ObjectScanSummary,
        items: &[MaskItem],
        virtual_path: &Path,
        supports_write_back: bool,
        max_stage_bytes: u64,
        options: &MaskRequestOptions<'_>,
    ) -> Option<MaskObjectResult> {
        // Zero-download preflight #1: InPlace without write-back and without --fallback-out.
        if matches!(
            options.mode,
            MaskMode::InPlace {
                fallback_out: None,
                ..
            }
        ) && !supports_write_back
        {
            return Some(remote_unsupported_result(
                summary,
                "connector does not support write-back (specify --fallback-out <DIR> to write masked copies locally)",
            ));
        }

        // Zero-download preflight #2: validate backup_ext before any download/write-back.
        if let MaskMode::InPlace {
            backup_ext: Some(ext),
            ..
        } = &options.mode
            && let Err(msg) = validate_remote_backup_ext(ext)
        {
            return Some(remote_processed_result(
                summary,
                MaskOutcome::AbortedInvalidOptions(msg),
            ));
        }

        // Zero-download preflight #3: MaskDispatcher::can_handle on virtual path hint.
        let dispatcher =
            default_mask_dispatcher_with_governor(Arc::clone(self.workspace.governor()));
        let preflight_opts = MaskOptions {
            object_flags: summary.object_flags,
            encoding: summary.encoding.clone(),
            strip_digital_signatures: options.strip_digital_signatures,
            ..MaskOptions::default()
        };
        if !dispatcher.can_handle(virtual_path, items, &preflight_opts) {
            return Some(remote_processed_result(
                summary,
                MaskOutcome::UnsupportedLocator,
            ));
        }

        // Zero-download preflight #4: recorded total_bytes vs max_remote_stage_bytes.
        if summary.total_bytes > max_stage_bytes {
            return Some(remote_processed_result(
                summary,
                MaskOutcome::IoError(format!(
                    "remote object size {} exceeds max_remote_stage_bytes ({max_stage_bytes})",
                    summary.total_bytes
                )),
            ));
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_remote_mode(
        self,
        scan_dir: &Path,
        catalog: &DetectionPlanCatalog,
        opened: &OpenedConnection,
        summary: &ObjectScanSummary,
        items: &[MaskItem],
        virtual_path: &Path,
        staged: &StagedRemoteObject,
        planned_out_path: Option<PathBuf>,
        supports_write_back: bool,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        match &options.mode {
            MaskMode::DryRun => {
                let outcome = execute_mask_batch(
                    self.workspace,
                    catalog,
                    &staged.staged_path,
                    items,
                    summary.object_flags,
                    summary.encoding.clone(),
                    &MaskMode::DryRun,
                    None,
                    options,
                )?;
                Ok(remote_processed_result(summary, outcome))
            }
            MaskMode::Out { force, .. } => {
                let dest = planned_out_path.ok_or_else(|| {
                    AppError::InvalidInput(String::from(
                        "missing planned remote --out destination path",
                    ))
                })?;
                let outcome = execute_mask_batch(
                    self.workspace,
                    catalog,
                    &staged.staged_path,
                    items,
                    summary.object_flags,
                    summary.encoding.clone(),
                    &MaskMode::Out {
                        path: dest.clone(),
                        force: *force,
                    },
                    Some(&dest),
                    options,
                )?;
                Ok(MaskObjectResult {
                    object_id: summary.object_id,
                    source_uri: summary.uri.clone(),
                    source_path: PathBuf::new(),
                    output_path: Some(dest),
                    disposition: MaskObjectDisposition::Processed(outcome),
                    remediation_recorded: false,
                })
            }
            MaskMode::InPlace {
                backup_ext,
                fallback_out,
            } => {
                if !supports_write_back {
                    return self.execute_remote_fallback_only(
                        catalog,
                        summary,
                        items,
                        &staged.staged_path,
                        planned_out_path,
                        options,
                    );
                }
                self.execute_remote_write_back(
                    scan_dir,
                    catalog,
                    opened,
                    summary,
                    items,
                    virtual_path,
                    staged,
                    backup_ext.as_deref(),
                    fallback_out.is_some(),
                    planned_out_path,
                    options,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_remote_fallback_only(
        self,
        catalog: &DetectionPlanCatalog,
        summary: &ObjectScanSummary,
        items: &[MaskItem],
        staged_path: &Path,
        planned_out_path: Option<PathBuf>,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        let dest = planned_out_path.ok_or_else(|| {
            AppError::InvalidInput(String::from(
                "missing planned --fallback-out destination path",
            ))
        })?;
        let mut outcome = execute_mask_batch(
            self.workspace,
            catalog,
            staged_path,
            items,
            summary.object_flags,
            summary.encoding.clone(),
            &MaskMode::Out {
                path: dest.clone(),
                force: false,
            },
            Some(&dest),
            options,
        )?;
        let wrote_locally = if let MaskOutcome::Masked { warnings, .. } = &mut outcome {
            warnings.push(MaskWarning::FallbackWrittenLocally {
                output_path: dest.clone(),
            });
            true
        } else {
            false
        };
        Ok(MaskObjectResult {
            object_id: summary.object_id,
            source_uri: summary.uri.clone(),
            source_path: PathBuf::new(),
            output_path: wrote_locally.then_some(dest),
            disposition: MaskObjectDisposition::Processed(outcome),
            remediation_recorded: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_remote_write_back(
        self,
        scan_dir: &Path,
        catalog: &DetectionPlanCatalog,
        opened: &OpenedConnection,
        summary: &ObjectScanSummary,
        items: &[MaskItem],
        virtual_path: &Path,
        staged: &StagedRemoteObject,
        backup_ext: Option<&str>,
        has_fallback_out: bool,
        planned_out_path: Option<PathBuf>,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        let masked_path = staged.guard.reserve_staged_path("masked", virtual_path)?;
        let local_outcome = execute_mask_batch(
            self.workspace,
            catalog,
            &staged.staged_path,
            items,
            summary.object_flags,
            summary.encoding.clone(),
            &MaskMode::Out {
                path: masked_path.clone(),
                force: true,
            },
            Some(&masked_path),
            options,
        )?;

        #[cfg(windows)]
        if masked_path.is_file() {
            ads_reveal::set_restricted_file_dacl(&masked_path)?;
        }

        let MaskOutcome::Masked {
            replaced_count,
            used_streaming_pass,
            new_fingerprint: local_fingerprint,
            warnings,
            ..
        } = local_outcome
        else {
            return Ok(remote_processed_result(summary, local_outcome));
        };

        if replaced_count == 0 {
            let remote_fp = SourceFingerprint {
                size_bytes: staged.remote_meta.total_len.unwrap_or(summary.total_bytes),
                mtime_ns: staged.remote_meta.mtime_ns,
                etag_or_inode: staged.remote_meta.etag_or_inode.clone(),
                content_sha256: None,
            };
            return Ok(remote_processed_result(
                summary,
                MaskOutcome::Masked {
                    resolved_path: PathBuf::from(&summary.uri),
                    replaced_count: 0,
                    used_streaming_pass,
                    new_fingerprint: remote_fp,
                    warnings,
                },
            ));
        }

        let (masked_size, masked_sha256) = match compute_file_sha256_and_len(&masked_path) {
            Ok(v) => v,
            Err(err) => {
                return Ok(remote_processed_result(
                    summary,
                    MaskOutcome::IoError(err.to_string()),
                ));
            }
        };
        let mut masked_reader = match File::open(&masked_path) {
            Ok(f) => f,
            Err(err) => {
                return Ok(remote_processed_result(
                    summary,
                    MaskOutcome::IoError(err.to_string()),
                ));
            }
        };
        let write_req = ConnectorWriteRequest {
            opaque_key: staged.opaque_key.clone(),
            total_bytes: masked_size,
            expected_etag: staged.remote_meta.etag_or_inode.clone(),
            expected_mtime_ns: staged.remote_meta.mtime_ns,
            expected_size_bytes: staged.remote_meta.total_len,
            content_sha256: Some(masked_sha256),
            content_type: staged.remote_meta.content_type.clone(),
            create_backup_copy: backup_ext.is_some(),
            backup_ext: backup_ext.map(str::to_owned),
        };

        let write_result = opened
            .adapter
            .write_object(&write_req, &mut masked_reader, None);
        handle_remote_write_back_result(
            scan_dir,
            summary,
            &masked_path,
            masked_sha256,
            replaced_count,
            used_streaming_pass,
            local_fingerprint,
            warnings,
            backup_ext,
            has_fallback_out,
            planned_out_path,
            write_result,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_scan_out_map(
        self,
        scan_ulid: &str,
        store: &ScanStore,
        meta: &ScanMeta,
        plan: &ads_detect::DetectionPlan,
        affected_ids: &[u64],
        out_dir: &Path,
        include_local_files: bool,
        options: &MaskRequestOptions<'_>,
        detector_key_filter: Option<&HashSet<&str>>,
        severity_filter: Option<&HashSet<Severity>>,
        lazy_conn: &mut LazyScanConnector<'_>,
    ) -> Result<HashMap<u64, PathBuf>, AppError> {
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

        let target_roots = self.load_target_roots(scan_ulid)?;
        let has_finding_filters = detector_key_filter.is_some() || severity_filter.is_some();
        let dispatcher =
            default_mask_dispatcher_with_governor(Arc::clone(self.workspace.governor()));
        let mut local_sources: Vec<(u64, PathBuf)> = Vec::new();
        let mut remote_sources: Vec<(u64, String)> = Vec::new();
        for &object_id in affected_ids {
            let summary =
                store
                    .object_summary(object_id)
                    .ok_or_else(|| AppError::ObjectNotFound {
                        scan_ulid: scan_ulid.to_owned(),
                        object_id,
                    })?;
            let is_remote = is_non_file_uri(&summary.uri);
            if !is_remote && !include_local_files {
                continue;
            }
            if is_remote {
                if is_remote_object_plannable(
                    store,
                    meta,
                    plan,
                    &summary,
                    options,
                    detector_key_filter,
                    severity_filter,
                    &dispatcher,
                    lazy_conn,
                )? {
                    remote_sources.push((object_id, summary.uri));
                }
            } else {
                let has_matches = if has_finding_filters {
                    let findings = store.read_object_findings(object_id)?;
                    has_matching_finding(
                        &findings,
                        meta,
                        plan,
                        detector_key_filter,
                        severity_filter,
                    )
                } else {
                    summary.occurrence_count > 0
                        || !store.read_object_findings(object_id)?.is_empty()
                };
                if !has_matches {
                    continue;
                }
                let source_path = parse_file_uri_to_path(&summary.uri)?;
                local_sources.push((object_id, source_path));
            }
        }

        let mut planned_map: HashMap<u64, PathBuf> =
            HashMap::with_capacity(local_sources.len() + remote_sources.len());
        let mut seen_case_folded: HashMap<String, PathBuf> =
            HashMap::with_capacity(local_sources.len() + remote_sources.len());

        if !local_sources.is_empty() {
            let planned_local = plan_batch_output_paths(out_dir, &target_roots, &local_sources)?;
            for (id, _, dest) in planned_local {
                let rel = dest.strip_prefix(out_dir).unwrap_or(&dest);
                let norm_key = normalize_case_insensitive_key(rel);
                seen_case_folded.insert(norm_key, dest.clone());
                planned_map.insert(id, dest);
            }
        }

        for (object_id, uri) in remote_sources {
            let rel_out = plan_remote_relative_path(&uri)?;
            let dest_path = out_dir.join(&rel_out);
            let norm_key = normalize_case_insensitive_key(&rel_out);
            if let Some(first) = seen_case_folded.get(&norm_key) {
                return Err(AppError::MaskOutputCollision {
                    first: first.clone(),
                    second: dest_path,
                    normalized_key: norm_key,
                });
            }
            seen_case_folded.insert(norm_key, dest_path.clone());
            planned_map.insert(object_id, dest_path);
        }

        Ok(planned_map)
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
    catalog: &DetectionPlanCatalog,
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
        catalog,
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
            mode: None,
            detector_keys: Vec::new(),
            value_hmac_count: 0,
            excluded_count: 0,
            backup_created: false,
            signatures_stripped: false,
        };
        ScanStore::append_remediation_event(scan_dir, event)?;
        remediation_recorded = true;
    }

    Ok((outcome, remediation_recorded))
}

#[allow(clippy::too_many_arguments)]
fn execute_mask_batch(
    workspace: &Workspace,
    catalog: &DetectionPlanCatalog,
    file_path: &Path,
    items: &[MaskItem],
    object_flags: ObjectFlags,
    encoding: Option<String>,
    mode: &MaskMode,
    resolved_out_path: Option<&Path>,
    options: &MaskRequestOptions<'_>,
) -> Result<MaskOutcome, AppError> {
    let dispatcher = default_mask_dispatcher_with_governor(Arc::clone(workspace.governor()));
    let keys = workspace.key_registry();

    let source_mtime = if options.preserve_timestamps {
        fs::metadata(file_path).and_then(|m| m.modified()).ok()
    } else {
        None
    };

    let (dry_run, output_path, backup_ext, overwrite_output) = match mode {
        MaskMode::DryRun => (true, None, None, false),
        MaskMode::Out { force, .. } => {
            let dest = resolved_out_path.ok_or_else(|| {
                AppError::InvalidInput(String::from("missing resolved --out destination path"))
            })?;
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            (false, Some(dest.to_path_buf()), None, *force)
        }
        MaskMode::InPlace { backup_ext, .. } => {
            let bak = backup_ext.as_ref().map(OsString::from);
            (false, None, bak, false)
        }
    };

    let custom_validator = options.custom_validator.or_else(|| {
        workspace
            .custom_validator()
            .map(|v| &**v as &dyn CustomValidator)
    });

    let mask_opts = MaskOptions {
        object_flags,
        custom_validator,
        before_commit: None,
        streaming_chunk_bytes: None,
        streaming_mask_threshold_bytes: None,
        encoding,
        output_path,
        backup_ext,
        strip_digital_signatures: options.strip_digital_signatures,
        overwrite_output,
        dry_run,
    };

    let mut outcome = dispatcher.mask_batch(file_path, items, catalog, keys, &mask_opts);

    if let Some(mtime) = source_mtime
        && !dry_run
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

fn collect_affected_object_ids(store: &ScanStore, options: &MaskRequestOptions<'_>) -> Vec<u64> {
    let id_filter: Option<HashSet<u64>> =
        (!options.object_ids.is_empty()).then(|| options.object_ids.iter().copied().collect());
    let uri_filter: Option<HashSet<&str>> =
        (!options.uris.is_empty()).then(|| options.uris.iter().map(String::as_str).collect());

    let snapshot = store.live_index_snapshot();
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
            let Some(&object_id) = seg.object_ids.get(idx) else {
                continue;
            };
            if let Some(ref ids) = id_filter
                && !ids.contains(&object_id)
            {
                continue;
            }
            if let Some(ref uris) = uri_filter {
                let Some(uri) = seg.uri(idx) else {
                    continue;
                };
                if !uris.contains(uri) {
                    continue;
                }
            }
            affected.push((object_id, seg.global_row_id(local_row)));
        }
    }
    affected.sort_unstable();
    affected
        .into_iter()
        .map(|(object_id, _)| object_id)
        .collect()
}

fn matching_detector_key<'a>(
    finding: &'a FindingRecord,
    meta: &'a ScanMeta,
    plan: &'a ads_detect::DetectionPlan,
    detector_key_filter: Option<&HashSet<&str>>,
    severity_filter: Option<&HashSet<Severity>>,
) -> Option<&'a str> {
    if let Some(sevs) = severity_filter
        && !sevs.contains(&finding.severity)
    {
        return None;
    }
    let detector_key = resolve_detector_key(
        &finding.detector_key,
        finding.detector_id,
        &meta.detector_manifest,
        plan,
    );
    if let Some(keys) = detector_key_filter
        && !keys.contains(detector_key)
    {
        return None;
    }
    Some(detector_key)
}

fn has_matching_finding(
    findings: &[FindingRecord],
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    detector_key_filter: Option<&HashSet<&str>>,
    severity_filter: Option<&HashSet<Severity>>,
) -> bool {
    findings.iter().any(|finding| {
        matching_detector_key(finding, meta, plan, detector_key_filter, severity_filter).is_some()
    })
}

fn build_mask_items(
    findings: &[FindingRecord],
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    options: &MaskRequestOptions<'_>,
) -> Vec<MaskItem> {
    let detector_key_filter: Option<HashSet<&str>> = (!options.detector_keys.is_empty())
        .then(|| options.detector_keys.iter().map(String::as_str).collect());
    let severity_filter: Option<HashSet<Severity>> =
        (!options.severities.is_empty()).then(|| options.severities.iter().copied().collect());
    build_mask_items_with_filters(
        findings,
        meta,
        plan,
        options.mask_config,
        options.mask_char_override,
        detector_key_filter.as_ref(),
        severity_filter.as_ref(),
    )
}

fn build_mask_items_with_filters(
    findings: &[FindingRecord],
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    mask_config: Option<MaskConfig>,
    mask_char_override: Option<char>,
    detector_key_filter: Option<&HashSet<&str>>,
    severity_filter: Option<&HashSet<Severity>>,
) -> Vec<MaskItem> {
    let mut items = Vec::with_capacity(findings.len());
    for finding in findings {
        let Some(detector_key) =
            matching_detector_key(finding, meta, plan, detector_key_filter, severity_filter)
        else {
            continue;
        };
        let mut item = MaskItem::new(
            finding.locator.clone(),
            detector_key,
            meta.key_id,
            finding.value_hmac,
        )
        .with_finding_flags(finding.flags);
        let effective_cfg =
            resolve_effective_mask_config(mask_config, mask_char_override, plan, detector_key);
        if let Some(cfg) = effective_cfg {
            item = item.with_mask_config(cfg);
        }
        items.push(item);
    }
    items
}

fn resolve_effective_mask_config(
    mask_config: Option<MaskConfig>,
    mask_char_override: Option<char>,
    plan: &ads_detect::DetectionPlan,
    detector_key: &str,
) -> Option<MaskConfig> {
    match (mask_config, mask_char_override) {
        (Some(mut cfg), Some(ch)) => {
            cfg.mask_char = ch;
            Some(cfg)
        }
        (Some(cfg), None) => Some(cfg),
        (None, Some(ch)) => {
            let mut cfg = plan
                .find_detector(detector_key)
                .and_then(|det_id| {
                    plan.detector(det_id)
                        .map(|d| d.detector.mask_default)
                        .or_else(|| plan.user_signature(det_id).map(|s| s.mask_default))
                        .or_else(|| plan.user_regex(det_id).map(|r| r.rule.mask_default))
                        .or_else(|| plan.user_dictionary(det_id).map(|d| d.mask_default))
                })
                .unwrap_or_default();
            cfg.mask_char = ch;
            Some(cfg)
        }
        (None, None) => None,
    }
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

fn build_relative_output_path(abs_src: &Path, roots: &[RootEntry]) -> Result<PathBuf, AppError> {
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
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(AppError::MaskPathTraversal {
                    path: rel.to_path_buf(),
                    reason: String::from(
                        "relative output path must contain only normal components",
                    ),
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

#[allow(clippy::too_many_arguments)]
fn is_remote_object_plannable(
    store: &ScanStore,
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    summary: &ObjectScanSummary,
    options: &MaskRequestOptions<'_>,
    detector_key_filter: Option<&HashSet<&str>>,
    severity_filter: Option<&HashSet<Severity>>,
    dispatcher: &ads_reveal::MaskDispatcher,
    lazy_conn: &mut LazyScanConnector<'_>,
) -> Result<bool, AppError> {
    match lazy_conn.classify()? {
        RemoteConnectorClass::NoConnector | RemoteConnectorClass::Tabular => return Ok(false),
        RemoteConnectorClass::FileObjectOrUnknown => {}
    }
    let findings = store.read_object_findings(summary.object_id)?;
    let items = build_mask_items_with_filters(
        &findings,
        meta,
        plan,
        options.mask_config,
        options.mask_char_override,
        detector_key_filter,
        severity_filter,
    );
    if items.is_empty() {
        return Ok(false);
    }
    if !lazy_conn.is_known_file_object()
        && lazy_conn
            .get_or_open()?
            .is_none_or(is_opened_connector_tabular)
    {
        return Ok(false);
    }
    let virtual_path = uri_name_hint_path(&summary.uri);
    let preflight_opts = MaskOptions {
        object_flags: summary.object_flags,
        encoding: summary.encoding.clone(),
        strip_digital_signatures: options.strip_digital_signatures,
        ..MaskOptions::default()
    };
    Ok(dispatcher.can_handle(&virtual_path, &items, &preflight_opts))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteConnectorClass {
    NoConnector,
    Tabular,
    FileObjectOrUnknown,
}

fn is_opened_connector_tabular(opened: &OpenedConnection) -> bool {
    opened
        .connector_meta
        .as_ref()
        .is_some_and(|meta| meta.category == ConnectorCategory::Tabular)
        || (opened.connector_meta.is_none()
            && !opened.adapter.capabilities().supports_byte_read()
            && opened.adapter.capabilities().supports_record_stream())
}

fn validate_remote_backup_ext(ext: &str) -> Result<(), String> {
    if ext.is_empty() {
        return Err(String::from("backup_ext must not be empty"));
    }
    if ext
        .as_bytes()
        .iter()
        .any(|&b| b == b'/' || b == b'\\' || b == b':' || b == 0)
    {
        return Err(String::from(
            "backup_ext must not contain path separators, ':', or NUL",
        ));
    }
    Ok(())
}

struct LazyScanConnector<'a> {
    workspace: &'a Workspace,
    scan_ulid: &'a str,
    spec_loaded: bool,
    spec: Option<ScanSpec>,
    opened_loaded: bool,
    opened: Option<OpenedConnection>,
}

impl<'a> LazyScanConnector<'a> {
    const fn new(workspace: &'a Workspace, scan_ulid: &'a str) -> Self {
        Self {
            workspace,
            scan_ulid,
            spec_loaded: false,
            spec: None,
            opened_loaded: false,
            opened: None,
        }
    }

    fn load_spec(&mut self) -> Result<Option<&ScanSpec>, AppError> {
        if !self.spec_loaded {
            self.spec = self.workspace.store().try_load_scan_spec(self.scan_ulid)?;
            self.spec_loaded = true;
        }
        Ok(self.spec.as_ref())
    }

    fn classify(&mut self) -> Result<RemoteConnectorClass, AppError> {
        let workspace = self.workspace;
        let Some(spec) = self.load_spec()? else {
            return Ok(RemoteConnectorClass::NoConnector);
        };
        let ScanSpecSource::Connector { plugin_id, .. } = &spec.source else {
            return Ok(RemoteConnectorClass::NoConnector);
        };
        if let Some(meta) = workspace.connector_registry().get_metadata(plugin_id)
            && meta.category == ConnectorCategory::Tabular
        {
            return Ok(RemoteConnectorClass::Tabular);
        }
        Ok(RemoteConnectorClass::FileObjectOrUnknown)
    }

    fn is_known_file_object(&self) -> bool {
        let Some(ScanSpec {
            source: ScanSpecSource::Connector { plugin_id, .. },
            ..
        }) = &self.spec
        else {
            return false;
        };
        self.workspace
            .connector_registry()
            .get_metadata(plugin_id)
            .is_some_and(|meta| meta.category == ConnectorCategory::FileObject)
    }

    fn get_or_open(&mut self) -> Result<Option<&OpenedConnection>, AppError> {
        if !self.opened_loaded {
            let _ = self.load_spec()?;
            if let Some(spec) = &self.spec {
                self.opened = open_scan_connector(self.workspace, spec)?;
            }
            self.opened_loaded = true;
        }
        Ok(self.opened.as_ref())
    }
}

struct RemoteStageGuard {
    run_dir: PathBuf,
    lock_file: Option<File>,
}

impl RemoteStageGuard {
    fn new(paths: &WorkspacePaths) -> Result<Self, AppError> {
        let stage_root = paths.mask_stage_dir();
        fs::create_dir_all(&stage_root)?;
        restrict_dir_permissions_best_effort(&stage_root);

        let ts = now_unix_ns();
        let temp_dir = tempfile::Builder::new()
            .prefix(&format!("run-{ts}-"))
            .rand_bytes(8)
            .tempdir_in(&stage_root)?;
        #[cfg(windows)]
        {
            ads_reveal::set_restricted_file_dacl(temp_dir.path())?;
        }

        let lock_path = temp_dir.path().join(".run.lock");
        let lock_file = create_restricted_file(&lock_path)?;
        if let Err(err) = FileExt::lock_exclusive(&lock_file) {
            // Explicitly drop lock handle before TempDir cleans up (required on Windows).
            drop(lock_file);
            return Err(AppError::Io(err));
        }

        let run_dir = temp_dir.keep();
        Ok(Self {
            run_dir,
            lock_file: Some(lock_file),
        })
    }

    fn create_staged_file(
        &self,
        subdir: &str,
        virtual_path: &Path,
    ) -> Result<(PathBuf, File), AppError> {
        let path = self.reserve_staged_path(subdir, virtual_path)?;
        let file = create_restricted_file(&path)?;
        Ok((path, file))
    }

    fn reserve_staged_path(&self, subdir: &str, virtual_path: &Path) -> Result<PathBuf, AppError> {
        let parent = self.run_dir.join(subdir);
        fs::create_dir_all(&parent)?;
        restrict_dir_permissions(&parent)?;
        let file_name = virtual_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty() && *s != "." && *s != ".." && !s.contains(['/', '\\', '\0']))
            .unwrap_or("object.bin");
        Ok(parent.join(file_name))
    }
}

impl Drop for RemoteStageGuard {
    fn drop(&mut self) {
        if let Some(lock_file) = self.lock_file.take() {
            let _ = FileExt::unlock(&lock_file);
            // Explicitly close lock handle BEFORE remove_dir_all (required on Windows).
            drop(lock_file);
        }
        let _ = fs::remove_dir_all(&self.run_dir);
    }
}

fn restrict_dir_permissions_best_effort(dir: &Path) {
    let _ = restrict_dir_permissions(dir);
}

fn restrict_dir_permissions(dir: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        ads_reveal::set_restricted_file_dacl(dir)?;
    }
    #[cfg(not(any(unix, windows)))]
    let _ = dir;
    Ok(())
}

fn create_restricted_file(path: &Path) -> Result<File, AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(path)?;
        #[cfg(windows)]
        {
            ads_reveal::set_restricted_file_dacl(path)?;
        }
        Ok(file)
    }
}

fn resolve_single_remote_out_path(uri: &str, mode: &MaskMode) -> Result<Option<PathBuf>, AppError> {
    match mode {
        MaskMode::DryRun
        | MaskMode::InPlace {
            fallback_out: None, ..
        } => Ok(None),
        MaskMode::InPlace {
            fallback_out: Some(dir),
            ..
        } => {
            if dir.as_os_str().is_empty() {
                return Err(AppError::InvalidInput(String::from(
                    "--fallback-out directory path must not be empty",
                )));
            }
            if dir.exists() && !dir.is_dir() {
                return Err(AppError::InvalidInput(format!(
                    "--fallback-out target '{}' exists and is not a directory",
                    dir.display()
                )));
            }
            let rel = plan_remote_relative_path(uri)?;
            Ok(Some(dir.join(rel)))
        }
        MaskMode::Out { path, .. } => {
            if path.as_os_str().is_empty() {
                return Err(AppError::InvalidInput(String::from(
                    "--out path must not be empty",
                )));
            }
            let raw = path.to_string_lossy();
            let ends_with_sep = raw.ends_with('/') || raw.ends_with('\\');
            if path.is_dir() || ends_with_sep {
                let rel = plan_remote_relative_path(uri)?;
                Ok(Some(path.join(rel)))
            } else {
                Ok(Some(path.clone()))
            }
        }
    }
}

/// Computes a deterministic, traversal-safe relative output path
/// `<scheme>_<sanitized_authority>/<sanitized_rel_path>` for a non-`file://` URI after
/// sanitizing embedded credentials and stripping `?query`/`#fragment`.
pub(crate) fn plan_remote_relative_path(uri: &str) -> Result<PathBuf, AppError> {
    let sanitized = ads_types::sanitize_uri(uri);
    let without_qf = sanitized.split(['?', '#']).next().unwrap_or("");
    if without_qf.contains('\0') || without_qf.contains('\\') {
        return Err(AppError::MaskPathTraversal {
            path: PathBuf::from(without_qf),
            reason: String::from("remote URI contains NUL byte or backslash"),
        });
    }
    let Some((scheme, after_scheme)) = without_qf.split_once("://") else {
        return Err(AppError::MaskPathTraversal {
            path: PathBuf::from(without_qf),
            reason: String::from("remote URI is missing '://' scheme separator"),
        });
    };
    if scheme.is_empty() {
        return Err(AppError::MaskPathTraversal {
            path: PathBuf::from(without_qf),
            reason: String::from("remote URI scheme is empty"),
        });
    }

    let (authority, raw_path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx + 1..]),
        None => (after_scheme, ""),
    };
    if raw_path.is_empty() {
        return Err(AppError::MaskPathTraversal {
            path: PathBuf::from(without_qf),
            reason: String::from("remote URI has an empty object path"),
        });
    }

    let prefix = format!(
        "{}_{}",
        sanitize_component(&scheme.to_ascii_lowercase()),
        sanitize_component(authority)
    );
    let mut rel = PathBuf::from(prefix);
    for raw_seg in raw_path.split('/') {
        if raw_seg.is_empty() {
            return Err(AppError::MaskPathTraversal {
                path: PathBuf::from(without_qf),
                reason: String::from("remote URI contains an empty path segment"),
            });
        }
        let decoded = percent_decode_uri_segment(raw_seg);
        if raw_seg == "."
            || raw_seg == ".."
            || decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains(['/', '\\', '\0'])
            || has_windows_drive_prefix(&decoded)
        {
            return Err(AppError::MaskPathTraversal {
                path: PathBuf::from(without_qf),
                reason: format!("remote URI segment '{raw_seg}' is unsafe or attempts traversal"),
            });
        }
        let clean = sanitize_remote_segment(&decoded)?;
        rel.push(clean);
    }

    ensure_safe_relative_path(&rel)?;
    Ok(rel)
}

fn sanitize_remote_segment(decoded: &str) -> Result<String, AppError> {
    let mut out = String::with_capacity(decoded.len());
    for ch in decoded.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        return Err(AppError::MaskPathTraversal {
            path: PathBuf::from(decoded),
            reason: String::from("sanitized remote path segment is empty or dot segment"),
        });
    }
    Ok(out)
}

fn has_windows_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn percent_decode_uri_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn map_connector_read_error(err: &ConnectorOpError) -> MaskOutcome {
    match err {
        ConnectorOpError::PermissionDenied(_) => MaskOutcome::AbortedReadOnly,
        ConnectorOpError::Locked(_) => MaskOutcome::AbortedFileLocked,
        ConnectorOpError::PreconditionFailed(_) => MaskOutcome::AbortedSourceModified,
        other => MaskOutcome::IoError(other.to_string()),
    }
}

struct StagedRemoteObject {
    guard: RemoteStageGuard,
    staged_path: PathBuf,
    opaque_key: String,
    remote_meta: ads_plugin_runtime::ConnectorObjectMeta,
}

#[allow(clippy::too_many_arguments)]
fn handle_remote_write_back_result(
    scan_dir: &Path,
    summary: &ObjectScanSummary,
    masked_path: &Path,
    masked_sha256: [u8; 32],
    replaced_count: usize,
    used_streaming_pass: bool,
    local_fingerprint: SourceFingerprint,
    mut warnings: Vec<MaskWarning>,
    backup_ext: Option<&str>,
    has_fallback_out: bool,
    planned_out_path: Option<PathBuf>,
    write_result: Result<ads_plugin_runtime::ConnectorWriteResult, ConnectorOpError>,
) -> Result<MaskObjectResult, AppError> {
    match write_result {
        Ok(write_outcome) => {
            let remote_fp = SourceFingerprint {
                size_bytes: write_outcome.new_size_bytes,
                mtime_ns: write_outcome.new_mtime_ns,
                etag_or_inode: write_outcome.new_etag,
                content_sha256: write_outcome.new_sha256.or(Some(masked_sha256)),
            };
            if let Some(backup_uri) = write_outcome.backup_uri {
                warnings.push(MaskWarning::BackupContainsRawPii {
                    backup_path: PathBuf::from(backup_uri),
                });
            }
            let event = RemediationEvent {
                object_id: summary.object_id,
                source_uri: summary.uri.clone(),
                new_fingerprint: remote_fp.clone(),
                replaced_count: u64::try_from(replaced_count).unwrap_or(u64::MAX),
                timestamp_ns: now_unix_ns(),
                mode: None,
                detector_keys: Vec::new(),
                value_hmac_count: 0,
                excluded_count: 0,
                backup_created: false,
                signatures_stripped: false,
            };
            ScanStore::append_remediation_event(scan_dir, event)?;
            Ok(MaskObjectResult {
                object_id: summary.object_id,
                source_uri: summary.uri.clone(),
                source_path: PathBuf::new(),
                output_path: None,
                disposition: MaskObjectDisposition::Processed(MaskOutcome::Masked {
                    resolved_path: PathBuf::from(&summary.uri),
                    replaced_count,
                    used_streaming_pass,
                    new_fingerprint: remote_fp,
                    warnings,
                }),
                remediation_recorded: true,
            })
        }
        Err(ConnectorOpError::PermissionDenied(_)) if has_fallback_out => {
            let dest = planned_out_path.ok_or_else(|| {
                AppError::InvalidInput(String::from(
                    "missing planned --fallback-out destination path",
                ))
            })?;
            match persist_file_noclobber(masked_path, &dest) {
                Ok(()) => {
                    warnings.push(MaskWarning::FallbackWrittenLocally {
                        output_path: dest.clone(),
                    });
                    Ok(MaskObjectResult {
                        object_id: summary.object_id,
                        source_uri: summary.uri.clone(),
                        source_path: PathBuf::new(),
                        output_path: Some(dest.clone()),
                        disposition: MaskObjectDisposition::Processed(MaskOutcome::Masked {
                            resolved_path: dest,
                            replaced_count,
                            used_streaming_pass,
                            new_fingerprint: local_fingerprint,
                            warnings,
                        }),
                        remediation_recorded: false,
                    })
                }
                Err(outcome) => Ok(remote_processed_result(summary, *outcome)),
            }
        }
        Err(ConnectorOpError::PermissionDenied(_)) => Ok(remote_processed_result(
            summary,
            MaskOutcome::AbortedReadOnly,
        )),
        Err(ConnectorOpError::PreconditionFailed(_)) => Ok(remote_processed_result(
            summary,
            MaskOutcome::AbortedSourceModified,
        )),
        Err(ConnectorOpError::Locked(_)) => Ok(remote_processed_result(
            summary,
            MaskOutcome::AbortedFileLocked,
        )),
        Err(ConnectorOpError::AlreadyExists(_)) => {
            let base_uri = summary.uri.split(['?', '#']).next().unwrap_or(&summary.uri);
            let backup_hint =
                backup_ext.map_or_else(|| base_uri.to_owned(), |ext| format!("{base_uri}{ext}"));
            Ok(remote_processed_result(
                summary,
                MaskOutcome::AbortedBackupExists {
                    backup_path: PathBuf::from(backup_hint),
                },
            ))
        }
        Err(other) => Ok(remote_processed_result(
            summary,
            MaskOutcome::IoError(other.to_string()),
        )),
    }
}

fn remote_unsupported_result(summary: &ObjectScanSummary, reason: &str) -> MaskObjectResult {
    MaskObjectResult {
        object_id: summary.object_id,
        source_uri: summary.uri.clone(),
        source_path: PathBuf::new(),
        output_path: None,
        disposition: MaskObjectDisposition::UnsupportedSource {
            uri: summary.uri.clone(),
            reason: reason.to_owned(),
        },
        remediation_recorded: false,
    }
}

fn remote_processed_result(summary: &ObjectScanSummary, outcome: MaskOutcome) -> MaskObjectResult {
    MaskObjectResult {
        object_id: summary.object_id,
        source_uri: summary.uri.clone(),
        source_path: PathBuf::new(),
        output_path: None,
        disposition: MaskObjectDisposition::Processed(outcome),
        remediation_recorded: false,
    }
}

fn download_remote_to_stage(
    paths: &WorkspacePaths,
    opened: &OpenedConnection,
    uri: &str,
    virtual_path: &Path,
    max_stage_bytes: u64,
) -> Result<Result<StagedRemoteObject, Box<MaskOutcome>>, AppError> {
    let opaque_key = match opened.adapter.resolve_uri_to_key(uri) {
        Ok(key) => key,
        Err(err) => return Ok(Err(Box::new(map_connector_read_error(&err)))),
    };
    let (remote_meta, mut reader) = match opened.adapter.open_for_meta_and_read(&opaque_key, None) {
        Ok(pair) => pair,
        Err(err) => return Ok(Err(Box::new(map_connector_read_error(&err)))),
    };
    if let Some(total_len) = remote_meta.total_len
        && total_len > max_stage_bytes
    {
        return Ok(Err(Box::new(MaskOutcome::IoError(format!(
            "remote object size {total_len} exceeds max_remote_stage_bytes ({max_stage_bytes})"
        )))));
    }

    let guard = RemoteStageGuard::new(paths)?;
    let (staged_path, mut staged_file) = guard.create_staged_file("src", virtual_path)?;
    let mut downloaded = 0u64;
    let mut limited_reader = reader.as_mut().take(max_stage_bytes.saturating_add(1));
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match limited_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => return Ok(Err(Box::new(MaskOutcome::IoError(err.to_string())))),
        };
        downloaded = downloaded.saturating_add(n as u64);
        if downloaded > max_stage_bytes {
            return Ok(Err(Box::new(MaskOutcome::IoError(format!(
                "remote object exceeded max_remote_stage_bytes ({max_stage_bytes}) during download"
            )))));
        }
        if let Err(err) = staged_file.write_all(&buf[..n]) {
            return Ok(Err(Box::new(MaskOutcome::IoError(err.to_string()))));
        }
    }
    if let Err(err) = staged_file.flush() {
        return Ok(Err(Box::new(MaskOutcome::IoError(err.to_string()))));
    }
    drop(staged_file);

    Ok(Ok(StagedRemoteObject {
        guard,
        staged_path,
        opaque_key,
        remote_meta,
    }))
}

fn compute_file_sha256_and_len(path: &Path) -> Result<(u64, [u8; 32]), std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().into()))
}

fn persist_file_noclobber(src_path: &Path, dest_path: &Path) -> Result<(), Box<MaskOutcome>> {
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;

    let mut temp =
        NamedTempFile::new_in(parent).map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = temp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    {
        ads_reveal::set_restricted_file_dacl(temp.path())
            .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    }

    let mut src =
        File::open(src_path).map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    std::io::copy(&mut src, temp.as_file_mut())
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| Box::new(MaskOutcome::IoError(e.to_string())))?;

    temp.persist_noclobber(dest_path).map_err(|e| {
        if e.error.kind() == ErrorKind::AlreadyExists {
            Box::new(MaskOutcome::AbortedOutputExists {
                output_path: dest_path.to_path_buf(),
            })
        } else {
            Box::new(MaskOutcome::IoError(e.error.to_string()))
        }
    })?;
    Ok(())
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
    use ads_mem::{MemoryGovernor, MemoryProfile};
    use ads_sink::{FindingBatch, ObjectScanSummary, ResultSink, ScanLifecycleState};
    use ads_store::ScanStoreConfig;
    use ads_types::ReadPlan;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn ensure_safe_relative_path_blocks_traversal_and_roots() {
        assert!(ensure_safe_relative_path(Path::new("../escape.txt")).is_err());
        assert!(ensure_safe_relative_path(Path::new("a/../../escape.txt")).is_err());
        assert!(ensure_safe_relative_path(Path::new("/abs/path.txt")).is_err());
        assert!(ensure_safe_relative_path(Path::new("")).is_err());
        assert!(ensure_safe_relative_path(Path::new("0_root/sub/file.txt")).is_ok());
    }

    #[test]
    fn plan_remote_relative_path_sanitizes_and_blocks_traversal() {
        assert_eq!(
            plan_remote_relative_path("s3://my-bucket/dir/report.csv?version=1#top").unwrap(),
            PathBuf::from("s3_my-bucket/dir/report.csv")
        );
        assert_eq!(
            plan_remote_relative_path("https://user:pass@files.example.com:8443/a/b.xlsx?tok=x")
                .unwrap(),
            PathBuf::from("https_files.example.com_8443/a/b.xlsx")
        );
        assert!(plan_remote_relative_path("s3://bucket/../escape.txt").is_err());
        assert!(plan_remote_relative_path("s3://bucket/a/%2e%2e/escape.txt").is_err());
        assert!(plan_remote_relative_path("s3://bucket//double.txt").is_err());
        assert!(plan_remote_relative_path("s3://bucket/a\0b.txt").is_err());
        assert!(plan_remote_relative_path("s3://bucket/C:/abs.txt").is_err());
        assert!(plan_remote_relative_path("s3://bucket").is_err());
    }

    #[test]
    fn collect_affected_object_ids_sorts_across_pages_and_filters_with_hashsets() {
        let tmp = TempDir::new().expect("tempdir");
        let gov = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
        let cfg = ScanStoreConfig {
            scan_ulid: Some(String::from("01TESTMASKCOLLECT000000000")),
            started_at_ns: 1,
            key_id: [0x11; 32],
            plan_fingerprint: [0x22; 32],
            read_plan: ReadPlan::Full,
            scan_profile: String::from("default"),
            include_raw_values: false,
            distinct_spill_threshold_bytes: 0,
            detector_manifest: Vec::new(),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: Vec::new(),
            job_id: None,
            trigger: ads_sink::ScanTrigger::default(),
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        };
        let store = ScanStore::create(tmp.path(), cfg, gov).expect("create store");
        let scan_dir = store.scan_dir().to_path_buf();
        let mut writer = store.open_worker_writer(0).expect("open writer");

        // Insert > 1024 Affected objects in descending order plus Clean/Skipped/Errored rows.
        let total_affected = 1200u64;
        let mut summaries =
            Vec::with_capacity(usize::try_from(total_affected).expect("fits usize") + 3);
        for i in 0..total_affected {
            let obj_id = total_affected - i;
            let uri = format!("file:///data/item_{obj_id:04}.txt");
            let mut s = ObjectScanSummary::new(obj_id, &uri, ObjectStatus::Affected);
            s.occurrence_count = 1;
            s.distinct_value_count = 1;
            summaries.push(s);
        }
        summaries.push(ObjectScanSummary::new(
            9001,
            "file:///data/clean.txt",
            ObjectStatus::Clean,
        ));
        summaries.push(ObjectScanSummary::new(
            9002,
            "file:///data/errored.txt",
            ObjectStatus::Errored,
        ));
        summaries.push(ObjectScanSummary::new(
            9003,
            "file:///data/skipped.txt",
            ObjectStatus::Skipped,
        ));
        writer
            .emit_batch(FindingBatch::new(Vec::new(), summaries, Vec::new()))
            .expect("emit");
        writer.flush().expect("flush");
        store
            .record_state_transition(ScanLifecycleState::Completed)
            .expect("complete");
        store.finalize().expect("finalize");
        drop(store);

        let ro = ScanStore::open_readonly(&scan_dir).expect("open ro");
        let all = collect_affected_object_ids(&ro, &MaskRequestOptions::new(MaskMode::DryRun));
        let expected: Vec<u64> = (1..=total_affected).collect();
        assert_eq!(all, expected);

        let mut filtered_opts = MaskRequestOptions::new(MaskMode::DryRun);
        filtered_opts.object_ids = vec![1199, 5, 42, 9001];
        filtered_opts.uris = vec![
            String::from("file:///data/item_0042.txt"),
            String::from("file:///data/item_1199.txt"),
            String::from("file:///data/clean.txt"),
        ];
        let filtered = collect_affected_object_ids(&ro, &filtered_opts);
        assert_eq!(filtered, vec![42, 1199]);
    }

    #[test]
    fn resolve_effective_mask_config_preserves_user_signature_strategy_and_overrides_char() {
        use std::collections::BTreeSet;

        use ads_detect::{DetectionPlan, PlanOptions, UserSigBoundary, UserSignature};
        use ads_types::Severity;

        let sig = UserSignature {
            key: String::from("sig.token"),
            literal: String::from("TOK_SECRET"),
            severity: Severity::High,
            boundary_mode: UserSigBoundary::WholeWord,
            case_insensitive: false,
            mask_default: MaskConfig::keep_first(4, '*'),
        };

        let plan = DetectionPlan::from_sources_with_options(
            Vec::new(),
            &BTreeSet::new(),
            &PlanOptions {
                user_signatures: vec![sig],
                ..PlanOptions::default()
            },
        )
        .expect("plan with user sig");

        assert_eq!(
            resolve_effective_mask_config(None, Some('#'), &plan, "sig.token"),
            Some(MaskConfig::keep_first(4, '#'))
        );
        assert_eq!(
            resolve_effective_mask_config(None, Some('#'), &plan, "missing.detector"),
            Some(MaskConfig {
                mask_char: '#',
                ..MaskConfig::default()
            })
        );
        assert_eq!(
            resolve_effective_mask_config(
                Some(MaskConfig::keep_last(2, '*')),
                Some('X'),
                &plan,
                "sig.token",
            ),
            Some(MaskConfig::keep_last(2, 'X'))
        );
        assert_eq!(
            resolve_effective_mask_config(None, None, &plan, "sig.token"),
            None
        );
    }
}

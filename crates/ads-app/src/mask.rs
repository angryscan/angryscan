//! Format-aware transactional masking facade (`MaskService`), multi-root `--out`
//! collision/traversal guards, and strict `--in-place` `RemediationEvent` WAL auditing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ads_config::{ScanSpec, ScanSpecSource, WorkspacePaths};
use ads_extract_reveal::default_mask_dispatcher_with_governor;
use ads_mask::{MaskConfig, MaskStrategy};
use ads_plugin::ConnectorCategory;
use ads_plugin_runtime::{ConnectorOpError, ConnectorWriteRequest};
use ads_reveal::{
    ContextDisplayMode, DetectionPlanCatalog, MaskItem, MaskOptions, MaskOutcome, MaskWarning,
    RevealContextOutcome, SpanVerifyStatus, apply_mask_for_detector, is_non_file_uri,
    uri_name_hint_path,
};
use ads_sink::{FindingRecord, ObjectScanSummary, ObjectStatus, ScanLifecycleState};
use ads_store::{
    ObjectFilter, ObjectPageRequest, ObjectSort, RemediationEvent, ScanMeta, ScanStore,
};
use ads_types::{FindingFlags, Hmac256, ObjectFlags, Severity, SourceFingerprint};
use ads_validate::CustomValidator;
use fs4::fs_std::FileExt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::allowlist_index::CompiledAllowlist;
use crate::error::AppError;
use crate::fingerprint::resolve_detector_key;
use crate::plugins::OpenedConnection;
use crate::reveal::{RevealContextOptions, open_scan_connector};
use crate::uri::parse_file_uri_to_path;
use crate::view::lookup_objects_by_value_hmac_in_store;
use crate::workspace::Workspace;

/// Default maximum byte size allowed when staging a remote connector object for masking (`512 MiB`).
pub const DEFAULT_MAX_REMOTE_STAGE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum number of masked preview samples emitted per object in [`MaskDryRunObjectSummary`].
const MAX_DRY_RUN_PREVIEW_SAMPLES: usize = 3;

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
#[allow(clippy::struct_excessive_bools)]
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
    /// Optional explicit finding indices within an object's `all_findings` array to include.
    ///
    /// Every referenced index MUST also be present in `expected_value_hmacs` with a matching
    /// `value_hmac`; rejected on objects with [`ObjectFlags::LOCATORS_TRUNCATED`] and in
    /// multi-object `mask_scan` calls.
    pub finding_indices: Vec<usize>,
    /// Optional finding indices within an object's `all_findings` array to exclude.
    ///
    /// When both `finding_indices` and `excluded_finding_indices` are non-empty, set difference
    /// `finding_indices \ excluded_finding_indices` is applied. Every referenced index MUST also
    /// be present in `expected_value_hmacs` with a matching `value_hmac`.
    pub excluded_finding_indices: Vec<usize>,
    /// Expected `value_hmac` for every index referenced in `finding_indices` and
    /// `excluded_finding_indices` (index-shift protection).
    pub expected_value_hmacs: BTreeMap<usize, Hmac256>,
    /// Optional normalized `value_hmac` filter ("Mask everywhere").
    ///
    /// Fail-closed: rejected on non-`Completed` scans and returns
    /// [`MaskOutcome::AbortedTruncatedForHmac`] on objects with [`ObjectFlags::LOCATORS_TRUNCATED`].
    pub value_hmacs: Vec<Hmac256>,
    /// Optional faceted [`ObjectFilter`] applied via logical `AND` with `object_ids`, `uris`,
    /// and `value_hmacs` in `mask_scan` / `dry_run_scan`.
    pub object_filter: Option<ObjectFilter>,
    /// Whether `dry_run_object` / `dry_run_scan` may download remote connector objects to build
    /// live verification previews (`false` by default: zero remote downloads).
    pub preview_remote: bool,
    /// When `true`, bypasses workspace `allowlist.toml` `ignored_values` suppression (`false` by default).
    pub ignore_allowlist: bool,
}

impl MaskRequestOptions<'_> {
    /// Creates default masking options for `mode` (`strip_digital_signatures = false`,
    /// `preserve_timestamps = false`, `preview_remote = false`, `ignore_allowlist = false`).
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
            finding_indices: Vec::new(),
            excluded_finding_indices: Vec::new(),
            expected_value_hmacs: BTreeMap::new(),
            value_hmacs: Vec::new(),
            object_filter: None,
            preview_remote: false,
            ignore_allowlist: false,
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
            .field("finding_indices", &self.finding_indices)
            .field("excluded_finding_indices", &self.excluded_finding_indices)
            .field(
                "expected_value_hmacs_count",
                &self.expected_value_hmacs.len(),
            )
            .field("value_hmacs_count", &self.value_hmacs.len())
            .field("object_filter", &self.object_filter)
            .field("preview_remote", &self.preview_remote)
            .field("ignore_allowlist", &self.ignore_allowlist)
            .finish()
    }
}

/// Masked preview sample for a planned replacement in [`MaskDryRunObjectSummary`].
///
/// Strictly contains zero raw PII: both `before_preview` and `masked_preview` are
/// redacted representations safe for display and JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MaskPreviewSample {
    /// Canonical detector key of the finding.
    pub detector_key: String,
    /// Scan-time masked preview of the finding before applying custom mask overrides.
    pub before_preview: String,
    /// Effective masked preview reflecting `mask_config` / `mask_char_override` (zero raw PII).
    pub masked_preview: String,
}

/// Per-object honest dry-run report returned by [`MaskService::dry_run_object`] and
/// [`MaskService::dry_run_scan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct MaskDryRunObjectSummary {
    /// Runtime `object_id` from the scan.
    pub object_id: u64,
    /// Sanitized canonical source URI from the scan.
    pub source_uri: String,
    /// `true` when the source file is missing or modified relative to its scan-time
    /// `source_fingerprint` (or live dry-run verification detected modification).
    pub stale: bool,
    /// `true` when the object is digitally signed (`ObjectFlags::DIGITALLY_SIGNED` or live
    /// read-only OOXML check without attempting any write).
    pub signed: bool,
    /// Number of selected findings carrying [`FindingFlags::UNVERIFIED_PLUGIN_ERROR`].
    pub unverified_count: usize,
    /// `true` when [`ObjectFlags::LOCATORS_TRUNCATED`] is set on the object.
    pub truncated_locators: bool,
    /// `true` for local `file://` objects and remote connectors supporting write-back.
    pub supports_write_back: bool,
    /// `true` on Unix when the local source file has hard-link count `nlink > 1`.
    pub multiply_linked: bool,
    /// `true` for remote objects whose size exceeds `max_remote_stage_bytes`.
    pub exceeds_remote_stage_limit: bool,
    /// `true` when the object's connector/format/locator is unsupported for masking.
    pub unsupported_format: bool,
    /// All detected blocking [`MaskOutcome`]s preventing masking under the requested options.
    pub blockers: Vec<MaskOutcome>,
    /// Number of planned span replacements.
    pub planned_replacements: usize,
    /// Up to 3 masked preview samples (strictly zero raw PII).
    pub preview_samples: Vec<MaskPreviewSample>,
}

/// Aggregate honest dry-run summary returned by [`MaskService::dry_run_scan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MaskDryRunSummary {
    /// Scan ULID.
    pub scan_ulid: String,
    /// Per-object dry-run summaries in deterministic `object_id` order.
    pub objects: Vec<MaskDryRunObjectSummary>,
    /// Total number of evaluated objects.
    pub total_objects: usize,
    /// Number of objects with no blockers and at least one planned replacement.
    pub eligible_objects: usize,
    /// Number of objects with at least one blocker.
    pub blocked_objects: usize,
    /// Sum of `planned_replacements` across all evaluated objects.
    pub total_planned_replacements: usize,
    /// Count of objects with `stale == true`.
    pub stale_objects: usize,
    /// Count of objects with `signed == true`.
    pub signed_objects: usize,
    /// Count of objects with `truncated_locators == true`.
    pub truncated_objects: usize,
    /// Total count of selected findings carrying [`FindingFlags::UNVERIFIED_PLUGIN_ERROR`].
    pub unverified_findings_total: usize,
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
        validate_mask_request_options(options)?;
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
        validate_mask_request_options(options)?;
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        validate_value_hmacs_scan_status(&meta, options)?;
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        let plan_state = self.workspace.plan_state();
        let allowlist = self.load_effective_allowlist(options, &meta.key_id)?;
        let filters = FindingFilters::from_options(options, allowlist.as_ref());

        let (items, excluded_count) = match prepare_object_mask_selection(
            &store,
            &summary,
            &meta,
            &plan_state.plan,
            options,
            &filters,
        )? {
            PreparedObjectSelection::TruncatedForHmac => {
                return truncated_for_hmac_result(&summary);
            }
            PreparedObjectSelection::Selected {
                items,
                excluded_count,
            } => (items, excluded_count),
        };

        if is_non_file_uri(&summary.uri) {
            let mut lazy_conn = LazyScanConnector::new(self.workspace, scan_ulid);
            return self.process_remote_object(
                &scan_dir,
                plan_state.catalog(),
                &summary,
                &items,
                excluded_count,
                None,
                options,
                &mut lazy_conn,
            );
        }
        let source_path = parse_file_uri_to_path(&summary.uri)?;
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
            excluded_count,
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

    /// Performs an honest, read-only dry run for a single `(scan_ulid, object_id)`.
    ///
    /// Never modifies source files, never writes `RemediationEvent` to WAL, and for remote
    /// objects with `options.preview_remote == false` (default) never downloads the object.
    pub fn dry_run_object(
        &self,
        scan_ulid: &str,
        object_id: u64,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskDryRunObjectSummary, AppError> {
        validate_mask_request_options(options)?;
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        validate_value_hmacs_scan_status(&meta, options)?;
        let plan_state = self.workspace.plan_state();
        let allowlist = self.load_effective_allowlist(options, &meta.key_id)?;
        let filters = FindingFilters::from_options(options, allowlist.as_ref());
        let mut lazy_conn = LazyScanConnector::new(self.workspace, scan_ulid);
        self.dry_run_scan_object(
            scan_ulid,
            &store,
            &meta,
            plan_state.catalog(),
            object_id,
            options,
            &filters,
            &mut lazy_conn,
        )
    }

    /// Performs an honest, read-only dry run across all matching `Affected` objects in `scan_ulid`.
    ///
    /// Never modifies source files, never writes `RemediationEvent` to WAL, and for remote
    /// objects with `options.preview_remote == false` (default) never downloads remote objects.
    pub fn dry_run_scan(
        &self,
        scan_ulid: &str,
        options: &MaskRequestOptions<'_>,
    ) -> Result<MaskDryRunSummary, AppError> {
        validate_mask_request_options(options)?;
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        validate_value_hmacs_scan_status(&meta, options)?;
        let plan_state = self.workspace.plan_state();

        let affected_ids = collect_affected_object_ids(&store, options)?;
        validate_selective_indices_single_object(options, affected_ids.len())?;

        let allowlist = self.load_effective_allowlist(options, &meta.key_id)?;
        let filters = FindingFilters::from_options(options, allowlist.as_ref());
        let mut lazy_conn = LazyScanConnector::new(self.workspace, scan_ulid);
        let mut objects = Vec::with_capacity(affected_ids.len());
        let mut eligible_objects = 0usize;
        let mut blocked_objects = 0usize;
        let mut total_planned_replacements = 0usize;
        let mut stale_objects = 0usize;
        let mut signed_objects = 0usize;
        let mut truncated_objects = 0usize;
        let mut unverified_findings_total = 0usize;

        for object_id in affected_ids {
            let obj = self.dry_run_scan_object(
                scan_ulid,
                &store,
                &meta,
                plan_state.catalog(),
                object_id,
                options,
                &filters,
                &mut lazy_conn,
            )?;
            if obj.blockers.is_empty() && obj.planned_replacements > 0 {
                eligible_objects += 1;
            }
            if !obj.blockers.is_empty() {
                blocked_objects += 1;
            }
            total_planned_replacements =
                total_planned_replacements.saturating_add(obj.planned_replacements);
            if obj.stale {
                stale_objects += 1;
            }
            if obj.signed {
                signed_objects += 1;
            }
            if obj.truncated_locators {
                truncated_objects += 1;
            }
            unverified_findings_total =
                unverified_findings_total.saturating_add(obj.unverified_count);
            objects.push(obj);
        }

        let total_objects = objects.len();
        Ok(MaskDryRunSummary {
            scan_ulid: scan_ulid.to_owned(),
            objects,
            total_objects,
            eligible_objects,
            blocked_objects,
            total_planned_replacements,
            stale_objects,
            signed_objects,
            truncated_objects,
            unverified_findings_total,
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
        validate_mask_request_options(options)?;
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        validate_value_hmacs_scan_status(&meta, options)?;
        let plan_state = self.workspace.plan_state();

        let affected_ids = collect_affected_object_ids(&store, options)?;
        validate_selective_indices_single_object(options, affected_ids.len())?;

        let allowlist = self.load_effective_allowlist(options, &meta.key_id)?;
        let filters = FindingFilters::from_options(options, allowlist.as_ref());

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
                &filters,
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
                &filters,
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
                &filters,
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

    fn load_effective_allowlist(
        self,
        options: &MaskRequestOptions<'_>,
        key_id: &[u8; 32],
    ) -> Result<Option<CompiledAllowlist>, AppError> {
        if options.ignore_allowlist {
            return Ok(None);
        }
        let cfg = self.workspace.allowlist()?;
        if cfg.ignored_values.is_empty() {
            return Ok(None);
        }
        let compiled = CompiledAllowlist::for_key_id(&cfg, key_id);
        Ok((!compiled.is_empty()).then_some(compiled))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn dry_run_scan_object(
        self,
        scan_ulid: &str,
        store: &ScanStore,
        meta: &ScanMeta,
        catalog: &DetectionPlanCatalog,
        object_id: u64,
        options: &MaskRequestOptions<'_>,
        filters: &FindingFilters<'_>,
        lazy_conn: &mut LazyScanConnector<'_>,
    ) -> Result<MaskDryRunObjectSummary, AppError> {
        let plan = catalog.plan();
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        let sanitized_uri = ads_types::sanitize_uri(&summary.uri).into_owned();
        let truncated_locators = summary
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED);
        let mut signed = summary.object_flags.contains(ObjectFlags::DIGITALLY_SIGNED);
        let mut stale = false;
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut multiply_linked = false;
        let exceeds_remote_stage_limit = false;
        let mut unsupported_format = false;
        let mut blockers: Vec<MaskOutcome> = Vec::new();

        let findings = store.read_object_findings(object_id)?;
        let selected =
            select_findings_for_object(&summary, &findings, meta, plan, options, filters)?;
        let unverified_count = selected
            .iter()
            .filter(|(f, _)| f.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR))
            .count();
        let items = build_mask_items_from_selected(
            &selected,
            meta,
            plan,
            options.mask_config,
            options.mask_char_override,
        );

        if !options.value_hmacs.is_empty() && truncated_locators {
            push_unique_blocker(&mut blockers, MaskOutcome::AbortedTruncatedForHmac);
        }

        if is_non_file_uri(&summary.uri) {
            return self.dry_run_remote_object(
                meta,
                catalog,
                &summary,
                sanitized_uri,
                &selected,
                &items,
                signed,
                unverified_count,
                truncated_locators,
                blockers,
                options,
                lazy_conn,
            );
        }

        let supports_write_back = true;
        let source_path = parse_file_uri_to_path(&summary.uri)?;
        let mut planned_replacements = items.len();
        let mut local_preview_source: Option<&Path> = None;

        match fs::metadata(&source_path) {
            Err(err) => {
                stale = true;
                if !items.is_empty() {
                    if err.kind() == ErrorKind::NotFound {
                        push_unique_blocker(&mut blockers, MaskOutcome::AbortedSourceModified);
                    } else {
                        push_unique_blocker(&mut blockers, MaskOutcome::IoError(err.to_string()));
                    }
                }
            }
            Ok(fs_meta) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if fs_meta.nlink() > 1 {
                        multiply_linked = true;
                        if !items.is_empty() && !matches!(options.mode, MaskMode::Out { .. }) {
                            push_unique_blocker(&mut blockers, MaskOutcome::AbortedMultiplyLinked);
                        }
                    }
                }
                if is_local_metadata_stale(&fs_meta, summary.source_fingerprint.as_ref()) {
                    stale = true;
                    if !items.is_empty() {
                        push_unique_blocker(&mut blockers, MaskOutcome::AbortedSourceModified);
                    }
                }

                if !items.is_empty() {
                    let dispatcher = default_mask_dispatcher_with_governor(Arc::clone(
                        self.workspace.governor(),
                    ));
                    let preflight_opts = MaskOptions {
                        object_flags: summary.object_flags,
                        encoding: summary.encoding.clone(),
                        strip_digital_signatures: options.strip_digital_signatures,
                        ..MaskOptions::default()
                    };
                    if !dispatcher.can_handle(&source_path, &items, &preflight_opts) {
                        unsupported_format = true;
                        planned_replacements = 0;
                        push_unique_blocker(&mut blockers, MaskOutcome::UnsupportedLocator);
                    } else if !blockers.contains(&MaskOutcome::AbortedTruncatedForHmac) {
                        let outcome = execute_mask_batch(
                            self.workspace,
                            catalog,
                            &source_path,
                            &items,
                            summary.object_flags,
                            summary.encoding.clone(),
                            &MaskMode::DryRun,
                            None,
                            options,
                        )?;
                        apply_live_dry_run_outcome(
                            outcome,
                            &mut stale,
                            &mut signed,
                            &mut unsupported_format,
                            &mut planned_replacements,
                            &mut blockers,
                        );
                        if !stale && !unsupported_format {
                            local_preview_source = Some(source_path.as_path());
                        }
                    }
                }
            }
        }

        if signed && !options.strip_digital_signatures && !items.is_empty() {
            push_unique_blocker(&mut blockers, MaskOutcome::AbortedDigitallySigned);
        }

        let preview_samples = build_preview_samples(
            self.workspace,
            meta,
            &summary,
            local_preview_source,
            &selected,
            plan,
            options,
        );

        Ok(MaskDryRunObjectSummary {
            object_id,
            source_uri: sanitized_uri,
            stale,
            signed,
            unverified_count,
            truncated_locators,
            supports_write_back,
            multiply_linked,
            exceeds_remote_stage_limit,
            unsupported_format,
            blockers,
            planned_replacements,
            preview_samples,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn dry_run_remote_object(
        self,
        meta: &ScanMeta,
        catalog: &DetectionPlanCatalog,
        summary: &ObjectScanSummary,
        sanitized_uri: String,
        selected: &[(&FindingRecord, String)],
        items: &[MaskItem],
        mut signed: bool,
        unverified_count: usize,
        truncated_locators: bool,
        mut blockers: Vec<MaskOutcome>,
        options: &MaskRequestOptions<'_>,
        lazy_conn: &mut LazyScanConnector<'_>,
    ) -> Result<MaskDryRunObjectSummary, AppError> {
        let mut stale = false;
        let mut supports_write_back = false;
        let mut exceeds_remote_stage_limit = false;
        let mut unsupported_format = false;
        let mut planned_replacements = items.len();
        let mut preview_samples: Option<Vec<MaskPreviewSample>> = None;

        let class = lazy_conn.classify()?;
        match class {
            RemoteConnectorClass::NoConnector | RemoteConnectorClass::Tabular => {
                unsupported_format = true;
                planned_replacements = 0;
                if !items.is_empty() {
                    push_unique_blocker(&mut blockers, MaskOutcome::UnsupportedLocator);
                }
            }
            RemoteConnectorClass::FileObjectOrUnknown if items.is_empty() => {
                // Do not open the connector when there are no matching findings to mask.
                planned_replacements = 0;
                let max_stage_bytes = options
                    .max_remote_stage_bytes
                    .unwrap_or(DEFAULT_MAX_REMOTE_STAGE_BYTES);
                if summary.total_bytes > max_stage_bytes {
                    exceeds_remote_stage_limit = true;
                }
            }
            RemoteConnectorClass::FileObjectOrUnknown => {
                let Some(opened) = lazy_conn.get_or_open()? else {
                    unsupported_format = true;
                    planned_replacements = 0;
                    if !items.is_empty() {
                        push_unique_blocker(&mut blockers, MaskOutcome::UnsupportedLocator);
                    }
                    let samples = build_preview_samples(
                        self.workspace,
                        meta,
                        summary,
                        None,
                        selected,
                        catalog.plan(),
                        options,
                    );
                    return Ok(MaskDryRunObjectSummary {
                        object_id: summary.object_id,
                        source_uri: sanitized_uri,
                        stale,
                        signed,
                        unverified_count,
                        truncated_locators,
                        supports_write_back,
                        multiply_linked: false,
                        exceeds_remote_stage_limit,
                        unsupported_format,
                        blockers,
                        planned_replacements,
                        preview_samples: samples,
                    });
                };

                if is_opened_connector_tabular(opened) {
                    unsupported_format = true;
                    planned_replacements = 0;
                    if !items.is_empty() {
                        push_unique_blocker(&mut blockers, MaskOutcome::UnsupportedLocator);
                    }
                } else {
                    supports_write_back = opened.adapter.capabilities().supports_write_back();
                    let max_stage_bytes = options
                        .max_remote_stage_bytes
                        .unwrap_or(DEFAULT_MAX_REMOTE_STAGE_BYTES);
                    if summary.total_bytes > max_stage_bytes {
                        exceeds_remote_stage_limit = true;
                    }

                    if !items.is_empty() {
                        if !supports_write_back
                            && matches!(
                                options.mode,
                                MaskMode::InPlace {
                                    fallback_out: None,
                                    ..
                                }
                            )
                        {
                            push_unique_blocker(&mut blockers, MaskOutcome::AbortedReadOnly);
                        }
                        if let MaskMode::InPlace {
                            backup_ext: Some(ext),
                            ..
                        } = &options.mode
                            && let Err(msg) = validate_remote_backup_ext(ext)
                        {
                            push_unique_blocker(
                                &mut blockers,
                                MaskOutcome::AbortedInvalidOptions(msg),
                            );
                        }

                        let virtual_path = uri_name_hint_path(&summary.uri);
                        let dispatcher = default_mask_dispatcher_with_governor(Arc::clone(
                            self.workspace.governor(),
                        ));
                        let preflight_opts = MaskOptions {
                            object_flags: summary.object_flags,
                            encoding: summary.encoding.clone(),
                            strip_digital_signatures: options.strip_digital_signatures,
                            ..MaskOptions::default()
                        };
                        if !dispatcher.can_handle(&virtual_path, items, &preflight_opts) {
                            unsupported_format = true;
                            planned_replacements = 0;
                            push_unique_blocker(&mut blockers, MaskOutcome::UnsupportedLocator);
                        }

                        if exceeds_remote_stage_limit {
                            push_unique_blocker(
                                &mut blockers,
                                MaskOutcome::IoError(format!(
                                    "remote object size {} exceeds max_remote_stage_bytes ({max_stage_bytes})",
                                    summary.total_bytes
                                )),
                            );
                        }

                        if options.preview_remote
                            && !unsupported_format
                            && !exceeds_remote_stage_limit
                            && !blockers.contains(&MaskOutcome::AbortedTruncatedForHmac)
                        {
                            match download_remote_to_stage(
                                self.workspace.paths(),
                                opened,
                                &summary.uri,
                                &virtual_path,
                                max_stage_bytes,
                            )? {
                                Ok(staged) => {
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
                                    apply_live_dry_run_outcome(
                                        outcome,
                                        &mut stale,
                                        &mut signed,
                                        &mut unsupported_format,
                                        &mut planned_replacements,
                                        &mut blockers,
                                    );
                                    let preview_path = (!stale && !unsupported_format)
                                        .then_some(staged.staged_path.as_path());
                                    preview_samples = Some(build_preview_samples(
                                        self.workspace,
                                        meta,
                                        summary,
                                        preview_path,
                                        selected,
                                        catalog.plan(),
                                        options,
                                    ));
                                }
                                Err(stage_err) => {
                                    if stage_err.exceeds_stage_limit {
                                        exceeds_remote_stage_limit = true;
                                    }
                                    apply_live_dry_run_outcome(
                                        stage_err.outcome,
                                        &mut stale,
                                        &mut signed,
                                        &mut unsupported_format,
                                        &mut planned_replacements,
                                        &mut blockers,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        if signed && !options.strip_digital_signatures && !items.is_empty() {
            push_unique_blocker(&mut blockers, MaskOutcome::AbortedDigitallySigned);
        }

        let preview_samples = preview_samples.unwrap_or_else(|| {
            build_preview_samples(
                self.workspace,
                meta,
                summary,
                None,
                selected,
                catalog.plan(),
                options,
            )
        });

        Ok(MaskDryRunObjectSummary {
            object_id: summary.object_id,
            source_uri: sanitized_uri,
            stale,
            signed,
            unverified_count,
            truncated_locators,
            supports_write_back,
            multiply_linked: false,
            exceeds_remote_stage_limit,
            unsupported_format,
            blockers,
            planned_replacements,
            preview_samples,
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
        filters: &FindingFilters<'_>,
        lazy_conn: &mut LazyScanConnector<'_>,
    ) -> Result<MaskObjectResult, AppError> {
        let plan = catalog.plan();
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        let (items, excluded_count) =
            match prepare_object_mask_selection(store, &summary, meta, plan, options, filters)? {
                PreparedObjectSelection::TruncatedForHmac => {
                    return truncated_for_hmac_result(&summary);
                }
                PreparedObjectSelection::Selected {
                    items,
                    excluded_count,
                } => (items, excluded_count),
            };

        if is_non_file_uri(&summary.uri) {
            return self.process_remote_object(
                scan_dir,
                catalog,
                &summary,
                &items,
                excluded_count,
                output_path,
                options,
                lazy_conn,
            );
        }
        let source_path = parse_file_uri_to_path(&summary.uri)?;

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
            excluded_count,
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
        excluded_count: usize,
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
            Err(stage_err) => return Ok(remote_processed_result(summary, stage_err.outcome)),
        };

        self.execute_remote_mode(
            scan_dir,
            catalog,
            opened,
            summary,
            items,
            excluded_count,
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
        excluded_count: usize,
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
                    excluded_count,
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
        excluded_count: usize,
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
            items,
            excluded_count,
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
        filters: &FindingFilters<'_>,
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
        let has_finding_filters = filters.is_active() || has_selective_indices(options);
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
            if !options.value_hmacs.is_empty()
                && summary
                    .object_flags
                    .contains(ObjectFlags::LOCATORS_TRUNCATED)
            {
                if has_selective_indices(options) {
                    return Err(AppError::InvalidInput(format!(
                        "selective finding_indices/excluded_finding_indices are not allowed on object {} with LOCATORS_TRUNCATED",
                        summary.object_id
                    )));
                }
                continue;
            }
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
                    filters,
                    &dispatcher,
                    lazy_conn,
                )? {
                    remote_sources.push((object_id, summary.uri));
                }
            } else {
                let has_matches = if has_finding_filters {
                    let findings = store.read_object_findings(object_id)?;
                    !select_findings_for_object(&summary, &findings, meta, plan, options, filters)?
                        .is_empty()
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
    excluded_count: usize,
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
            warnings,
            ..
        } = &outcome
        && *replaced_count > 0
    {
        let event = build_remediation_event(
            object_id,
            source_uri,
            new_fingerprint.clone(),
            *replaced_count,
            items,
            excluded_count,
            warnings,
        );
        ScanStore::append_remediation_event(scan_dir, event)?;
        remediation_recorded = true;
    }

    Ok((outcome, remediation_recorded))
}

fn build_remediation_event(
    object_id: u64,
    source_uri: &str,
    new_fingerprint: SourceFingerprint,
    replaced_count: usize,
    items: &[MaskItem],
    excluded_count: usize,
    warnings: &[MaskWarning],
) -> RemediationEvent {
    let detector_keys: Vec<String> = items
        .iter()
        .map(|item| item.detector_key.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let unique_hmacs: HashSet<Hmac256> =
        items.iter().map(|item| item.expected_value_hmac).collect();
    let backup_created = warnings
        .iter()
        .any(|w| matches!(w, MaskWarning::BackupContainsRawPii { .. }));
    let signatures_stripped = warnings
        .iter()
        .any(|w| matches!(w, MaskWarning::DigitalSignatureStripped));

    RemediationEvent {
        object_id,
        source_uri: source_uri.to_owned(),
        new_fingerprint,
        replaced_count: u64::try_from(replaced_count).unwrap_or(u64::MAX),
        timestamp_ns: now_unix_ns(),
        mode: Some(String::from("in_place")),
        detector_keys,
        value_hmac_count: u64::try_from(unique_hmacs.len()).unwrap_or(u64::MAX),
        excluded_count: u64::try_from(excluded_count).unwrap_or(u64::MAX),
        backup_created,
        signatures_stripped,
    }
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

struct FindingFilters<'a> {
    detector_keys: Option<HashSet<&'a str>>,
    severities: Option<HashSet<Severity>>,
    value_hmacs: Option<HashSet<Hmac256>>,
    allowlist: Option<&'a CompiledAllowlist>,
}

impl<'a> FindingFilters<'a> {
    fn from_options(
        options: &'a MaskRequestOptions<'_>,
        allowlist: Option<&'a CompiledAllowlist>,
    ) -> Self {
        Self {
            detector_keys: (!options.detector_keys.is_empty())
                .then(|| options.detector_keys.iter().map(String::as_str).collect()),
            severities: (!options.severities.is_empty())
                .then(|| options.severities.iter().copied().collect()),
            value_hmacs: (!options.value_hmacs.is_empty())
                .then(|| options.value_hmacs.iter().copied().collect()),
            allowlist,
        }
    }

    const fn is_active(&self) -> bool {
        self.detector_keys.is_some()
            || self.severities.is_some()
            || self.value_hmacs.is_some()
            || self.allowlist.is_some()
    }
}

fn has_selective_indices(options: &MaskRequestOptions<'_>) -> bool {
    !options.finding_indices.is_empty() || !options.excluded_finding_indices.is_empty()
}

enum PreparedObjectSelection {
    TruncatedForHmac,
    Selected {
        items: Vec<MaskItem>,
        excluded_count: usize,
    },
}

fn prepare_object_mask_selection(
    store: &ScanStore,
    summary: &ObjectScanSummary,
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    options: &MaskRequestOptions<'_>,
    filters: &FindingFilters<'_>,
) -> Result<PreparedObjectSelection, AppError> {
    let findings = store.read_object_findings(summary.object_id)?;
    let selected = select_findings_for_object(summary, &findings, meta, plan, options, filters)?;
    if !options.value_hmacs.is_empty()
        && summary
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
    {
        return Ok(PreparedObjectSelection::TruncatedForHmac);
    }
    let items = build_mask_items_from_selected(
        &selected,
        meta,
        plan,
        options.mask_config,
        options.mask_char_override,
    );
    let excluded_count = findings.len().saturating_sub(items.len());
    Ok(PreparedObjectSelection::Selected {
        items,
        excluded_count,
    })
}

fn truncated_for_hmac_result(summary: &ObjectScanSummary) -> Result<MaskObjectResult, AppError> {
    let source_path = if is_non_file_uri(&summary.uri) {
        PathBuf::new()
    } else {
        parse_file_uri_to_path(&summary.uri)?
    };
    Ok(MaskObjectResult {
        object_id: summary.object_id,
        source_uri: summary.uri.clone(),
        source_path,
        output_path: None,
        disposition: MaskObjectDisposition::Processed(MaskOutcome::AbortedTruncatedForHmac),
        remediation_recorded: false,
    })
}

fn validate_mask_request_options(options: &MaskRequestOptions<'_>) -> Result<(), AppError> {
    if let Some(ch) = options.mask_char_override
        && (ch == '\0' || ch.is_control())
    {
        return Err(AppError::InvalidInput(String::from(
            "mask_char_override must not be NUL or a control character",
        )));
    }
    if let Some(cfg) = options.mask_config
        && (cfg.mask_char == '\0' || cfg.mask_char.is_control())
    {
        return Err(AppError::InvalidInput(String::from(
            "mask_config.mask_char must not be NUL or a control character",
        )));
    }
    Ok(())
}

fn validate_value_hmacs_scan_status(
    meta: &ScanMeta,
    options: &MaskRequestOptions<'_>,
) -> Result<(), AppError> {
    let has_hmac_filter = !options.value_hmacs.is_empty()
        || options
            .object_filter
            .as_ref()
            .is_some_and(|f| f.value_hmac.is_some());
    if has_hmac_filter && meta.status != ScanLifecycleState::Completed {
        return Err(AppError::InvalidInput(format!(
            "value_hmac masking requires a Completed scan (current status: {:?})",
            meta.status
        )));
    }
    Ok(())
}

fn lookup_affected_objects_by_value_hmacs(
    store: &ScanStore,
    value_hmacs: &[Hmac256],
) -> Result<BTreeMap<u64, String>, AppError> {
    let mut by_id: BTreeMap<u64, String> = BTreeMap::new();
    for hmac in value_hmacs {
        for row in lookup_objects_by_value_hmac_in_store(store, hmac)? {
            if row.status == ObjectStatus::Affected {
                by_id.entry(row.object_id).or_insert(row.uri);
            }
        }
    }
    Ok(by_id)
}

fn validate_selective_indices_single_object(
    options: &MaskRequestOptions<'_>,
    candidate_object_count: usize,
) -> Result<(), AppError> {
    if has_selective_indices(options) && candidate_object_count > 1 {
        return Err(AppError::InvalidInput(format!(
            "finding_indices/excluded_finding_indices require a single target object, got {candidate_object_count} objects"
        )));
    }
    Ok(())
}

fn collect_affected_object_ids(
    store: &ScanStore,
    options: &MaskRequestOptions<'_>,
) -> Result<Vec<u64>, AppError> {
    let id_filter: Option<HashSet<u64>> =
        (!options.object_ids.is_empty()).then(|| options.object_ids.iter().copied().collect());
    let uri_filter: Option<HashSet<&str>> =
        (!options.uris.is_empty()).then(|| options.uris.iter().map(String::as_str).collect());

    let mut candidates: Vec<(u64, String)> = if let Some(ref filter) = options.object_filter {
        let mut effective_filter = filter.clone();
        if effective_filter.statuses.is_empty() {
            effective_filter.statuses.push(ObjectStatus::Affected);
        } else if !effective_filter.statuses.contains(&ObjectStatus::Affected) {
            return Ok(Vec::new());
        } else {
            effective_filter.statuses = vec![ObjectStatus::Affected];
        }
        let total_rows =
            usize::try_from(store.live_index_snapshot().total_rows).unwrap_or(usize::MAX);
        let resp = store.query_objects(&ObjectPageRequest {
            filter: effective_filter,
            sort: ObjectSort::ObjectIdAsc,
            offset: 0,
            limit: total_rows,
            anchor_object_id: None,
            include_facets: false,
        });
        resp.rows
            .into_iter()
            .filter(|r| r.status == ObjectStatus::Affected)
            .map(|r| (r.object_id, r.uri))
            .collect()
    } else if !options.value_hmacs.is_empty() {
        lookup_affected_objects_by_value_hmacs(store, &options.value_hmacs)?
            .into_iter()
            .collect()
    } else {
        let snapshot = store.live_index_snapshot();
        let mut affected: Vec<(u64, String)> = Vec::new();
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
                let uri = seg.uri(idx).unwrap_or("");
                if let Some(ref uris) = uri_filter
                    && !uris.contains(uri)
                {
                    continue;
                }
                affected.push((object_id, uri.to_owned()));
            }
        }
        affected.sort_unstable_by_key(|(object_id, _)| *object_id);
        affected.dedup_by_key(|(object_id, _)| *object_id);
        return Ok(affected
            .into_iter()
            .map(|(object_id, _)| object_id)
            .collect());
    };

    // Intersect with value_hmacs when object_filter was also provided (AND semantics).
    if options.object_filter.is_some() && !options.value_hmacs.is_empty() {
        let hmac_objects = lookup_affected_objects_by_value_hmacs(store, &options.value_hmacs)?;
        candidates.retain(|(object_id, _)| hmac_objects.contains_key(object_id));
    }

    if let Some(ref ids) = id_filter {
        candidates.retain(|(object_id, _)| ids.contains(object_id));
    }
    if let Some(ref uris) = uri_filter {
        candidates.retain(|(_, uri)| uris.contains(uri.as_str()));
    }

    candidates.sort_unstable_by_key(|(object_id, _)| *object_id);
    candidates.dedup_by_key(|(object_id, _)| *object_id);
    Ok(candidates
        .into_iter()
        .map(|(object_id, _)| object_id)
        .collect())
}

fn select_findings_for_object<'f>(
    summary: &ObjectScanSummary,
    all_findings: &'f [FindingRecord],
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    options: &MaskRequestOptions<'_>,
    filters: &FindingFilters<'_>,
) -> Result<Vec<(&'f FindingRecord, String)>, AppError> {
    if has_selective_indices(options) {
        if summary
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
        {
            return Err(AppError::InvalidInput(format!(
                "selective finding_indices/excluded_finding_indices are not allowed on object {} with LOCATORS_TRUNCATED",
                summary.object_id
            )));
        }
        for &idx in options
            .finding_indices
            .iter()
            .chain(options.excluded_finding_indices.iter())
        {
            let Some(finding) = all_findings.get(idx) else {
                return Err(AppError::InvalidInput(format!(
                    "finding index {idx} out of bounds for object {} ({} findings)",
                    summary.object_id,
                    all_findings.len()
                )));
            };
            let Some(expected) = options.expected_value_hmacs.get(&idx) else {
                return Err(AppError::InvalidInput(format!(
                    "missing expected_value_hmac for finding index {idx} on object {}",
                    summary.object_id
                )));
            };
            if *expected != finding.value_hmac {
                return Err(AppError::InvalidInput(format!(
                    "expected_value_hmac mismatch for finding index {idx} on object {}",
                    summary.object_id
                )));
            }
        }
    }

    let excluded_set: HashSet<usize> = options.excluded_finding_indices.iter().copied().collect();
    let candidate_indices: Vec<usize> = if !options.finding_indices.is_empty() {
        let mut seen = HashSet::with_capacity(options.finding_indices.len());
        let mut out = Vec::with_capacity(options.finding_indices.len());
        for &idx in &options.finding_indices {
            if !excluded_set.contains(&idx) && seen.insert(idx) {
                out.push(idx);
            }
        }
        out
    } else if !excluded_set.is_empty() {
        (0..all_findings.len())
            .filter(|idx| !excluded_set.contains(idx))
            .collect()
    } else {
        (0..all_findings.len()).collect()
    };

    let mut selected = Vec::with_capacity(candidate_indices.len());
    for idx in candidate_indices {
        let finding = &all_findings[idx];
        if let Some(ref hmacs) = filters.value_hmacs
            && !hmacs.contains(&finding.value_hmac)
        {
            continue;
        }
        let Some(detector_key) = matching_detector_key(
            finding,
            meta,
            plan,
            filters.detector_keys.as_ref(),
            filters.severities.as_ref(),
        ) else {
            continue;
        };
        if let Some(allowlist) = filters.allowlist
            && allowlist.matches(
                &finding.value_hmac,
                (!detector_key.is_empty()).then_some(detector_key),
            )
        {
            continue;
        }
        selected.push((finding, detector_key.to_owned()));
    }
    Ok(selected)
}

fn build_mask_items_from_selected(
    selected: &[(&FindingRecord, String)],
    meta: &ScanMeta,
    plan: &ads_detect::DetectionPlan,
    mask_config: Option<MaskConfig>,
    mask_char_override: Option<char>,
) -> Vec<MaskItem> {
    let mut items = Vec::with_capacity(selected.len());
    for (finding, detector_key) in selected {
        let mut item = MaskItem::new(
            finding.locator.clone(),
            detector_key.as_str(),
            meta.key_id,
            finding.value_hmac,
        )
        .with_finding_flags(finding.flags);
        if let Some(cfg) =
            resolve_effective_mask_config(mask_config, mask_char_override, plan, detector_key)
        {
            item = item.with_mask_config(cfg);
        }
        items.push(item);
    }
    items
}

fn build_preview_samples(
    workspace: &Workspace,
    meta: &ScanMeta,
    summary: &ObjectScanSummary,
    source_file: Option<&Path>,
    selected: &[(&FindingRecord, String)],
    plan: &ads_detect::DetectionPlan,
    options: &MaskRequestOptions<'_>,
) -> Vec<MaskPreviewSample> {
    let reveal_svc = workspace.reveal_service();
    let reveal_opts = RevealContextOptions {
        mode: ContextDisplayMode::Raw,
        context_radius_chars: 0,
        custom_validator: options.custom_validator,
        ..RevealContextOptions::default()
    };

    let mut samples = Vec::with_capacity(selected.len().min(MAX_DRY_RUN_PREVIEW_SAMPLES));
    for (finding, detector_key) in selected.iter().take(MAX_DRY_RUN_PREVIEW_SAMPLES) {
        let before_preview = finding.masked_preview.as_str().to_owned();
        let effective_cfg = resolve_effective_mask_config(
            options.mask_config,
            options.mask_char_override,
            plan,
            detector_key,
        );
        let masked_preview = match (effective_cfg, source_file) {
            (None, _) => before_preview.clone(),
            (Some(cfg), Some(path)) => match reveal_svc.reveal_finding_at_path_with_key(
                path,
                finding,
                detector_key,
                meta.key_id,
                summary.encoding.clone(),
                &reveal_opts,
            ) {
                RevealContextOutcome::Revealed {
                    matched_value: Some(raw_value),
                    status: SpanVerifyStatus::Verified,
                    ..
                } => (*apply_mask_for_detector(&raw_value, &cfg, detector_key)).clone(),
                _ => preview_without_source(&before_preview, &cfg, detector_key),
            },
            (Some(cfg), None) => preview_without_source(&before_preview, &cfg, detector_key),
        };
        samples.push(MaskPreviewSample {
            detector_key: detector_key.clone(),
            before_preview,
            masked_preview,
        });
    }
    samples
}

fn preview_without_source(before_preview: &str, cfg: &MaskConfig, detector_key: &str) -> String {
    match cfg.strategy {
        MaskStrategy::Redact | MaskStrategy::RedactLabel => {
            (*apply_mask_for_detector(before_preview, cfg, detector_key)).clone()
        }
        MaskStrategy::PreserveFormat | MaskStrategy::KeepFirst | MaskStrategy::KeepLast => {
            before_preview.to_owned()
        }
    }
}

fn push_unique_blocker(blockers: &mut Vec<MaskOutcome>, outcome: MaskOutcome) {
    if !blockers.contains(&outcome) {
        blockers.push(outcome);
    }
}

fn is_local_metadata_stale(meta: &fs::Metadata, recorded_fp: Option<&SourceFingerprint>) -> bool {
    let Some(fp) = recorded_fp else {
        return false;
    };
    if meta.len() != fp.size_bytes {
        return true;
    }
    if let Some(expected_mtime) = fp.mtime_ns
        && let Ok(modified) = meta.modified()
        && let Some(actual_mtime) = system_time_to_unix_ns(modified)
        && actual_mtime != expected_mtime
    {
        return true;
    }
    false
}

fn apply_live_dry_run_outcome(
    outcome: MaskOutcome,
    stale: &mut bool,
    signed: &mut bool,
    unsupported_format: &mut bool,
    planned_replacements: &mut usize,
    blockers: &mut Vec<MaskOutcome>,
) {
    match outcome {
        MaskOutcome::Masked {
            replaced_count,
            warnings,
            ..
        } => {
            *planned_replacements = replaced_count;
            if warnings
                .iter()
                .any(|w| matches!(w, MaskWarning::DigitalSignatureStripped))
            {
                *signed = true;
            }
        }
        MaskOutcome::AbortedDigitallySigned => {
            *signed = true;
            push_unique_blocker(blockers, MaskOutcome::AbortedDigitallySigned);
        }
        MaskOutcome::AbortedSourceModified => {
            *stale = true;
            push_unique_blocker(blockers, MaskOutcome::AbortedSourceModified);
        }
        MaskOutcome::UnsupportedLocator
        | MaskOutcome::UnsupportedEncryptedContainer
        | MaskOutcome::UnsupportedFormulaCell => {
            *unsupported_format = true;
            *planned_replacements = 0;
            push_unique_blocker(blockers, outcome);
        }
        other => {
            push_unique_blocker(blockers, other);
        }
    }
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
    filters: &FindingFilters<'_>,
    dispatcher: &ads_reveal::MaskDispatcher,
    lazy_conn: &mut LazyScanConnector<'_>,
) -> Result<bool, AppError> {
    match lazy_conn.classify()? {
        RemoteConnectorClass::NoConnector | RemoteConnectorClass::Tabular => return Ok(false),
        RemoteConnectorClass::FileObjectOrUnknown => {}
    }
    let findings = store.read_object_findings(summary.object_id)?;
    let selected = select_findings_for_object(summary, &findings, meta, plan, options, filters)?;
    let items = build_mask_items_from_selected(
        &selected,
        meta,
        plan,
        options.mask_config,
        options.mask_char_override,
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
    items: &[MaskItem],
    excluded_count: usize,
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
            let event = build_remediation_event(
                summary.object_id,
                &summary.uri,
                remote_fp.clone(),
                replaced_count,
                items,
                excluded_count,
                &warnings,
            );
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

struct RemoteStageError {
    outcome: MaskOutcome,
    exceeds_stage_limit: bool,
}

fn download_remote_to_stage(
    paths: &WorkspacePaths,
    opened: &OpenedConnection,
    uri: &str,
    virtual_path: &Path,
    max_stage_bytes: u64,
) -> Result<Result<StagedRemoteObject, Box<RemoteStageError>>, AppError> {
    let opaque_key = match opened.adapter.resolve_uri_to_key(uri) {
        Ok(key) => key,
        Err(err) => {
            return Ok(Err(Box::new(RemoteStageError {
                outcome: map_connector_read_error(&err),
                exceeds_stage_limit: false,
            })));
        }
    };
    let (remote_meta, mut reader) = match opened.adapter.open_for_meta_and_read(&opaque_key, None) {
        Ok(pair) => pair,
        Err(err) => {
            return Ok(Err(Box::new(RemoteStageError {
                outcome: map_connector_read_error(&err),
                exceeds_stage_limit: false,
            })));
        }
    };
    if let Some(total_len) = remote_meta.total_len
        && total_len > max_stage_bytes
    {
        return Ok(Err(Box::new(RemoteStageError {
            outcome: MaskOutcome::IoError(format!(
                "remote object size {total_len} exceeds max_remote_stage_bytes ({max_stage_bytes})"
            )),
            exceeds_stage_limit: true,
        })));
    }

    let guard = RemoteStageGuard::new(paths)?;
    let (staged_path, mut staged_file) = guard.create_staged_file("src", virtual_path)?;
    let mut downloaded = 0u64;
    let mut limited_reader = reader.as_mut().take(max_stage_bytes.saturating_add(1));
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        let n = match limited_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) => {
                return Ok(Err(Box::new(RemoteStageError {
                    outcome: MaskOutcome::IoError(err.to_string()),
                    exceeds_stage_limit: false,
                })));
            }
        };
        downloaded = downloaded.saturating_add(n as u64);
        if downloaded > max_stage_bytes {
            return Ok(Err(Box::new(RemoteStageError {
                outcome: MaskOutcome::IoError(format!(
                    "remote object exceeded max_remote_stage_bytes ({max_stage_bytes}) during download"
                )),
                exceeds_stage_limit: true,
            })));
        }
        if let Err(err) = staged_file.write_all(&buf[..n]) {
            return Ok(Err(Box::new(RemoteStageError {
                outcome: MaskOutcome::IoError(err.to_string()),
                exceeds_stage_limit: false,
            })));
        }
    }
    if let Err(err) = staged_file.flush() {
        return Ok(Err(Box::new(RemoteStageError {
            outcome: MaskOutcome::IoError(err.to_string()),
            exceeds_stage_limit: false,
        })));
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
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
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
        let all = collect_affected_object_ids(&ro, &MaskRequestOptions::new(MaskMode::DryRun))
            .expect("collect all");
        let expected: Vec<u64> = (1..=total_affected).collect();
        assert_eq!(all, expected);

        let mut filtered_opts = MaskRequestOptions::new(MaskMode::DryRun);
        filtered_opts.object_ids = vec![1199, 5, 42, 9001];
        filtered_opts.uris = vec![
            String::from("file:///data/item_0042.txt"),
            String::from("file:///data/item_1199.txt"),
            String::from("file:///data/clean.txt"),
        ];
        let filtered = collect_affected_object_ids(&ro, &filtered_opts).expect("collect filtered");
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

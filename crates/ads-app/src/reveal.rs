//! On-Demand finding reveal and context facade (`RevealContextService`) over `ads-reveal`,
//! `ads-extract::FormatLocatorResolver`, and `ads-store`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use ads_config::{ScanSpec, ScanSpecSource};
use ads_reveal::{
    ContextDisplayMode, DEFAULT_CONTEXT_RADIUS_CHARS, KeyLookup, REVEAL_CANCELLED_MESSAGE,
    RevealContextOutcome, RevealContextRequest, RevealContextService as CoreRevealContextService,
    SiblingFindingSpan, SourceLocatorProvider, SpanVerifyStatus, extract_leaf_and_byte_range,
    has_trailing_utf8_span, is_non_file_uri,
};
use ads_sink::{FindingRecord, ScanLifecycleState};
use ads_store::ScanStore;
use ads_types::{FindingFlags, Hmac256, ObjectFlags};
use ads_validate::CustomValidator;
use serde::Serialize;

use crate::error::AppError;
use crate::fingerprint::resolve_detector_key;
use crate::plugins::OpenedConnection;
use crate::sanitize::sanitize_error_or_detail_text;
use crate::secrets::SecretResolver;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::Workspace;

/// Default maximum number of findings resolved in a single batch reveal call.
pub const DEFAULT_REVEAL_BATCH_CAP: usize = 50;

/// Hard upper bound on findings resolved in a single batch reveal call.
pub const MAX_REVEAL_BATCH_CAP: usize = 50;

/// Default maximum number of candidate files attempted by
/// [`RevealContextService::reveal_distinct_value_hmac`].
pub const DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK: usize = 5;

/// Hard upper bound on candidate files attempted by
/// [`RevealContextService::reveal_distinct_value_hmac`].
pub const MAX_DISTINCT_REVEAL_FALLBACK: usize = 20;

/// Maximum number of matching findings attempted within a single candidate file by
/// [`RevealContextService::reveal_distinct_value_hmac`].
const MAX_DISTINCT_FINDINGS_PER_FILE: usize = 16;

/// Sanitized record of a candidate file skipped while resolving a distinct `value_hmac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DistinctRevealSkipReason {
    /// Object ID of the skipped candidate file.
    pub object_id: u64,
    /// Sanitized canonical URI of the skipped candidate file.
    pub uri: String,
    /// Sanitized diagnostic reason the candidate was skipped.
    pub reason: String,
}

/// Result of [`RevealContextService::reveal_distinct_value_hmac`].
///
/// Intentionally does not implement `serde::Serialize` (matching [`RevealContextOutcome`] and
/// the `IncludeRawValues::Disabled` privacy default) so callers cannot accidentally serialize
/// raw `Zeroizing<String>` values from `outcome` without an explicit output DTO; raw values
/// inside `outcome` also remain redacted in `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinctValueRevealResult {
    /// Final reveal outcome (either the first successfully verified/revealed candidate,
    /// an immediate abort such as `KeyUnavailable` or cancellation, or the last failure).
    pub outcome: RevealContextOutcome,
    /// Object ID of the candidate that satisfied the reveal, if any.
    pub resolved_object_id: Option<u64>,
    /// Sanitized URI of the candidate that satisfied the reveal, if any.
    pub resolved_uri: Option<String>,
    /// Number of candidate files skipped before resolving or exhausting attempts.
    pub fallback_attempts: usize,
    /// Sanitized per-file skip diagnostics in attempt order.
    pub skipped_reasons: Vec<DistinctRevealSkipReason>,
}

/// Lazily opens the connector declared in `spec` when `spec.source` is [`ScanSpecSource::Connector`],
/// verifying that the connection profile still references the recorded `plugin_id`.
///
/// Returns `Ok(None)` for non-connector sources (`Fs`, `Stdin`, `Custom`).
pub(crate) fn open_scan_connector(
    workspace: &Workspace,
    spec: &ScanSpec,
) -> Result<Option<OpenedConnection>, AppError> {
    let ScanSpecSource::Connector {
        plugin_id,
        connection_id,
        ..
    } = &spec.source
    else {
        return Ok(None);
    };

    let connections = workspace.connections();
    let conn = connections.get(connection_id)?;
    if conn.plugin_id != *plugin_id {
        return Err(AppError::InvalidInput(format!(
            "connection '{}' references connector plugin '{}', expected '{}' from scan_spec.json",
            connection_id, conn.plugin_id, plugin_id
        )));
    }
    let needs_vault = conn
        .secrets
        .values()
        .any(|secret_ref| matches!(secret_ref, ads_config::SecretRef::Vault { .. }));
    let secret_resolver = if needs_vault {
        SecretResolver::new().with_vault(workspace.try_secret_vault()?)
    } else {
        SecretResolver::new()
    };
    let opened = workspace.connector_registry().open_connection(
        &connections,
        connection_id,
        &secret_resolver,
    )?;
    if opened.plugin_id != *plugin_id {
        return Err(AppError::InvalidInput(format!(
            "opened connection '{}' resolved to connector plugin '{}', expected '{}' from scan_spec.json",
            connection_id, opened.plugin_id, plugin_id
        )));
    }
    Ok(Some(opened))
}

/// Lazily opens the connector from `spec` as a [`SourceLocatorProvider`] for on-demand reveal/export.
///
/// Returns `Ok(None)` for non-connector sources (`Fs`, `Stdin`, `Custom`).
pub(crate) fn open_scan_source_provider(
    workspace: &Workspace,
    spec: &ScanSpec,
) -> Result<Option<Arc<dyn SourceLocatorProvider>>, AppError> {
    Ok(open_scan_connector(workspace, spec)?
        .map(|opened| opened.adapter as Arc<dyn SourceLocatorProvider>))
}

/// Options controlling [`RevealContextService`] sanitization mode, window size, batch cap,
/// and cooperative cancellation.
#[derive(Clone)]
pub struct RevealContextOptions<'a> {
    /// Context sanitization mode (defaults to [`ContextDisplayMode::MaskAllFindings`]).
    pub mode: ContextDisplayMode,
    /// Context radius in characters around the matched finding (defaults to `64`).
    pub context_radius_chars: usize,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional URI-agnostic source provider overriding workspace-registered providers.
    pub source_provider: Option<Arc<dyn SourceLocatorProvider>>,
    /// Optional explicit override for whether the scan had external ML analyzers enabled.
    /// When `None`, inferred from `ScanMeta.active_analyzers` (for scan reveals) or from
    /// `finding.flags`, trailing `Utf8Span`, and `workspace.analyzer_backends()` (for direct reveals).
    pub scan_had_analyzers: Option<bool>,
    /// Maximum number of targets permitted in a single [`RevealContextService::reveal_findings_in_scan`]
    /// batch call (defaults to [`DEFAULT_REVEAL_BATCH_CAP`] = `50`, clamped to `1..=50`).
    pub max_batch: usize,
    /// Optional cooperative cancellation callback checked before and between batch items.
    pub cancel: Option<&'a dyn Fn() -> bool>,
}

impl Default for RevealContextOptions<'_> {
    fn default() -> Self {
        Self {
            mode: ContextDisplayMode::MaskAllFindings,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
            custom_validator: None,
            source_provider: None,
            scan_had_analyzers: None,
            max_batch: DEFAULT_REVEAL_BATCH_CAP,
            cancel: None,
        }
    }
}

impl fmt::Debug for RevealContextOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealContextOptions")
            .field("mode", &self.mode)
            .field("context_radius_chars", &self.context_radius_chars)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_source_provider", &self.source_provider.is_some())
            .field("scan_had_analyzers", &self.scan_had_analyzers)
            .field("max_batch", &self.max_batch)
            .field("has_cancel", &self.cancel.is_some())
            .finish()
    }
}

/// L2 facade composing [`ads_reveal::RevealContextService`] with [`FormatLocatorResolver`],
/// [`ScanStore`], `Workspace` `KeyStore`, and hot-reloaded `ArcSwap<DetectionPlan>`.
#[derive(Debug, Clone, Copy)]
pub struct RevealContextService<'a> {
    workspace: &'a Workspace,
}

impl<'a> RevealContextService<'a> {
    /// Creates a [`RevealContextService`] bound to `workspace`.
    #[must_use]
    pub const fn new(workspace: &'a Workspace) -> Self {
        Self { workspace }
    }

    /// Reveals and formats context for `finding` belonging to `(scan_ulid, object_id)`.
    ///
    /// Automatically restores the local path from `object_summary.uri` via
    /// [`parse_file_uri_to_path`] without URL-unescaping and forwards `object_summary.encoding`
    /// into [`RevealContextRequest`].
    pub fn reveal_finding_in_scan(
        &self,
        scan_ulid: &str,
        object_id: u64,
        finding: &FindingRecord,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
        let (meta, summary, all_findings) =
            self.load_object_meta_summary_and_findings(scan_ulid, object_id)?;
        self.reveal_scan_object_finding(scan_ulid, &meta, &summary, &all_findings, finding, options)
    }

    /// Reveals and formats context for multiple `targets` belonging to `(scan_ulid, object_id)`
    /// while loading `ScanMeta`, `ObjectScanSummary`, and the object's finding ledger once and
    /// opening/unpacking the underlying source container at most once per batch.
    ///
    /// Enforces `targets.len() <= effective_cap` (default [`DEFAULT_REVEAL_BATCH_CAP`] = `50`,
    /// clamped to `1..=50`) and checks `options.cancel` cooperatively.
    pub fn reveal_findings_in_scan(
        &self,
        scan_ulid: &str,
        object_id: u64,
        targets: &[&FindingRecord],
        options: &RevealContextOptions<'_>,
    ) -> Result<Vec<RevealContextOutcome>, AppError> {
        let effective_cap = if options.max_batch == 0 {
            DEFAULT_REVEAL_BATCH_CAP
        } else {
            options.max_batch.clamp(1, MAX_REVEAL_BATCH_CAP)
        };
        if targets.len() > effective_cap {
            return Err(AppError::InvalidInput(format!(
                "reveal batch size {} exceeds maximum allowed batch cap {}",
                targets.len(),
                effective_cap
            )));
        }

        let (meta, summary, all_findings) =
            self.load_object_meta_summary_and_findings(scan_ulid, object_id)?;
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let never_cancel = || false;
        let cancel: &dyn Fn() -> bool = options.cancel.unwrap_or(&never_cancel);
        if cancel() {
            return Ok(vec![
                RevealContextOutcome::IoError(String::from(
                    REVEAL_CANCELLED_MESSAGE
                ));
                targets.len()
            ]);
        }

        let plan_state = self.workspace.plan_state();
        let plan = &plan_state.plan;
        let siblings = build_sibling_findings(&all_findings, &meta, plan);
        let ledger_truncated = summary
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED);
        let is_non_file = is_non_file_uri(&summary.uri);
        let parsed_path = if is_non_file {
            None
        } else {
            Some(parse_file_uri_to_path(&summary.uri)?)
        };
        let file_path = parsed_path.as_deref().unwrap_or_else(|| Path::new(""));
        let resolver = self.workspace.build_format_resolver();
        let service = CoreRevealContextService::from_catalog(plan_state.catalog().clone())
            .with_resolver(Box::new(resolver));
        let effective_validator = options.custom_validator.or_else(|| {
            self.workspace
                .custom_validator()
                .map(|v| &**v as &dyn CustomValidator)
        });
        let target_locators: Vec<&ads_types::Locator> =
            targets.iter().map(|t| &t.locator).collect();
        let effective_provider = self.resolve_scan_source_provider(
            scan_ulid,
            &summary.uri,
            &target_locators,
            options.source_provider.as_ref(),
        )?;

        let mut requests = Vec::with_capacity(targets.len());
        for &finding in targets {
            let detector_key = resolve_detector_key(
                &finding.detector_key,
                finding.detector_id,
                &meta.detector_manifest,
                plan,
            );
            let scan_had_analyzers = options.scan_had_analyzers.unwrap_or_else(|| {
                !meta.active_analyzers.is_empty()
                    || finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER)
                    || has_trailing_utf8_span(&finding.locator)
            });
            requests.push(RevealContextRequest {
                file_path,
                source_uri: Some(summary.uri.as_str()),
                locator: &finding.locator,
                detector_key,
                key_id: meta.key_id,
                expected_value_hmac: finding.value_hmac,
                finding_flags: finding.flags,
                encoding: summary.encoding.clone(),
                mode: options.mode,
                context_radius_chars: options.context_radius_chars,
                custom_validator: effective_validator,
                sibling_findings: &siblings,
                scan_had_analyzers,
                ledger_unavailable_or_truncated: ledger_truncated,
            });
        }

        Ok(service.reveal_contexts_batch_with_provider(
            &requests,
            self.workspace.key_registry(),
            effective_provider,
            cancel,
        ))
    }

    /// Fault-tolerant reveal for a distinct `value_hmac` across candidate files indexed in
    /// `scan_ulid`.
    ///
    /// Attempts up to `max_fallback_files` candidates (`0` defaults to
    /// [`DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK`] = `5`; non-zero values are clamped to
    /// `1..=MAX_DISTINCT_REVEAL_FALLBACK` = `1..=20`), falling back on missing/unreadable or
    /// modified files (`IoError`, `ValueChanged`, etc.), aborting immediately on
    /// [`RevealContextOutcome::KeyUnavailable`] or cancellation, and sanitizing all returned URIs
    /// and skip reasons via [`sanitize_error_or_detail_text`].
    #[allow(clippy::too_many_lines)]
    pub fn reveal_distinct_value_hmac(
        &self,
        scan_ulid: &str,
        value_hmac: Hmac256,
        max_fallback_files: usize,
        options: &RevealContextOptions<'_>,
        cancel: &dyn Fn() -> bool,
    ) -> Result<DistinctValueRevealResult, AppError> {
        let effective_max_fallback = if max_fallback_files == 0 {
            DEFAULT_DISTINCT_REVEAL_MAX_FALLBACK
        } else {
            max_fallback_files.clamp(1, MAX_DISTINCT_REVEAL_FALLBACK)
        };
        let is_cancelled = || cancel() || options.cancel.is_some_and(|c| c());

        if is_cancelled() {
            return Ok(DistinctValueRevealResult {
                outcome: RevealContextOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE)),
                resolved_object_id: None,
                resolved_uri: None,
                fallback_attempts: 0,
                skipped_reasons: Vec::new(),
            });
        }

        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        if meta.status != ScanLifecycleState::Completed {
            return Ok(DistinctValueRevealResult {
                outcome: RevealContextOutcome::IoError(String::from(
                    "distinct value index is unavailable for an incomplete scan",
                )),
                resolved_object_id: None,
                resolved_uri: None,
                fallback_attempts: 0,
                skipped_reasons: Vec::new(),
            });
        }

        let candidates = crate::view::lookup_objects_by_value_hmac_in_store(&store, &value_hmac)?;
        if candidates.is_empty() {
            return Ok(DistinctValueRevealResult {
                outcome: RevealContextOutcome::IoError(String::from(
                    "no candidate objects found for value_hmac",
                )),
                resolved_object_id: None,
                resolved_uri: None,
                fallback_attempts: 0,
                skipped_reasons: Vec::new(),
            });
        }

        // Preflight master key availability before opening any connector or reading candidate files.
        if self
            .workspace
            .key_registry()
            .lookup_key(&meta.key_id)
            .is_none()
        {
            return Ok(DistinctValueRevealResult {
                outcome: RevealContextOutcome::KeyUnavailable,
                resolved_object_id: None,
                resolved_uri: None,
                fallback_attempts: 0,
                skipped_reasons: Vec::new(),
            });
        }

        let plan_state = self.workspace.plan_state();
        let plan = &plan_state.plan;
        let resolver = self.workspace.build_format_resolver();
        let service = CoreRevealContextService::from_catalog(plan_state.catalog().clone())
            .with_resolver(Box::new(resolver));
        let effective_validator = options.custom_validator.or_else(|| {
            self.workspace
                .custom_validator()
                .map(|v| &**v as &dyn CustomValidator)
        });
        let ws_provider = self.workspace.composite_source_provider();
        let mut scan_connector_provider: Option<
            Result<Option<Arc<dyn SourceLocatorProvider>>, String>,
        > = None;

        let mut fallback_attempts = 0usize;
        let mut skipped_reasons = Vec::new();
        let mut last_outcome = RevealContextOutcome::IoError(String::from(
            "no candidate objects could be revealed for value_hmac",
        ));

        for candidate in candidates.into_iter().take(effective_max_fallback) {
            if is_cancelled() {
                return Ok(DistinctValueRevealResult {
                    outcome: RevealContextOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE)),
                    resolved_object_id: None,
                    resolved_uri: None,
                    fallback_attempts,
                    skipped_reasons,
                });
            }

            let sanitized_uri = sanitize_error_or_detail_text(&candidate.uri);
            let Some(summary) = store.object_summary(candidate.object_id) else {
                let reason = String::from("object summary not found in scan store");
                skipped_reasons.push(DistinctRevealSkipReason {
                    object_id: candidate.object_id,
                    uri: sanitized_uri,
                    reason: reason.clone(),
                });
                fallback_attempts += 1;
                last_outcome = RevealContextOutcome::IoError(reason);
                continue;
            };
            let all_findings = match store.read_object_findings(candidate.object_id) {
                Ok(f) => f,
                Err(err) => {
                    let reason = sanitize_error_or_detail_text(&err.to_string());
                    skipped_reasons.push(DistinctRevealSkipReason {
                        object_id: candidate.object_id,
                        uri: sanitized_uri,
                        reason: reason.clone(),
                    });
                    fallback_attempts += 1;
                    last_outcome = RevealContextOutcome::IoError(reason);
                    continue;
                }
            };
            let matching_targets: Vec<&FindingRecord> = all_findings
                .iter()
                .filter(|f| f.value_hmac == value_hmac)
                .take(MAX_DISTINCT_FINDINGS_PER_FILE)
                .collect();
            if matching_targets.is_empty() {
                let reason = String::from("no matching value_hmac finding in object ledger");
                skipped_reasons.push(DistinctRevealSkipReason {
                    object_id: candidate.object_id,
                    uri: sanitized_uri,
                    reason: reason.clone(),
                });
                fallback_attempts += 1;
                last_outcome = RevealContextOutcome::IoError(reason);
                continue;
            }

            let parsed_path = if is_non_file_uri(&summary.uri) {
                None
            } else {
                match parse_file_uri_to_path(&summary.uri) {
                    Ok(p) => Some(p),
                    Err(err) => {
                        let reason = sanitize_error_or_detail_text(&err.to_string());
                        skipped_reasons.push(DistinctRevealSkipReason {
                            object_id: candidate.object_id,
                            uri: sanitized_uri,
                            reason: reason.clone(),
                        });
                        fallback_attempts += 1;
                        last_outcome = RevealContextOutcome::IoError(reason);
                        continue;
                    }
                }
            };

            let siblings = build_sibling_findings(&all_findings, &meta, plan);
            let ledger_truncated = summary
                .object_flags
                .contains(ObjectFlags::LOCATORS_TRUNCATED);

            let mut file_skip_reason: Option<String> = None;
            for target in matching_targets {
                if is_cancelled() {
                    return Ok(DistinctValueRevealResult {
                        outcome: RevealContextOutcome::IoError(String::from(
                            REVEAL_CANCELLED_MESSAGE,
                        )),
                        resolved_object_id: None,
                        resolved_uri: None,
                        fallback_attempts,
                        skipped_reasons,
                    });
                }

                let effective_provider = if let Some(provider) = options.source_provider.as_ref() {
                    Some(Arc::clone(provider))
                } else if !is_non_file_uri(&summary.uri)
                    || ws_provider
                        .as_ref()
                        .is_some_and(|p| p.supports(&summary.uri, &target.locator))
                {
                    ws_provider.clone()
                } else {
                    let cached = scan_connector_provider.get_or_insert_with(|| {
                        let opened = match self.workspace.store().try_load_scan_spec(scan_ulid) {
                            Ok(Some(spec)) => open_scan_source_provider(self.workspace, &spec),
                            Ok(None) => Ok(None),
                            Err(err) => Err(AppError::from(err)),
                        };
                        opened.map_err(|err| sanitize_error_or_detail_text(&err.to_string()))
                    });
                    match cached {
                        Ok(provider) => provider.clone().or_else(|| ws_provider.clone()),
                        Err(reason) => {
                            file_skip_reason = Some(reason.clone());
                            last_outcome = RevealContextOutcome::IoError(reason.clone());
                            break;
                        }
                    }
                };

                let detector_key = resolve_detector_key(
                    &target.detector_key,
                    target.detector_id,
                    &meta.detector_manifest,
                    plan,
                );
                let scan_had_analyzers = options.scan_had_analyzers.unwrap_or_else(|| {
                    !meta.active_analyzers.is_empty()
                        || target.flags.contains(FindingFlags::EXTERNAL_ANALYZER)
                        || has_trailing_utf8_span(&target.locator)
                });
                let req = RevealContextRequest {
                    file_path: parsed_path.as_deref().unwrap_or_else(|| Path::new("")),
                    source_uri: Some(summary.uri.as_str()),
                    locator: &target.locator,
                    detector_key,
                    key_id: meta.key_id,
                    expected_value_hmac: target.value_hmac,
                    finding_flags: target.flags,
                    encoding: summary.encoding.clone(),
                    mode: options.mode,
                    context_radius_chars: options.context_radius_chars,
                    custom_validator: effective_validator,
                    sibling_findings: &siblings,
                    scan_had_analyzers,
                    ledger_unavailable_or_truncated: ledger_truncated,
                };

                let outcome = service
                    .reveal_contexts_batch_with_provider(
                        std::slice::from_ref(&req),
                        self.workspace.key_registry(),
                        effective_provider,
                        &is_cancelled,
                    )
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| {
                        RevealContextOutcome::IoError(String::from(REVEAL_CANCELLED_MESSAGE))
                    });

                if is_cancelled()
                    && matches!(
                        &outcome,
                        RevealContextOutcome::IoError(msg) if msg == REVEAL_CANCELLED_MESSAGE
                    )
                {
                    return Ok(DistinctValueRevealResult {
                        outcome,
                        resolved_object_id: None,
                        resolved_uri: None,
                        fallback_attempts,
                        skipped_reasons,
                    });
                }

                match outcome {
                    RevealContextOutcome::KeyUnavailable => {
                        return Ok(DistinctValueRevealResult {
                            outcome: RevealContextOutcome::KeyUnavailable,
                            resolved_object_id: None,
                            resolved_uri: None,
                            fallback_attempts,
                            skipped_reasons,
                        });
                    }
                    RevealContextOutcome::Revealed {
                        status: SpanVerifyStatus::Verified | SpanVerifyStatus::UnverifiedPluginError,
                        ..
                    } => {
                        return Ok(DistinctValueRevealResult {
                            outcome,
                            resolved_object_id: Some(candidate.object_id),
                            resolved_uri: Some(sanitize_error_or_detail_text(&summary.uri)),
                            fallback_attempts,
                            skipped_reasons,
                        });
                    }
                    RevealContextOutcome::Revealed { status, .. } => {
                        file_skip_reason = Some(sanitize_error_or_detail_text(&format!(
                            "verify_status={status:?}"
                        )));
                        last_outcome = outcome;
                    }
                    RevealContextOutcome::IoError(msg) => {
                        let sanitized_msg = sanitize_error_or_detail_text(&msg);
                        file_skip_reason = Some(sanitized_msg.clone());
                        last_outcome = RevealContextOutcome::IoError(sanitized_msg);
                    }
                    other => {
                        file_skip_reason =
                            Some(sanitize_error_or_detail_text(&format!("{other:?}")));
                        last_outcome = other;
                    }
                }
            }

            if let Some(reason) = file_skip_reason {
                skipped_reasons.push(DistinctRevealSkipReason {
                    object_id: candidate.object_id,
                    uri: sanitized_uri,
                    reason,
                });
                fallback_attempts += 1;
            }
        }

        Ok(DistinctValueRevealResult {
            outcome: last_outcome,
            resolved_object_id: None,
            resolved_uri: None,
            fallback_attempts,
            skipped_reasons,
        })
    }

    /// Reveals the `finding_index`-th finding of `(scan_ulid, object_id)`.
    pub fn reveal_by_finding_index(
        &self,
        scan_ulid: &str,
        object_id: u64,
        finding_index: usize,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
        let (meta, summary, findings) =
            self.load_object_meta_summary_and_findings(scan_ulid, object_id)?;
        let finding = findings.get(finding_index).ok_or_else(|| {
            AppError::InvalidInput(format!(
                "finding index {finding_index} out of bounds (object {object_id} has {} findings)",
                findings.len()
            ))
        })?;

        self.reveal_scan_object_finding(scan_ulid, &meta, &summary, &findings, finding, options)
    }

    /// Reveals and formats context for `finding` against an explicit `file_path`, `key_id`, and `encoding`.
    pub fn reveal_finding_at_path(
        &self,
        file_path: &Path,
        finding: &FindingRecord,
        key_id: [u8; 32],
        encoding: Option<String>,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
        let plan_state = self.workspace.plan_state();
        let detector_key = resolve_detector_key(
            &finding.detector_key,
            finding.detector_id,
            &[],
            &plan_state.plan,
        );
        Ok(self.reveal_finding_at_path_with_key(
            file_path,
            finding,
            detector_key,
            key_id,
            encoding,
            options,
        ))
    }

    pub(crate) fn reveal_finding_at_path_with_key(
        self,
        file_path: &Path,
        finding: &FindingRecord,
        detector_key: &str,
        key_id: [u8; 32],
        encoding: Option<String>,
        options: &RevealContextOptions<'_>,
    ) -> RevealContextOutcome {
        let plan_state = self.workspace.plan_state();
        if detector_key.is_empty() {
            return RevealContextOutcome::DetectorNotFound;
        }
        let scan_had_analyzers = self.infer_direct_scan_had_analyzers(finding, options);

        self.execute_reveal_request(
            plan_state.catalog(),
            file_path,
            None,
            finding,
            detector_key,
            key_id,
            encoding,
            &[],
            scan_had_analyzers,
            true,
            options,
        )
    }

    /// Reveals and formats context for `finding` against an arbitrary `source_uri`, routing
    /// `file://` URIs to the local filesystem and non-`file://` URIs through
    /// [`SourceLocatorProvider`] (returning `UnsupportedLocator` when no provider is registered,
    /// without failing with [`AppError::InvalidFileUri`]).
    pub fn reveal_finding_for_source(
        &self,
        source_uri: &str,
        finding: &FindingRecord,
        key_id: [u8; 32],
        encoding: Option<String>,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
        let plan_state = self.workspace.plan_state();
        let detector_key = resolve_detector_key(
            &finding.detector_key,
            finding.detector_id,
            &[],
            &plan_state.plan,
        );
        if detector_key.is_empty() {
            return Ok(RevealContextOutcome::DetectorNotFound);
        }
        let scan_had_analyzers = self.infer_direct_scan_had_analyzers(finding, options);

        if is_non_file_uri(source_uri) {
            return Ok(self.execute_reveal_request(
                plan_state.catalog(),
                Path::new(""),
                Some(source_uri),
                finding,
                detector_key,
                key_id,
                encoding,
                &[],
                scan_had_analyzers,
                true,
                options,
            ));
        }

        let file_path = parse_file_uri_to_path(source_uri)?;
        Ok(self.execute_reveal_request(
            plan_state.catalog(),
            &file_path,
            Some(source_uri),
            finding,
            detector_key,
            key_id,
            encoding,
            &[],
            scan_had_analyzers,
            true,
            options,
        ))
    }

    fn infer_direct_scan_had_analyzers(
        self,
        finding: &FindingRecord,
        options: &RevealContextOptions<'_>,
    ) -> bool {
        options.scan_had_analyzers.unwrap_or_else(|| {
            finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER)
                || has_trailing_utf8_span(&finding.locator)
                || !self.workspace.analyzer_backends().is_empty()
        })
    }

    fn load_object_meta_summary_and_findings(
        self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<
        (
            ads_store::ScanMeta,
            ads_sink::ObjectScanSummary,
            Vec<FindingRecord>,
        ),
        AppError,
    > {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        let findings = store.read_object_findings(object_id)?;
        Ok((meta, summary, findings))
    }

    fn resolve_scan_source_provider(
        self,
        scan_ulid: &str,
        source_uri: &str,
        sample_locators: &[&ads_types::Locator],
        explicit_provider: Option<&Arc<dyn SourceLocatorProvider>>,
    ) -> Result<Option<Arc<dyn SourceLocatorProvider>>, AppError> {
        if let Some(provider) = explicit_provider {
            return Ok(Some(Arc::clone(provider)));
        }
        let ws_provider = self.workspace.composite_source_provider();
        if !is_non_file_uri(source_uri)
            || ws_provider.as_ref().is_some_and(|p| {
                sample_locators
                    .iter()
                    .all(|loc| p.supports(source_uri, loc))
            })
        {
            return Ok(ws_provider);
        }
        if let Some(spec) = self.workspace.store().try_load_scan_spec(scan_ulid)?
            && let Some(conn_provider) = open_scan_source_provider(self.workspace, &spec)?
        {
            return Ok(Some(conn_provider));
        }
        Ok(ws_provider)
    }

    fn reveal_scan_object_finding(
        self,
        scan_ulid: &str,
        meta: &ads_store::ScanMeta,
        summary: &ads_sink::ObjectScanSummary,
        all_findings: &[FindingRecord],
        finding: &FindingRecord,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
        let plan_state = self.workspace.plan_state();
        let plan = &plan_state.plan;
        let detector_key = resolve_detector_key(
            &finding.detector_key,
            finding.detector_id,
            &meta.detector_manifest,
            plan,
        );
        let siblings = build_sibling_findings(all_findings, meta, plan);
        let scan_had_analyzers = options.scan_had_analyzers.unwrap_or_else(|| {
            !meta.active_analyzers.is_empty()
                || finding.flags.contains(FindingFlags::EXTERNAL_ANALYZER)
                || has_trailing_utf8_span(&finding.locator)
        });
        let ledger_truncated = summary
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED);
        let effective_provider = self.resolve_scan_source_provider(
            scan_ulid,
            &summary.uri,
            &[&finding.locator],
            options.source_provider.as_ref(),
        )?;

        if is_non_file_uri(&summary.uri) {
            return Ok(self.execute_reveal_request_with_provider(
                plan_state.catalog(),
                Path::new(""),
                Some(summary.uri.as_str()),
                finding,
                detector_key,
                meta.key_id,
                summary.encoding.clone(),
                &siblings,
                scan_had_analyzers,
                ledger_truncated,
                options,
                effective_provider,
            ));
        }

        let file_path = parse_file_uri_to_path(&summary.uri)?;
        Ok(self.execute_reveal_request_with_provider(
            plan_state.catalog(),
            &file_path,
            Some(summary.uri.as_str()),
            finding,
            detector_key,
            meta.key_id,
            summary.encoding.clone(),
            &siblings,
            scan_had_analyzers,
            ledger_truncated,
            options,
            effective_provider,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_reveal_request(
        self,
        catalog: &ads_reveal::DetectionPlanCatalog,
        file_path: &Path,
        source_uri: Option<&str>,
        finding: &FindingRecord,
        detector_key: &str,
        key_id: [u8; 32],
        encoding: Option<String>,
        sibling_findings: &[SiblingFindingSpan],
        scan_had_analyzers: bool,
        ledger_unavailable_or_truncated: bool,
        options: &RevealContextOptions<'_>,
    ) -> RevealContextOutcome {
        let effective_provider = options
            .source_provider
            .clone()
            .or_else(|| self.workspace.composite_source_provider());
        self.execute_reveal_request_with_provider(
            catalog,
            file_path,
            source_uri,
            finding,
            detector_key,
            key_id,
            encoding,
            sibling_findings,
            scan_had_analyzers,
            ledger_unavailable_or_truncated,
            options,
            effective_provider,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_reveal_request_with_provider(
        self,
        catalog: &ads_reveal::DetectionPlanCatalog,
        file_path: &Path,
        source_uri: Option<&str>,
        finding: &FindingRecord,
        detector_key: &str,
        key_id: [u8; 32],
        encoding: Option<String>,
        sibling_findings: &[SiblingFindingSpan],
        scan_had_analyzers: bool,
        ledger_unavailable_or_truncated: bool,
        options: &RevealContextOptions<'_>,
        effective_provider: Option<Arc<dyn SourceLocatorProvider>>,
    ) -> RevealContextOutcome {
        let resolver = self.workspace.build_format_resolver();
        let service = CoreRevealContextService::from_catalog(catalog.clone())
            .with_resolver(Box::new(resolver));
        let effective_validator = options.custom_validator.or_else(|| {
            self.workspace
                .custom_validator()
                .map(|v| &**v as &dyn CustomValidator)
        });
        let req = RevealContextRequest {
            file_path,
            source_uri,
            locator: &finding.locator,
            detector_key,
            key_id,
            expected_value_hmac: finding.value_hmac,
            finding_flags: finding.flags,
            encoding,
            mode: options.mode,
            context_radius_chars: options.context_radius_chars,
            custom_validator: effective_validator,
            sibling_findings,
            scan_had_analyzers,
            ledger_unavailable_or_truncated,
        };
        service.reveal_context_with_provider(
            &req,
            self.workspace.key_registry(),
            effective_provider,
        )
    }
}

fn build_sibling_findings(
    all_findings: &[FindingRecord],
    meta: &ads_store::ScanMeta,
    plan: &ads_detect::DetectionPlan,
) -> Vec<SiblingFindingSpan> {
    let mut siblings = Vec::with_capacity(all_findings.len());
    for finding in all_findings {
        let (leaf_segments, Some(byte_range)) =
            extract_leaf_and_byte_range(&finding.locator.segments)
        else {
            continue;
        };
        let detector_key = resolve_detector_key(
            &finding.detector_key,
            finding.detector_id,
            &meta.detector_manifest,
            plan,
        );
        let mask_default = plan
            .find_detector(detector_key)
            .and_then(|det_id| {
                plan.detector(det_id)
                    .map(|d| d.detector.mask_default)
                    .or_else(|| plan.user_signature(det_id).map(|s| s.mask_default))
                    .or_else(|| plan.user_regex(det_id).map(|r| r.rule.mask_default))
                    .or_else(|| plan.user_dictionary(det_id).map(|d| d.mask_default))
            })
            .unwrap_or_default();
        siblings.push(SiblingFindingSpan {
            detector_key: detector_key.to_owned(),
            leaf_segments,
            byte_range,
            mask_default,
        });
    }
    siblings
}

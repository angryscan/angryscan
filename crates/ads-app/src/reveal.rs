//! On-Demand finding reveal and context facade (`RevealContextService`) over `ads-reveal`,
//! `ads-extract::FormatLocatorResolver`, and `ads-store`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use ads_config::{ScanSpec, ScanSpecSource};
use ads_reveal::{
    ContextDisplayMode, DEFAULT_CONTEXT_RADIUS_CHARS, RevealContextOutcome, RevealContextRequest,
    RevealContextService as CoreRevealContextService, SiblingFindingSpan, SourceLocatorProvider,
    extract_leaf_and_byte_range, has_trailing_utf8_span, is_non_file_uri,
};
use ads_sink::FindingRecord;
use ads_store::ScanStore;
use ads_types::{FindingFlags, ObjectFlags};
use ads_validate::CustomValidator;

use crate::error::AppError;
use crate::fingerprint::resolve_detector_key;
use crate::plugins::OpenedConnection;
use crate::secrets::SecretResolver;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::Workspace;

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
    let secret_resolver = SecretResolver::new().with_vault(workspace.secret_vault());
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

/// Options controlling [`RevealContextService`] sanitization mode and window size.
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
}

impl Default for RevealContextOptions<'_> {
    fn default() -> Self {
        Self {
            mode: ContextDisplayMode::MaskAllFindings,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
            custom_validator: None,
            source_provider: None,
            scan_had_analyzers: None,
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
    /// while loading `ScanMeta`, `ObjectScanSummary`, and the object's finding ledger once.
    pub fn reveal_findings_in_scan(
        &self,
        scan_ulid: &str,
        object_id: u64,
        targets: &[&FindingRecord],
        options: &RevealContextOptions<'_>,
    ) -> Result<Vec<RevealContextOutcome>, AppError> {
        let (meta, summary, all_findings) =
            self.load_object_meta_summary_and_findings(scan_ulid, object_id)?;
        if targets.is_empty() {
            return Ok(Vec::new());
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

        let mut outcomes = Vec::with_capacity(targets.len());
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
            let req = RevealContextRequest {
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
            };
            outcomes.push(service.reveal_context_with_provider(
                &req,
                self.workspace.key_registry(),
                effective_provider.clone(),
            ));
        }
        Ok(outcomes)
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
        if detector_key.is_empty() {
            return Ok(RevealContextOutcome::DetectorNotFound);
        }
        let scan_had_analyzers = self.infer_direct_scan_had_analyzers(finding, options);

        Ok(self.execute_reveal_request(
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
        ))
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

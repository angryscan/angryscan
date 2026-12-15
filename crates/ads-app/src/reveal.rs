//! On-Demand finding reveal and context facade (`RevealContextService`) over `ads-reveal`,
//! `ads-extract::FormatLocatorResolver`, and `ads-store`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use ads_reveal::{
    ContextDisplayMode, DEFAULT_CONTEXT_RADIUS_CHARS, RevealContextOutcome, RevealContextRequest,
    RevealContextService as CoreRevealContextService, SourceLocatorProvider, is_non_file_uri,
};
use ads_sink::FindingRecord;
use ads_store::ScanStore;
use ads_validate::CustomValidator;

use crate::error::AppError;
use crate::fingerprint::resolve_detector_key;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::Workspace;

/// Options controlling [`RevealContextService`] sanitization mode and window size.
#[derive(Clone, Copy)]
pub struct RevealContextOptions<'a> {
    /// Context sanitization mode (defaults to [`ContextDisplayMode::MaskAllFindings`]).
    pub mode: ContextDisplayMode,
    /// Context radius in characters around the matched finding (defaults to `64`).
    pub context_radius_chars: usize,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional URI-agnostic source provider overriding workspace-registered providers.
    pub source_provider: Option<&'a dyn SourceLocatorProvider>,
}

impl Default for RevealContextOptions<'_> {
    fn default() -> Self {
        Self {
            mode: ContextDisplayMode::MaskAllFindings,
            context_radius_chars: DEFAULT_CONTEXT_RADIUS_CHARS,
            custom_validator: None,
            source_provider: None,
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
        let (meta, summary) = self.load_object_meta_and_summary(scan_ulid, object_id)?;
        self.reveal_scan_object_finding(&meta, &summary, finding, options)
    }

    /// Reveals the `finding_index`-th finding of `(scan_ulid, object_id)`.
    pub fn reveal_by_finding_index(
        &self,
        scan_ulid: &str,
        object_id: u64,
        finding_index: usize,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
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
        let finding = findings.get(finding_index).ok_or_else(|| {
            AppError::InvalidInput(format!(
                "finding index {finding_index} out of bounds (object {object_id} has {} findings)",
                findings.len()
            ))
        })?;

        self.reveal_scan_object_finding(&meta, &summary, finding, options)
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
        let plan = self.workspace.plan();
        let detector_key =
            resolve_detector_key(&finding.detector_key, finding.detector_id, &[], &plan);
        if detector_key.is_empty() {
            return Ok(RevealContextOutcome::DetectorNotFound);
        }

        Ok(self.execute_reveal_request(
            &plan,
            file_path,
            None,
            finding,
            detector_key,
            key_id,
            encoding,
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
        let plan = self.workspace.plan();
        let detector_key =
            resolve_detector_key(&finding.detector_key, finding.detector_id, &[], &plan);
        if detector_key.is_empty() {
            return Ok(RevealContextOutcome::DetectorNotFound);
        }

        if is_non_file_uri(source_uri) {
            return Ok(self.execute_reveal_request(
                &plan,
                Path::new(""),
                Some(source_uri),
                finding,
                detector_key,
                key_id,
                encoding,
                options,
            ));
        }

        let file_path = parse_file_uri_to_path(source_uri)?;
        Ok(self.execute_reveal_request(
            &plan,
            &file_path,
            Some(source_uri),
            finding,
            detector_key,
            key_id,
            encoding,
            options,
        ))
    }

    fn load_object_meta_and_summary(
        self,
        scan_ulid: &str,
        object_id: u64,
    ) -> Result<(ads_store::ScanMeta, ads_sink::ObjectScanSummary), AppError> {
        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let meta = store.meta();
        let summary = store
            .object_summary(object_id)
            .ok_or_else(|| AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id,
            })?;
        Ok((meta, summary))
    }

    fn reveal_scan_object_finding(
        self,
        meta: &ads_store::ScanMeta,
        summary: &ads_sink::ObjectScanSummary,
        finding: &FindingRecord,
        options: &RevealContextOptions<'_>,
    ) -> Result<RevealContextOutcome, AppError> {
        let plan = self.workspace.plan();
        let detector_key = resolve_detector_key(
            &finding.detector_key,
            finding.detector_id,
            &meta.detector_manifest,
            &plan,
        );

        if is_non_file_uri(&summary.uri) {
            return Ok(self.execute_reveal_request(
                &plan,
                Path::new(""),
                Some(summary.uri.as_str()),
                finding,
                detector_key,
                meta.key_id,
                summary.encoding.clone(),
                options,
            ));
        }

        let file_path = parse_file_uri_to_path(&summary.uri)?;
        Ok(self.execute_reveal_request(
            &plan,
            &file_path,
            Some(summary.uri.as_str()),
            finding,
            detector_key,
            meta.key_id,
            summary.encoding.clone(),
            options,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_reveal_request(
        self,
        plan: &Arc<ads_detect::DetectionPlan>,
        file_path: &Path,
        source_uri: Option<&str>,
        finding: &FindingRecord,
        detector_key: &str,
        key_id: [u8; 32],
        encoding: Option<String>,
        options: &RevealContextOptions<'_>,
    ) -> RevealContextOutcome {
        let resolver = self.workspace.build_format_resolver();
        let service =
            CoreRevealContextService::new(Arc::clone(plan)).with_resolver(Box::new(resolver));
        let effective_validator = options.custom_validator.or_else(|| {
            self.workspace
                .custom_validator()
                .map(|v| &**v as &dyn CustomValidator)
        });
        let effective_provider = options
            .source_provider
            .or_else(|| self.workspace.composite_source_provider());
        let req = RevealContextRequest {
            file_path,
            source_uri,
            locator: &finding.locator,
            detector_key,
            key_id,
            expected_value_hmac: finding.value_hmac,
            encoding,
            mode: options.mode,
            context_radius_chars: options.context_radius_chars,
            custom_validator: effective_validator,
        };
        service.reveal_context_with_provider(
            &req,
            self.workspace.key_registry(),
            effective_provider,
        )
    }
}

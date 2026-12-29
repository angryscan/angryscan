//! Post-scan and streaming export facade (`ExportService`) over `ads-export`.

use std::fmt;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use ads_export::{
    ExportError, ExportFormat, ExportFormatSelector, ExportGroupBy, PostScanExportOptions,
    RevealOnExportContext, StreamExportFormat, StreamingExportConfig, StreamingExportSink,
    XLSX_MAX_ROWS_PER_SHEET,
};
use ads_mem::MemoryGovernor;
use ads_reveal::{CompositeSourceLocatorProvider, SourceLocatorProvider};
use ads_sink::TelemetryTracker;
use ads_store::ScanStore;
use ads_validate::CustomValidator;

use crate::allowlist_index::CompiledAllowlist;
use crate::error::AppError;
use crate::workspace::Workspace;

/// Options for post-scan export via [`ExportService`].
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExportScanOptions<'a> {
    /// Target export format (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    pub format: ExportFormat,
    /// Optional extensible format selector (overrides `format` when `Some(...)`).
    pub format_selector: Option<ExportFormatSelector>,
    /// Grouping mode (`Occurrence` or `Value`).
    pub group_by: ExportGroupBy,
    /// Prepend UTF-8 BOM `\u{FEFF}` to `CSV` output.
    pub excel_bom: bool,
    /// Emit raw matched values (`false` by default).
    pub include_raw_values: bool,
    /// Emit 64-character hex `value_hmac` (`false` by default).
    pub include_value_hmac: bool,
    /// Resolve and verify live raw values from source files using `Workspace` keys + `FormatLocatorResolver`.
    pub reveal_on_export: bool,
    /// Maximum rows per `XLSX` `Findings` sheet (clamped by `ads-export` to `2..=1_048_576`).
    pub xlsx_max_rows_per_sheet: u32,
    /// Tool version emitted in `SARIF` reports.
    pub tool_version: String,
    /// Optional external plugin validator host used when `reveal_on_export` is `true`.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional cooperative cancellation flag forwarded to `PostScanExportOptions::cancel`.
    pub cancel: Option<Arc<AtomicBool>>,
    /// When `true`, bypasses workspace `allowlist.toml` `ignored_values` suppression (`false` by default).
    pub ignore_allowlist: bool,
}

impl Default for ExportScanOptions<'_> {
    fn default() -> Self {
        Self {
            format: ExportFormat::Jsonl,
            format_selector: None,
            group_by: ExportGroupBy::Occurrence,
            excel_bom: false,
            include_raw_values: false,
            include_value_hmac: false,
            reveal_on_export: false,
            xlsx_max_rows_per_sheet: XLSX_MAX_ROWS_PER_SHEET,
            tool_version: String::from(env!("CARGO_PKG_VERSION")),
            custom_validator: None,
            cancel: None,
            ignore_allowlist: false,
        }
    }
}

impl ExportScanOptions<'_> {
    /// Returns the effective [`ExportFormatSelector`] (`format_selector` when set,
    /// otherwise [`ExportFormatSelector::Builtin`] wrapping `format`).
    #[must_use]
    pub fn effective_format_selector(&self) -> ExportFormatSelector {
        self.format_selector
            .clone()
            .unwrap_or(ExportFormatSelector::Builtin(self.format))
    }
}

impl fmt::Debug for ExportScanOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportScanOptions")
            .field("format", &self.format)
            .field("format_selector", &self.format_selector)
            .field("group_by", &self.group_by)
            .field("excel_bom", &self.excel_bom)
            .field("include_raw_values", &self.include_raw_values)
            .field("include_value_hmac", &self.include_value_hmac)
            .field("reveal_on_export", &self.reveal_on_export)
            .field("xlsx_max_rows_per_sheet", &self.xlsx_max_rows_per_sheet)
            .field("tool_version", &self.tool_version)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_cancel", &self.cancel.is_some())
            .field("ignore_allowlist", &self.ignore_allowlist)
            .finish()
    }
}

/// Options for constructing a [`StreamingExportSink`] via [`ExportService::create_streaming_sink`].
#[derive(Debug, Clone)]
pub struct StreamingSinkOptions {
    /// Target streaming export format (`jsonl`, `csv`, `sarif`).
    pub format: StreamExportFormat,
    /// Whether raw matched values may be emitted (default `false`).
    pub include_raw_values: bool,
    /// Whether 64-character hex `value_hmac` may be emitted (default `false`).
    pub include_value_hmac: bool,
    /// Prepend UTF-8 BOM `\u{FEFF}` to `CSV` output.
    pub excel_bom: bool,
    /// Tool version string emitted in `SARIF` reports.
    pub tool_version: String,
}

impl Default for StreamingSinkOptions {
    fn default() -> Self {
        Self {
            format: StreamExportFormat::Jsonl,
            include_raw_values: false,
            include_value_hmac: false,
            excel_bom: false,
            tool_version: String::from(env!("CARGO_PKG_VERSION")),
        }
    }
}

/// L2 export facade binding `Workspace` localization, packs, keys, and `FormatLocatorResolver`
/// to `ads-export`.
#[derive(Debug, Clone, Copy)]
pub struct ExportService<'a> {
    workspace: &'a Workspace,
}

impl<'a> ExportService<'a> {
    /// Creates an [`ExportService`] bound to `workspace`.
    #[must_use]
    pub const fn new(workspace: &'a Workspace) -> Self {
        Self { workspace }
    }

    /// Exports `scan_ulid` atomically to `out_path` via [`Workspace::exporter_registry`].
    pub fn export_scan_to_path(
        &self,
        scan_ulid: &str,
        out_path: &Path,
        options: &ExportScanOptions<'_>,
    ) -> Result<(), AppError> {
        let selector = options.effective_format_selector();
        let registry = self.workspace.exporter_registry();
        self.with_post_scan_options(scan_ulid, &selector, options, |store, post_opts| {
            registry.export_to_path(store, &selector, out_path, post_opts)?;
            Ok(())
        })
    }

    /// Exports `scan_ulid` to an arbitrary `Write + Send` sink via [`Workspace::exporter_registry`].
    pub fn export_scan_to_writer<W: Write + Send>(
        &self,
        scan_ulid: &str,
        mut writer: W,
        options: &ExportScanOptions<'_>,
    ) -> Result<(), AppError> {
        let selector = options.effective_format_selector();
        let registry = self.workspace.exporter_registry();
        self.with_post_scan_options(scan_ulid, &selector, options, |store, post_opts| {
            registry.export_to_writer(store, &selector, &mut writer, post_opts)?;
            Ok(())
        })
    }

    fn with_post_scan_options<F>(
        self,
        scan_ulid: &str,
        selector: &ExportFormatSelector,
        options: &ExportScanOptions<'_>,
        run: F,
    ) -> Result<(), AppError>
    where
        F: FnOnce(&ScanStore, &PostScanExportOptions<'_>) -> Result<(), AppError>,
    {
        let registry = self.workspace.exporter_registry();
        if registry.get(selector.as_str()).is_none() {
            return Err(AppError::Export(ExportError::UnsupportedExportFormat {
                format: selector.as_str().to_owned(),
                available: registry.available_formats(),
            }));
        }

        let scan_dir = self.workspace.scan_dir(scan_ulid)?;
        let store = ScanStore::open_readonly(&scan_dir)?;
        let plan_state = self.workspace.plan_state();
        let resolver = self.workspace.build_format_resolver();
        let custom_validator = options.custom_validator.or_else(|| {
            self.workspace
                .custom_validator()
                .map(|v| &**v as &dyn CustomValidator)
        });
        let source_provider = if options.reveal_on_export {
            let ws_provider = self.workspace.composite_source_provider();
            let conn_provider = match self.workspace.store().try_load_scan_spec(scan_ulid)? {
                Some(spec) => crate::reveal::open_scan_source_provider(self.workspace, &spec)?,
                None => None,
            };
            match (ws_provider, conn_provider) {
                (Some(ws_p), Some(conn_p)) => Some(Arc::new(
                    CompositeSourceLocatorProvider::from_providers(vec![ws_p, conn_p]),
                )
                    as Arc<dyn SourceLocatorProvider>),
                (Some(ws_p), None) => Some(ws_p),
                (None, Some(conn_p)) => Some(conn_p),
                (None, None) => None,
            }
        } else {
            None
        };

        let reveal_ctx = options.reveal_on_export.then(|| RevealOnExportContext {
            catalog: plan_state.catalog(),
            keys: self.workspace.key_registry(),
            resolver: &resolver,
            custom_validator,
            source_provider,
        });

        let post_format = match selector {
            ExportFormatSelector::Builtin(builtin) => *builtin,
            ExportFormatSelector::Plugin(_) => options.format,
        };

        let compiled_allowlist = if options.ignore_allowlist {
            None
        } else {
            let cfg = self.workspace.allowlist()?;
            if cfg.ignored_values.is_empty() {
                None
            } else {
                let compiled = CompiledAllowlist::for_key_id(&cfg, &store.meta().key_id);
                (!compiled.is_empty()).then_some(compiled)
            }
        };
        let suppress_pred = |hmac: &ads_types::Hmac256, det_key: Option<&str>| {
            compiled_allowlist
                .as_ref()
                .is_some_and(|compiled| compiled.matches(hmac, det_key))
        };
        let suppressed_value_predicate: Option<
            &ads_export::post_scan::SuppressedValuePredicate<'_>,
        > = compiled_allowlist
            .as_ref()
            .map(|_| &suppress_pred as &ads_export::post_scan::SuppressedValuePredicate<'_>);

        let post_opts = PostScanExportOptions {
            format: post_format,
            group_by: options.group_by,
            localizer: (*self.workspace.localizer()).clone(),
            packs: &[],
            shared_packs: plan_state.packs.as_slice(),
            excel_bom: options.excel_bom,
            include_raw_values: options.include_raw_values,
            include_value_hmac: options.include_value_hmac,
            reveal_on_export: reveal_ctx,
            xlsx_max_rows_per_sheet: options.xlsx_max_rows_per_sheet,
            tool_version: options.tool_version.clone(),
            cancel: options.cancel.clone(),
            suppressed_value_predicate,
        };

        run(&store, &post_opts)
    }

    /// Creates an O(1)-RAM [`StreamingExportSink`] using the active `DetectionPlan`, loaded packs,
    /// and workspace [`Localizer`].
    pub fn create_streaming_sink(
        &self,
        writer: Box<dyn Write + Send>,
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        options: &StreamingSinkOptions,
    ) -> Result<StreamingExportSink, AppError> {
        let plan_state = self.workspace.plan_state();
        let config = StreamingExportConfig {
            format: options.format,
            localizer: (*self.workspace.localizer()).clone(),
            include_raw_values: options.include_raw_values,
            include_value_hmac: options.include_value_hmac,
            excel_bom: options.excel_bom,
            tool_version: options.tool_version.clone(),
        };
        Ok(StreamingExportSink::with_telemetry_packs(
            writer,
            &plan_state.plan,
            plan_state.packs.as_slice(),
            governor,
            telemetry,
            config,
        )?)
    }

    /// Validates an [`ExportFormat`] for streaming use with localized hint on `html` / `xlsx`
    /// and creates a [`StreamingExportSink`] using full [`StreamingSinkOptions`] (including `include_value_hmac`).
    pub fn create_streaming_sink_for_format_with_options(
        &self,
        format: ExportFormat,
        writer: Box<dyn Write + Send>,
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        options: &StreamingSinkOptions,
    ) -> Result<StreamingExportSink, AppError> {
        let stream_format = StreamExportFormat::try_from_with_localizer(
            format,
            self.workspace.localizer().as_ref(),
        )?;
        let mut effective = options.clone();
        effective.format = stream_format;
        self.create_streaming_sink(writer, governor, telemetry, &effective)
    }

    /// Validates an [`ExportFormat`] for streaming use with localized hint on `html` / `xlsx`
    /// and creates a [`StreamingExportSink`].
    pub fn create_streaming_sink_for_format(
        &self,
        format: ExportFormat,
        writer: Box<dyn Write + Send>,
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        include_raw_values: bool,
        excel_bom: bool,
    ) -> Result<StreamingExportSink, AppError> {
        let opts = StreamingSinkOptions {
            include_raw_values,
            excel_bom,
            ..StreamingSinkOptions::default()
        };
        self.create_streaming_sink_for_format_with_options(
            format, writer, governor, telemetry, &opts,
        )
    }
}

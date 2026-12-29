//! `angryscan export` command definition and handler over `ads_app::ExportService`.

use std::io::{self, BufWriter};
use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::{
    AppError, ExportError, ExportFormat, ExportFormatSelector, ExportGroupBy, ExportScanOptions,
    Workspace,
};
use clap::{Args, ValueEnum};

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, SimpleError, localize_and_emit_app_hint,
    open_workspace,
};

/// Grouping mode for post-scan export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportGroupByArg {
    /// One record per finding occurrence.
    Occurrence,
    /// Aggregated distinct values across objects.
    Value,
}

impl From<ExportGroupByArg> for ExportGroupBy {
    fn from(value: ExportGroupByArg) -> Self {
        match value {
            ExportGroupByArg::Occurrence => Self::Occurrence,
            ExportGroupByArg::Value => Self::Value,
        }
    }
}

/// Arguments for `angryscan export`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExportArgs {
    /// Scan ULID identifier to export.
    #[arg(value_name = "SCAN_ULID")]
    pub scan_ulid: String,

    /// Target export format (built-in: `jsonl`, `csv`, `sarif`, `html`, `xlsx`, or registered plugin ID).
    #[arg(short = 'f', long, value_name = "FORMAT")]
    pub format: String,

    /// Output file path (defaults to stdout for streaming formats; required for `xlsx` and non-streaming formats).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Grouping strategy (`occurrence` or `value`).
    #[arg(long, value_enum, default_value_t = ExportGroupByArg::Occurrence)]
    pub group_by: ExportGroupByArg,

    /// Prepend UTF-8 BOM `\u{FEFF}` for CSV output.
    #[arg(long)]
    pub excel_bom: bool,

    /// Include raw matched values in the exported report (opt-in).
    #[arg(long)]
    pub include_raw_values: bool,

    /// Include 64-character hex `value_hmac` in the exported report (opt-in; default `false`).
    #[arg(long)]
    pub include_value_hmac: bool,

    /// Re-extract and verify live raw values from source files using workspace keys.
    #[arg(long)]
    pub reveal_on_export: bool,

    /// Pack and public key overrides.
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,
}

/// Executes `angryscan export`.
pub fn execute_export(global: &GlobalArgs, args: &ExportArgs) -> CmdResult {
    let workspace = open_workspace(global, &args.pack_opts, None, false)?;
    execute_export_in_workspace(global, args, &workspace)
}

fn execute_export_in_workspace(
    global: &GlobalArgs,
    args: &ExportArgs,
    workspace: &Workspace,
) -> CmdResult {
    let selector = ExportFormatSelector::parse_or_plugin(&args.format);
    let localizer = workspace.localizer();
    let registry = workspace.exporter_registry();

    let Some(exporter) = registry.get(selector.as_str()) else {
        return Err(localize_and_emit_app_hint(
            AppError::Export(ExportError::UnsupportedExportFormat {
                format: selector.as_str().to_owned(),
                available: registry.available_formats(),
            }),
            localizer.as_ref(),
        ));
    };

    if !exporter.supports_streaming() && args.out.is_none() {
        let msg = if exporter.format_id().eq_ignore_ascii_case("xlsx") {
            String::from("XLSX export requires --out <PATH>")
        } else {
            format!(
                "export format '{}' requires --out <PATH>",
                exporter.format_id()
            )
        };
        return Err(Box::new(SimpleError(msg)));
    }

    let export_svc = workspace.export_service();
    let options = ExportScanOptions {
        format: match &selector {
            ExportFormatSelector::Builtin(builtin) => *builtin,
            ExportFormatSelector::Plugin(_) => ExportFormat::Jsonl,
        },
        format_selector: Some(selector.clone()),
        group_by: args.group_by.into(),
        excel_bom: args.excel_bom,
        include_raw_values: args.include_raw_values,
        include_value_hmac: args.include_value_hmac,
        reveal_on_export: args.reveal_on_export,
        tool_version: String::from(env!("CARGO_PKG_VERSION")),
        ..ExportScanOptions::default()
    };

    if let Some(out_path) = &args.out {
        export_svc
            .export_scan_to_path(&args.scan_ulid, out_path, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer.as_ref()))?;
        if !global.quiet && !global.json {
            eprintln!(
                "exported {} ({selector}) -> {}",
                args.scan_ulid,
                out_path.display()
            );
        }
    } else {
        let writer = BufWriter::new(io::stdout());
        export_svc
            .export_scan_to_writer(&args.scan_ulid, writer, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer.as_ref()))?;
    }

    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;

    use ads_app::{
        ExportError, ExporterRegistry, InMemoryKeystoreBackend, PostScanExportOptions,
        PostScanExporter, Workspace, WorkspaceOpenOptions,
    };
    use ads_store::ScanStore;
    use clap::Parser;
    use tempfile::TempDir;

    use super::execute_export_in_workspace;
    use crate::commands::{Cli, TopCommand};

    struct MockNonStreamingPlugin;

    impl PostScanExporter for MockNonStreamingPlugin {
        #[allow(clippy::unnecessary_literal_bound)]
        fn format_id(&self) -> &str {
            "parquet"
        }

        fn supports_streaming(&self) -> bool {
            false
        }

        fn export_post_scan(
            &self,
            _store: &ScanStore,
            _writer: &mut dyn Write,
            _options: &PostScanExportOptions<'_>,
        ) -> Result<(), ExportError> {
            Ok(())
        }
    }

    #[test]
    fn cli_export_parses_dynamic_format_and_rejects_non_streaming_plugin_without_out() {
        let parsed = Cli::try_parse_from([
            "angryscan",
            "export",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "--format",
            "parquet",
        ])
        .expect("dynamic format must parse without clap ValueEnum failure");
        let TopCommand::Export(args) = parsed.command else {
            panic!("expected Export command");
        };
        assert_eq!(args.format, "parquet");

        let tmp = TempDir::new().unwrap();
        let mut registry = ExporterRegistry::with_builtin_exporters();
        registry.register(Arc::new(MockNonStreamingPlugin));

        let mut ws_opts = WorkspaceOpenOptions::portable(tmp.path().join("ws"));
        ws_opts.exporter_registry = Some(Arc::new(registry));
        ws_opts.pack_discovery.env_packs_dir_override = Some(None);
        ws_opts.pack_discovery.binary_packs_dir_override = Some(None);
        let ws = Workspace::open_with_keystore(ws_opts, Box::new(InMemoryKeystoreBackend::new()))
            .unwrap();

        let err = execute_export_in_workspace(&parsed.global, &args, &ws).unwrap_err();
        assert!(
            err.to_string().contains("--out <PATH>"),
            "expected --out <PATH> error for non-streaming plugin, got: {err}"
        );
    }
}

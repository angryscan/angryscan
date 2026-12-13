//! `angryscan export` command definition and handler over `ads_app::ExportService`.

use std::io::{self, BufWriter};
use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::{ExportFormat, ExportGroupBy, ExportScanOptions};
use clap::{Args, ValueEnum};

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, SimpleError, localize_and_emit_app_hint,
    open_workspace,
};

/// Supported post-scan export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormatArg {
    /// Line-delimited JSON.
    Jsonl,
    /// RFC 4180 CSV with formula-injection escaping.
    Csv,
    /// SARIF 2.1.0 JSON report.
    Sarif,
    /// Single-file offline HTML report.
    Html,
    /// Streaming multi-sheet Excel XLSX workbook.
    Xlsx,
}

impl From<ExportFormatArg> for ExportFormat {
    fn from(value: ExportFormatArg) -> Self {
        match value {
            ExportFormatArg::Jsonl => Self::Jsonl,
            ExportFormatArg::Csv => Self::Csv,
            ExportFormatArg::Sarif => Self::Sarif,
            ExportFormatArg::Html => Self::Html,
            ExportFormatArg::Xlsx => Self::Xlsx,
        }
    }
}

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
pub struct ExportArgs {
    /// Scan ULID identifier to export.
    #[arg(value_name = "SCAN_ULID")]
    pub scan_ulid: String,

    /// Target export format (`jsonl`, `csv`, `sarif`, `html`, `xlsx`).
    #[arg(short = 'f', long, value_enum)]
    pub format: ExportFormatArg,

    /// Output file path (defaults to stdout for `jsonl|csv|sarif|html`; required for `xlsx`).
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

    /// Re-extract and verify live raw values from source files using workspace keys.
    #[arg(long)]
    pub reveal_on_export: bool,

    /// Pack and public key overrides.
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,
}

/// Executes `angryscan export`.
pub fn execute_export(global: &GlobalArgs, args: &ExportArgs) -> CmdResult {
    let format: ExportFormat = args.format.into();
    if format == ExportFormat::Xlsx && args.out.is_none() {
        return Err(Box::new(SimpleError(String::from(
            "XLSX export requires --out <PATH>",
        ))));
    }

    let workspace = open_workspace(global, &args.pack_opts, None, false)?;
    let localizer = workspace.localizer();
    let export_svc = workspace.export_service();

    let options = ExportScanOptions {
        format,
        group_by: args.group_by.into(),
        excel_bom: args.excel_bom,
        include_raw_values: args.include_raw_values,
        reveal_on_export: args.reveal_on_export,
        tool_version: String::from(env!("CARGO_PKG_VERSION")),
        ..ExportScanOptions::default()
    };

    if let Some(out_path) = &args.out {
        export_svc
            .export_scan_to_path(&args.scan_ulid, out_path, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        if !global.quiet && !global.json {
            eprintln!(
                "exported {} ({format}) -> {}",
                args.scan_ulid,
                out_path.display()
            );
        }
    } else {
        let writer = BufWriter::new(io::stdout());
        export_svc
            .export_scan_to_writer(&args.scan_ulid, writer, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    }

    Ok(ExitCode::SUCCESS)
}

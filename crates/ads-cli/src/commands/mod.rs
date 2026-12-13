//! Top-level `clap` CLI parser and command dispatcher for `angryscan`.

pub mod common;
pub mod config;
pub mod export;
pub mod job;
pub mod mask;
pub mod pack;
pub mod profile;
pub mod scan;
pub mod scans;
pub mod reveal;

use clap::{Parser, Subcommand};

use common::{CmdResult, GlobalArgs};
use config::{ConfigArgs, execute_config};
use export::{ExportArgs, execute_export};
use job::{JobArgs, execute_job};
use mask::{MaskArgs, execute_mask};
use pack::execute_pack;
use profile::{ProfileArgs, execute_profile};
use reveal::{RevealArgs, execute_reveal};
use scan::{ScanArgs, execute_scan};
use scans::{ScansArgs, execute_scans};

pub use pack::{
    BuildKeyArgs, ExportDialect, OutputFormat, PackArgs, PackCommand, discover_pack_dirs,
};

/// Top-level `angryscan` CLI parser.
#[derive(Debug, Parser)]
#[command(name = "angryscan", version, about = "Angry Data Scanner CLI")]
pub struct Cli {
    /// Global workspace, localization, trust, and output options.
    #[command(flatten)]
    pub global: GlobalArgs,

    /// Top-level command.
    #[command(subcommand)]
    pub command: TopCommand,
}

/// Top-level command namespaces.
#[derive(Debug, Subcommand)]
pub enum TopCommand {
    /// Scan filesystem paths or stdin for PII and secrets.
    Scan(ScanArgs),
    /// Inspect, compare, and manage persisted scans.
    Scans(ScansArgs),
    /// Export scan findings to `jsonl`, `csv`, `sarif`, `html`, or `xlsx`.
    Export(ExportArgs),
    /// Reveal matched finding values and sanitized/raw surrounding context.
    Reveal(RevealArgs),
    /// Surgically mask findings in place, to `--out`, or in `--dry-run` mode.
    Mask(MaskArgs),
    /// Initialize, inspect, and validate workspace configuration.
    Config(ConfigArgs),
    /// List, inspect, and create scan profiles.
    Profile(ProfileArgs),
    /// List, inspect, and create reusable scan jobs.
    Job(JobArgs),
    /// Manage, validate, build, test, inspect, export, and benchmark `.adspack` bundles.
    Pack(PackArgs),
}

/// Executes the parsed CLI command and returns a typed [`std::process::ExitCode`].
pub fn execute(cli: Cli) -> CmdResult {
    let policy = crate::terminal::TerminalPolicy::detect(cli.global.quiet);
    crate::signals::SignalController::global().configure_terminal(policy);

    let global = &cli.global;
    match cli.command {
        TopCommand::Scan(args) => execute_scan(global, &args, policy),
        TopCommand::Scans(args) => execute_scans(global, args),
        TopCommand::Export(args) => execute_export(global, &args),
        TopCommand::Reveal(args) => execute_reveal(global, &args),
        TopCommand::Mask(args) => execute_mask(global, &args),
        TopCommand::Config(args) => execute_config(global, args),
        TopCommand::Profile(args) => execute_profile(global, args),
        TopCommand::Job(args) => execute_job(global, args),
        TopCommand::Pack(args) => execute_pack(args),
    }
}

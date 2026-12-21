//! Top-level `clap` CLI parser and command dispatcher for `angryscan`.

pub mod common;
pub mod config;
pub mod connection;
pub mod eval_text;
pub mod export;
pub mod job;
pub mod mask;
pub mod pack;
pub mod plugin;
pub(crate) mod plugin_loader;
pub mod profile;
pub mod reveal;
pub mod scan;
pub mod scans;
pub mod secret;

use clap::{Parser, Subcommand};

use common::{CmdResult, GlobalArgs};
use config::{ConfigArgs, execute_config};
use connection::{ConnectionArgs, execute_connection};
use eval_text::{EvalTextArgs, execute_eval_text};
use export::{ExportArgs, execute_export};
use job::{JobArgs, execute_job};
use mask::{MaskArgs, execute_mask};
use pack::execute_pack;
use plugin::{PluginArgs, execute_plugin};
use profile::{ProfileArgs, execute_profile};
use reveal::{RevealArgs, execute_reveal};
use scan::{ScanArgs, execute_scan};
use scans::{ScansArgs, execute_scans};
use secret::{SecretArgs, execute_secret};

pub use pack::{
    BuildKeyArgs, CorpusSplitArg, ExportDialect, OutputFormat, PackArgs, PackCommand,
    discover_pack_dirs,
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
    /// List, inspect, create, and delete connector connection profiles.
    Connection(ConnectionArgs),
    /// Manage encrypted credentials in `<workspace>/secrets/vault.enc`.
    Secret(SecretArgs),
    /// Manage, validate, build, test, inspect, export, and benchmark `.adspack` bundles.
    Pack(PackArgs),
    /// Manage installed plugin modules, trust anchors, and module configuration.
    Plugin(PluginArgs),
    /// Hidden ephemeral JSONL text/record evaluator for calibration and Boundary 1 benchmarks.
    #[command(hide = true, name = "eval-text")]
    EvalText(EvalTextArgs),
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
        TopCommand::Connection(args) => execute_connection(global, args),
        TopCommand::Secret(args) => execute_secret(global, args),
        TopCommand::Pack(args) => execute_pack(args),
        TopCommand::Plugin(args) => execute_plugin(global, args),
        TopCommand::EvalText(args) => execute_eval_text(global, &args),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Cli, TopCommand};
    use crate::commands::connection::ConnectionCommand;
    use crate::commands::secret::SecretCommand;

    #[test]
    fn secret_cli_rejects_value_arg_and_enforces_flag_constraints() {
        assert!(
            Cli::try_parse_from(["angryscan", "secret", "set", "db_pass", "raw_secret_arg"])
                .is_err(),
            "secret set must never accept a secret value positional arg"
        );
        assert!(
            Cli::try_parse_from([
                "angryscan",
                "secret",
                "set",
                "db_pass",
                "--stdin",
                "--from-env",
                "PG_PASS",
            ])
            .is_err(),
            "--stdin and --from-env must conflict"
        );
        assert!(
            Cli::try_parse_from(["angryscan", "secret", "rotate", "--update-config"]).is_err(),
            "--update-config must require --new-key-file"
        );

        let parsed = Cli::try_parse_from([
            "angryscan",
            "secret",
            "rotate",
            "--new-key-file",
            "/tmp/new.key",
            "--update-config",
        ])
        .expect("valid rotate flags");
        assert!(matches!(
            parsed.command,
            TopCommand::Secret(ref args)
                if matches!(
                    args.command,
                    SecretCommand::Rotate {
                        new_key_file: Some(_),
                        update_config: true
                    }
                )
        ));
    }

    #[test]
    fn connection_cli_parses_create_arguments() {
        let parsed = Cli::try_parse_from([
            "angryscan",
            "connection",
            "create",
            "pg1",
            "--plugin",
            "org.angryscan.postgres",
            "--description",
            "Prod DB",
            "--param",
            "host=db.internal",
            "--param",
            "port=5432",
            "--config-json",
            r#"{"ssl":true}"#,
            "--secret",
            "password=vault:pg_pass",
        ])
        .expect("valid connection create args");

        match parsed.command {
            TopCommand::Connection(args) => match args.command {
                ConnectionCommand::Create {
                    id,
                    plugin_id,
                    description,
                    params,
                    config_json,
                    secrets,
                } => {
                    assert_eq!(id, "pg1");
                    assert_eq!(plugin_id, "org.angryscan.postgres");
                    assert_eq!(description.as_deref(), Some("Prod DB"));
                    assert_eq!(params, vec!["host=db.internal", "port=5432"]);
                    assert_eq!(config_json.as_deref(), Some(r#"{"ssl":true}"#));
                    assert_eq!(secrets, vec!["password=vault:pg_pass"]);
                }
                other => panic!("unexpected connection subcommand: {other:?}"),
            },
            other => panic!("unexpected top command: {other:?}"),
        }
    }
}

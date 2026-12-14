//! `angryscan job <list|show|create>` command definitions and handlers.

use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::JobConfig;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, MemoryProfileArg, PackOverrideArgs, SeverityArg, localize_config_error,
    open_workspace_store, print_json, resolve_localizer,
};

/// `angryscan job` command container.
#[derive(Debug, Args)]
pub struct JobArgs {
    /// Pack and public key overrides (accepted for global flag consistency).
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,

    /// Job operation.
    #[command(subcommand)]
    pub command: JobCommand,
}

/// Subcommands under `angryscan job`.
#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// List scan jobs in `<workspace>/jobs/*.toml`.
    List,
    /// Show a scan job by `<ID>` or explicit `.toml` file path.
    Show {
        /// Job ID or path to a `.toml` job file.
        #[arg(value_name = "ID_OR_PATH")]
        id_or_path: String,
    },
    /// Create and persist `<workspace>/jobs/<ID>.toml`.
    Create {
        /// Safe job identifier.
        #[arg(value_name = "ID")]
        id: String,
        /// Target filesystem paths to scan.
        #[arg(
            long = "path",
            required_unless_present = "connection",
            conflicts_with = "connection",
            action = clap::ArgAction::Append,
            num_args = 1..,
            value_name = "PATH"
        )]
        paths: Vec<PathBuf>,
        /// Connector connection profile ID or `.toml` file path (mutually exclusive with `--path`).
        #[arg(
            long = "connection",
            value_name = "ID_OR_PATH",
            conflicts_with = "paths"
        )]
        connection: Option<String>,
        /// Optional scan profile ID or path.
        #[arg(long, value_name = "PROFILE_ID")]
        profile: Option<String>,
        /// Optional memory profile hint (`quiet`, `balanced`, `fast`).
        #[arg(long, value_enum, value_name = "quiet|balanced|fast")]
        memory_profile: Option<MemoryProfileArg>,
        /// Optional description.
        #[arg(long)]
        description: Option<String>,
        /// Enable incremental scanning by default for this job.
        #[arg(long)]
        incremental: bool,
        /// Optional CI failure severity threshold.
        #[arg(long, value_enum, value_name = "low|medium|high|critical")]
        fail_on: Option<SeverityArg>,
        /// Fail with exit code `3` when errored objects occur.
        #[arg(long)]
        strict_errors: bool,
    },
}

#[derive(Debug, Serialize)]
struct JobCreatedJson {
    id: String,
    path: String,
    job: JobConfig,
}

/// Executes `angryscan job <subcommand>`.
pub fn execute_job(global: &GlobalArgs, args: JobArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));

    match args.command {
        JobCommand::List => {
            let jobs = store
                .list_jobs()
                .map_err(|err| localize_config_error(err, &localizer))?;
            if global.json {
                print_json(&jobs)?;
            } else if jobs.is_empty() {
                println!("no jobs found");
            } else {
                for line in format_job_list_lines(&jobs) {
                    println!("{line}");
                }
            }
        }
        JobCommand::Show { id_or_path } => {
            let job = store
                .load_job(&id_or_path)
                .map_err(|err| localize_config_error(err, &localizer))?;
            if global.json {
                print_json(&job)?;
            } else {
                for line in format_job_show_lines(&job) {
                    println!("{line}");
                }
            }
        }
        JobCommand::Create {
            id,
            paths,
            connection,
            profile,
            memory_profile,
            description,
            incremental,
            fail_on,
            strict_errors,
        } => {
            if let Some(mp) = memory_profile
                && !global.quiet
            {
                eprintln!(
                    "note: JobConfig schema v1 does not persist memory_profile ({mp:?}); configure workspace memory_profile in config.toml or pass --memory-profile to `scan`"
                );
            }
            let job = JobConfig {
                id: id.clone(),
                description,
                targets: paths,
                connection_id: connection,
                profile,
                incremental,
                fail_on: fail_on.map(Into::into),
                strict_errors,
                ..JobConfig::default()
            };
            store
                .save_job(&job)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let path = store.paths().jobs_dir().join(format!("{id}.toml"));
            if global.json {
                print_json(&JobCreatedJson {
                    id,
                    path: path.display().to_string(),
                    job,
                })?;
            } else {
                println!("created job '{id}' at {}", path.display());
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn format_job_targets(targets: &[PathBuf]) -> String {
    if targets.is_empty() {
        String::from("-")
    } else {
        targets
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn format_job_list_lines(jobs: &[JobConfig]) -> Vec<String> {
    let mut lines = Vec::with_capacity(jobs.len() + 1);
    lines.push(format!(
        "{:<20} {:<16} {:<12} {:<20} TARGETS",
        "ID", "PROFILE", "INCREMENTAL", "CONNECTION"
    ));
    for j in jobs {
        lines.push(format!(
            "{:<20} {:<16} {:<12} {:<20} {}",
            j.id,
            j.profile.as_deref().unwrap_or("-"),
            j.incremental,
            j.connection_id.as_deref().unwrap_or("-"),
            format_job_targets(&j.targets),
        ));
    }
    lines
}

fn format_job_show_lines(job: &JobConfig) -> Vec<String> {
    let mut lines = Vec::with_capacity(8);
    lines.push(format!("id: {}", job.id));
    if let Some(desc) = &job.description {
        lines.push(format!("description: {desc}"));
    }
    lines.push(format!("targets: {}", format_job_targets(&job.targets)));
    lines.push(format!(
        "connection_id: {}",
        job.connection_id.as_deref().unwrap_or("-")
    ));
    lines.push(format!(
        "profile: {}",
        job.profile.as_deref().unwrap_or("-")
    ));
    lines.push(format!("incremental: {}", job.incremental));
    lines.push(format!("fail_on: {:?}", job.fail_on));
    lines.push(format!("strict_errors: {}", job.strict_errors));
    lines
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ads_app::{JobConfig, WorkspaceStore};
    use clap::Parser;
    use tempfile::TempDir;

    use super::{JobArgs, JobCommand, format_job_list_lines, format_job_show_lines};
    use crate::commands::{Cli, TopCommand, execute};

    #[test]
    fn job_create_cli_accepts_connection_and_rejects_missing_or_mixed_source() {
        assert!(
            Cli::try_parse_from(["angryscan", "job", "create", "missing_src"]).is_err(),
            "job create must require either --path or --connection"
        );
        assert!(
            Cli::try_parse_from([
                "angryscan",
                "job",
                "create",
                "bad_mix",
                "--path",
                "/tmp",
                "--connection",
                "s3_conn",
            ])
            .is_err(),
            "--path and --connection must conflict"
        );

        let parsed = Cli::try_parse_from([
            "angryscan",
            "job",
            "create",
            "nightly_s3",
            "--connection",
            "s3_conn",
        ])
        .expect("job create --connection must parse");
        match parsed.command {
            TopCommand::Job(JobArgs {
                command:
                    JobCommand::Create {
                        id,
                        paths,
                        connection,
                        ..
                    },
                ..
            }) => {
                assert_eq!(id, "nightly_s3");
                assert_eq!(paths, Vec::<PathBuf>::new());
                assert_eq!(connection.as_deref(), Some("s3_conn"));
            }
            other => panic!("expected TopCommand::Job(JobCommand::Create), got {other:?}"),
        }

        let parsed_fs = Cli::try_parse_from([
            "angryscan",
            "job",
            "create",
            "nightly_fs",
            "--path",
            "/srv/data",
        ])
        .expect("job create --path without --connection must parse");
        match parsed_fs.command {
            TopCommand::Job(JobArgs {
                command:
                    JobCommand::Create {
                        id,
                        paths,
                        connection,
                        ..
                    },
                ..
            }) => {
                assert_eq!(id, "nightly_fs");
                assert_eq!(paths, vec![PathBuf::from("/srv/data")]);
                assert_eq!(connection, None);
            }
            other => panic!("expected TopCommand::Job(JobCommand::Create), got {other:?}"),
        }
    }

    #[test]
    fn job_create_connection_persists_job_without_existing_connection_and_validates_id() {
        let tmp = TempDir::new().expect("tempdir");
        let ws_root = tmp.path().join("ws");
        let store = WorkspaceStore::portable(&ws_root);
        store.init_dirs().expect("init_dirs");

        let cli = Cli::try_parse_from([
            "angryscan",
            "--workspace",
            ws_root.to_str().expect("utf8 ws path"),
            "--lang",
            "en",
            "job",
            "create",
            "nightly_s3",
            "--connection",
            "s3_conn",
        ])
        .expect("parse job create --connection");
        let _ =
            execute(cli).expect("job create --connection must succeed even if connection absent");

        let saved = store.load_job("nightly_s3").expect("load saved job");
        assert_eq!(saved.connection_id.as_deref(), Some("s3_conn"));
        assert_eq!(saved.targets, Vec::<PathBuf>::new());

        let bad_cli = Cli::try_parse_from([
            "angryscan",
            "--workspace",
            ws_root.to_str().expect("utf8 ws path"),
            "--lang",
            "en",
            "job",
            "create",
            "bad_conn_job",
            "--connection",
            "bad..id",
        ])
        .expect("clap accepts syntax for runtime validation");
        let err = execute(bad_cli).expect_err("invalid connection_id syntax must fail");
        assert!(err.to_string().contains("Configuration error:"));
    }

    #[test]
    fn job_list_and_show_format_connection_and_targets_columns() {
        let fs_job = JobConfig {
            id: String::from("fs_job"),
            targets: vec![PathBuf::from("/srv/data")],
            ..JobConfig::default()
        };
        let conn_job = JobConfig {
            id: String::from("s3_job"),
            connection_id: Some(String::from("s3_conn")),
            ..JobConfig::default()
        };

        let list_lines = format_job_list_lines(&[fs_job.clone(), conn_job.clone()]);
        assert!(list_lines[0].contains("CONNECTION"));
        assert!(list_lines[0].contains("TARGETS"));
        assert!(list_lines[1].contains("fs_job") && list_lines[1].contains("/srv/data"));
        assert!(list_lines[2].contains("s3_job") && list_lines[2].contains("s3_conn"));

        let show_conn = format_job_show_lines(&conn_job).join("\n");
        assert!(show_conn.contains("connection_id: s3_conn"));
        assert!(show_conn.contains("targets: -"));

        let show_fs = format_job_show_lines(&fs_job).join("\n");
        assert!(show_fs.contains("connection_id: -"));
        assert!(show_fs.contains("targets: /srv/data"));
    }
}

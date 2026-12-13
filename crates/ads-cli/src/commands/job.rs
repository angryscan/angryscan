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
        #[arg(long = "path", required = true, action = clap::ArgAction::Append, num_args = 1.., value_name = "PATH")]
        paths: Vec<PathBuf>,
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
                println!("{:<20} {:<16} {:<12} TARGETS", "ID", "PROFILE", "INCREMENTAL");
                for j in &jobs {
                    let targets: Vec<String> = j
                        .targets
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect();
                    println!(
                        "{:<20} {:<16} {:<12} {}",
                        j.id,
                        j.profile.as_deref().unwrap_or("-"),
                        j.incremental,
                        targets.join(", ")
                    );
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
                println!("id: {}", job.id);
                if let Some(desc) = &job.description {
                    println!("description: {desc}");
                }
                println!(
                    "targets: {}",
                    job.targets
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                println!("profile: {}", job.profile.as_deref().unwrap_or("-"));
                println!("incremental: {}", job.incremental);
                println!("fail_on: {:?}", job.fail_on);
                println!("strict_errors: {}", job.strict_errors);
            }
        }
        JobCommand::Create {
            id,
            paths,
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

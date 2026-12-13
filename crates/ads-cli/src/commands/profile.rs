//! `angryscan profile <list|show|create>` command definitions and handlers.

use std::process::ExitCode;

use ads_app::ScanProfileConfig;
use ads_config::{ReadPlanSetting, ScanProfileSetting};
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, SeverityArg, localize_config_error,
    open_workspace_store, print_json, resolve_localizer,
};

/// Scan scoring sensitivity profile setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanProfileArg {
    /// Standard precision/recall balance.
    Balanced,
    /// Higher recall threshold profile.
    #[value(name = "high-recall", alias = "high_recall")]
    HighRecall,
}

impl From<ScanProfileArg> for ScanProfileSetting {
    fn from(value: ScanProfileArg) -> Self {
        match value {
            ScanProfileArg::Balanced => Self::Balanced,
            ScanProfileArg::HighRecall => Self::HighRecall,
        }
    }
}

/// Object read plan setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReadPlanArg {
    /// Full object read.
    Full,
    /// Stratified sampling (`FastScan`).
    #[value(name = "fast-scan", alias = "fast_scan")]
    FastScan,
}

impl From<ReadPlanArg> for ReadPlanSetting {
    fn from(value: ReadPlanArg) -> Self {
        match value {
            ReadPlanArg::Full => Self::Full,
            ReadPlanArg::FastScan => Self::FastScan,
        }
    }
}

/// `angryscan profile` command container.
#[derive(Debug, Args)]
pub struct ProfileArgs {
    /// Pack and public key overrides (accepted for global flag consistency).
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,

    /// Profile operation.
    #[command(subcommand)]
    pub command: ProfileCommand,
}

/// Subcommands under `angryscan profile`.
#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List scan profiles in `<workspace>/profiles/*.toml`.
    List,
    /// Show a scan profile by `<ID>` or explicit `.toml` file path.
    Show {
        /// Profile ID or path to a `.toml` profile file.
        #[arg(value_name = "ID_OR_PATH")]
        id_or_path: String,
    },
    /// Create and persist `<workspace>/profiles/<ID>.toml`.
    Create {
        /// Safe profile identifier.
        #[arg(value_name = "ID")]
        id: String,
        /// Optional description.
        #[arg(long)]
        description: Option<String>,
        /// Detection scoring threshold profile (`balanced` or `high-recall`).
        #[arg(long, value_enum, default_value_t = ScanProfileArg::Balanced)]
        scan_profile: ScanProfileArg,
        /// Read strategy (`full` or `fast-scan`).
        #[arg(long, value_enum, default_value_t = ReadPlanArg::Full)]
        read_plan: ReadPlanArg,
        /// Explicitly enable detector key(s).
        #[arg(long, action = clap::ArgAction::Append, num_args = 1.., value_name = "DET")]
        enable: Vec<String>,
        /// Explicitly disable detector key(s).
        #[arg(long, action = clap::ArgAction::Append, num_args = 1.., value_name = "DET")]
        disable: Vec<String>,
        /// Minimum finding severity to report.
        #[arg(long, value_enum, value_name = "low|medium|high|critical")]
        min_severity: Option<SeverityArg>,
    },
}

#[derive(Debug, Serialize)]
struct ProfileCreatedJson {
    id: String,
    path: String,
    profile: ScanProfileConfig,
}

/// Executes `angryscan profile <subcommand>`.
pub fn execute_profile(global: &GlobalArgs, args: ProfileArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));

    match args.command {
        ProfileCommand::List => {
            let profiles = store
                .list_profiles()
                .map_err(|err| localize_config_error(err, &localizer))?;
            if global.json {
                print_json(&profiles)?;
            } else if profiles.is_empty() {
                println!("no profiles found");
            } else {
                println!(
                    "{:<20} {:<14} {:<12} {:<12}",
                    "ID", "SCAN_PROFILE", "READ_PLAN", "MIN_SEVERITY"
                );
                for p in &profiles {
                    let min_sev = p
                        .min_severity
                        .map_or_else(|| String::from("-"), |s| s.to_string());
                    println!(
                        "{:<20} {:<14} {:<12} {:<12}",
                        p.id,
                        format!("{:?}", p.scan_profile),
                        format!("{:?}", p.read_plan),
                        min_sev
                    );
                }
            }
        }
        ProfileCommand::Show { id_or_path } => {
            let profile = store
                .load_profile(&id_or_path)
                .map_err(|err| localize_config_error(err, &localizer))?;
            if global.json {
                print_json(&profile)?;
            } else {
                println!("id: {}", profile.id);
                if let Some(desc) = &profile.description {
                    println!("description: {desc}");
                }
                println!("scan_profile: {:?}", profile.scan_profile);
                println!("read_plan: {:?}", profile.read_plan);
                println!("enabled_detectors: {:?}", profile.enabled_detectors);
                println!("disabled_detectors: {:?}", profile.disabled_detectors);
                println!("min_severity: {:?}", profile.min_severity);
                println!("include_raw_values: {}", profile.include_raw_values);
                println!("store_context_radius: {:?}", profile.store_context_radius);
            }
        }
        ProfileCommand::Create {
            id,
            description,
            scan_profile,
            read_plan,
            enable,
            disable,
            min_severity,
        } => {
            let profile = ScanProfileConfig {
                id: id.clone(),
                description,
                scan_profile: scan_profile.into(),
                read_plan: read_plan.into(),
                enabled_detectors: enable,
                disabled_detectors: disable,
                min_severity: min_severity.map(Into::into),
                ..ScanProfileConfig::default()
            };
            store
                .save_profile(&profile)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let path = store.paths().profiles_dir().join(format!("{id}.toml"));
            if global.json {
                print_json(&ProfileCreatedJson {
                    id,
                    path: path.display().to_string(),
                    profile,
                })?;
            } else {
                println!("created profile '{id}' at {}", path.display());
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

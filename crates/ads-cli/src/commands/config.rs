//! `angryscan config <init|show|validate>` command definitions and handlers.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::{TrustConfig, WorkspaceConfig, WorkspaceMode, WorkspaceStore};
use ads_config::FluentArgs;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, SimpleError, localize_config_error,
    open_workspace_store, print_json, resolve_localizer, resolve_workspace_mode,
};

/// `angryscan config` command container.
#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// Pack and public key overrides (accepted for global flag consistency).
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,

    /// Config operation.
    #[command(subcommand)]
    pub command: ConfigCommand,
}

/// Subcommands under `angryscan config`.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Initialize workspace directories (`keys/`, `packs/`, `profiles/`, `jobs/`, `scans/`)
    /// and default `config.toml` / `packs/trust.toml`.
    ///
    /// Pass `--installed` to initialize the OS-standard installed workspace directories.
    Init {
        /// Initialize a portable workspace at `<PATH>` (mutually exclusive with `--installed`).
        #[arg(long, value_name = "PATH", conflicts_with = "installed")]
        portable: Option<PathBuf>,
    },
    /// Display resolved workspace paths, `config.toml`, and `packs/trust.toml`.
    Show,
    /// Validate `config.toml`, `packs/trust.toml`, `profiles/*.toml`, and `jobs/*.toml`.
    Validate,
}

#[derive(Debug, Serialize)]
struct ConfigInitJson {
    initialized: bool,
    config_dir: String,
    data_dir: String,
    config_file: String,
    trust_file: String,
    created_config: bool,
    created_trust: bool,
}

#[derive(Debug, Serialize)]
struct ConfigShowJson {
    config_dir: String,
    data_dir: String,
    packs_dir: String,
    profiles_dir: String,
    jobs_dir: String,
    scans_dir: String,
    config: WorkspaceConfig,
    trust: TrustConfig,
}

#[derive(Debug, Serialize)]
struct ConfigValidateJson {
    valid: bool,
    config_file: String,
    trust_file: String,
    profiles_checked: usize,
    jobs_checked: usize,
}

/// Executes `angryscan config <subcommand>`.
pub fn execute_config(global: &GlobalArgs, args: ConfigArgs) -> CmdResult {
    match args.command {
        ConfigCommand::Init { portable } => cmd_init(global, portable),
        ConfigCommand::Show => cmd_show(global),
        ConfigCommand::Validate => cmd_validate(global),
    }
}

fn cmd_init(global: &GlobalArgs, portable: Option<PathBuf>) -> CmdResult {
    let pre_localizer = resolve_localizer(global, None);
    let mode = match portable {
        Some(root) => WorkspaceMode::Portable { root },
        None => resolve_workspace_mode(global)?,
    };
    let store = WorkspaceStore::from_mode(mode);

    if let Err(err) = store.init_dirs() {
        let mut args = FluentArgs::new();
        args.set("reason", err.to_string());
        return Err(Box::new(SimpleError(
            pre_localizer.t_args("cli-error-workspace-init", &args),
        )));
    }

    let config_file = store.paths().config_file();
    let created_config = if config_file.exists() {
        false
    } else {
        store
            .save_config(&WorkspaceConfig::default())
            .map_err(|err| localize_config_error(err, &pre_localizer))?;
        true
    };

    let trust_file = store.paths().trust_file();
    let created_trust = if trust_file.exists() {
        false
    } else {
        store
            .save_trust(&TrustConfig::default())
            .map_err(|err| localize_config_error(err, &pre_localizer))?;
        true
    };

    if global.json {
        print_json(&ConfigInitJson {
            initialized: true,
            config_dir: store.paths().config_dir().display().to_string(),
            data_dir: store.paths().data_dir().display().to_string(),
            config_file: config_file.display().to_string(),
            trust_file: trust_file.display().to_string(),
            created_config,
            created_trust,
        })?;
    } else {
        println!(
            "initialized workspace: config_dir={} data_dir={} config_file={} trust_file={}",
            store.paths().config_dir().display(),
            store.paths().data_dir().display(),
            config_file.display(),
            trust_file.display()
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_show(global: &GlobalArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));
    let config = store
        .load_or_default_config()
        .map_err(|err| localize_config_error(err, &localizer))?;
    let trust = store
        .load_or_default_trust()
        .map_err(|err| localize_config_error(err, &localizer))?;
    let paths = store.paths();

    if global.json {
        print_json(&ConfigShowJson {
            config_dir: paths.config_dir().display().to_string(),
            data_dir: paths.data_dir().display().to_string(),
            packs_dir: paths.packs_dir().display().to_string(),
            profiles_dir: paths.profiles_dir().display().to_string(),
            jobs_dir: paths.jobs_dir().display().to_string(),
            scans_dir: paths.scans_dir().display().to_string(),
            config,
            trust,
        })?;
    } else {
        println!("config_dir: {}", paths.config_dir().display());
        println!("data_dir: {}", paths.data_dir().display());
        println!("schema_version: {}", config.schema_version);
        println!("memory_profile: {:?}", config.memory_profile);
        println!("locale: {}", config.locale);
        println!("default_scan_profile: {}", config.default_scan_profile);
        println!("key_provider: {:?}", config.key_provider);
        println!("trust.use_builtin_keys: {}", trust.use_builtin_keys);
        println!(
            "trust.trusted_pubkeys: {}",
            trust.trusted_pubkeys.len()
        );
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_validate(global: &GlobalArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));

    let config = store
        .load_or_default_config()
        .map_err(|err| localize_config_error(err, &localizer))?;
    store
        .validate_config(&config)
        .map_err(|err| localize_config_error(err, &localizer))?;
    let _trust = store
        .load_or_default_trust()
        .map_err(|err| localize_config_error(err, &localizer))?;
    let profiles = store
        .list_profiles()
        .map_err(|err| localize_config_error(err, &localizer))?;
    let jobs = store
        .list_jobs()
        .map_err(|err| localize_config_error(err, &localizer))?;

    print_validate_result(&store, profiles.len(), jobs.len(), global.json)?;
    Ok(ExitCode::SUCCESS)
}

fn print_validate_result(
    store: &WorkspaceStore,
    profiles_checked: usize,
    jobs_checked: usize,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let paths = store.paths();
    if json {
        return print_json(&ConfigValidateJson {
            valid: true,
            config_file: paths.config_file().display().to_string(),
            trust_file: paths.trust_file().display().to_string(),
            profiles_checked,
            jobs_checked,
        });
    }
    println!(
        "configuration valid: config_dir={} profiles={} jobs={}",
        paths.config_dir().display(),
        profiles_checked,
        jobs_checked
    );
    Ok(())
}

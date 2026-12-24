//! `angryscan plugin <list|info|verify|install|enable|disable|config|trust|registry|update|search|fetch>`
//! command definitions and handlers running directly over `ads_app::PluginService` without unlocking
//! the master key or loading `.adspack` files.

use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::{AppError, PluginService, RegistryCatalogModule};
use clap::{Args, Subcommand};
use semver::Version;
use serde::Serialize;
use serde_json::Map;

use crate::commands::common::{
    CmdResult, GlobalArgs, localize_and_emit_app_hint, open_workspace_store, parse_cli_scalar,
    print_json, resolve_localizer,
};

/// `angryscan plugin` command container.
#[derive(Debug, Args)]
pub struct PluginArgs {
    /// Plugin management operation.
    #[command(subcommand)]
    pub command: PluginCommand,
}

/// Subcommands under `angryscan plugin`.
#[derive(Debug, Subcommand)]
pub enum PluginCommand {
    /// List installed plugin modules in `<workspace>/plugins/modules/`.
    List,
    /// Show detailed metadata and verification status for an installed plugin module.
    Info {
        /// Installed plugin module identifier.
        #[arg(value_name = "ID")]
        id: String,
        /// Display localized UI field descriptors from `config.schema.json` and `locales/*.ftl`.
        #[arg(long)]
        ui_fields: bool,
        /// Override locale used when rendering `--ui-fields` (defaults to CLI `--lang` / workspace locale).
        #[arg(long, value_name = "LOCALE", requires = "ui_fields")]
        locale: Option<String>,
    },
    /// Verify an `.adsbundle` archive offline in O(1)-RAM streaming mode.
    Verify {
        /// Path to the `.adsbundle` archive.
        #[arg(value_name = "BUNDLE")]
        bundle: PathBuf,
        /// Additional Ed25519 public key (64-hex string or `.pub` file path, repeatable).
        #[arg(long = "pubkey", action = clap::ArgAction::Append, value_name = "HEX_OR_FILE")]
        pubkeys: Vec<String>,
        /// Persist `--pubkey` keys into `plugins/trust.toml` after successful verification.
        #[arg(long)]
        trust: bool,
    },
    /// Verify and atomically install an `.adsbundle` archive into `plugins/modules/`.
    Install {
        /// Path to the `.adsbundle` archive.
        #[arg(value_name = "BUNDLE")]
        bundle: PathBuf,
        /// Additional Ed25519 public key (64-hex string or `.pub` file path, repeatable).
        #[arg(long = "pubkey", action = clap::ArgAction::Append, value_name = "HEX_OR_FILE")]
        pubkeys: Vec<String>,
        /// Persist `--pubkey` keys into `plugins/trust.toml` after successful installation.
        #[arg(long)]
        trust: bool,
        /// Immediately enable all installed modules in `plugins/state.toml`.
        #[arg(long)]
        enable: bool,
    },
    /// Enable an installed plugin module in `plugins/state.toml`.
    Enable {
        /// Installed plugin module identifier.
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Disable a plugin module in `plugins/state.toml`.
    Disable {
        /// Plugin module identifier.
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Inspect or update `plugins/config/<ID>.toml` validated against the module's `ConfigSchema`.
    Config {
        /// Installed plugin module identifier.
        #[arg(value_name = "ID")]
        id: String,
        /// Key-value updates (`KEY=VALUE`, supports dotted keys; repeatable).
        #[arg(long = "set", action = clap::ArgAction::Append, value_name = "KEY=VALUE")]
        set: Vec<String>,
    },
    /// Manage trusted Ed25519 public keys in `plugins/trust.toml`.
    Trust(PluginTrustArgs),
    /// Manage the local TUF plugin registry (`init`, `list`).
    Registry(PluginRegistryArgs),
    /// Refresh local TUF plugin registry metadata without installing or enabling plugins.
    Update {
        /// Override registry mirror URL for this refresh.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Allow plain `http://` registry URLs (not recommended outside local dev/test).
        #[arg(long)]
        allow_insecure_http: bool,
    },
    /// Search locally cached TUF registry modules by substring (offline).
    Search {
        /// Optional case-insensitive substring matching `id`, `kind`, or `target_triple`.
        #[arg(value_name = "QUERY")]
        query: Option<String>,
        /// Filter results to a specific target triple.
        #[arg(long, value_name = "TRIPLE")]
        target: Option<String>,
    },
    /// Download, double-verify, and install a plugin module from the cached TUF registry.
    Fetch {
        /// Plugin module identifier to fetch.
        #[arg(value_name = "ID")]
        id: String,
        /// Exact semantic version to fetch (defaults to highest compatible `SemVer`).
        #[arg(long, value_name = "SEMVER")]
        version: Option<Version>,
        /// Override target triple (defaults to host native target with `wasm32-wasip2` fallback).
        #[arg(long, value_name = "TRIPLE")]
        target: Option<String>,
        /// Override registry mirror URL for this download.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Allow plain `http://` registry URLs (not recommended outside local dev/test).
        #[arg(long)]
        allow_insecure_http: bool,
        /// Enable strictly `<ID>` in `plugins/state.toml` after installation.
        #[arg(long)]
        enable: bool,
    },
}

/// `angryscan plugin registry` subcommand container.
#[derive(Debug, Args)]
pub struct PluginRegistryArgs {
    /// Registry operation.
    #[command(subcommand)]
    pub command: PluginRegistryCommand,
}

/// Subcommands under `angryscan plugin registry`.
#[derive(Debug, Subcommand)]
pub enum PluginRegistryCommand {
    /// Bootstrap the local TUF plugin registry from a `root.json` file.
    Init {
        /// Path to the bootstrap TUF `root.json` file.
        #[arg(long, value_name = "FILE")]
        root: PathBuf,
        /// Default TUF registry mirror URL (`https://...`, `file:///...`).
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Expected Ed25519 public key (64-hex string or `.pub` file) verifying `root.json`.
        #[arg(long, value_name = "HEX_OR_FILE")]
        pubkey: Option<String>,
        /// Also persist `--pubkey` into `plugins/trust.toml` for `.adsbundle` verification.
        #[arg(long, requires = "pubkey")]
        trust: bool,
        /// Accept bootstrap `root.json` without verifying against a trusted public key (emits warning).
        #[arg(long, conflicts_with = "pubkey")]
        trust_root: bool,
    },
    /// List all plugin modules in the locally cached TUF `targets.json` (offline).
    List {
        /// Filter results to a specific target triple.
        #[arg(long, value_name = "TRIPLE")]
        target: Option<String>,
    },
}

/// `angryscan plugin trust` subcommand container.
#[derive(Debug, Args)]
pub struct PluginTrustArgs {
    /// Trust store operation.
    #[command(subcommand)]
    pub command: PluginTrustCommand,
}

/// Subcommands under `angryscan plugin trust`.
#[derive(Debug, Subcommand)]
pub enum PluginTrustCommand {
    /// List built-in and workspace-configured trusted Ed25519 public keys.
    List,
    /// Add one or more Ed25519 public keys (64-hex string or `.pub` file) to `plugins/trust.toml`.
    Add {
        /// 64-character hex public key or path to a key file.
        #[arg(value_name = "HEX_OR_FILE")]
        hex_or_file: String,
    },
    /// Remove a 64-character hex Ed25519 public key from `plugins/trust.toml`.
    Remove {
        /// 64-character hex Ed25519 public key.
        #[arg(value_name = "HEX")]
        hex: String,
    },
}

#[derive(Debug, Serialize)]
struct PluginToggleJson {
    id: String,
    enabled: bool,
    changed: bool,
}

#[derive(Debug, Serialize)]
struct TrustAddJson {
    added: Vec<String>,
}

#[derive(Debug, Serialize)]
struct TrustRemoveJson {
    key: String,
    removed: bool,
}

/// Executes `angryscan plugin <subcommand>`.
pub fn execute_plugin(global: &GlobalArgs, args: PluginArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));
    let svc = PluginService::new(&store);

    match args.command {
        PluginCommand::List => cmd_list(svc, global, &localizer)?,
        PluginCommand::Info {
            id,
            ui_fields,
            locale,
        } => cmd_info(svc, &id, ui_fields, locale.as_deref(), global, &localizer)?,
        PluginCommand::Verify {
            bundle,
            pubkeys,
            trust,
        } => cmd_verify(svc, &bundle, &pubkeys, trust, global, &localizer)?,
        PluginCommand::Install {
            bundle,
            pubkeys,
            trust,
            enable,
        } => cmd_install(svc, &bundle, &pubkeys, trust, enable, global, &localizer)?,
        PluginCommand::Enable { id } => cmd_enable(svc, &id, global, &localizer)?,
        PluginCommand::Disable { id } => cmd_disable(svc, &id, global, &localizer)?,
        PluginCommand::Config { id, set } => cmd_config(svc, &id, &set, global, &localizer)?,
        PluginCommand::Trust(trust_args) => cmd_trust(svc, trust_args, global, &localizer)?,
        PluginCommand::Registry(reg_args) => cmd_registry(svc, reg_args, global, &localizer)?,
        PluginCommand::Update {
            url,
            allow_insecure_http,
        } => cmd_update(svc, url.as_deref(), allow_insecure_http, global, &localizer)?,
        PluginCommand::Search { query, target } => {
            cmd_search(svc, query.as_deref(), target.as_deref(), global, &localizer)?;
        }
        PluginCommand::Fetch {
            id,
            version,
            target,
            url,
            allow_insecure_http,
            enable,
        } => cmd_fetch(
            svc,
            &id,
            version.as_ref(),
            target.as_deref(),
            url.as_deref(),
            allow_insecure_http,
            enable,
            global,
            &localizer,
        )?,
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_list(
    svc: PluginService<'_>,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let items = svc
        .list()
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&items);
    }
    if items.is_empty() {
        println!("no plugins installed");
        return Ok(());
    }
    println!(
        "{:<26} {:<10} {:<10} {:<10} {:<14} VERIFIED",
        "ID", "VERSION", "KIND", "ENABLED", "ISOLATION"
    );
    for item in &items {
        println!(
            "{:<26} {:<10} {:<10} {:<10} {:<14} {}",
            item.id,
            item.version.as_deref().unwrap_or("-"),
            item.kind.as_deref().unwrap_or("-"),
            if item.enabled { "yes" } else { "no" },
            item.effective_execution_mode
                .as_deref()
                .unwrap_or(&item.manifest_isolation),
            if item.verified { "ok" } else { "failed" },
        );
    }
    Ok(())
}

fn cmd_info(
    svc: PluginService<'_>,
    id: &str,
    ui_fields: bool,
    locale: Option<&str>,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    if ui_fields {
        let effective_locale = locale.unwrap_or_else(|| localizer.locale());
        let fields = svc
            .ui_fields(id, effective_locale)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        if global.json {
            return print_json(&fields);
        }
        if fields.is_empty() {
            println!("no UI fields declared for plugin '{id}'");
            return Ok(());
        }
        println!(
            "{:<24} {:<14} {:<10} {:<24} DESCRIPTION",
            "KEY", "WIDGET", "REQUIRED", "LABEL"
        );
        for field in &fields {
            let widget = serde_json::to_value(field.widget)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", field.widget));
            println!(
                "{:<24} {:<14} {:<10} {:<24} {}",
                field.key,
                widget,
                if field.required { "yes" } else { "no" },
                field.label,
                field.description.as_deref().unwrap_or("-"),
            );
        }
        return Ok(());
    }

    let info = svc
        .info(id)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&info);
    }
    println!("id: {}", info.id);
    println!("enabled: {}", info.enabled);
    if let Some(v) = &info.version {
        println!("version: {v}");
    }
    if let Some(k) = &info.kind {
        println!("kind: {k}");
    }
    if let Some(a) = &info.abi {
        println!("abi: {a}");
    }
    if let Some(d) = &info.description {
        println!("description: {d}");
    }
    println!("manifest_isolation: {}", info.manifest_isolation);
    if let Some(ov) = &info.isolation_override {
        println!("isolation_override: {ov}");
    }
    if let Some(mode) = &info.effective_execution_mode {
        println!("effective_execution_mode: {mode}");
    }
    println!("has_config: {}", info.has_config);
    println!("verified: {}", info.verified);
    if let Some(diag) = &info.diagnostic {
        println!("diagnostic: {diag}");
    }
    if !info.companions.is_empty() {
        println!("companions: {}", info.companions.join(", "));
    }
    Ok(())
}

fn cmd_verify(
    svc: PluginService<'_>,
    bundle: &std::path::Path,
    pubkeys: &[String],
    trust: bool,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = svc
        .verify_bundle(bundle, pubkeys, trust)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&report);
    }
    println!(
        "verified bundle {} (trust={}, modules={})",
        bundle.display(),
        report.trust_origin,
        report.modules.len()
    );
    for m in &report.modules {
        println!(
            "  {} {} ({}, {}, {})",
            m.id, m.version, m.kind, m.abi, m.target_triple
        );
    }
    if !report.trusted_keys_added.is_empty() {
        println!("trusted keys added: {}", report.trusted_keys_added.len());
    }
    Ok(())
}

fn cmd_install(
    svc: PluginService<'_>,
    bundle: &std::path::Path,
    pubkeys: &[String],
    trust: bool,
    enable: bool,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = svc
        .install_bundle(bundle, pubkeys, trust)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if enable {
        for m in &report.installed_modules {
            svc.enable(&m.id)
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        }
    }
    if global.json {
        return print_json(&report);
    }
    println!(
        "installed {} module(s) from {} (trust={})",
        report.installed_modules.len(),
        bundle.display(),
        report.trust_origin
    );
    for m in &report.installed_modules {
        println!("  {} {} ({})", m.id, m.version, m.kind);
    }
    if enable {
        println!("enabled installed module(s)");
    }
    Ok(())
}

fn cmd_enable(
    svc: PluginService<'_>,
    id: &str,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let changed = svc
        .enable(id)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&PluginToggleJson {
            id: id.to_owned(),
            enabled: true,
            changed,
        });
    }
    println!("enabled plugin '{id}'");
    Ok(())
}

fn cmd_disable(
    svc: PluginService<'_>,
    id: &str,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let changed = svc
        .disable(id)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&PluginToggleJson {
            id: id.to_owned(),
            enabled: false,
            changed,
        });
    }
    println!("disabled plugin '{id}'");
    Ok(())
}

fn cmd_config(
    svc: PluginService<'_>,
    id: &str,
    set: &[String],
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let value = if set.is_empty() {
        svc.get_config(id)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?
    } else {
        let mut updates = Map::new();
        for pair in set {
            let Some((key, raw_val)) = pair.split_once('=') else {
                return Err(localize_and_emit_app_hint(
                    AppError::InvalidInput(format!("invalid --set '{pair}': expected KEY=VALUE")),
                    localizer,
                ));
            };
            updates.insert(key.to_owned(), parse_cli_scalar(raw_val));
        }
        svc.set_config(id, &updates)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?
    };

    if global.json {
        return print_json(&value);
    }
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn cmd_trust(
    svc: PluginService<'_>,
    args: PluginTrustArgs,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    match args.command {
        PluginTrustCommand::List => {
            let summary = svc
                .trust_list()
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
            if global.json {
                return print_json(&summary);
            }
            println!("use_builtin_keys: {}", summary.use_builtin_keys);
            println!("builtin_pubkeys ({}):", summary.builtin_pubkeys.len());
            for k in &summary.builtin_pubkeys {
                println!("  {k}");
            }
            println!("trusted_pubkeys ({}):", summary.trusted_pubkeys.len());
            for k in &summary.trusted_pubkeys {
                println!("  {k}");
            }
            Ok(())
        }
        PluginTrustCommand::Add { hex_or_file } => {
            let added = svc
                .trust_add(&hex_or_file)
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
            if global.json {
                return print_json(&TrustAddJson { added });
            }
            println!("added {} trusted key(s)", added.len());
            Ok(())
        }
        PluginTrustCommand::Remove { hex } => {
            let removed = svc
                .trust_remove(&hex)
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
            if global.json {
                return print_json(&TrustRemoveJson { key: hex, removed });
            }
            if removed {
                println!("removed trusted key '{hex}'");
            } else {
                println!("trusted key '{hex}' was not present");
            }
            Ok(())
        }
    }
}

fn cmd_registry(
    svc: PluginService<'_>,
    args: PluginRegistryArgs,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    match args.command {
        PluginRegistryCommand::Init {
            root,
            url,
            pubkey,
            trust,
            trust_root,
        } => {
            let report = svc
                .registry_init(&root, url.as_deref(), pubkey.as_deref(), trust, trust_root)
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
            for w in &report.warnings {
                eprintln!("{w}");
            }
            if global.json {
                return print_json(&report);
            }
            println!(
                "initialized plugin registry (root_version={}, consistent_snapshot={})",
                report.root_version, report.consistent_snapshot
            );
            if let Some(u) = &report.url {
                println!("default_url: {u}");
            }
            if report.trusted_bundle_key_added {
                println!("trusted bundle key added to plugins/trust.toml");
            }
            Ok(())
        }
        PluginRegistryCommand::List { target } => {
            let modules = svc
                .registry_list(target.as_deref())
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
            print_registry_catalog(&modules, global)
        }
    }
}

fn cmd_update(
    svc: PluginService<'_>,
    url: Option<&str>,
    allow_insecure_http: bool,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = svc
        .registry_update(url, allow_insecure_http)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&report);
    }
    println!(
        "updated plugin registry metadata from {} (root={}, timestamp={}, snapshot={}, targets={}, modules={})",
        report.source_url,
        report.root_version,
        report.timestamp_version,
        report.snapshot_version,
        report.targets_version,
        report.module_count
    );
    Ok(())
}

fn cmd_search(
    svc: PluginService<'_>,
    query: Option<&str>,
    target: Option<&str>,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut modules = svc
        .registry_list(target)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if let Some(q) = query.map(str::trim).filter(|q| !q.is_empty()) {
        let needle = q.to_lowercase();
        modules.retain(|m| {
            m.id.to_lowercase().contains(&needle)
                || m.kind.to_lowercase().contains(&needle)
                || m.target_triple.to_lowercase().contains(&needle)
        });
    }
    print_registry_catalog(&modules, global)
}

#[allow(clippy::too_many_arguments)]
fn cmd_fetch(
    svc: PluginService<'_>,
    id: &str,
    version: Option<&Version>,
    target: Option<&str>,
    url: Option<&str>,
    allow_insecure_http: bool,
    enable: bool,
    global: &GlobalArgs,
    localizer: &ads_app::Localizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = svc
        .registry_install(id, version, target, url, allow_insecure_http, enable)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&report);
    }
    println!(
        "installed plugin '{}' {} ({}) from {} (bundle={}, modules={})",
        report.plugin_id,
        report.version,
        report.target_triple,
        report.source_url,
        report.target_filename,
        report.installed_modules.len()
    );
    if report.enabled {
        println!("enabled plugin '{}'", report.plugin_id);
    }
    Ok(())
}

fn print_registry_catalog(
    modules: &[RegistryCatalogModule],
    global: &GlobalArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    if global.json {
        return print_json(&modules);
    }
    if modules.is_empty() {
        println!("no registry modules found");
        return Ok(());
    }
    println!(
        "{:<26} {:<10} {:<10} {:<24} {:<10} TARGET",
        "ID", "VERSION", "KIND", "TRIPLE", "COMPAT"
    );
    for m in modules {
        println!(
            "{:<26} {:<10} {:<10} {:<24} {:<10} {}",
            m.id,
            m.version,
            m.kind,
            m.target_triple,
            if m.compatible_with_core { "yes" } else { "no" },
            m.target_filename
        );
    }
    Ok(())
}

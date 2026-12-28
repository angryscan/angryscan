//! `angryscan profile <list|show|create|add-signature|add-regex|add-dictionary|remove-rule>` command definitions and handlers.

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::sync::Arc;

use ads_app::{
    DetectionPlan, DetectionPlanDiagnostics, MaskConfig, PackDiscoveryOptions, PluginLoadWarning,
    ScanProfileConfig, ScratchBudget, UserDictionaryConfig, UserRegexConfig,
    autoload_workspace_engines_keyless, map_compile_warning, plan_options_for_sources_in_dir,
};
use ads_config::{
    ReadPlanSetting, ScanProfileSetting, UserSigBoundarySetting, UserSignatureConfig,
    validate_safe_id,
};
use ads_pack::{Pack, PackSourceKind};
use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, SeverityArg, localize_and_emit_app_hint,
    localize_config_error, open_workspace_store, print_json, resolve_localizer,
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

/// Boundary mode selector for user-defined profile rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum UserSigBoundaryArg {
    /// Matches anywhere as a substring.
    #[default]
    #[value(name = "substring")]
    Substring,
    /// Requires a left word boundary.
    #[value(name = "word-prefix", alias = "word_prefix")]
    WordPrefix,
    /// Requires both left and right word boundaries.
    #[value(name = "whole-word", alias = "whole_word")]
    WholeWord,
}

impl From<UserSigBoundaryArg> for UserSigBoundarySetting {
    fn from(value: UserSigBoundaryArg) -> Self {
        match value {
            UserSigBoundaryArg::Substring => Self::Substring,
            UserSigBoundaryArg::WordPrefix => Self::WordPrefix,
            UserSigBoundaryArg::WholeWord => Self::WholeWord,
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
        /// Compile the detection plan keylessly and emit engine/tier/user-regex diagnostics.
        #[arg(long)]
        diagnose: bool,
        /// Disable loading workspace `Engine` plugins when running `--diagnose`.
        #[arg(long)]
        no_engines: bool,
        /// Scratch budget in bytes for `--diagnose` tier estimation.
        #[arg(long, value_name = "BYTES")]
        max_scratch_bytes: Option<usize>,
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
    /// Add a user-defined literal signature rule to `<workspace>/profiles/<PROFILE>.toml`.
    AddSignature {
        /// Safe profile identifier.
        #[arg(value_name = "PROFILE")]
        profile: String,
        /// Unique canonical rule key.
        #[arg(long, value_name = "KEY")]
        key: String,
        /// Non-empty UTF-8 literal to match.
        #[arg(long, value_name = "TEXT")]
        literal: String,
        /// Finding severity level.
        #[arg(long, value_enum, value_name = "low|medium|high|critical")]
        severity: SeverityArg,
        /// Boundary matching mode.
        #[arg(long, value_enum, default_value_t = UserSigBoundaryArg::Substring, value_name = "substring|word-prefix|whole-word")]
        boundary: UserSigBoundaryArg,
        /// Enable case-insensitive matching.
        #[arg(long)]
        case_insensitive: bool,
    },
    /// Add a user-defined linear regex rule to `<workspace>/profiles/<PROFILE>.toml`.
    AddRegex {
        /// Safe profile identifier.
        #[arg(value_name = "PROFILE")]
        profile: String,
        /// Unique canonical rule key.
        #[arg(long, value_name = "KEY")]
        key: String,
        /// Linear Pattern IR regex string.
        #[arg(long, value_name = "PAT")]
        pattern: String,
        /// Finding severity level.
        #[arg(long, value_enum, value_name = "low|medium|high|critical")]
        severity: SeverityArg,
        /// Boundary matching mode.
        #[arg(long, value_enum, default_value_t = UserSigBoundaryArg::Substring, value_name = "substring|word-prefix|whole-word")]
        boundary: UserSigBoundaryArg,
        /// Enable ASCII case-insensitive matching.
        #[arg(long)]
        case_insensitive: bool,
    },
    /// Add a user-defined dictionary rule (`--file` or `--entry`) to `<workspace>/profiles/<PROFILE>.toml`.
    #[command(group(
        ArgGroup::new("dictionary_source")
            .required(true)
            .multiple(false)
            .args(["file", "entry"])
    ))]
    AddDictionary {
        /// Safe profile identifier.
        #[arg(value_name = "PROFILE")]
        profile: String,
        /// Unique canonical rule key.
        #[arg(long, value_name = "KEY")]
        key: String,
        /// Path to a UTF-8 newline-delimited dictionary file (stored as-is without copying).
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
        /// Inline dictionary entry (repeatable).
        #[arg(long, action = clap::ArgAction::Append, value_name = "TEXT")]
        entry: Vec<String>,
        /// Finding severity level.
        #[arg(long, value_enum, value_name = "low|medium|high|critical")]
        severity: SeverityArg,
        /// Boundary matching mode.
        #[arg(long, value_enum, default_value_t = UserSigBoundaryArg::Substring, value_name = "substring|word-prefix|whole-word")]
        boundary: UserSigBoundaryArg,
        /// Enable case-insensitive matching.
        #[arg(long)]
        case_insensitive: bool,
    },
    /// Remove a user-defined signature, regex, or dictionary rule by `--key` (idempotent).
    RemoveRule {
        /// Safe profile identifier.
        #[arg(value_name = "PROFILE")]
        profile: String,
        /// Rule key to remove.
        #[arg(long, value_name = "KEY")]
        key: String,
    },
}

#[derive(Debug, Serialize)]
struct ProfileCreatedJson {
    id: String,
    path: String,
    profile: ScanProfileConfig,
}

#[derive(Debug, Serialize)]
struct ProfileRuleAddedJson {
    profile: String,
    key: String,
    rule_kind: &'static str,
    path: String,
}

#[derive(Debug, Serialize)]
struct ProfileRuleRemovedJson {
    profile: String,
    key: String,
    removed: bool,
}

#[derive(Debug, Serialize)]
struct ProfileDiagnoseJson {
    profile: ScanProfileConfig,
    engine_diagnostics: DetectionPlanDiagnostics,
    plugin_warnings: Vec<PluginLoadWarning>,
}

/// Executes `angryscan profile <subcommand>`.
#[allow(clippy::too_many_lines)]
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
        ProfileCommand::Show {
            id_or_path,
            diagnose,
            no_engines,
            max_scratch_bytes,
        } => {
            let profile = store
                .load_profile(&id_or_path)
                .map_err(|err| localize_config_error(err, &localizer))?;
            if diagnose {
                execute_profile_show_diagnose(
                    global,
                    &store,
                    &localizer,
                    args.pack_opts,
                    profile,
                    no_engines,
                    max_scratch_bytes,
                )?;
            } else if global.json {
                print_json(&profile)?;
            } else {
                print_profile_text(&profile);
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
        ProfileCommand::AddSignature {
            profile: profile_id,
            key,
            literal,
            severity,
            boundary,
            case_insensitive,
        } => {
            validate_safe_id(&profile_id).map_err(|err| localize_config_error(err, &localizer))?;
            let mut profile = store
                .load_profile(&profile_id)
                .map_err(|err| localize_config_error(err, &localizer))?;
            profile.user_signatures.push(UserSignatureConfig {
                key: key.clone(),
                literal,
                severity: severity.into(),
                boundary_mode: boundary.into(),
                case_insensitive,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            });
            store
                .save_profile(&profile)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let path = store
                .paths()
                .profiles_dir()
                .join(format!("{profile_id}.toml"));
            if global.json {
                print_json(&ProfileRuleAddedJson {
                    profile: profile_id,
                    key,
                    rule_kind: "signature",
                    path: path.display().to_string(),
                })?;
            } else {
                println!("added signature rule '{key}' to profile '{profile_id}'");
            }
        }
        ProfileCommand::AddRegex {
            profile: profile_id,
            key,
            pattern,
            severity,
            boundary,
            case_insensitive,
        } => {
            validate_safe_id(&profile_id).map_err(|err| localize_config_error(err, &localizer))?;
            let mut profile = store
                .load_profile(&profile_id)
                .map_err(|err| localize_config_error(err, &localizer))?;
            profile.user_regexes.push(UserRegexConfig {
                key: key.clone(),
                pattern,
                severity: severity.into(),
                boundary_mode: boundary.into(),
                case_insensitive,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            });
            store
                .save_profile(&profile)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let path = store
                .paths()
                .profiles_dir()
                .join(format!("{profile_id}.toml"));
            if global.json {
                print_json(&ProfileRuleAddedJson {
                    profile: profile_id,
                    key,
                    rule_kind: "regex",
                    path: path.display().to_string(),
                })?;
            } else {
                println!("added regex rule '{key}' to profile '{profile_id}'");
            }
        }
        ProfileCommand::AddDictionary {
            profile: profile_id,
            key,
            file,
            entry,
            severity,
            boundary,
            case_insensitive,
        } => {
            validate_safe_id(&profile_id).map_err(|err| localize_config_error(err, &localizer))?;
            let mut profile = store
                .load_profile(&profile_id)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let entries = if entry.is_empty() { None } else { Some(entry) };
            profile.user_dictionaries.push(UserDictionaryConfig {
                key: key.clone(),
                entries,
                path: file,
                severity: severity.into(),
                boundary_mode: boundary.into(),
                case_insensitive,
                mask_default: MaskConfig::redact('*'),
                enabled: true,
            });
            store
                .save_profile(&profile)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let path = store
                .paths()
                .profiles_dir()
                .join(format!("{profile_id}.toml"));
            if global.json {
                print_json(&ProfileRuleAddedJson {
                    profile: profile_id,
                    key,
                    rule_kind: "dictionary",
                    path: path.display().to_string(),
                })?;
            } else {
                println!("added dictionary rule '{key}' to profile '{profile_id}'");
            }
        }
        ProfileCommand::RemoveRule {
            profile: profile_id,
            key,
        } => {
            validate_safe_id(&profile_id).map_err(|err| localize_config_error(err, &localizer))?;
            let mut profile = store
                .load_profile(&profile_id)
                .map_err(|err| localize_config_error(err, &localizer))?;
            let before = profile.user_signatures.len()
                + profile.user_regexes.len()
                + profile.user_dictionaries.len();
            profile.user_signatures.retain(|r| r.key != key);
            profile.user_regexes.retain(|r| r.key != key);
            profile.user_dictionaries.retain(|r| r.key != key);
            let after = profile.user_signatures.len()
                + profile.user_regexes.len()
                + profile.user_dictionaries.len();
            let removed = after < before;
            if removed {
                store
                    .save_profile(&profile)
                    .map_err(|err| localize_config_error(err, &localizer))?;
            }
            if global.json {
                print_json(&ProfileRuleRemovedJson {
                    profile: profile_id,
                    key,
                    removed,
                })?;
            } else if removed {
                println!("removed rule '{key}' from profile '{profile_id}'");
            } else {
                println!("rule '{key}' was not present in profile '{profile_id}'");
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn print_profile_text(profile: &ScanProfileConfig) {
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

#[allow(clippy::too_many_lines)]
fn execute_profile_show_diagnose(
    global: &GlobalArgs,
    store: &ads_app::WorkspaceStore,
    localizer: &ads_app::Localizer,
    pack_opts: PackOverrideArgs,
    profile: ScanProfileConfig,
    no_engines: bool,
    max_scratch_bytes: Option<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
    let discovery = PackDiscoveryOptions {
        explicit_packs: pack_opts.packs,
        explicit_pubkeys: pack_opts.pubkeys,
        allow_untrusted_packs: global.allow_untrusted_packs,
        ..PackDiscoveryOptions::default()
    };
    let loaded_packs = store
        .load_packs(&discovery)
        .map_err(|err| localize_config_error(err, localizer))?;
    for warning in &loaded_packs.warnings {
        if !global.quiet {
            eprintln!("{}", warning.format_localized(localizer));
        }
    }
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = loaded_packs
        .packs
        .into_iter()
        .map(|p| (PackSourceKind::External, Arc::new(p)))
        .collect();

    let loaded_engines = autoload_workspace_engines_keyless(store, no_engines)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    let mut plugin_warnings = loaded_engines.warnings;

    let host_caps = BTreeSet::new();
    let plan_options = plan_options_for_sources_in_dir(
        &profile,
        Some(store.paths().config_dir()),
        &sources,
        &host_caps,
    )
    .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    let plan = DetectionPlan::from_sources_with_backends(
        sources,
        &host_caps,
        &plan_options,
        &loaded_engines.engines,
    )?;
    for warning in plan.compile_warnings() {
        plugin_warnings.push(map_compile_warning(warning));
    }

    let budget = match max_scratch_bytes {
        Some(bytes) => ScratchBudget::new(bytes)?,
        None => ScratchBudget::default(),
    };
    let engine_diagnostics = plan.plan_diagnostics(budget);

    if global.json {
        print_json(&ProfileDiagnoseJson {
            profile,
            engine_diagnostics,
            plugin_warnings,
        })?;
    } else {
        print_profile_text(&profile);
        println!("--- engine_diagnostics ---");
        println!("rust_tier: {:?}", engine_diagnostics.rust_tier);
        println!(
            "dense_dfa_status: {:?}",
            engine_diagnostics.dense_dfa_status
        );
        println!("total_rules: {}", engine_diagnostics.total_rules);
        println!(
            "regex_lane_rule_count: {}",
            engine_diagnostics.regex_lane_rule_count
        );
        println!(
            "anchor_lane_rule_count: {}",
            engine_diagnostics.anchor_lane_rule_count
        );
        println!(
            "token_lane_rule_count: {}",
            engine_diagnostics.token_lane_rule_count
        );
        println!(
            "estimated_rust_fallback_rules: {}",
            engine_diagnostics.estimated_rust_fallback_rules
        );
        for backend in &engine_diagnostics.active_backends {
            println!(
                "active_backend: {} (claimed={}, som={}, end_only={}, fallback={}, db_bytes={}, scratch_bytes={}, compact_fallback={})",
                backend.backend_id,
                backend.claimed_rule_count,
                backend.som_rule_count,
                backend.end_only_rule_count,
                backend.fallback_rule_count,
                backend.database_bytes,
                backend.scratch_bytes,
                backend.compact_fallback_active
            );
        }
        for ur in &engine_diagnostics.user_regex_diagnostics {
            println!(
                "user_regex: {} (placement={:?}, pattern_bytes={}, max_match_bytes={}, triggers_dense_dfa_fallback={})",
                ur.key,
                ur.placement,
                ur.pattern_bytes,
                ur.max_match_bytes,
                ur.triggers_dense_dfa_fallback
            );
        }
        for w in &engine_diagnostics.warnings {
            println!("diagnostic_warning: {w}");
        }
        for w in &plugin_warnings {
            println!("plugin_warning: {w}");
        }
    }
    Ok(())
}

//! Shared CLI arguments, workspace opening, Fluent localization, and error formatting.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::{
    AppError, ConfigError, Localizer, MemoryProfile, ObjectStatus, PackDiscoveryOptions,
    ScanLifecycleState, SecretVaultError, Severity, Workspace, WorkspaceMode, WorkspaceOpenOptions,
    WorkspaceStore,
};
use ads_config::FluentArgs;
use ads_pack::PackError;
use clap::{Args, ValueEnum};
use serde::Serialize;
use zeroize::Zeroizing;

/// Simple boxed error wrapper for formatted CLI errors.
#[derive(Debug)]
pub struct SimpleError(pub String);

impl fmt::Display for SimpleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for SimpleError {}

/// Convenience alias for command execution results returning a process [`ExitCode`].
pub type CmdResult = Result<ExitCode, Box<dyn Error>>;

/// Global workspace, localization, trust, and output flags available across commands.
#[derive(Debug, Clone, Default, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct GlobalArgs {
    /// Workspace directory path (overrides `ADS_WORKSPACE` and default `./data`).
    #[arg(long, global = true, value_name = "PATH")]
    pub workspace: Option<PathBuf>,

    /// Use OS-standard installed workspace directories instead of portable `./data`.
    #[arg(long, global = true)]
    pub installed: bool,

    /// Interface and report language (`auto`, `ru`, `en`, or BCP-47 tag).
    #[arg(long, global = true, value_name = "auto|ru|en")]
    pub lang: Option<String>,

    /// Allow loading `.adspack` files signed by unknown Ed25519 keys (dev mode).
    #[arg(long, global = true)]
    pub allow_untrusted_packs: bool,

    /// Suppress non-essential stderr output.
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,

    /// Emit machine-readable JSON to stdout.
    #[arg(long, global = true)]
    pub json: bool,
}

/// Repeatable `.adspack` and Ed25519 `--pubkey` overrides for workspace commands.
///
/// Defined separately from [`GlobalArgs`] so `angryscan pack test/inspect/export/bench`
/// retains its exact original `--packs` / `--pubkey` argument semantics without `clap` conflicts.
#[derive(Debug, Clone, Default, Args)]
pub struct PackOverrideArgs {
    /// Explicit `.adspack` file or directory path (repeatable).
    #[arg(long = "packs", global = true, action = clap::ArgAction::Append, value_name = "PATH")]
    pub packs: Vec<PathBuf>,

    /// Explicit Ed25519 public key (64-hex string or path to `.pub` file, repeatable).
    #[arg(long = "pubkey", global = true, action = clap::ArgAction::Append, value_name = "PATH_OR_HEX")]
    pub pubkeys: Vec<String>,
}

/// CLI selector for [`MemoryProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MemoryProfileArg {
    /// Low-footprint background mode (`<= 256 MiB`).
    Quiet,
    /// Default balanced mode.
    Balanced,
    /// High-throughput mode (`MemoryProfile::MaxServer`).
    #[value(alias = "max-server", alias = "max_server")]
    Fast,
}

impl From<MemoryProfileArg> for MemoryProfile {
    fn from(value: MemoryProfileArg) -> Self {
        match value {
            MemoryProfileArg::Quiet => Self::Quiet,
            MemoryProfileArg::Balanced => Self::Balanced,
            MemoryProfileArg::Fast => Self::MaxServer,
        }
    }
}

/// CLI selector for [`Severity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum SeverityArg {
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Low => Self::Low,
            SeverityArg::Medium => Self::Medium,
            SeverityArg::High => Self::High,
            SeverityArg::Critical => Self::Critical,
        }
    }
}

/// Resolves [`WorkspaceMode`] from `--workspace`, `ADS_WORKSPACE`, and `--installed`.
pub fn resolve_workspace_mode(global: &GlobalArgs) -> Result<WorkspaceMode, Box<dyn Error>> {
    let localizer = fallback_localizer(global);
    WorkspaceMode::resolve(global.workspace.as_deref(), global.installed)
        .map_err(|err| localize_config_error(err, &localizer))
}

/// Opens a lightweight [`WorkspaceStore`] without loading packs or OS keystore.
pub fn open_workspace_store(global: &GlobalArgs) -> Result<WorkspaceStore, Box<dyn Error>> {
    let mode = resolve_workspace_mode(global)?;
    Ok(WorkspaceStore::from_mode(mode))
}

/// Builds a [`Localizer`] respecting `--lang`, falling back to `config.toml` when available.
#[must_use]
pub fn resolve_localizer(global: &GlobalArgs, store: Option<&WorkspaceStore>) -> Localizer {
    if let Some(lang) = &global.lang {
        return Localizer::from_lang_arg(lang);
    }
    if let Some(ws_store) = store
        && let Ok(cfg) = ws_store.load_or_default_config()
    {
        return Localizer::from_lang_arg(&cfg.locale);
    }
    Localizer::from_lang_arg("auto")
}

fn fallback_localizer(global: &GlobalArgs) -> Localizer {
    Localizer::from_lang_arg(global.lang.as_deref().unwrap_or("auto"))
}

/// Opens the [`Workspace`] facade and prints any untrusted-pack warnings to `stderr`.
pub fn open_workspace(
    global: &GlobalArgs,
    pack_opts: &PackOverrideArgs,
    profile_selector: Option<String>,
    init_dirs: bool,
) -> Result<Workspace, Box<dyn Error>> {
    open_workspace_with_scan_opts(
        global,
        pack_opts,
        profile_selector,
        init_dirs,
        false,
        false,
        false,
        None,
    )
}

/// Reads a non-empty `ADS_PASSPHRASE` environment variable into a zeroizing buffer.
#[must_use]
pub(crate) fn passphrase_from_env() -> Option<Zeroizing<String>> {
    std::env::var("ADS_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
}

/// Opens the [`Workspace`] facade with explicit engine/analyzer/validator/memory overrides for `angryscan scan`.
#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub fn open_workspace_with_scan_opts(
    global: &GlobalArgs,
    pack_opts: &PackOverrideArgs,
    profile_selector: Option<String>,
    init_dirs: bool,
    disable_engines: bool,
    disable_analyzers: bool,
    disable_validators: bool,
    memory_profile_override: Option<MemoryProfile>,
) -> Result<Workspace, Box<dyn Error>> {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));
    let mode = store.paths().mode().clone();

    let passphrase = passphrase_from_env();

    let options = WorkspaceOpenOptions {
        mode,
        locale_override: global.lang.clone(),
        passphrase,
        pack_discovery: PackDiscoveryOptions {
            explicit_packs: pack_opts.packs.clone(),
            explicit_pubkeys: pack_opts.pubkeys.clone(),
            allow_untrusted_packs: global.allow_untrusted_packs,
            ..PackDiscoveryOptions::default()
        },
        profile_selector,
        disable_engines,
        disable_analyzers,
        disable_validators,
        memory_profile_override,
        init_dirs,
        ..WorkspaceOpenOptions::default()
    };

    let workspace =
        Workspace::open(options).map_err(|err| localize_and_emit_app_hint(err, &localizer))?;
    emit_pack_warnings(&workspace);
    emit_plugin_warnings(&workspace);
    Ok(workspace)
}

/// Emits non-fatal plugin loading warnings to `stderr`.
pub fn emit_plugin_warnings(workspace: &Workspace) {
    for warning in workspace.plugin_warnings() {
        eprintln!("warning: {warning}");
    }
}

/// Emits localized pack loading warnings (`cli-warning-untrusted-pack`) to `stderr`.
pub fn emit_pack_warnings(workspace: &Workspace) {
    let localizer = workspace.localizer();
    for warning in workspace.pack_warnings() {
        eprintln!("{}", warning.format_localized(localizer.as_ref()));
    }
}

/// Converts an [`AppError`] into a localized CLI error, printing any Fluent hint to `stderr`.
#[must_use]
pub fn localize_and_emit_app_hint(err: AppError, localizer: &Localizer) -> Box<dyn Error> {
    match err {
        AppError::Config(cfg_err) => localize_config_error(cfg_err, localizer),
        AppError::Export(export_err) => {
            let msg = export_err.to_string();
            if let Some(hint) = export_err.localized_hint(localizer)
                && !msg.contains(&hint)
            {
                eprintln!("{hint}");
            }
            Box::new(SimpleError(msg))
        }
        AppError::CredentialRequired { .. } => {
            let mut args = FluentArgs::new();
            args.set("reason", err.to_string());
            Box::new(SimpleError(
                localizer.t_args("cli-error-credential-required", &args),
            ))
        }
        AppError::PlaintextSecretRejected { .. } => {
            let mut args = FluentArgs::new();
            args.set("reason", err.to_string());
            Box::new(SimpleError(
                localizer.t_args("cli-error-plaintext-secret", &args),
            ))
        }
        AppError::Vault(SecretVaultError::EphemeralKeyForbidden) => {
            Box::new(SimpleError(localizer.t("cli-error-ephemeral-vault")))
        }
        AppError::Vault(SecretVaultError::KeyMismatch { .. }) => {
            Box::new(SimpleError(localizer.t("cli-error-vault-key-mismatch")))
        }
        AppError::SecretNotFound { key } => {
            let mut args = FluentArgs::new();
            args.set("key", key);
            Box::new(SimpleError(
                localizer.t_args("cli-error-secret-not-found", &args),
            ))
        }
        AppError::ConnectionNotFound { id } => {
            let mut args = FluentArgs::new();
            args.set("id", id);
            Box::new(SimpleError(
                localizer.t_args("cli-error-connection-not-found", &args),
            ))
        }
        AppError::ConnectorNotInstalled {
            connection_id,
            plugin_id,
        } => {
            let mut args = FluentArgs::new();
            args.set("connection_id", connection_id);
            args.set("plugin_id", plugin_id);
            Box::new(SimpleError(
                localizer.t_args("cli-error-connector-not-installed", &args),
            ))
        }
        other => Box::new(SimpleError(other.to_string())),
    }
}

/// Converts a [`ConfigError`] into a localized CLI error using `ads-config` Fluent keys.
#[must_use]
pub fn localize_config_error(err: ConfigError, localizer: &Localizer) -> Box<dyn Error> {
    match err {
        ConfigError::Pack {
            path,
            source: PackError::UnknownSigningKey(_),
        } => {
            let path_str =
                path.map_or_else(|| String::from("<unknown>"), |p| p.display().to_string());
            let mut args = FluentArgs::new();
            args.set("path", path_str);
            Box::new(SimpleError(
                localizer.t_args("cli-error-pack-untrusted", &args),
            ))
        }
        ConfigError::Pack {
            path,
            source: PackError::InvalidSignature,
        } => {
            let path_str =
                path.map_or_else(|| String::from("<unknown>"), |p| p.display().to_string());
            let mut args = FluentArgs::new();
            args.set("path", path_str);
            Box::new(SimpleError(
                localizer.t_args("cli-error-pack-invalid-signature", &args),
            ))
        }
        ConfigError::MissingPassphrase => {
            Box::new(SimpleError(localizer.t("cli-error-missing-passphrase")))
        }
        ConfigError::PlaintextSecretRejected { .. } => {
            let mut args = FluentArgs::new();
            args.set("reason", err.to_string());
            Box::new(SimpleError(
                localizer.t_args("cli-error-plaintext-secret", &args),
            ))
        }
        ConfigError::InvalidConfig { .. }
        | ConfigError::TomlParse { .. }
        | ConfigError::UnsupportedSchemaVersion { .. }
        | ConfigError::InvalidId { .. }
        | ConfigError::InvalidSecretRef { .. } => {
            let mut args = FluentArgs::new();
            args.set("reason", err.to_string());
            Box::new(SimpleError(
                localizer.t_args("cli-error-config-invalid", &args),
            ))
        }
        other => Box::new(SimpleError(other.to_string())),
    }
}

/// Formats [`ScanLifecycleState`] using workspace Fluent keys.
#[must_use]
pub fn format_lifecycle_status(state: ScanLifecycleState, localizer: &Localizer) -> String {
    match state {
        ScanLifecycleState::Running | ScanLifecycleState::Resumed { .. } => {
            localizer.t("scan-status-running")
        }
        ScanLifecycleState::Paused { .. } => localizer.t("scan-status-paused"),
        ScanLifecycleState::Interrupted { .. } => localizer.t("scan-status-interrupted"),
        ScanLifecycleState::Completed => localizer.t("scan-status-completed"),
        ScanLifecycleState::Cancelled => localizer.t("scan-status-cancelled"),
        ScanLifecycleState::Failed => localizer.t("scan-status-failed"),
    }
}

/// Formats [`ObjectStatus`] using workspace Fluent keys.
#[must_use]
pub fn format_object_status(status: ObjectStatus, localizer: &Localizer) -> String {
    match status {
        ObjectStatus::Affected => localizer.t("object-status-affected"),
        ObjectStatus::Clean => localizer.t("object-status-clean"),
        ObjectStatus::Skipped => localizer.t("object-status-skipped"),
        ObjectStatus::Errored => localizer.t("object-status-errored"),
    }
}

/// Formats [`Severity`] using workspace Fluent keys.
#[must_use]
pub fn format_severity(sev: Severity, localizer: &Localizer) -> String {
    match sev {
        Severity::Low => localizer.t("severity-low"),
        Severity::Medium => localizer.t("severity-medium"),
        Severity::High => localizer.t("severity-high"),
        Severity::Critical => localizer.t("severity-critical"),
    }
}

/// Serializes `value` as pretty JSON to `stdout`.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), Box<dyn Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Parses a CLI `--param` / `--set` scalar literal (`true`/`false`, plain integer, plain float, or string).
#[must_use]
pub(crate) fn parse_cli_scalar(raw: &str) -> serde_json::Value {
    use serde_json::{Number, Value};

    match raw {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => {
            if is_plain_int_literal(raw)
                && let Ok(i) = raw.parse::<i64>()
            {
                return Value::Number(Number::from(i));
            }
            if is_plain_float_literal(raw)
                && let Ok(f) = raw.parse::<f64>()
                && let Some(num) = Number::from_f64(f)
            {
                return Value::Number(num);
            }
            Value::String(raw.to_owned())
        }
    }
}

fn is_plain_int_literal(raw: &str) -> bool {
    if raw == "0" {
        return true;
    }
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    let mut bytes = digits.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    matches!(first, b'1'..=b'9') && bytes.all(|b| b.is_ascii_digit())
}

fn is_plain_float_literal(raw: &str) -> bool {
    if !raw.contains('.') || raw.starts_with('+') {
        return false;
    }
    raw.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'e' | b'E' | b'+'))
}

#[cfg(test)]
mod tests {
    use ads_app::{AppError, ConfigError, Localizer, SecretVaultError};

    use super::{localize_and_emit_app_hint, localize_config_error};

    #[test]
    fn localizes_all_connection_and_vault_errors_with_english_fluent_keys() {
        let localizer = Localizer::from_lang_arg("en");

        let cfg_plaintext = localize_config_error(
            ConfigError::PlaintextSecretRejected {
                field: String::from("secrets.password"),
                reason: String::from("must use a typed reference"),
            },
            &localizer,
        );
        assert!(
            cfg_plaintext
                .to_string()
                .contains("Plaintext secret rejected:")
        );
        assert!(cfg_plaintext.to_string().contains("secrets.password"));

        let cfg_invalid_ref = localize_config_error(
            ConfigError::InvalidSecretRef {
                raw: String::from("vault:bad..key"),
                reason: String::from("invalid key"),
            },
            &localizer,
        );
        assert!(cfg_invalid_ref.to_string().contains("Configuration error:"));

        let cred_req = localize_and_emit_app_hint(
            AppError::CredentialRequired {
                reference: String::from("vault:db_pass"),
                reason: String::from("no TTY"),
            },
            &localizer,
        );
        assert!(cred_req.to_string().contains("Credential required:"));
        assert!(cred_req.to_string().contains("no TTY"));

        let app_plaintext = localize_and_emit_app_hint(
            AppError::PlaintextSecretRejected {
                field: String::from("config.url"),
                reason: String::from("embedded credentials"),
            },
            &localizer,
        );
        assert!(
            app_plaintext
                .to_string()
                .contains("Plaintext secret rejected:")
        );

        let ephemeral = localize_and_emit_app_hint(
            AppError::Vault(SecretVaultError::EphemeralKeyForbidden),
            &localizer,
        );
        assert!(ephemeral.to_string().contains("ephemeral key"));

        let mismatch = localize_and_emit_app_hint(
            AppError::Vault(SecretVaultError::KeyMismatch {
                expected_key_id: [1u8; 32],
                actual_key_id: [2u8; 32],
            }),
            &localizer,
        );
        assert!(mismatch.to_string().contains("Master key mismatch"));

        let secret_missing = localize_and_emit_app_hint(
            AppError::SecretNotFound {
                key: String::from("pg_pass"),
            },
            &localizer,
        );
        assert!(secret_missing.to_string().contains("pg_pass"));
        assert!(secret_missing.to_string().contains("secrets/vault.enc"));

        let conn_missing = localize_and_emit_app_hint(
            AppError::ConnectionNotFound {
                id: String::from("pg1"),
            },
            &localizer,
        );
        assert!(conn_missing.to_string().contains("pg1"));

        let connector_missing = localize_and_emit_app_hint(
            AppError::ConnectorNotInstalled {
                connection_id: String::from("pg1"),
                plugin_id: String::from("org.angryscan.postgres"),
            },
            &localizer,
        );
        assert!(
            connector_missing
                .to_string()
                .contains("org.angryscan.postgres")
        );
        assert!(connector_missing.to_string().contains("pg1"));
    }
}

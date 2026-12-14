//! `angryscan secret <set|list|delete|rotate>` command definitions and handlers.

use std::error::Error;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::secrets::MAX_SECRET_FILE_BYTES;
use ads_app::{
    AppError, KeySource, Localizer, SecretVaultService, WorkspaceKeyHandle, WorkspaceStore,
    open_workspace_key,
};
use ads_config::KeyProviderSetting;
use ads_reveal::load_and_verify_key_file;
use clap::{Args, Subcommand};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, localize_and_emit_app_hint, localize_config_error,
    open_workspace_store, print_json, resolve_localizer,
};

/// `angryscan secret` command container.
#[derive(Debug, Args)]
pub struct SecretArgs {
    /// Pack and public key overrides (accepted for global flag consistency).
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,

    /// Secret vault operation.
    #[command(subcommand)]
    pub command: SecretCommand,
}

/// Subcommands under `angryscan secret`.
#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Store or update a secret in `<workspace>/secrets/vault.enc` without passing values in `argv`.
    Set {
        /// Secret key identifier (`1..=128` ASCII `[A-Za-z0-9._-]`, no leading `.`/`-` or `..`).
        #[arg(value_name = "KEY")]
        key: String,
        /// Read the secret value from standard input (max 64 KiB, strips one trailing newline).
        #[arg(long, conflicts_with = "from_env")]
        stdin: bool,
        /// Read the secret value from environment variable `<VAR>`.
        #[arg(long = "from-env", value_name = "VAR", conflicts_with = "stdin")]
        from_env: Option<String>,
    },
    /// List stored secret keys and timestamps from `secrets/vault.enc` (never outputs values).
    List,
    /// Delete a secret from `secrets/vault.enc`.
    Delete {
        /// Secret key identifier.
        #[arg(value_name = "KEY")]
        key: String,
    },
    /// Re-encrypt `secrets/vault.enc` with fresh salt/nonce or rotate to `--new-key-file`.
    Rotate {
        /// Path to a new 64-char hex master key file (`0600`/restricted DACL).
        #[arg(long = "new-key-file", value_name = "PATH")]
        new_key_file: Option<PathBuf>,
        /// Update `config.toml` `key_provider` to `key_file` after rotation succeeds.
        #[arg(long = "update-config", requires = "new_key_file")]
        update_config: bool,
    },
}

#[derive(Debug, Serialize)]
struct SecretDeletedJson {
    key: String,
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct SecretRotateJson {
    vault_existed: bool,
    reencrypted_entries: usize,
    config_updated: bool,
}

/// Opens the workspace store, localizer, and master key without loading `.adspack` files.
pub fn open_vault_for_cli(
    global: &GlobalArgs,
) -> Result<(WorkspaceStore, Localizer, WorkspaceKeyHandle), Box<dyn Error>> {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));
    let passphrase = passphrase_from_env();
    let handle = open_key_for_store(
        &store,
        &localizer,
        passphrase.as_deref().map(String::as_str),
    )?;
    Ok((store, localizer, handle))
}

fn passphrase_from_env() -> Option<Zeroizing<String>> {
    std::env::var("ADS_PASSPHRASE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
}

fn open_key_for_store(
    store: &WorkspaceStore,
    localizer: &Localizer,
    passphrase: Option<&str>,
) -> Result<WorkspaceKeyHandle, Box<dyn Error>> {
    open_workspace_key(store, passphrase, None)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))
}

/// Executes `angryscan secret <subcommand>`.
pub fn execute_secret(global: &GlobalArgs, args: SecretArgs) -> CmdResult {
    let passphrase = passphrase_from_env();
    execute_secret_with(
        global,
        args,
        passphrase.as_deref().map(String::as_str),
        std::io::stdin().is_terminal(),
    )
}

fn execute_secret_with(
    global: &GlobalArgs,
    args: SecretArgs,
    passphrase: Option<&str>,
    stdin_is_terminal: bool,
) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));

    match args.command {
        SecretCommand::Set {
            key,
            stdin,
            from_env,
        } => cmd_set(
            &store,
            global,
            &localizer,
            passphrase,
            &key,
            stdin,
            from_env.as_deref(),
            stdin_is_terminal,
        )?,
        SecretCommand::List => {
            let handle = open_key_for_store(&store, &localizer, passphrase)?;
            let vault_svc = SecretVaultService::from_key_handle(&store, &handle);
            cmd_list(&vault_svc, global, &localizer)?;
        }
        SecretCommand::Delete { key } => {
            let handle = open_key_for_store(&store, &localizer, passphrase)?;
            let vault_svc = SecretVaultService::from_key_handle(&store, &handle);
            cmd_delete(&vault_svc, global, &localizer, key)?;
        }
        SecretCommand::Rotate {
            new_key_file,
            update_config,
        } => {
            let handle = open_key_for_store(&store, &localizer, passphrase)?;
            let vault_svc = SecretVaultService::from_key_handle(&store, &handle);
            cmd_rotate(
                &vault_svc,
                &store,
                &handle,
                global,
                &localizer,
                new_key_file,
                update_config,
            )?;
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_set(
    store: &WorkspaceStore,
    global: &GlobalArgs,
    localizer: &Localizer,
    passphrase: Option<&str>,
    key: &str,
    stdin: bool,
    from_env: Option<&str>,
    stdin_is_terminal: bool,
) -> Result<(), Box<dyn Error>> {
    let (secret, handle) = if from_env.is_some() || stdin || !stdin_is_terminal || global.quiet {
        let secret = read_secret_input(key, stdin, from_env, global.quiet, stdin_is_terminal)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        let handle = open_key_for_store(store, localizer, passphrase)?;
        (secret, handle)
    } else {
        let handle = open_key_for_store(store, localizer, passphrase)?;
        if handle.key_source == KeySource::Ephemeral {
            return Err(localize_and_emit_app_hint(
                AppError::Vault(ads_app::SecretVaultError::EphemeralKeyForbidden),
                localizer,
            ));
        }
        let secret = read_secret_input(key, stdin, from_env, global.quiet, stdin_is_terminal)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        (secret, handle)
    };

    let vault_svc = SecretVaultService::from_key_handle(store, &handle);
    let meta = vault_svc
        .set(key, &secret)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

    if global.json {
        return print_json(&meta);
    }
    println!(
        "stored secret '{}' (created_at_ns={}, updated_at_ns={})",
        meta.key, meta.created_at_ns, meta.updated_at_ns
    );
    Ok(())
}

fn cmd_list(
    vault_svc: &SecretVaultService<'_>,
    global: &GlobalArgs,
    localizer: &Localizer,
) -> Result<(), Box<dyn Error>> {
    let entries = vault_svc
        .list()
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if global.json {
        return print_json(&entries);
    }
    if entries.is_empty() {
        println!("no secrets found");
        return Ok(());
    }
    println!("{:<32} {:<20} UPDATED_AT_NS", "KEY", "CREATED_AT_NS");
    for entry in &entries {
        println!(
            "{:<32} {:<20} {}",
            entry.key, entry.created_at_ns, entry.updated_at_ns
        );
    }
    Ok(())
}

fn cmd_delete(
    vault_svc: &SecretVaultService<'_>,
    global: &GlobalArgs,
    localizer: &Localizer,
    key: String,
) -> Result<(), Box<dyn Error>> {
    let deleted = vault_svc
        .delete(&key)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    if !deleted {
        return Err(localize_and_emit_app_hint(
            AppError::SecretNotFound { key },
            localizer,
        ));
    }
    if global.json {
        return print_json(&SecretDeletedJson { key, deleted: true });
    }
    println!("deleted secret '{key}'");
    Ok(())
}

fn cmd_rotate(
    vault_svc: &SecretVaultService<'_>,
    store: &WorkspaceStore,
    handle: &WorkspaceKeyHandle,
    global: &GlobalArgs,
    localizer: &Localizer,
    new_key_file: Option<PathBuf>,
    update_config: bool,
) -> Result<(), Box<dyn Error>> {
    let (report, config_updated) = if let Some(path) = new_key_file {
        let new_key = load_and_verify_key_file(&path)
            .map_err(|err| localize_and_emit_app_hint(AppError::Key(err), localizer))?;
        let report = vault_svc
            .rotate_key(&new_key, KeySource::ExplicitKeyFile)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

        if update_config {
            let mut cfg = store
                .load_or_default_config()
                .map_err(|err| localize_config_error(err, localizer))?;
            cfg.key_provider = KeyProviderSetting::KeyFile { path };
            store
                .save_config(&cfg)
                .map_err(|err| localize_config_error(err, localizer))?;
        }
        (report, update_config)
    } else {
        let report = vault_svc
            .rotate_key(&handle.master_key, handle.key_source)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        (report, false)
    };

    if global.json {
        return print_json(&SecretRotateJson {
            vault_existed: report.vault_existed,
            reencrypted_entries: report.reencrypted_entries,
            config_updated,
        });
    }
    println!(
        "rotated vault (vault_existed={} reencrypted_entries={} config_updated={})",
        report.vault_existed, report.reencrypted_entries, config_updated
    );
    Ok(())
}

fn read_secret_input(
    key: &str,
    from_stdin: bool,
    from_env: Option<&str>,
    quiet: bool,
    stdin_is_terminal: bool,
) -> Result<Zeroizing<String>, AppError> {
    if let Some(var) = from_env {
        let val = match std::env::var(var) {
            Ok(raw) => Zeroizing::new(raw),
            Err(std::env::VarError::NotPresent) => {
                return Err(AppError::CredentialRequired {
                    reference: format!("env:{var}"),
                    reason: format!("environment variable '{var}' is not set"),
                });
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(AppError::InvalidInput(format!(
                    "environment variable '{var}' is not valid UTF-8"
                )));
            }
        };
        if val.trim().is_empty() {
            return Err(AppError::CredentialRequired {
                reference: format!("env:{var}"),
                reason: format!("environment variable '{var}' is empty"),
            });
        }
        return Ok(val);
    }

    if from_stdin {
        return read_secret_from_reader(key, std::io::stdin().lock());
    }

    if stdin_is_terminal && !quiet {
        let raw = rpassword::prompt_password(format!("Enter secret '{key}': "))?;
        let mut secret = Zeroizing::new(raw);
        strip_one_trailing_newline(&mut secret);
        if secret.trim().is_empty() {
            return Err(AppError::CredentialRequired {
                reference: format!("vault:{key}"),
                reason: format!("empty secret entered for key '{key}'"),
            });
        }
        return Ok(secret);
    }

    Err(AppError::CredentialRequired {
        reference: format!("vault:{key}"),
        reason: String::from(
            "non-interactive or --quiet mode requires --stdin or --from-env <VAR>",
        ),
    })
}

fn read_secret_from_reader<R: Read>(key: &str, reader: R) -> Result<Zeroizing<String>, AppError> {
    let mut raw_bytes = Zeroizing::new(Vec::new());
    reader
        .take((MAX_SECRET_FILE_BYTES as u64) + 1)
        .read_to_end(&mut raw_bytes)?;

    if raw_bytes.len() > MAX_SECRET_FILE_BYTES {
        return Err(AppError::InvalidInput(format!(
            "secret input from stdin exceeds maximum {MAX_SECRET_FILE_BYTES} bytes"
        )));
    }

    let owned_bytes = std::mem::take(&mut *raw_bytes);
    let mut secret = match String::from_utf8(owned_bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(err) => {
            let _zeroize_on_err = Zeroizing::new(err.into_bytes());
            return Err(AppError::InvalidInput(String::from(
                "secret input from stdin is not valid UTF-8",
            )));
        }
    };

    strip_one_trailing_newline(&mut secret);
    if secret.trim().is_empty() {
        return Err(AppError::CredentialRequired {
            reference: format!("vault:{key}"),
            reason: String::from("stdin secret input is empty"),
        });
    }

    Ok(secret)
}

fn strip_one_trailing_newline(secret: &mut Zeroizing<String>) {
    let len = secret.len();
    if secret.ends_with("\r\n") {
        secret.truncate(len - 2);
    } else if secret.ends_with('\n') {
        secret.truncate(len - 1);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ads_app::secrets::MAX_SECRET_FILE_BYTES;
    use ads_app::{AppError, WorkspaceConfig, WorkspaceStore};
    use ads_config::KeyProviderSetting;
    use tempfile::TempDir;

    use super::{
        SecretArgs, SecretCommand, execute_secret_with, read_secret_from_reader, read_secret_input,
    };
    use crate::commands::common::{GlobalArgs, PackOverrideArgs};

    #[test]
    fn non_interactive_and_quiet_without_flags_fail_immediately_with_credential_required() {
        let err_non_tty = read_secret_input("db_pass", false, None, false, false)
            .expect_err("non-TTY without flags must fail");
        assert!(matches!(err_non_tty, AppError::CredentialRequired { .. }));

        let err_quiet = read_secret_input("db_pass", false, None, true, true)
            .expect_err("--quiet without flags must fail");
        assert!(matches!(err_quiet, AppError::CredentialRequired { .. }));
    }

    #[test]
    fn secret_set_non_tty_passphrase_workspace_returns_credential_required_before_key_open() {
        let tmp = TempDir::new().expect("tempdir");
        let ws_root = tmp.path().join("ws");
        let store = WorkspaceStore::portable(&ws_root);
        store.init_dirs().expect("init_dirs");
        store
            .save_config(&WorkspaceConfig {
                key_provider: KeyProviderSetting::Passphrase { meta_path: None },
                ..WorkspaceConfig::default()
            })
            .expect("save_config");

        let global = GlobalArgs {
            workspace: Some(ws_root.clone()),
            lang: Some(String::from("en")),
            ..GlobalArgs::default()
        };
        let args = SecretArgs {
            pack_opts: PackOverrideArgs::default(),
            command: SecretCommand::Set {
                key: String::from("s3_key"),
                stdin: false,
                from_env: None,
            },
        };

        let err = execute_secret_with(&global, args, None, false)
            .expect_err("non-TTY secret set without flags must return CredentialRequired");
        let msg = err.to_string();
        assert!(
            msg.contains("Credential required:"),
            "expected cli-error-credential-required, got: {msg}"
        );
        assert!(
            !msg.contains("passphrase"),
            "must not fail with MissingPassphrase before rejecting non-TTY input: {msg}"
        );

        let auto_root = tmp.path().join("auto_ws");
        let auto_store = WorkspaceStore::portable(&auto_root);
        auto_store.init_dirs().expect("init_dirs");
        let auto_global = GlobalArgs {
            workspace: Some(auto_root),
            lang: Some(String::from("en")),
            ..GlobalArgs::default()
        };
        let auto_args = SecretArgs {
            pack_opts: PackOverrideArgs::default(),
            command: SecretCommand::Set {
                key: String::from("s3_key"),
                stdin: false,
                from_env: None,
            },
        };
        let auto_err = execute_secret_with(&auto_global, auto_args, None, false)
            .expect_err("non-TTY secret set on Auto workspace must fail before creating key");
        assert!(auto_err.to_string().contains("Credential required:"));
        assert!(!auto_store.paths().keys_dir().join("master.key").exists());
    }

    #[test]
    fn stdin_reader_strips_single_newline_and_enforces_empty_and_size_limits() {
        let ok = read_secret_from_reader("k", Cursor::new(b"s3cr3t\r\n"))
            .expect("valid stdin secret");
        assert_eq!(ok.as_str(), "s3cr3t");

        let keep_inner = read_secret_from_reader("k", Cursor::new(b"line1\n\n"))
            .expect("only one trailing newline stripped");
        assert_eq!(keep_inner.as_str(), "line1\n");

        let empty = read_secret_from_reader("k", Cursor::new(b"  \n"))
            .expect_err("whitespace-only stdin must return CredentialRequired");
        assert!(matches!(empty, AppError::CredentialRequired { .. }));

        let max_ok = vec![b'x'; MAX_SECRET_FILE_BYTES];
        assert_eq!(
            read_secret_from_reader("k", Cursor::new(max_ok))
                .expect("exact 64 KiB allowed")
                .len(),
            MAX_SECRET_FILE_BYTES
        );

        let too_big = vec![b'x'; MAX_SECRET_FILE_BYTES + 1];
        let size_err = read_secret_from_reader("k", Cursor::new(too_big))
            .expect_err("over 64 KiB must fail");
        assert!(matches!(size_err, AppError::InvalidInput(_)));
    }
}

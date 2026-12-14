#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use ads_app::{
    AppError, KeySource, LedgerMasterKey, SecretVaultError, SecretVaultService, WorkspaceConfig,
    WorkspaceStore, open_workspace_key,
};
use ads_config::KeyProviderSetting;
use serde_json::Value;
use tempfile::TempDir;

fn angryscan_bin() -> &'static str {
    env!("CARGO_BIN_EXE_angryscan")
}

/// Runs `angryscan` in a subprocess completely isolated from the host user's
/// `HOME`, `XDG_*` directories, D-Bus session keyring, `ADS_PASSPHRASE`, and `ADS_WORKSPACE`.
fn run_isolated(
    tmp_root: &Path,
    ws: &Path,
    args: &[&str],
    extra_envs: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
) -> Output {
    run_isolated_with_removed_envs(tmp_root, ws, args, extra_envs, &[], stdin_bytes)
}

fn run_isolated_with_removed_envs(
    tmp_root: &Path,
    ws: &Path,
    args: &[&str],
    extra_envs: &[(&str, &str)],
    removed_envs: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Output {
    let home = tmp_root.join("isolated_home");
    let xdg_data = tmp_root.join("isolated_xdg_data");
    let xdg_config = tmp_root.join("isolated_xdg_config");
    fs::create_dir_all(&home).expect("create isolated HOME");
    fs::create_dir_all(&xdg_data).expect("create isolated XDG_DATA_HOME");
    fs::create_dir_all(&xdg_config).expect("create isolated XDG_CONFIG_HOME");

    let ws_str = ws.to_str().expect("utf8 workspace path");
    let mut cmd = Command::new(angryscan_bin());
    cmd.args(["--workspace", ws_str, "--lang", "en"])
        .args(args)
        .env("HOME", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("DBUS_SESSION_BUS_ADDRESS", "")
        .env_remove("ADS_PASSPHRASE")
        .env_remove("ADS_WORKSPACE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for k in removed_envs {
        cmd.env_remove(k);
    }

    for (k, v) in extra_envs {
        cmd.env(k, v);
    }

    if let Some(bytes) = stdin_bytes {
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn angryscan");
        child
            .stdin
            .as_mut()
            .expect("child stdin")
            .write_all(bytes)
            .expect("write child stdin");
        child.wait_with_output().expect("wait child output")
    } else {
        cmd.stdin(Stdio::null());
        cmd.output().expect("execute angryscan")
    }
}

fn assert_zero_leak(output: &Output, secrets: &[&str], context: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in secrets {
        assert!(
            !stdout.contains(secret),
            "{context}: stdout leaked secret value '{secret}': {stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "{context}: stderr leaked secret value '{secret}': {stderr}"
        );
    }
}

fn write_key_file(path: &Path, mode: u32) -> LedgerMasterKey {
    let key = LedgerMasterKey::generate().expect("generate master key");
    let mut hex_payload = format!("{}\n", hex::encode(key.as_bytes()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create key parent dir");
    }
    fs::write(path, hex_payload.as_bytes()).expect("write key file");
    hex_payload.clear();
    set_unix_mode(path, mode);
    key
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set unix permissions");
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}

fn assert_plaintext_rejected(tmp_root: &Path, ws: &Path, args: &[&str], leaked_token: &str) {
    let out = run_isolated(tmp_root, ws, args, &[], None);
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit code 1 for {args:?}, got {:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Plaintext secret rejected:"),
        "expected localized PlaintextSecretRejected for {args:?}, got: {stderr}"
    );
    assert_zero_leak(&out, &[leaked_token], &format!("rejected {args:?}"));
}

fn assert_credential_required_output(args: &[&str], out: &Output) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit code 1 for {args:?}, got {:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Credential required:"),
        "expected localized CredentialRequired for {args:?}, got: {stderr}"
    );
}

fn assert_credential_required(
    tmp_root: &Path,
    ws: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
) {
    let out = run_isolated(tmp_root, ws, args, envs, stdin_bytes);
    assert_credential_required_output(args, &out);
}

fn verify_connection_create_and_read(tmp_root: &Path, ws: &Path) {
    let create_out = run_isolated(
        tmp_root,
        ws,
        &[
            "connection",
            "create",
            "pg1",
            "--plugin",
            "org.angryscan.postgres",
            "--description",
            "Prod DB",
            "--param",
            "host=db",
            "--param",
            "port=5432",
            "--secret",
            "password=vault:pg_pass",
            "--secret",
            "auth.token=env:PG_TOK",
            "--json",
        ],
        &[],
        None,
    );
    assert_eq!(
        create_out.status.code(),
        Some(0),
        "connection create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let created_json: Value =
        serde_json::from_slice(&create_out.stdout).expect("parse create json");
    assert_eq!(created_json["id"], "pg1");
    assert_eq!(
        created_json["connection"]["plugin_id"],
        "org.angryscan.postgres"
    );
    assert_eq!(created_json["connection"]["description"], "Prod DB");
    assert_eq!(created_json["connection"]["config"]["host"], "db");
    assert_eq!(created_json["connection"]["config"]["port"], 5432);
    assert_eq!(
        created_json["connection"]["secrets"]["password"],
        "vault:pg_pass"
    );
    assert_eq!(
        created_json["connection"]["secrets"]["auth.token"],
        "env:PG_TOK"
    );
    assert!(ws.join("connections/pg1.toml").exists());

    let resolved_env_secret = "never_resolve_pg_tok_99";
    let list_out = run_isolated(
        tmp_root,
        ws,
        &["connection", "list", "--json"],
        &[("PG_TOK", resolved_env_secret)],
        None,
    );
    assert_eq!(list_out.status.code(), Some(0));
    assert_zero_leak(&list_out, &[resolved_env_secret], "connection list --json");
    let listed: Value = serde_json::from_slice(&list_out.stdout).expect("parse list json");
    let listed_arr = listed.as_array().expect("list json array");
    assert_eq!(listed_arr.len(), 1);
    assert_eq!(listed_arr[0]["id"], "pg1");
    assert_eq!(listed_arr[0]["secrets"]["password"], "vault:pg_pass");
    assert_eq!(listed_arr[0]["secrets"]["auth.token"], "env:PG_TOK");

    let show_out = run_isolated(
        tmp_root,
        ws,
        &["connection", "show", "pg1", "--json"],
        &[("PG_TOK", resolved_env_secret)],
        None,
    );
    assert_eq!(show_out.status.code(), Some(0));
    assert_zero_leak(&show_out, &[resolved_env_secret], "connection show --json");
    let shown: Value = serde_json::from_slice(&show_out.stdout).expect("parse show json");
    assert_eq!(shown["id"], "pg1");
    assert_eq!(shown["secrets"]["password"], "vault:pg_pass");
    assert_eq!(shown["secrets"]["auth.token"], "env:PG_TOK");
}

fn verify_connection_config_json(tmp_root: &Path, ws: &Path) {
    let inline_out = run_isolated(
        tmp_root,
        ws,
        &[
            "connection",
            "create",
            "pg_inline",
            "--plugin",
            "org.angryscan.postgres",
            "--config-json",
            r#"{"host":"db-inline","tls":{"enabled":true}}"#,
            "--param",
            "port=5433",
            "--json",
        ],
        &[],
        None,
    );
    assert_eq!(
        inline_out.status.code(),
        Some(0),
        "inline --config-json failed: {}",
        String::from_utf8_lossy(&inline_out.stderr)
    );
    let inline_json: Value = serde_json::from_slice(&inline_out.stdout).expect("parse inline json");
    assert_eq!(inline_json["connection"]["config"]["host"], "db-inline");
    assert_eq!(inline_json["connection"]["config"]["port"], 5433);
    assert_eq!(inline_json["connection"]["config"]["tls"]["enabled"], true);

    let cfg_file = tmp_root.join("conn_cfg.json");
    fs::write(&cfg_file, r#"{"host":"db-file","tags":["prod"]}"#).expect("write cfg_file");
    let at_cfg = format!("@{}", cfg_file.display());
    let file_out = run_isolated(
        tmp_root,
        ws,
        &[
            "connection",
            "create",
            "pg_file",
            "--plugin",
            "org.angryscan.postgres",
            "--config-json",
            &at_cfg,
            "--json",
        ],
        &[],
        None,
    );
    assert_eq!(
        file_out.status.code(),
        Some(0),
        "@file --config-json failed: {}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let file_json: Value = serde_json::from_slice(&file_out.stdout).expect("parse @file json");
    assert_eq!(file_json["connection"]["config"]["host"], "db-file");
    assert_eq!(file_json["connection"]["config"]["tags"][0], "prod");
}

fn verify_connection_rejections_and_delete(tmp_root: &Path, ws: &Path) {
    let rejection_cases: [(&str, &[&str], &str); 5] = [
        (
            "bad_raw",
            &[
                "connection",
                "create",
                "bad_raw",
                "--plugin",
                "org.angryscan.postgres",
                "--secret",
                "password=raw_secret_val_1",
            ],
            "raw_secret_val_1",
        ),
        (
            "bad_uri",
            &[
                "connection",
                "create",
                "bad_uri",
                "--plugin",
                "org.angryscan.s3",
                "--param",
                "url=https://tok_uri_secret@host/b",
            ],
            "tok_uri_secret",
        ),
        (
            "bad_dsn",
            &[
                "connection",
                "create",
                "bad_dsn",
                "--plugin",
                "org.angryscan.postgres",
                "--param",
                "dsn=host=db password=raw_dsn_secret",
            ],
            "raw_dsn_secret",
        ),
        (
            "bad_json_uri",
            &[
                "connection",
                "create",
                "bad_json_uri",
                "--plugin",
                "org.angryscan.s3",
                "--config-json",
                r#"{"endpoint":"https://user:json_uri_secret@host/b"}"#,
            ],
            "json_uri_secret",
        ),
        (
            "bad_json_dsn",
            &[
                "connection",
                "create",
                "bad_json_dsn",
                "--plugin",
                "org.angryscan.postgres",
                "--config-json",
                r#"{"dsn":"host=db password=json_dsn_secret"}"#,
            ],
            "json_dsn_secret",
        ),
    ];

    for (id, args, secret) in rejection_cases {
        assert_plaintext_rejected(tmp_root, ws, args, secret);
        assert!(!ws.join("connections").join(format!("{id}.toml")).exists());
    }

    let del_out = run_isolated(tmp_root, ws, &["connection", "delete", "pg1"], &[], None);
    assert_eq!(del_out.status.code(), Some(0));
    assert!(!ws.join("connections/pg1.toml").exists());

    let del_missing = run_isolated(tmp_root, ws, &["connection", "delete", "pg1"], &[], None);
    assert_eq!(del_missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&del_missing.stderr)
            .contains("Connection profile 'pg1' was not found."),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&del_missing.stderr)
    );
}

#[test]
fn connection_crud_and_plaintext_secret_rejections() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");

    verify_connection_create_and_read(tmp.path(), &ws);
    verify_connection_config_json(tmp.path(), &ws);
    verify_connection_rejections_and_delete(tmp.path(), &ws);
}

fn verify_secret_set_and_list(tmp_root: &Path, ws: &Path, pg_secret: &str, env_secret: &str) {
    let empty_list = run_isolated(tmp_root, ws, &["secret", "list", "--json"], &[], None);
    assert_eq!(empty_list.status.code(), Some(0));
    let empty_json: Value =
        serde_json::from_slice(&empty_list.stdout).expect("parse empty secret list");
    assert_eq!(empty_json, serde_json::json!([]));
    assert!(!ws.join("secrets/vault.enc").exists());

    let set_stdin = run_isolated(
        tmp_root,
        ws,
        &["secret", "set", "pg_pass", "--stdin"],
        &[],
        Some(format!("{pg_secret}\n").as_bytes()),
    );
    assert_eq!(
        set_stdin.status.code(),
        Some(0),
        "secret set --stdin failed: {}",
        String::from_utf8_lossy(&set_stdin.stderr)
    );
    assert_zero_leak(&set_stdin, &[pg_secret], "secret set --stdin");

    let set_stdin_json = run_isolated(
        tmp_root,
        ws,
        &["secret", "set", "pg_pass", "--stdin", "--json"],
        &[],
        Some(format!("{pg_secret}\n").as_bytes()),
    );
    assert_eq!(set_stdin_json.status.code(), Some(0));
    assert_zero_leak(&set_stdin_json, &[pg_secret], "secret set --stdin --json");

    let set_env = run_isolated(
        tmp_root,
        ws,
        &["secret", "set", "env_tok", "--from-env", "PG_ENV_TOK"],
        &[("PG_ENV_TOK", env_secret)],
        None,
    );
    assert_eq!(
        set_env.status.code(),
        Some(0),
        "secret set --from-env failed: {}",
        String::from_utf8_lossy(&set_env.stderr)
    );
    assert_zero_leak(&set_env, &[env_secret], "secret set --from-env");

    let set_env_json = run_isolated(
        tmp_root,
        ws,
        &[
            "secret",
            "set",
            "env_tok",
            "--from-env",
            "PG_ENV_TOK",
            "--json",
        ],
        &[("PG_ENV_TOK", env_secret)],
        None,
    );
    assert_eq!(set_env_json.status.code(), Some(0));
    assert_zero_leak(&set_env_json, &[env_secret], "secret set --from-env --json");

    let list_text = run_isolated(tmp_root, ws, &["secret", "list"], &[], None);
    assert_eq!(list_text.status.code(), Some(0));
    assert_zero_leak(&list_text, &[pg_secret, env_secret], "secret list");
    let list_stdout = String::from_utf8_lossy(&list_text.stdout);
    assert!(list_stdout.contains("pg_pass"));
    assert!(list_stdout.contains("env_tok"));

    let list_json_out = run_isolated(tmp_root, ws, &["secret", "list", "--json"], &[], None);
    assert_eq!(list_json_out.status.code(), Some(0));
    assert_zero_leak(
        &list_json_out,
        &[pg_secret, env_secret],
        "secret list --json",
    );
    let list_json: Value =
        serde_json::from_slice(&list_json_out.stdout).expect("parse secret list json");
    let entries = list_json.as_array().expect("entries array");
    let mut keys = Vec::with_capacity(entries.len());
    for entry in entries {
        let key = entry["key"].as_str().expect("key str");
        keys.push(key);
        assert!(entry["created_at_ns"].as_u64().is_some());
        assert!(entry["updated_at_ns"].as_u64().is_some());
    }
    keys.sort_unstable();
    assert_eq!(keys, ["env_tok", "pg_pass"]);
}

fn verify_secret_rejections_and_delete(tmp_root: &Path, ws: &Path) {
    let positional_err = run_isolated(tmp_root, ws, &["secret", "set", "k", "raw_val"], &[], None);
    assert_eq!(positional_err.status.code(), Some(2));

    for empty_stdin in [b"".as_slice(), b"\n", b"   \n"] {
        assert_credential_required(
            tmp_root,
            ws,
            &["secret", "set", "empty_k", "--stdin"],
            &[],
            Some(empty_stdin),
        );
    }
    assert_credential_required(
        tmp_root,
        ws,
        &["secret", "set", "empty_env_k", "--from-env", "EMPTY_TOK"],
        &[("EMPTY_TOK", "")],
        None,
    );
    assert_credential_required(
        tmp_root,
        ws,
        &["secret", "set", "ws_env_k", "--from-env", "WS_TOK"],
        &[("WS_TOK", "   ")],
        None,
    );
    let missing_env_args = [
        "secret",
        "set",
        "missing_env_k",
        "--from-env",
        "ADS_TEST_UNSET_SECRET_TOK",
    ];
    let missing_env_out = run_isolated_with_removed_envs(
        tmp_root,
        ws,
        &missing_env_args,
        &[],
        &["ADS_TEST_UNSET_SECRET_TOK"],
        None,
    );
    assert_credential_required_output(&missing_env_args, &missing_env_out);
    assert_credential_required(tmp_root, ws, &["secret", "set", "s3_key"], &[], Some(b""));

    let del_ok = run_isolated(tmp_root, ws, &["secret", "delete", "env_tok"], &[], None);
    assert_eq!(del_ok.status.code(), Some(0));

    let del_missing = run_isolated(tmp_root, ws, &["secret", "delete", "env_tok"], &[], None);
    assert_eq!(del_missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&del_missing.stderr)
            .contains("Secret 'env_tok' was not found in secrets/vault.enc.")
    );
}

fn verify_secret_rotation(
    tmp_root: &Path,
    ws: &Path,
    store: &WorkspaceStore,
    old_key: LedgerMasterKey,
    pg_secret: &str,
) {
    let new_key_path = tmp_root.join("new_master.key");
    let _new_key = write_key_file(&new_key_path, 0o600);
    let new_key_str = new_key_path.to_str().expect("utf8 new key path");

    let rotate_out = run_isolated(
        tmp_root,
        ws,
        &[
            "secret",
            "rotate",
            "--new-key-file",
            new_key_str,
            "--update-config",
            "--json",
        ],
        &[],
        None,
    );
    assert_eq!(
        rotate_out.status.code(),
        Some(0),
        "secret rotate failed: {}",
        String::from_utf8_lossy(&rotate_out.stderr)
    );
    assert_zero_leak(&rotate_out, &[pg_secret], "secret rotate --json");
    let rotate_json: Value = serde_json::from_slice(&rotate_out.stdout).expect("parse rotate json");
    assert_eq!(rotate_json["vault_existed"], true);
    assert_eq!(rotate_json["reencrypted_entries"], 1);
    assert_eq!(rotate_json["config_updated"], true);

    let updated_cfg = store.load_or_default_config().expect("load updated config");
    assert_eq!(
        updated_cfg.key_provider,
        KeyProviderSetting::KeyFile { path: new_key_path }
    );

    let new_handle = open_workspace_key(store, None, None).expect("open new workspace key");
    let new_vault = SecretVaultService::from_key_handle(store, &new_handle);
    let decrypted = new_vault
        .get("pg_pass")
        .expect("get pg_pass with new key")
        .expect("pg_pass must exist");
    assert_eq!(decrypted.as_str(), pg_secret);

    let old_vault = SecretVaultService::new(store, old_key, KeySource::ExplicitKeyFile);
    let mismatch_err = old_vault
        .get("pg_pass")
        .expect_err("old key must fail with KeyMismatch");
    assert!(
        matches!(
            mismatch_err,
            AppError::Vault(SecretVaultError::KeyMismatch { .. })
        ),
        "expected KeyMismatch under old key, got: {mismatch_err:?}"
    );

    #[cfg(unix)]
    {
        let insecure_key_path = tmp_root.join("insecure_master.key");
        let _insecure_key = write_key_file(&insecure_key_path, 0o644);
        let cfg_before = fs::read(store.paths().config_file()).expect("read config before");

        let bad_rotate = run_isolated(
            tmp_root,
            ws,
            &[
                "secret",
                "rotate",
                "--new-key-file",
                insecure_key_path.to_str().expect("utf8 path"),
                "--update-config",
            ],
            &[],
            None,
        );
        assert_eq!(bad_rotate.status.code(), Some(1));
        let bad_rotate_stderr = String::from_utf8_lossy(&bad_rotate.stderr);
        assert!(
            bad_rotate_stderr
                .to_ascii_lowercase()
                .contains("insecure permissions"),
            "expected insecure permissions error, got: {bad_rotate_stderr}"
        );
        let cfg_after = fs::read(store.paths().config_file()).expect("read config after");
        assert_eq!(cfg_before, cfg_after, "config.toml must remain untouched");
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn verify_secret_ephemeral_rejected(tmp_root: &Path) {
    let ephemeral_ws = tmp_root.join("ephemeral_ws");
    let eph_store = WorkspaceStore::portable(&ephemeral_ws);
    eph_store.init_dirs().expect("init ephemeral ws");
    eph_store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::Auto {
                allow_disk_key_fallback: false,
                disk_key_path: None,
                workspace_id: None,
            },
            ..WorkspaceConfig::default()
        })
        .expect("save ephemeral config");

    let eph_out = run_isolated(
        tmp_root,
        &ephemeral_ws,
        &["secret", "set", "eph_key", "--stdin"],
        &[],
        Some(b"ephemeral_secret_val\n"),
    );
    assert_eq!(
        eph_out.status.code(),
        Some(1),
        "ephemeral vault mutation must fail with exit 1, stderr={}",
        String::from_utf8_lossy(&eph_out.stderr)
    );
    let eph_stderr = String::from_utf8_lossy(&eph_out.stderr);
    assert!(
        eph_stderr.contains("ephemeral key"),
        "expected cli-error-ephemeral-vault, got: {eph_stderr}"
    );
    assert_zero_leak(&eph_out, &["ephemeral_secret_val"], "ephemeral secret set");
    assert!(!ephemeral_ws.join("secrets/vault.enc").exists());
}

#[test]
fn secret_vault_cli_lifecycle_zero_leak_rejections_and_rotation() {
    let tmp = TempDir::new().expect("tempdir");

    // Fresh Auto workspace without vault.enc, config.toml, or .adspack -> secret list --json is []
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let fresh_auto_ws = tmp.path().join("fresh_auto_ws");
        let fresh_auto_list = run_isolated(
            tmp.path(),
            &fresh_auto_ws,
            &["secret", "list", "--json"],
            &[],
            None,
        );
        assert_eq!(fresh_auto_list.status.code(), Some(0));
        let fresh_auto_json: Value =
            serde_json::from_slice(&fresh_auto_list.stdout).expect("parse fresh auto list");
        assert_eq!(fresh_auto_json, serde_json::json!([]));
    }

    let ws = tmp.path().join("ws");
    let old_key_path = tmp.path().join("old_master.key");
    let old_key = write_key_file(&old_key_path, 0o600);

    let store = WorkspaceStore::portable(&ws);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::KeyFile { path: old_key_path },
            ..WorkspaceConfig::default()
        })
        .expect("save config with KeyFile");

    let pg_secret = "s3cr3t_pg_val";
    let env_secret = "t_99_secret_val";
    verify_secret_set_and_list(tmp.path(), &ws, pg_secret, env_secret);
    verify_secret_rejections_and_delete(tmp.path(), &ws);
    verify_secret_rotation(tmp.path(), &ws, &store, old_key, pg_secret);
    #[cfg(all(unix, not(target_os = "macos")))]
    verify_secret_ephemeral_rejected(tmp.path());
}

fn verify_job_connection_crud(tmp_root: &Path, ws: &Path) {
    let bad_mix = run_isolated(
        tmp_root,
        ws,
        &[
            "job",
            "create",
            "bad_mix",
            "--path",
            "/tmp",
            "--connection",
            "s3_conn",
        ],
        &[],
        None,
    );
    assert_eq!(bad_mix.status.code(), Some(2));
    assert!(!ws.join("jobs/bad_mix.toml").exists());

    let create_job = run_isolated(
        tmp_root,
        ws,
        &["job", "create", "nightly_s3", "--connection", "s3_conn"],
        &[],
        None,
    );
    assert_eq!(
        create_job.status.code(),
        Some(0),
        "job create --connection failed: {}",
        String::from_utf8_lossy(&create_job.stderr)
    );

    let show_job = run_isolated(tmp_root, ws, &["job", "show", "nightly_s3"], &[], None);
    assert_eq!(show_job.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&show_job.stdout).contains("connection_id: s3_conn"));

    let show_job_json = run_isolated(
        tmp_root,
        ws,
        &["job", "show", "nightly_s3", "--json"],
        &[],
        None,
    );
    assert_eq!(show_job_json.status.code(), Some(0));
    let job_val: Value =
        serde_json::from_slice(&show_job_json.stdout).expect("parse job show json");
    assert_eq!(job_val["id"], "nightly_s3");
    assert_eq!(job_val["connection_id"], "s3_conn");
    assert_eq!(job_val["targets"], serde_json::json!([]));

    let list_job = run_isolated(tmp_root, ws, &["job", "list"], &[], None);
    assert_eq!(list_job.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list_job.stdout);
    assert!(list_stdout.contains("nightly_s3"));
    assert!(list_stdout.contains("s3_conn"));
}

fn verify_scan_job_pre_open_checks(tmp_root: &Path, ws: &Path) {
    let scan_missing_conn = run_isolated(tmp_root, ws, &["scan", "--job", "nightly_s3"], &[], None);
    assert_eq!(scan_missing_conn.status.code(), Some(1));
    let missing_stderr = String::from_utf8_lossy(&scan_missing_conn.stderr);
    assert!(
        missing_stderr.contains("Connection profile 's3_conn' was not found."),
        "expected ConnectionNotFound, got: {missing_stderr}"
    );
    assert!(!missing_stderr.contains(".adspack"));
    assert!(!missing_stderr.contains("passphrase"));

    let create_conn = run_isolated(
        tmp_root,
        ws,
        &[
            "connection",
            "create",
            "s3_conn",
            "--plugin",
            "org.angryscan.s3",
        ],
        &[],
        None,
    );
    assert_eq!(create_conn.status.code(), Some(0));

    let scan_conn = run_isolated(tmp_root, ws, &["scan", "--job", "nightly_s3"], &[], None);
    assert_eq!(scan_conn.status.code(), Some(1));
    let conn_stderr = String::from_utf8_lossy(&scan_conn.stderr);
    assert!(
        conn_stderr.contains(
            "Connector 'org.angryscan.s3' required by connection 's3_conn' is not installed."
        ),
        "expected ConnectorNotInstalled, got: {conn_stderr}"
    );
    assert!(!conn_stderr.contains(".adspack"));
    assert!(!conn_stderr.contains("passphrase"));

    for extra in ["/tmp", "--stdin"] {
        let mix_out = run_isolated(
            tmp_root,
            ws,
            &["scan", "--job", "nightly_s3", extra],
            &[],
            None,
        );
        assert_eq!(mix_out.status.code(), Some(1));
        let mix_stderr = String::from_utf8_lossy(&mix_out.stderr);
        assert!(
            mix_stderr.contains("cannot combine"),
            "expected pre-open combine rejection for '{extra}', got: {mix_stderr}"
        );
        assert!(!mix_stderr.contains(".adspack"));
        assert!(!mix_stderr.contains("passphrase"));
    }
}

#[test]
fn job_connection_and_scan_job_pre_open_checks() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");

    // Workspace has NO .adspack files and Passphrase mode WITHOUT ADS_PASSPHRASE
    let store = WorkspaceStore::portable(&ws);
    store.init_dirs().expect("init_dirs");
    store
        .save_config(&WorkspaceConfig {
            key_provider: KeyProviderSetting::Passphrase { meta_path: None },
            ..WorkspaceConfig::default()
        })
        .expect("save passphrase config");

    verify_job_connection_crud(tmp.path(), &ws);
    verify_scan_job_pre_open_checks(tmp.path(), &ws);
}

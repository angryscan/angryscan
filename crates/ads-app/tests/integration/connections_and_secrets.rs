use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use ads_app::secrets::MAX_SECRET_FILE_BYTES;
use ads_app::{
    AppError, ConnectionConfig, ConnectionService, InMemoryKeystoreBackend, KeySource,
    LedgerMasterKey, NonInteractivePromptProvider, ReadPlan, SCAN_SPEC_FILE_NAME,
    SCAN_SPEC_SCHEMA_VERSION, ScanLifecycleState, ScanProfileConfig, ScanSource, ScanSpec,
    ScanSpecSource, ScanTrigger, SecretPromptProvider, SecretRef, SecretResolver, SecretVaultError,
    SecretVaultService, StartScanOptions, Workspace, WorkspaceOpenOptions, WorkspaceStore,
    open_workspace_key, start_scan, zeroize_json_value,
};
use ads_config::CONFIG_SCHEMA_VERSION;
use ads_flow::{DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject};
use ads_plugin::ConfigSchema;
use serde_json::{Value, json};
use tempfile::TempDir;
use zeroize::Zeroizing;

struct EmptyCustomSource;

impl DataSource for EmptyCustomSource {
    fn source_id(&self) -> &'static str {
        "custom-test"
    }

    fn discover(
        &self,
        _cancel: &dyn Fn() -> bool,
        _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        Ok(())
    }

    fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        Err(DataSourceError::Io(String::from("no objects")))
    }
}

struct StaticPromptProvider {
    value: &'static str,
}

impl SecretPromptProvider for StaticPromptProvider {
    fn prompt_secret(
        &self,
        connection_id: &str,
        field: &str,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, AppError> {
        assert_eq!(connection_id, "conn-prompt");
        assert_eq!(field, "auth.api_key");
        assert_eq!(*reference, SecretRef::Prompt);
        Ok(Zeroizing::new(self.value.to_owned()))
    }
}

fn open_empty_workspace(ws_dir: &std::path::Path) -> Workspace {
    let mut opts = WorkspaceOpenOptions::portable(ws_dir);
    opts.init_dirs = true;
    opts.pack_discovery.env_packs_dir_override = Some(None);
    opts.pack_discovery.binary_packs_dir_override = Some(None);
    Workspace::open_with_keystore(opts, Box::new(InMemoryKeystoreBackend::new()))
        .expect("open workspace without packs")
}

fn set_owner_only_if_unix(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn assert_zero_leak_key_debug(debug_str: &str, key_bytes: &[u8; 32], expect_redacted_marker: bool) {
    if expect_redacted_marker {
        assert!(
            debug_str.contains("[REDACTED]"),
            "expected [REDACTED] marker in Debug output: {debug_str}"
        );
    }
    let key_hex = hex::encode(key_bytes);
    let key_bytes_debug = format!("{key_bytes:?}");
    assert!(
        !debug_str.contains(&key_hex),
        "master key hex leaked in Debug output: {debug_str}"
    );
    assert!(
        !debug_str.contains(&key_bytes_debug),
        "master key bytes leaked in Debug output: {debug_str}"
    );
}

fn recursive_connector_schema() -> ConfigSchema {
    ConfigSchema::from_value(json!({
        "type": "object",
        "properties": {
            "url": { "type": "string" },
            "auth": {
                "type": "object",
                "properties": {
                    "username": { "type": "string" },
                    "api_key": {
                        "type": "string",
                        "x-ads-widget": "secret"
                    }
                },
                "required": ["username", "api_key"]
            },
            "proxy": {
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "pass": {
                        "type": "string",
                        "x-ads-widget": "password"
                    }
                },
                "required": ["host", "pass"]
            }
        },
        "required": ["url", "auth", "proxy"]
    }))
    .expect("valid recursive connector schema")
}

#[test]
fn secret_vault_service_operates_without_packs_or_profiles_and_lists_metadata_only() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("fresh_ws"));

    assert!(!store.paths().packs_dir().exists());
    assert!(!store.paths().profiles_dir().exists());

    let keystore = InMemoryKeystoreBackend::new();
    let key_handle = open_workspace_key(&store, None, Some(&keystore))
        .expect("open_workspace_key without packs/profiles");
    assert_eq!(key_handle.key_source, KeySource::OsKeystore);
    assert!(!store.paths().packs_dir().exists());
    assert!(!store.paths().profiles_dir().exists());

    let vault = SecretVaultService::from_key_handle(&store, &key_handle);

    // Fresh vault without vault.enc on disk.
    assert_eq!(vault.list().expect("list empty vault"), Vec::new());
    assert!(!vault.contains("db_pass").expect("contains absent"));
    assert!(vault.get("db_pass").expect("get absent").is_none());
    assert!(!vault.delete("db_pass").expect("delete absent"));

    let secret_db = "s3cr3t-db-password-!@#";
    let secret_api = "s3cr3t-api-token-xyz";
    vault.set("db_pass", secret_db).expect("set db_pass");
    vault.set("api_token", secret_api).expect("set api_token");

    assert!(vault.contains("db_pass").expect("contains db_pass"));
    assert!(vault.contains("api_token").expect("contains api_token"));
    assert_eq!(
        vault
            .get("db_pass")
            .expect("get db_pass")
            .as_deref()
            .map(String::as_str),
        Some(secret_db)
    );
    assert_eq!(
        vault
            .get("api_token")
            .expect("get api_token")
            .as_deref()
            .map(String::as_str),
        Some(secret_api)
    );

    let entries = vault.list().expect("list entries");
    assert_eq!(entries.len(), 2);
    let keys: Vec<&str> = entries.iter().map(|e| e.key.as_str()).collect();
    assert!(keys.contains(&"db_pass"));
    assert!(keys.contains(&"api_token"));

    let meta_json = serde_json::to_string(&entries).expect("serialize metadata");
    let meta_debug = format!("{entries:?}");
    let key_handle_debug = format!("{key_handle:?}");
    let vault_debug = format!("{vault:?}");
    assert_zero_leak_key_debug(&key_handle_debug, key_handle.master_key.as_bytes(), true);
    assert_zero_leak_key_debug(&vault_debug, key_handle.master_key.as_bytes(), true);
    for rendered in [&meta_json, &meta_debug, &key_handle_debug, &vault_debug] {
        assert!(!rendered.contains(secret_db), "secret leaked: {rendered}");
        assert!(!rendered.contains(secret_api), "secret leaked: {rendered}");
    }

    // Key rotation re-encrypts entries and invalidates the old key.
    let new_key = LedgerMasterKey::generate().expect("generate new master key");
    let report = vault
        .rotate_key(&new_key, KeySource::ExplicitKeyFile)
        .expect("rotate_key");
    assert!(report.vault_existed);
    assert_eq!(report.reencrypted_entries, 2);

    assert!(matches!(
        vault.get("db_pass"),
        Err(AppError::Vault(SecretVaultError::KeyMismatch { .. }))
    ));

    let rotated = SecretVaultService::new(&store, new_key, KeySource::ExplicitKeyFile);
    assert_eq!(
        rotated
            .get("db_pass")
            .expect("get after rotate")
            .as_deref()
            .map(String::as_str),
        Some(secret_db)
    );
    assert_eq!(
        rotated
            .get("api_token")
            .expect("get api_token after rotate")
            .as_deref()
            .map(String::as_str),
        Some(secret_api)
    );

    assert!(rotated.delete("db_pass").expect("delete db_pass"));
    assert!(!rotated.contains("db_pass").expect("contains after delete"));
    assert!(!rotated.delete("db_pass").expect("delete already deleted"));
    assert_eq!(rotated.list().expect("list after delete").len(), 1);
}

#[test]
fn secret_resolver_handles_vault_env_and_prompt_edge_cases() {
    let tmp = TempDir::new().expect("tempdir");
    let store = WorkspaceStore::portable(tmp.path().join("ws_resolver"));
    let keystore = InMemoryKeystoreBackend::new();
    let handle = open_workspace_key(&store, None, Some(&keystore)).expect("open key");
    let vault = SecretVaultService::from_key_handle(&store, &handle);
    vault.set("stored_key", "vault-secret-val").expect("set");

    let env_map: Arc<BTreeMap<String, String>> = Arc::new(BTreeMap::from([
        (String::from("VALID_VAR"), String::from("env-secret-val")),
        (String::from("EMPTY_VAR"), String::new()),
        (String::from("SPACES_VAR"), String::from("   ")),
    ]));
    let env_lookup_map = Arc::clone(&env_map);

    // 1. vault:<key> without vault returns CredentialRequired.
    let no_vault_resolver = SecretResolver::new();
    let no_vault_err = no_vault_resolver
        .resolve(
            "conn-1",
            "auth.api_key",
            &SecretRef::Vault {
                key: String::from("stored_key"),
            },
        )
        .expect_err("vault without attached service must fail");
    assert!(matches!(no_vault_err, AppError::CredentialRequired { .. }));

    // 2. vault:<key> with vault resolves present key and returns SecretNotFound for missing key.
    let resolver = SecretResolver::new()
        .with_vault(vault)
        .with_env_lookup(move |k| env_lookup_map.get(k).cloned());

    assert_eq!(
        resolver
            .resolve(
                "conn-1",
                "auth.api_key",
                &SecretRef::Vault {
                    key: String::from("stored_key"),
                },
            )
            .expect("resolve vault key")
            .as_str(),
        "vault-secret-val"
    );
    let missing_err = resolver
        .resolve(
            "conn-1",
            "auth.api_key",
            &SecretRef::Vault {
                key: String::from("missing_key"),
            },
        )
        .expect_err("missing vault key must fail with SecretNotFound");
    assert!(matches!(
        missing_err,
        AppError::SecretNotFound { ref key } if key == "missing_key"
    ));

    // 3. env:<VAR> resolves non-empty and rejects missing, empty "", and whitespace-only "   ".
    assert_eq!(
        resolver
            .resolve(
                "conn-1",
                "proxy.pass",
                &SecretRef::Env {
                    var: String::from("VALID_VAR"),
                },
            )
            .expect("resolve VALID_VAR")
            .as_str(),
        "env-secret-val"
    );
    for bad_var in ["ABSENT_VAR", "EMPTY_VAR", "SPACES_VAR"] {
        let err = resolver
            .resolve(
                "conn-1",
                "proxy.pass",
                &SecretRef::Env {
                    var: bad_var.to_owned(),
                },
            )
            .expect_err("missing/empty/blank env must fail");
        assert!(matches!(err, AppError::CredentialRequired { .. }));
    }

    // 4. prompt with NonInteractivePromptProvider fails immediately; custom provider resolves.
    let prompt_err = resolver
        .resolve("conn-prompt", "auth.api_key", &SecretRef::Prompt)
        .expect_err("default non-interactive prompt must fail");
    assert!(matches!(prompt_err, AppError::CredentialRequired { .. }));

    let direct_err = NonInteractivePromptProvider
        .prompt_secret("conn-prompt", "auth.api_key", &SecretRef::Prompt)
        .expect_err("NonInteractivePromptProvider must fail");
    assert!(matches!(direct_err, AppError::CredentialRequired { .. }));

    let prompt_provider = StaticPromptProvider {
        value: "interactive-secret",
    };
    let interactive = SecretResolver::new().with_prompt_provider(&prompt_provider);
    assert_eq!(
        interactive
            .resolve("conn-prompt", "auth.api_key", &SecretRef::Prompt)
            .expect("custom prompt provider")
            .as_str(),
        "interactive-secret"
    );
}

#[cfg(unix)]
#[test]
fn secret_resolver_file_enforces_unix_permissions_and_group_readable_flag() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let secret_path = tmp.path().join("secret_tok.txt");
    fs::write(&secret_path, "token-from-file\r\n").expect("write secret file");

    let strict = SecretResolver::new();
    let permissive = SecretResolver::new().with_allow_group_readable_secret_files(true);
    assert!(!strict.allow_group_readable_secret_files());
    assert!(permissive.allow_group_readable_secret_files());

    let file_ref = SecretRef::File {
        path: secret_path.to_string_lossy().into_owned(),
    };

    // 0o644 and 0o650 rejected in BOTH strict and permissive modes.
    for mode in [0o644, 0o650] {
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(mode)).expect("chmod");
        assert!(
            matches!(
                strict.resolve("c1", "tok", &file_ref),
                Err(AppError::Vault(
                    SecretVaultError::InsecurePermissions { .. }
                ))
            ),
            "strict mode must reject {mode:04o}"
        );
        assert!(
            matches!(
                permissive.resolve("c1", "tok", &file_ref),
                Err(AppError::Vault(
                    SecretVaultError::InsecurePermissions { .. }
                ))
            ),
            "permissive mode must reject {mode:04o}"
        );
    }

    // 0o640 rejected when allow_group_readable_secret_files = false, accepted when true.
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o640)).expect("chmod 0640");
    assert!(matches!(
        strict.resolve("c1", "tok", &file_ref),
        Err(AppError::Vault(
            SecretVaultError::InsecurePermissions { .. }
        ))
    ));
    assert_eq!(
        permissive
            .resolve("c1", "tok", &file_ref)
            .expect("0640 allowed when group readable enabled")
            .as_str(),
        "token-from-file"
    );

    // 0o600 accepted in strict mode.
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    assert_eq!(
        strict
            .resolve("c1", "tok", &file_ref)
            .expect("0600 secret")
            .as_str(),
        "token-from-file"
    );
}

#[test]
fn secret_resolver_file_trims_newline_expands_tilde_and_rejects_blank() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    fs::create_dir_all(&home_dir).expect("mkdir home");
    let secret_path = home_dir.join("secret_tok.txt");
    fs::write(&secret_path, "token-from-file\r\n").expect("write secret file");
    set_owner_only_if_unix(&secret_path);

    let home_str = home_dir.to_string_lossy().into_owned();
    let resolver = SecretResolver::new().with_env_lookup(move |k| {
        if k == "HOME" {
            Some(home_str.clone())
        } else {
            None
        }
    });

    assert_eq!(
        resolver
            .resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: String::from("~/secret_tok.txt"),
                },
            )
            .expect("tilde secret")
            .as_str(),
        "token-from-file"
    );

    let lf_path = tmp.path().join("lf.txt");
    fs::write(&lf_path, "lf-secret\n\n").expect("write lf_path");
    set_owner_only_if_unix(&lf_path);
    assert_eq!(
        resolver
            .resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: lf_path.to_string_lossy().into_owned(),
                },
            )
            .expect("trims only one trailing LF")
            .as_str(),
        "lf-secret\n"
    );

    // Empty and whitespace-only files return CredentialRequired.
    for (idx, content) in ["", "\n", "   \t\r\n"].iter().enumerate() {
        let blank_path = tmp.path().join(format!("blank_{idx}.txt"));
        fs::write(&blank_path, content).expect("write blank");
        set_owner_only_if_unix(&blank_path);
        let err = resolver
            .resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: blank_path.to_string_lossy().into_owned(),
                },
            )
            .expect_err("blank secret file must fail");
        assert!(matches!(err, AppError::CredentialRequired { .. }));
    }
}

#[test]
fn secret_resolver_file_enforces_64kib_limit() {
    assert_eq!(MAX_SECRET_FILE_BYTES, 65_536);

    let tmp = TempDir::new().expect("tempdir");
    let resolver = SecretResolver::new();

    // Exact 64 KiB boundary succeeds; 64 KiB + 1 byte fails.
    let exact_path = tmp.path().join("exact_64k.txt");
    fs::write(&exact_path, vec![b'x'; MAX_SECRET_FILE_BYTES]).expect("write exact 64k");
    set_owner_only_if_unix(&exact_path);
    assert_eq!(
        resolver
            .resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: exact_path.to_string_lossy().into_owned(),
                },
            )
            .expect("exact MAX_SECRET_FILE_BYTES allowed")
            .len(),
        MAX_SECRET_FILE_BYTES
    );

    let oversize_path = tmp.path().join("oversize.txt");
    fs::write(&oversize_path, vec![b'x'; MAX_SECRET_FILE_BYTES + 1]).expect("write oversize");
    set_owner_only_if_unix(&oversize_path);
    assert!(matches!(
        resolver.resolve(
            "c1",
            "tok",
            &SecretRef::File {
                path: oversize_path.to_string_lossy().into_owned(),
            },
        ),
        Err(AppError::InvalidInput(_))
    ));
}

#[cfg(unix)]
#[test]
fn secret_resolver_file_rejects_unix_symlink() {
    let tmp = TempDir::new().expect("tempdir");
    let resolver = SecretResolver::new();

    let target_path = tmp.path().join("target.txt");
    fs::write(&target_path, "real-secret").expect("write target");
    set_owner_only_if_unix(&target_path);

    let link_path = tmp.path().join("secret_link.txt");
    std::os::unix::fs::symlink(&target_path, &link_path).expect("symlink");
    assert!(matches!(
        resolver.resolve(
            "c1",
            "tok",
            &SecretRef::File {
                path: link_path.to_string_lossy().into_owned(),
            },
        ),
        Err(AppError::Vault(
            SecretVaultError::InsecurePermissions { .. }
        ))
    ));
}

fn assert_plaintext_secret_rejected(
    conns: ConnectionService<'_>,
    conn: &ConnectionConfig,
    schema: &ConfigSchema,
    expected_field: &str,
    leaked_value: &str,
) {
    let resolver = SecretResolver::new();
    for err in [
        conns
            .validate_against_schema(conn, schema)
            .expect_err("validate_against_schema must reject plaintext secret"),
        conns
            .resolve_runtime_config(conn, Some(schema), &resolver)
            .expect_err("resolve_runtime_config must reject plaintext secret"),
    ] {
        assert!(matches!(
            err,
            AppError::PlaintextSecretRejected { ref field, .. } if field == expected_field
        ));
        assert!(
            !err.to_string().contains(leaked_value),
            "plaintext secret value leaked in error: {err}"
        );
    }
}

#[test]
fn workspace_connections_crud_and_recursive_schema_plaintext_rejection() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = open_empty_workspace(&tmp.path().join("ws_conn_crud"));

    let conns = ws.connections();
    assert_eq!(conns.list().expect("list empty"), Vec::new());
    assert!(matches!(
        conns.get("missing-conn"),
        Err(AppError::ConnectionNotFound { ref id }) if id == "missing-conn"
    ));

    let schema = recursive_connector_schema();

    // Plaintext secret in schema-marked nested fields (secret & password widgets) must fail without leaking.
    let leak_api: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "leak-api",
        "plugin_id": "org.angryscan.http",
        "config": {
            "url": "https://api.internal",
            "auth": {
                "username": "svc",
                "api_key": "plaintext-api-leak-token"
            },
            "proxy": {
                "host": "proxy.internal"
            }
        },
        "secrets": {
            "proxy.pass": "env:PROXY_PASS"
        }
    }))
    .expect("leak_api conn");
    assert_plaintext_secret_rejected(
        conns,
        &leak_api,
        &schema,
        "config.auth.api_key",
        "plaintext-api-leak-token",
    );

    let leak_proxy: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "leak-proxy",
        "plugin_id": "org.angryscan.http",
        "config": {
            "url": "https://api.internal",
            "auth": {
                "username": "svc"
            },
            "proxy": {
                "host": "proxy.internal",
                "pass": "plaintext-proxy-leak-pw"
            }
        },
        "secrets": {
            "auth.api_key": "vault:conn_api_key"
        }
    }))
    .expect("leak_proxy conn");
    assert_plaintext_secret_rejected(
        conns,
        &leak_proxy,
        &schema,
        "config.proxy.pass",
        "plaintext-proxy-leak-pw",
    );

    // Valid connection CRUD via Workspace::connections().
    let valid_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "http-prod",
        "plugin_id": "org.angryscan.http",
        "description": "Production HTTP connector",
        "config": {
            "url": "https://api.internal/v1",
            "auth": {
                "username": "svc-account"
            },
            "proxy": {
                "host": "proxy.internal:8080"
            }
        },
        "secrets": {
            "auth.api_key": "vault:conn_api_key",
            "proxy.pass": "env:PROXY_PASS"
        }
    }))
    .expect("valid_conn");

    conns.create(&valid_conn).expect("create connection");
    assert!(matches!(
        conns.create(&valid_conn),
        Err(AppError::InvalidInput(_))
    ));
    assert_eq!(conns.list().expect("list 1").len(), 1);

    let mut updated_conn = conns.get("http-prod").expect("get created");
    updated_conn.description = Some(String::from("Updated HTTP connector"));
    conns.save(&updated_conn).expect("save update");
    let reloaded = conns.get("http-prod").expect("get updated");
    assert_eq!(
        reloaded.description.as_deref(),
        Some("Updated HTTP connector")
    );

    assert!(conns.delete("http-prod").expect("delete connection"));
    assert!(!conns.delete("http-prod").expect("delete absent"));
}

#[test]
fn connection_service_resolve_runtime_config_returns_credential_required_non_interactively() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = open_empty_workspace(&tmp.path().join("ws_conn_cred_req"));
    let conns = ws.connections();
    let schema = recursive_connector_schema();
    let non_interactive = SecretResolver::new().with_env_lookup(|k| {
        if k == "EMPTY_PROXY_PASS" {
            Some(String::new())
        } else {
            None
        }
    });

    let prompt_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "conn-prompt-only",
        "plugin_id": "org.angryscan.http",
        "config": {
            "url": "https://api.internal",
            "auth": { "username": "svc" },
            "proxy": { "host": "proxy.internal" }
        },
        "secrets": {
            "auth.api_key": "prompt",
            "proxy.pass": "env:EMPTY_PROXY_PASS"
        }
    }))
    .expect("prompt_conn");
    let prompt_err = conns
        .resolve_runtime_config(&prompt_conn, Some(&schema), &non_interactive)
        .expect_err("non-interactive SecretRef::Prompt must fail immediately");
    assert!(matches!(prompt_err, AppError::CredentialRequired { .. }));

    let empty_env_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "conn-empty-env",
        "plugin_id": "org.angryscan.http",
        "config": {
            "url": "https://api.internal",
            "auth": { "username": "svc" },
            "proxy": { "host": "proxy.internal" }
        },
        "secrets": {
            "auth.api_key": "env:EMPTY_PROXY_PASS",
            "proxy.pass": "prompt"
        }
    }))
    .expect("empty_env_conn");
    let env_err = conns
        .resolve_runtime_config(&empty_env_conn, Some(&schema), &non_interactive)
        .expect_err("empty env: must fail with CredentialRequired");
    assert!(matches!(env_err, AppError::CredentialRequired { .. }));
}

#[test]
fn connection_service_resolves_runtime_config_zeroizes_and_masks_debug() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = open_empty_workspace(&tmp.path().join("ws_conn_resolve"));
    let schema = recursive_connector_schema();

    let vault = ws.try_secret_vault().expect("secret vault");
    let api_secret = "api-secret-999-xyz";
    let proxy_secret = "proxy-pass-888-uvw";
    vault.set("conn_api_key", api_secret).expect("set vault");

    let valid_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "http-prod",
        "plugin_id": "org.angryscan.http",
        "config": {
            "url": "https://api.internal/v1",
            "auth": {
                "username": "svc-account"
            },
            "proxy": {
                "host": "proxy.internal:8080"
            }
        },
        "secrets": {
            "auth.api_key": "vault:conn_api_key",
            "proxy.pass": "env:PROXY_PASS"
        }
    }))
    .expect("valid_conn");

    let conns = ws.connections();
    conns
        .validate_against_schema(&valid_conn, &schema)
        .expect("validate_against_schema passes");

    let secret_resolver = SecretResolver::new()
        .with_vault(ws.try_secret_vault().expect("secret vault"))
        .with_env_lookup(move |k| {
            if k == "PROXY_PASS" {
                Some(proxy_secret.to_owned())
            } else {
                None
            }
        });

    let resolved_cfg = conns
        .resolve_runtime_config(&valid_conn, Some(&schema), &secret_resolver)
        .expect("resolve_runtime_config");

    let mut runtime_json: Value =
        serde_json::from_str(&resolved_cfg.runtime_config_json).expect("valid runtime JSON");
    assert_eq!(runtime_json["auth"]["api_key"], api_secret);
    assert_eq!(runtime_json["proxy"]["pass"], proxy_secret);
    schema
        .validate_value(&runtime_json)
        .expect("resolved runtime_config_json passes ConfigSchema::validate_value");

    assert_eq!(
        resolved_cfg.config_redacted,
        json!({
            "url": "https://api.internal/v1",
            "auth": {
                "username": "svc-account",
                "api_key": "[REDACTED]"
            },
            "proxy": {
                "host": "proxy.internal:8080",
                "pass": "[REDACTED]"
            }
        })
    );

    // Zero-leak Debug across ResolvedPluginConfig, SecretVaultService, and Workspace.
    let vault_debug = format!("{vault:?}");
    let resolved_debug = format!("{resolved_cfg:?}");
    let ws_debug = format!("{ws:?}");
    let active_key = ws.try_active_key().expect("active key");
    let active_key_bytes = active_key.as_bytes();
    assert_zero_leak_key_debug(&vault_debug, active_key_bytes, true);
    assert_zero_leak_key_debug(&resolved_debug, active_key_bytes, true);
    assert_zero_leak_key_debug(&ws_debug, active_key_bytes, false);
    for debug_str in [&vault_debug, &resolved_debug, &ws_debug] {
        assert!(
            !debug_str.contains(api_secret),
            "api_secret leaked: {debug_str}"
        );
        assert!(
            !debug_str.contains(proxy_secret),
            "proxy_secret leaked: {debug_str}"
        );
    }

    // zeroize_json_value clears all string leaves recursively.
    zeroize_json_value(&mut runtime_json);
    assert_eq!(runtime_json["url"], "");
    assert_eq!(runtime_json["auth"]["username"], "");
    assert_eq!(runtime_json["auth"]["api_key"], "");
    assert_eq!(runtime_json["proxy"]["host"], "");
    assert_eq!(runtime_json["proxy"]["pass"], "");
}

#[test]
fn connection_service_build_redacted_config_sanitizes_nested_dsns_and_uris() {
    let schema = recursive_connector_schema();
    let dirty_conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "dirty-dsn",
        "plugin_id": "org.angryscan.http",
        "config": {
            "url": "https://user:uri_pass@api.internal/v1?token=uri_tok",
            "auth": {
                "username": "svc"
            },
            "proxy": {
                "host": "proxy.internal",
                "pass": "schema-marked-plaintext-pw"
            },
            "nested": {
                "dsn": "host=db user=u password='dsn_secret_pw';AccountKey=azure_acct_key==",
                "endpoints": ["postgres://alice:p@ss@db.corp:5432/app?token=t_arr"]
            }
        },
        "secrets": {
            "auth.api_key": "vault:conn_api_key"
        }
    }))
    .expect("dirty_conn");

    let redacted =
        ConnectionService::build_redacted_config(&dirty_conn, Some(&schema)).expect("redacted");
    assert_eq!(
        redacted,
        json!({
            "url": "https://api.internal/v1?token=[REDACTED]",
            "auth": {
                "username": "svc",
                "api_key": "[REDACTED]"
            },
            "proxy": {
                "host": "proxy.internal",
                "pass": "[REDACTED]"
            },
            "nested": {
                "dsn": "host=db user=u password='[REDACTED]';AccountKey=[REDACTED]",
                "endpoints": ["postgres://db.corp:5432/app?token=[REDACTED]"]
            }
        })
    );
    let redacted_str = serde_json::to_string(&redacted).expect("serialize redacted");
    for secret in [
        "uri_pass",
        "uri_tok",
        "schema-marked-plaintext-pw",
        "dsn_secret_pw",
        "azure_acct_key",
        "p@ss",
        "t_arr",
    ] {
        assert!(
            !redacted_str.contains(secret),
            "redacted config leaked '{secret}': {redacted_str}"
        );
    }
}

#[test]
fn start_scan_sanitizes_custom_targets_in_spec_and_index_while_preserving_file_uri() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = open_empty_workspace(&tmp.path().join("ws_scan_sanitize"));

    let raw_db_target = String::from("postgres://alice:p@ss@db/app?token=t1");
    let raw_file_target = String::from("file:///tmp/a?b#c@d.txt");

    let outcome = start_scan(
        &ws,
        ScanSource::Custom {
            source: Box::new(EmptyCustomSource),
            targets: vec![raw_db_target, raw_file_target.clone()],
        },
        StartScanOptions::default(),
    )
    .expect("start custom scan")
    .wait()
    .expect("wait custom scan");
    assert_eq!(outcome.final_state, ScanLifecycleState::Completed);

    let scan_ulid = outcome.scan_ulid.as_deref().expect("scan_ulid");
    let scan_dir = outcome.scan_dir.as_deref().expect("scan_dir");

    let spec_path = scan_dir.join(SCAN_SPEC_FILE_NAME);
    let spec_raw = fs::read_to_string(&spec_path).expect("read raw scan_spec.json");
    let index_raw = fs::read_to_string(ws.paths().scan_index_file()).expect("read raw index.json");

    for raw_json in [&spec_raw, &index_raw] {
        assert!(!raw_json.contains("alice"), "raw user leaked: {raw_json}");
        assert!(!raw_json.contains("p@ss"), "raw pass leaked: {raw_json}");
        assert!(!raw_json.contains("t1"), "raw token leaked: {raw_json}");
        assert!(
            raw_json.contains("postgres://db/app?token=[REDACTED]"),
            "expected sanitized DB target in {raw_json}"
        );
        assert!(
            raw_json.contains(&raw_file_target),
            "expected byte-for-byte file URI in {raw_json}"
        );
    }

    let expected_targets = vec![
        String::from("postgres://db/app?token=[REDACTED]"),
        raw_file_target,
    ];

    let parsed_spec = ScanSpec::read(&spec_path).expect("parse scan_spec.json");
    assert_eq!(
        parsed_spec.source,
        ScanSpecSource::Custom {
            targets: expected_targets.clone(),
        }
    );

    let index_entry = ws
        .store()
        .get_scan(scan_ulid)
        .expect("get_scan")
        .expect("scan index entry exists");
    assert_eq!(index_entry.targets, expected_targets);
}

#[test]
fn connector_scan_spec_round_trips_with_redacted_secrets_and_sanitized_dsns() {
    let tmp = TempDir::new().expect("tempdir");
    let schema = recursive_connector_schema();
    let conn: ConnectionConfig = serde_json::from_value(json!({
        "schema_version": CONFIG_SCHEMA_VERSION,
        "id": "pg-connector",
        "plugin_id": "org.angryscan.postgres",
        "config": {
            "url": "postgres://alice:p@ss@db/app?token=t1",
            "auth": {
                "username": "svc"
            },
            "proxy": {
                "host": "proxy.internal",
                "pass": "raw-schema-secret"
            },
            "dsn": "Server=db;User Id=u;Password=dsn_raw_pw;"
        },
        "secrets": {
            "auth.api_key": "vault:pg_key"
        }
    }))
    .expect("connector config");

    let config_redacted =
        ConnectionService::build_redacted_config(&conn, Some(&schema)).expect("redacted config");
    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: ScanSpecSource::Connector {
            plugin_id: conn.plugin_id.clone(),
            connection_id: conn.id.clone(),
            config_redacted,
            scope_override: None,
            exclude_globs: Vec::new(),
        },
        profile_snapshot: ScanProfileConfig::default(),
        packs_snapshot: Vec::new(),
        untrusted_packs_allowed: false,
        read_plan: ReadPlan::Full,
        include_raw_values: false,
        store_context_radius: None,
        object_stall_timeout_secs: None,
        distinct_spill_threshold_bytes: 1_048_576,
        job_id: None,
        trigger: ScanTrigger::Manual,
        disabled_packs: Vec::new(),
        ocr_enabled: None,
        load_profile: None,
    };

    let spec_path = tmp.path().join(SCAN_SPEC_FILE_NAME);
    spec.write_atomic(&spec_path).expect("write_atomic");

    let raw_on_disk = fs::read_to_string(&spec_path).expect("read raw spec");
    for leaked in ["alice", "p@ss", "t1", "raw-schema-secret", "dsn_raw_pw"] {
        assert!(
            !raw_on_disk.contains(leaked),
            "connector scan_spec.json leaked '{leaked}': {raw_on_disk}"
        );
    }

    let round_tripped = ScanSpec::read(&spec_path).expect("read spec");
    assert_eq!(round_tripped, spec);
    match round_tripped.source {
        ScanSpecSource::Connector {
            plugin_id,
            connection_id,
            config_redacted,
            ..
        } => {
            assert_eq!(plugin_id, "org.angryscan.postgres");
            assert_eq!(connection_id, "pg-connector");
            assert_eq!(
                config_redacted,
                json!({
                    "url": "postgres://db/app?token=[REDACTED]",
                    "auth": {
                        "username": "svc",
                        "api_key": "[REDACTED]"
                    },
                    "proxy": {
                        "host": "proxy.internal",
                        "pass": "[REDACTED]"
                    },
                    "dsn": "Server=db;User Id=u;Password=[REDACTED];"
                })
            );
        }
        other => panic!("expected ScanSpecSource::Connector, got {other:?}"),
    }
}

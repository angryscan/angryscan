//! Lightweight workspace master key opening, `SecretVaultService`, and `SecretResolver`.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use ads_config::{SecretRef, WorkspaceConfig, WorkspaceStore, expand_tilde_with};
use ads_reveal::{
    KeyProviderResult, KeyProviderWarning, KeySource, LedgerMasterKey, OsKeystoreBackend,
    RotateReport, SecretEntryMeta, SecretVault, SecretVaultError,
};
use zeroize::Zeroizing;

use crate::error::AppError;

/// Maximum permitted byte length of a `file:<path>` secret file (`64 KiB`).
pub const MAX_SECRET_FILE_BYTES: usize = 65_536;

static NON_INTERACTIVE_PROMPT_PROVIDER: NonInteractivePromptProvider = NonInteractivePromptProvider;

/// Result of opening a workspace master key without loading `.adspack` files or compiling a plan.
pub struct WorkspaceKeyHandle {
    /// Loaded (or default) workspace configuration.
    pub config: WorkspaceConfig,
    /// Active workspace [`LedgerMasterKey`].
    pub master_key: LedgerMasterKey,
    /// Source that supplied [`Self::master_key`].
    pub key_source: KeySource,
    /// Optional non-fatal warning emitted during key initialization.
    pub key_warning: Option<KeyProviderWarning>,
}

impl fmt::Debug for WorkspaceKeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceKeyHandle")
            .field("config", &self.config)
            .field("master_key", &self.master_key)
            .field("key_source", &self.key_source)
            .field("key_warning", &self.key_warning)
            .finish()
    }
}

/// Opens the workspace master key using `config.toml` and `KeyProviderSetting`
/// without loading `.adspack` packs or compiling a `DetectionPlan`.
pub fn open_workspace_key(
    store: &WorkspaceStore,
    passphrase: Option<&str>,
    keystore: Option<&dyn OsKeystoreBackend>,
) -> Result<WorkspaceKeyHandle, AppError> {
    let config = store.load_or_default_config()?;
    let kp_config = config
        .key_provider
        .to_key_provider_config(store.paths(), passphrase)?;
    let KeyProviderResult {
        master_key,
        source: key_source,
        warning: key_warning,
    } = match keystore {
        Some(backend) => LedgerMasterKey::initialize(&kp_config, Some(backend))?,
        None => LedgerMasterKey::initialize_with_system_keystore(&kp_config)?,
    };
    Ok(WorkspaceKeyHandle {
        config,
        master_key,
        key_source,
        key_warning,
    })
}

/// Facade over [`SecretVault`] bound to a workspace's [`WorkspaceStore`] and master key.
#[derive(Clone)]
pub struct SecretVaultService<'a> {
    store: &'a WorkspaceStore,
    master_key: LedgerMasterKey,
    key_source: KeySource,
    vault: SecretVault,
}

impl fmt::Debug for SecretVaultService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVaultService")
            .field("vault_path", &self.vault.vault_path())
            .field("key_source", &self.key_source)
            .field("master_key", &self.master_key)
            .finish()
    }
}

impl<'a> SecretVaultService<'a> {
    /// Creates a [`SecretVaultService`] for `store` using `master_key` and `key_source`.
    #[must_use]
    pub fn new(
        store: &'a WorkspaceStore,
        master_key: LedgerMasterKey,
        key_source: KeySource,
    ) -> Self {
        let vault = SecretVault::new(
            store.paths().secret_vault_file(),
            store.paths().secret_vault_lock_file(),
        );
        Self {
            store,
            master_key,
            key_source,
            vault,
        }
    }

    /// Creates a [`SecretVaultService`] from an opened [`WorkspaceKeyHandle`].
    #[must_use]
    pub fn from_key_handle(store: &'a WorkspaceStore, handle: &WorkspaceKeyHandle) -> Self {
        Self::new(store, handle.master_key.clone(), handle.key_source)
    }

    /// Returns the underlying [`WorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &'a WorkspaceStore {
        self.store
    }

    /// Returns the 32-byte `key_id` of the active master key.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        self.master_key.key_id()
    }

    /// Returns the [`KeySource`] of the active master key.
    #[must_use]
    pub const fn key_source(&self) -> KeySource {
        self.key_source
    }

    /// Returns the underlying [`SecretVault`] handle.
    #[must_use]
    pub const fn vault(&self) -> &SecretVault {
        &self.vault
    }

    /// Inserts or updates `key` with `value` in `secrets/vault.enc`.
    pub fn set(&self, key: &str, value: &str) -> Result<SecretEntryMeta, AppError> {
        Ok(self
            .vault
            .set(&self.master_key, self.key_source, key, value)?)
    }

    /// Retrieves the decrypted secret value for `key`, or `Ok(None)` if absent.
    pub fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, AppError> {
        Ok(self.vault.get(&self.master_key, key)?)
    }

    /// Returns `true` if `key` is stored in the vault.
    pub fn contains(&self, key: &str) -> Result<bool, AppError> {
        Ok(self.vault.contains(&self.master_key, key)?)
    }

    /// Lists non-secret metadata for all stored entries.
    pub fn list(&self) -> Result<Vec<SecretEntryMeta>, AppError> {
        Ok(self.vault.list_entries(&self.master_key)?)
    }

    /// Deletes `key` from the vault, returning `true` if it existed.
    pub fn delete(&self, key: &str) -> Result<bool, AppError> {
        Ok(self.vault.delete(&self.master_key, self.key_source, key)?)
    }

    /// Re-encrypts `secrets/vault.enc` under `new_key` with fresh salt and nonce.
    pub fn rotate_key(
        &self,
        new_key: &LedgerMasterKey,
        new_key_source: KeySource,
    ) -> Result<RotateReport, AppError> {
        Ok(self
            .vault
            .rotate_key(&self.master_key, new_key, new_key_source)?)
    }
}

/// Interactive prompt provider for [`SecretRef::Prompt`] references.
pub trait SecretPromptProvider: Send + Sync {
    /// Supplies a secret value for `connection_id` / `field` or fails with [`AppError::CredentialRequired`].
    fn prompt_secret(
        &self,
        connection_id: &str,
        field: &str,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, AppError>;
}

/// Default non-interactive prompt provider that fails immediately with [`AppError::CredentialRequired`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NonInteractivePromptProvider;

impl SecretPromptProvider for NonInteractivePromptProvider {
    fn prompt_secret(
        &self,
        connection_id: &str,
        field: &str,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, AppError> {
        Err(AppError::CredentialRequired {
            reference: reference.to_string(),
            reason: format!(
                "interactive prompt disabled for connection '{connection_id}' field '{field}'"
            ),
        })
    }
}

type EnvLookupFn = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Runtime resolver for typed [`SecretRef`] credentials (`vault:`, `env:`, `file:`, `prompt`).
pub struct SecretResolver<'a> {
    vault: Option<SecretVaultService<'a>>,
    prompt_provider: &'a dyn SecretPromptProvider,
    allow_group_readable_secret_files: bool,
    env_lookup: EnvLookupFn,
}

impl fmt::Debug for SecretResolver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretResolver")
            .field("has_vault", &self.vault.is_some())
            .field(
                "allow_group_readable_secret_files",
                &self.allow_group_readable_secret_files,
            )
            .finish_non_exhaustive()
    }
}

impl Default for SecretResolver<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> SecretResolver<'a> {
    /// Creates a non-interactive [`SecretResolver`] using process environment lookup and strict `0600` file checks.
    #[must_use]
    pub fn new() -> Self {
        Self {
            vault: None,
            prompt_provider: &NON_INTERACTIVE_PROMPT_PROVIDER,
            allow_group_readable_secret_files: false,
            env_lookup: Box::new(|key| std::env::var(key).ok()),
        }
    }

    /// Attaches a [`SecretVaultService`] for resolving `vault:<key>` references.
    #[must_use]
    pub fn with_vault(mut self, vault: SecretVaultService<'a>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Sets the [`SecretPromptProvider`] used for `prompt` references.
    #[must_use]
    pub fn with_prompt_provider(mut self, provider: &'a dyn SecretPromptProvider) -> Self {
        self.prompt_provider = provider;
        self
    }

    /// Configures whether Unix `0o040` group-readable secret files (`0640`/`0440`) are permitted.
    #[must_use]
    pub const fn with_allow_group_readable_secret_files(mut self, allow: bool) -> Self {
        self.allow_group_readable_secret_files = allow;
        self
    }

    /// Overrides environment variable lookup (used for `env:<VAR>` and `~` expansion in `file:<path>`).
    #[must_use]
    pub fn with_env_lookup<F>(mut self, lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String> + Send + Sync + 'static,
    {
        self.env_lookup = Box::new(lookup);
        self
    }

    /// Returns whether Unix group-readable secret files (`0640`) are permitted.
    #[must_use]
    pub const fn allow_group_readable_secret_files(&self) -> bool {
        self.allow_group_readable_secret_files
    }

    /// Resolves `reference` for `connection_id` / `field` into a [`Zeroizing<String>`].
    pub fn resolve(
        &self,
        connection_id: &str,
        field: &str,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, AppError> {
        match reference {
            SecretRef::Vault { key } => {
                let Some(vault) = self.vault.as_ref() else {
                    return Err(AppError::CredentialRequired {
                        reference: reference.to_string(),
                        reason: format!(
                            "workspace secret vault is unavailable for connection '{connection_id}' field '{field}'"
                        ),
                    });
                };
                vault
                    .get(key)?
                    .ok_or_else(|| AppError::SecretNotFound { key: key.clone() })
            }
            SecretRef::Env { var } => {
                let Some(raw) = (self.env_lookup)(var) else {
                    return Err(AppError::CredentialRequired {
                        reference: reference.to_string(),
                        reason: format!("environment variable '{var}' is not set"),
                    });
                };
                let val = Zeroizing::new(raw);
                if val.trim().is_empty() {
                    return Err(AppError::CredentialRequired {
                        reference: reference.to_string(),
                        reason: format!("environment variable '{var}' is empty"),
                    });
                }
                Ok(val)
            }
            SecretRef::File { path } => self.resolve_file_secret(path, reference),
            SecretRef::Prompt => {
                self.prompt_provider
                    .prompt_secret(connection_id, field, reference)
            }
        }
    }

    fn resolve_file_secret(
        &self,
        raw_path: &str,
        reference: &SecretRef,
    ) -> Result<Zeroizing<String>, AppError> {
        let expanded = expand_tilde_with(raw_path, |key| (self.env_lookup)(key));
        let sym_meta = fs::symlink_metadata(&expanded)?;
        if sym_meta.file_type().is_symlink() {
            return Err(AppError::Vault(SecretVaultError::InsecurePermissions {
                path: Some(expanded),
                reason: String::from("secret file must not be a symbolic link"),
            }));
        }
        if !sym_meta.file_type().is_file() {
            return Err(AppError::InvalidInput(format!(
                "secret file '{}' is not a regular file",
                expanded.display()
            )));
        }
        if sym_meta.len() > MAX_SECRET_FILE_BYTES as u64 {
            return Err(AppError::InvalidInput(format!(
                "secret file '{}' size {} bytes exceeds maximum {} bytes",
                expanded.display(),
                sym_meta.len(),
                MAX_SECRET_FILE_BYTES
            )));
        }
        check_secret_file_permissions(
            &expanded,
            &sym_meta,
            self.allow_group_readable_secret_files,
        )?;

        let file = File::open(&expanded)?;
        let meta = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (sym_meta.dev(), sym_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(AppError::Vault(SecretVaultError::InsecurePermissions {
                    path: Some(expanded),
                    reason: String::from("secret file changed concurrently during open"),
                }));
            }
        }
        if !meta.is_file() {
            return Err(AppError::InvalidInput(format!(
                "secret file '{}' is not a regular file",
                expanded.display()
            )));
        }
        if meta.len() > MAX_SECRET_FILE_BYTES as u64 {
            return Err(AppError::InvalidInput(format!(
                "secret file '{}' size {} bytes exceeds maximum {} bytes",
                expanded.display(),
                meta.len(),
                MAX_SECRET_FILE_BYTES
            )));
        }
        check_secret_file_permissions(&expanded, &meta, self.allow_group_readable_secret_files)?;

        let prealloc = usize::try_from(meta.len().min(MAX_SECRET_FILE_BYTES as u64))
            .unwrap_or(MAX_SECRET_FILE_BYTES)
            .saturating_add(1);
        let mut raw_bytes = Zeroizing::new(Vec::with_capacity(prealloc));
        file.take((MAX_SECRET_FILE_BYTES as u64) + 1)
            .read_to_end(&mut raw_bytes)?;
        if raw_bytes.len() > MAX_SECRET_FILE_BYTES {
            return Err(AppError::InvalidInput(format!(
                "secret file '{}' exceeds maximum {} bytes",
                expanded.display(),
                MAX_SECRET_FILE_BYTES
            )));
        }

        let owned_bytes = std::mem::take(&mut *raw_bytes);
        let mut secret = match String::from_utf8(owned_bytes) {
            Ok(s) => Zeroizing::new(s),
            Err(err) => {
                let _zeroize_on_err = Zeroizing::new(err.into_bytes());
                return Err(AppError::InvalidInput(format!(
                    "secret file '{}' is not valid UTF-8",
                    expanded.display()
                )));
            }
        };

        let len = secret.len();
        if secret.ends_with("\r\n") {
            secret.truncate(len - 2);
        } else if secret.ends_with('\n') {
            secret.truncate(len - 1);
        }

        if secret.trim().is_empty() {
            return Err(AppError::CredentialRequired {
                reference: reference.to_string(),
                reason: format!("secret file '{}' is empty", expanded.display()),
            });
        }

        Ok(secret)
    }
}

#[cfg(unix)]
fn check_secret_file_permissions(
    path: &Path,
    meta: &fs::Metadata,
    allow_group_readable: bool,
) -> Result<(), AppError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = meta.permissions().mode() & 0o777;
    let forbidden_mask = if allow_group_readable { 0o037 } else { 0o077 };
    if mode & forbidden_mask != 0 {
        let expected = if allow_group_readable {
            "0600 or 0640"
        } else {
            "0600"
        };
        return Err(AppError::Vault(SecretVaultError::InsecurePermissions {
            path: Some(path.to_path_buf()),
            reason: format!(
                "Unix mode {mode:04o} permits disallowed group or other access (expected {expected})"
            ),
        }));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secret_file_permissions(
    _path: &Path,
    _meta: &fs::Metadata,
    _allow_group_readable: bool,
) -> Result<(), AppError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Arc;

    use ads_config::{KeyProviderSetting, WorkspaceConfig, WorkspaceStore};
    use ads_reveal::{InMemoryKeystoreBackend, KeySource, LedgerMasterKey, SecretVaultError};
    use tempfile::TempDir;
    use zeroize::Zeroizing;

    use super::{
        MAX_SECRET_FILE_BYTES, NonInteractivePromptProvider, SecretPromptProvider, SecretResolver,
        SecretVaultService, open_workspace_key,
    };
    use crate::error::AppError;
    use ads_config::SecretRef;

    #[test]
    fn open_workspace_key_works_without_packs_and_vault_service_roundtrips() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");

        let keystore = InMemoryKeystoreBackend::new();
        let handle = open_workspace_key(&store, None, Some(&keystore)).expect("open_workspace_key");
        assert_eq!(handle.key_source, KeySource::OsKeystore);
        assert!(format!("{handle:?}").contains("WorkspaceKeyHandle"));

        let vault = SecretVaultService::from_key_handle(&store, &handle);
        assert_eq!(vault.key_id(), handle.master_key.key_id());
        assert_eq!(vault.key_source(), KeySource::OsKeystore);

        vault.set("db_pass", "s3cr3t").expect("set secret");
        assert!(vault.contains("db_pass").expect("contains"));
        assert_eq!(
            vault
                .get("db_pass")
                .expect("get")
                .as_deref()
                .map(String::as_str),
            Some("s3cr3t")
        );
        assert_eq!(vault.list().expect("list").len(), 1);

        let new_key = LedgerMasterKey::generate().expect("generate");
        let report = vault
            .rotate_key(&new_key, KeySource::ExplicitKeyFile)
            .expect("rotate_key");
        assert!(report.vault_existed);
        assert_eq!(report.reencrypted_entries, 1);

        let rotated_vault = SecretVaultService::new(&store, new_key, KeySource::ExplicitKeyFile);
        assert_eq!(
            rotated_vault
                .get("db_pass")
                .expect("get after rotate")
                .as_deref()
                .map(String::as_str),
            Some("s3cr3t")
        );
        assert!(rotated_vault.delete("db_pass").expect("delete"));
        assert!(
            !rotated_vault
                .contains("db_pass")
                .expect("contains after delete")
        );
    }

    #[test]
    fn open_workspace_key_supports_passphrase_config_without_packs() {
        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        store
            .save_config(&WorkspaceConfig {
                key_provider: KeyProviderSetting::Passphrase { meta_path: None },
                ..WorkspaceConfig::default()
            })
            .expect("save_config");

        let missing = open_workspace_key(&store, None, None).expect_err("missing passphrase");
        assert!(matches!(missing, AppError::Config(_)));

        let handle = open_workspace_key(&store, Some("correct horse"), None).expect("open");
        assert_eq!(handle.key_source, KeySource::ExplicitPassphrase);
    }

    #[test]
    fn resolver_handles_env_prompt_and_vault_without_leaking_secrets() {
        struct CustomPrompt;
        impl SecretPromptProvider for CustomPrompt {
            fn prompt_secret(
                &self,
                _connection_id: &str,
                _field: &str,
                _reference: &SecretRef,
            ) -> Result<Zeroizing<String>, AppError> {
                Ok(Zeroizing::new(String::from("typed-secret")))
            }
        }

        let tmp = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::portable(tmp.path().join("ws"));
        store.init_dirs().expect("init_dirs");
        let keystore = InMemoryKeystoreBackend::new();
        let handle = open_workspace_key(&store, None, Some(&keystore)).expect("open key");
        let vault = SecretVaultService::from_key_handle(&store, &handle);
        vault.set("api_tok", "vault-secret-1").expect("set");

        let env_map: Arc<BTreeMap<String, String>> = Arc::new(BTreeMap::from([
            (String::from("GOOD_ENV"), String::from("env-secret-2")),
            (String::from("BLANK_ENV"), String::from("   \t ")),
        ]));
        let env_map_clone = Arc::clone(&env_map);

        let resolver = SecretResolver::new()
            .with_vault(vault)
            .with_env_lookup(move |k| env_map_clone.get(k).cloned());

        assert_eq!(
            resolver
                .resolve(
                    "c1",
                    "token",
                    &SecretRef::Vault {
                        key: String::from("api_tok")
                    }
                )
                .expect("vault resolve")
                .as_str(),
            "vault-secret-1"
        );

        let missing_vault = resolver
            .resolve(
                "c1",
                "token",
                &SecretRef::Vault {
                    key: String::from("absent"),
                },
            )
            .expect_err("missing vault key");
        assert!(matches!(missing_vault, AppError::SecretNotFound { .. }));

        assert_eq!(
            resolver
                .resolve(
                    "c1",
                    "token",
                    &SecretRef::Env {
                        var: String::from("GOOD_ENV")
                    }
                )
                .expect("env resolve")
                .as_str(),
            "env-secret-2"
        );

        for bad_var in ["MISSING_ENV", "BLANK_ENV"] {
            let err = resolver
                .resolve(
                    "c1",
                    "token",
                    &SecretRef::Env {
                        var: bad_var.to_owned(),
                    },
                )
                .expect_err("empty/missing env must return CredentialRequired");
            assert!(matches!(err, AppError::CredentialRequired { .. }));
        }

        let prompt_err = resolver
            .resolve("c1", "password", &SecretRef::Prompt)
            .expect_err("non-interactive prompt must return CredentialRequired");
        assert!(matches!(prompt_err, AppError::CredentialRequired { .. }));

        let direct_prompt = NonInteractivePromptProvider
            .prompt_secret("c1", "password", &SecretRef::Prompt)
            .expect_err("direct non-interactive prompt");
        assert!(matches!(direct_prompt, AppError::CredentialRequired { .. }));

        let custom = CustomPrompt;
        let interactive_resolver = SecretResolver::new().with_prompt_provider(&custom);
        assert_eq!(
            interactive_resolver
                .resolve("c1", "password", &SecretRef::Prompt)
                .expect("custom prompt")
                .as_str(),
            "typed-secret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolver_enforces_unix_file_permissions_trailing_newline_and_limits() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let secret_path = tmp.path().join("tok.txt");
        fs::write(&secret_path, "file-secret-value\r\n").expect("write");

        // 0644 rejected in both modes
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let strict = SecretResolver::new();
        let permissive = SecretResolver::new().with_allow_group_readable_secret_files(true);
        let file_ref = SecretRef::File {
            path: secret_path.to_string_lossy().into_owned(),
        };

        assert!(matches!(
            strict.resolve("c1", "tok", &file_ref),
            Err(AppError::Vault(
                SecretVaultError::InsecurePermissions { .. }
            ))
        ));
        assert!(matches!(
            permissive.resolve("c1", "tok", &file_ref),
            Err(AppError::Vault(
                SecretVaultError::InsecurePermissions { .. }
            ))
        ));

        // 0650 rejected even when group-readable is allowed
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o650)).expect("chmod");
        assert!(matches!(
            permissive.resolve("c1", "tok", &file_ref),
            Err(AppError::Vault(
                SecretVaultError::InsecurePermissions { .. }
            ))
        ));

        // 0640 fails strict, succeeds when allow_group_readable_secret_files = true
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(matches!(
            strict.resolve("c1", "tok", &file_ref),
            Err(AppError::Vault(
                SecretVaultError::InsecurePermissions { .. }
            ))
        ));
        assert_eq!(
            permissive
                .resolve("c1", "tok", &file_ref)
                .expect("0640")
                .as_str(),
            "file-secret-value"
        );

        // 0600 succeeds in strict mode and strips one trailing newline
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            strict
                .resolve("c1", "tok", &file_ref)
                .expect("0600")
                .as_str(),
            "file-secret-value"
        );

        // Symlink rejected
        let link_path = tmp.path().join("tok.link");
        std::os::unix::fs::symlink(&secret_path, &link_path).expect("symlink");
        assert!(matches!(
            strict.resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: link_path.to_string_lossy().into_owned()
                }
            ),
            Err(AppError::Vault(
                SecretVaultError::InsecurePermissions { .. }
            ))
        ));

        // Empty file -> CredentialRequired
        let empty_path = tmp.path().join("empty.txt");
        fs::write(&empty_path, "\n").expect("write empty");
        fs::set_permissions(&empty_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(matches!(
            strict.resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: empty_path.to_string_lossy().into_owned()
                }
            ),
            Err(AppError::CredentialRequired { .. })
        ));

        // Oversized file -> InvalidInput
        let big_path = tmp.path().join("big.txt");
        fs::write(&big_path, vec![b'a'; MAX_SECRET_FILE_BYTES + 1]).expect("write big");
        fs::set_permissions(&big_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(matches!(
            strict.resolve(
                "c1",
                "tok",
                &SecretRef::File {
                    path: big_path.to_string_lossy().into_owned()
                }
            ),
            Err(AppError::InvalidInput(_))
        ));
    }
}

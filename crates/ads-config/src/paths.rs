//! Pure-Rust OS path resolution (`Portable` / `Installed`), directory layout, and safe ID validation.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::error::ConfigError;

/// Default relative directory name used in `Portable` mode when neither `--workspace` nor `ADS_WORKSPACE` is set.
pub const DEFAULT_PORTABLE_DIR: &str = "data";

/// Application folder name used in `Installed` OS standard paths.
pub const APP_DIR_NAME: &str = "angryscan";

/// Target OS family for pure-Rust `Installed` path resolution (injectable in unit tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetPlatform {
    /// Linux / BSD / generic Unix (`$XDG_CONFIG_HOME` / `$XDG_DATA_HOME` / `$HOME`).
    LinuxUnix,
    /// macOS (`~/Library/Application Support/angryscan`).
    MacOs,
    /// Windows (`%APPDATA%\angryscan` and `%LOCALAPPDATA%\angryscan`, falling back to `%USERPROFILE%`).
    Windows,
}

impl TargetPlatform {
    /// Returns the compile-time host target platform.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::LinuxUnix
        }
    }
}

/// Workspace storage mode (`Portable` single root vs `Installed` OS config/data split).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WorkspaceMode {
    /// All workspace files live under a single root (`--workspace` -> `ADS_WORKSPACE` -> `./data`).
    Portable {
        /// Root directory containing `config.toml`, `keys/`, `packs/`, `profiles/`, `jobs/`, `scans/`.
        root: PathBuf,
    },
    /// OS-standard split between configuration (`config_dir`) and mutable state (`data_dir`).
    Installed {
        /// Configuration directory (`config.toml`, `packs/`, `profiles/`, `jobs/`).
        config_dir: PathBuf,
        /// Data directory (`keys/`, `scans/`).
        data_dir: PathBuf,
    },
}

impl WorkspaceMode {
    /// Resolves `Portable` mode from CLI `--workspace`, `ADS_WORKSPACE`, or `./data` using process env.
    #[must_use]
    pub fn resolve_portable(cli_workspace: Option<&Path>) -> Self {
        Self::resolve_portable_with_env(cli_workspace, |key| std::env::var(key).ok())
    }

    /// Resolves `Portable` mode using a custom environment lookup function (useful for deterministic tests).
    #[must_use]
    pub fn resolve_portable_with_env<F>(cli_workspace: Option<&Path>, env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(root) = cli_workspace.filter(|p| !p.as_os_str().is_empty()) {
            return Self::Portable {
                root: root.to_path_buf(),
            };
        }
        if let Some(env_root) = non_empty_env(&env, "ADS_WORKSPACE") {
            return Self::Portable {
                root: PathBuf::from(env_root),
            };
        }
        Self::Portable {
            root: PathBuf::from(DEFAULT_PORTABLE_DIR),
        }
    }

    /// Resolves `Installed` mode for the current OS using process environment variables.
    pub fn resolve_installed() -> Result<Self, ConfigError> {
        Self::resolve_installed_for(TargetPlatform::current(), |key| std::env::var(key).ok())
    }

    /// Resolves `Installed` mode for `platform` using a custom environment lookup function.
    pub fn resolve_installed_for<F>(platform: TargetPlatform, env: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let (config_dir, data_dir) = resolve_installed_dirs_for(platform, env)?;
        Ok(Self::Installed {
            config_dir,
            data_dir,
        })
    }

    /// Resolves workspace mode: explicit non-empty `--workspace` or `ADS_WORKSPACE` selects `Portable`;
    /// otherwise `installed == true` selects `Installed`, and `installed == false` defaults to `Portable("./data")`.
    pub fn resolve(cli_workspace: Option<&Path>, installed: bool) -> Result<Self, ConfigError> {
        Self::resolve_with_env(cli_workspace, installed, TargetPlatform::current(), |k| {
            std::env::var(k).ok()
        })
    }

    /// Resolves workspace mode for `platform` using a custom environment lookup function.
    pub fn resolve_with_env<F>(
        cli_workspace: Option<&Path>,
        installed: bool,
        platform: TargetPlatform,
        env: F,
    ) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(root) = cli_workspace.filter(|p| !p.as_os_str().is_empty()) {
            return Ok(Self::Portable {
                root: root.to_path_buf(),
            });
        }
        if let Some(env_root) = non_empty_env(&env, "ADS_WORKSPACE") {
            return Ok(Self::Portable {
                root: PathBuf::from(env_root),
            });
        }
        if installed {
            Self::resolve_installed_for(platform, env)
        } else {
            Ok(Self::Portable {
                root: PathBuf::from(DEFAULT_PORTABLE_DIR),
            })
        }
    }
}

fn non_empty_env<F>(env: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    env(key).filter(|val| !val.trim().is_empty())
}

fn resolve_installed_dirs_for<F>(
    platform: TargetPlatform,
    env: F,
) -> Result<(PathBuf, PathBuf), ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match platform {
        TargetPlatform::LinuxUnix => {
            let home = non_empty_env(&env, "HOME");
            let config_base = non_empty_env(&env, "XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| PathBuf::from(h).join(".config")))
                .ok_or(ConfigError::MissingHomeDir {
                    platform: "linux/unix",
                })?;
            let data_base = non_empty_env(&env, "XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    home.as_ref()
                        .map(|h| PathBuf::from(h).join(".local").join("share"))
                })
                .ok_or(ConfigError::MissingHomeDir {
                    platform: "linux/unix",
                })?;
            Ok((config_base.join(APP_DIR_NAME), data_base.join(APP_DIR_NAME)))
        }
        TargetPlatform::MacOs => {
            let home = non_empty_env(&env, "HOME")
                .ok_or(ConfigError::MissingHomeDir { platform: "macos" })?;
            let app_support = PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_DIR_NAME);
            Ok((app_support.clone(), app_support))
        }
        TargetPlatform::Windows => {
            let userprofile = non_empty_env(&env, "USERPROFILE");
            let config_dir = non_empty_env(&env, "APPDATA")
                .map(|p| PathBuf::from(p).join(APP_DIR_NAME))
                .or_else(|| {
                    userprofile.as_ref().map(|u| {
                        PathBuf::from(u)
                            .join("AppData")
                            .join("Roaming")
                            .join(APP_DIR_NAME)
                    })
                })
                .ok_or(ConfigError::MissingHomeDir {
                    platform: "windows",
                })?;
            let data_dir = non_empty_env(&env, "LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join(APP_DIR_NAME))
                .or_else(|| {
                    userprofile.as_ref().map(|u| {
                        PathBuf::from(u)
                            .join("AppData")
                            .join("Local")
                            .join(APP_DIR_NAME)
                    })
                })
                .ok_or(ConfigError::MissingHomeDir {
                    platform: "windows",
                })?;
            Ok((config_dir, data_dir))
        }
    }
}

/// Resolved filesystem layout for a workspace in either `Portable` or `Installed` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaths {
    mode: WorkspaceMode,
}

impl WorkspacePaths {
    /// Constructs [`WorkspacePaths`] from a [`WorkspaceMode`].
    #[must_use]
    pub const fn new(mode: WorkspaceMode) -> Self {
        Self { mode }
    }

    /// Constructs `Portable` workspace paths rooted at `root`.
    #[must_use]
    pub fn portable(root: impl Into<PathBuf>) -> Self {
        Self::new(WorkspaceMode::Portable { root: root.into() })
    }

    /// Constructs `Installed` workspace paths from explicit `config_dir` and `data_dir`.
    #[must_use]
    pub fn installed(config_dir: impl Into<PathBuf>, data_dir: impl Into<PathBuf>) -> Self {
        Self::new(WorkspaceMode::Installed {
            config_dir: config_dir.into(),
            data_dir: data_dir.into(),
        })
    }

    /// Returns the active [`WorkspaceMode`].
    #[must_use]
    pub const fn mode(&self) -> &WorkspaceMode {
        &self.mode
    }

    /// Returns the directory containing configuration files (`config.toml`, `packs/`, `profiles/`, `jobs/`).
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        match &self.mode {
            WorkspaceMode::Portable { root } => root.as_path(),
            WorkspaceMode::Installed { config_dir, .. } => config_dir.as_path(),
        }
    }

    /// Returns the directory containing state/data directories (`keys/`, `scans/`).
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        match &self.mode {
            WorkspaceMode::Portable { root } => root.as_path(),
            WorkspaceMode::Installed { data_dir, .. } => data_dir.as_path(),
        }
    }

    /// Path to `config.toml`.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir().join("config.toml")
    }

    /// Path to `allowlist.toml` (stored in `config_dir()` next to `config.toml`).
    #[must_use]
    pub fn allowlist_file(&self) -> PathBuf {
        self.config_dir()
            .join(crate::allowlist::ALLOWLIST_FILE_NAME)
    }

    /// Path to `.allowlist.lock` cross-process lock file in `config_dir()`.
    #[must_use]
    pub fn allowlist_lock_file(&self) -> PathBuf {
        self.config_dir().join(".allowlist.lock")
    }

    /// Path to `keys/`.
    #[must_use]
    pub fn keys_dir(&self) -> PathBuf {
        self.data_dir().join("keys")
    }

    /// Path to `packs/`.
    #[must_use]
    pub fn packs_dir(&self) -> PathBuf {
        self.config_dir().join("packs")
    }

    /// Path to `packs/trust.toml`.
    #[must_use]
    pub fn trust_file(&self) -> PathBuf {
        self.packs_dir().join("trust.toml")
    }

    /// Path to `profiles/`.
    #[must_use]
    pub fn profiles_dir(&self) -> PathBuf {
        self.config_dir().join("profiles")
    }

    /// Path to `jobs/`.
    #[must_use]
    pub fn jobs_dir(&self) -> PathBuf {
        self.config_dir().join("jobs")
    }

    /// Path to `connections/`.
    #[must_use]
    pub fn connections_dir(&self) -> PathBuf {
        self.config_dir().join("connections")
    }

    /// Path to `dictionaries/`.
    #[must_use]
    pub fn dictionaries_dir(&self) -> PathBuf {
        self.config_dir().join("dictionaries")
    }

    /// Path to `rules/` custom rule groups directory.
    #[must_use]
    pub fn rules_dir(&self) -> PathBuf {
        self.config_dir().join("rules")
    }

    /// Path to `rules/<id>.toml` after validating `id` against path traversal.
    pub fn rule_group_file(&self, id: &str) -> Result<PathBuf, ConfigError> {
        validate_safe_id(id)?;
        Ok(self.rules_dir().join(format!("{id}.toml")))
    }

    /// Path to `rules/.rules.lock` cross-process lock file.
    #[must_use]
    pub fn rules_lock_file(&self) -> PathBuf {
        self.rules_dir().join(".rules.lock")
    }

    /// Path to `plugins/` configuration directory (`<root>/plugins/` or `<config_dir>/plugins/`).
    #[must_use]
    pub fn plugins_config_dir(&self) -> PathBuf {
        self.config_dir().join("plugins")
    }

    /// Path to `plugins/modules/` installed binaries directory (`<root>/plugins/modules/` or `<data_dir>/plugins/modules/`).
    #[must_use]
    pub fn plugins_modules_dir(&self) -> PathBuf {
        self.data_dir().join("plugins").join("modules")
    }

    /// Path to `plugins/registry/` TUF metadata and cache directory (`<data_dir>/plugins/registry/`, created lazily).
    #[must_use]
    pub fn plugins_registry_dir(&self) -> PathBuf {
        self.data_dir().join("plugins").join("registry")
    }

    /// Path to `plugins/registry/.registry.lock` cross-process lock file.
    #[must_use]
    pub fn plugins_registry_lock_file(&self) -> PathBuf {
        self.plugins_registry_dir().join(".registry.lock")
    }

    /// Path to `plugins/registry/tuf/` TUF metadata generations directory.
    #[must_use]
    pub fn plugins_registry_tuf_dir(&self) -> PathBuf {
        self.plugins_registry_dir().join("tuf")
    }

    /// Path to `plugins/registry.toml`.
    #[must_use]
    pub fn plugins_registry_config_path(&self) -> PathBuf {
        self.plugins_config_dir().join("registry.toml")
    }

    /// Path to `plugins/trust.toml`.
    #[must_use]
    pub fn plugins_trust_path(&self) -> PathBuf {
        self.plugins_config_dir().join("trust.toml")
    }

    /// Path to `plugins/state.toml`.
    #[must_use]
    pub fn plugins_state_path(&self) -> PathBuf {
        self.plugins_config_dir().join("state.toml")
    }

    /// Path to `plugins/config/` per-module configuration directory.
    #[must_use]
    pub fn plugins_module_config_dir(&self) -> PathBuf {
        self.plugins_config_dir().join("config")
    }

    /// Path to `plugins/config/<id>.toml` after validating `id` against path traversal.
    pub fn plugin_config_path(&self, id: &str) -> Result<PathBuf, ConfigError> {
        validate_safe_id(id)?;
        Ok(self.plugins_module_config_dir().join(format!("{id}.toml")))
    }

    /// Path to `secrets/`.
    #[must_use]
    pub fn secrets_dir(&self) -> PathBuf {
        self.data_dir().join("secrets")
    }

    /// Path to `secrets/vault.enc`.
    #[must_use]
    pub fn secret_vault_file(&self) -> PathBuf {
        self.secrets_dir().join("vault.enc")
    }

    /// Path to `secrets/.vault.lock`.
    #[must_use]
    pub fn secret_vault_lock_file(&self) -> PathBuf {
        self.secrets_dir().join(".vault.lock")
    }

    /// Path to `scans/`.
    #[must_use]
    pub fn scans_dir(&self) -> PathBuf {
        self.data_dir().join("scans")
    }

    /// Path to `scans/<scan_ulid>` after validating `scan_ulid` against path traversal.
    pub fn scan_dir(&self, scan_ulid: &str) -> Result<PathBuf, ConfigError> {
        validate_safe_id(scan_ulid)?;
        Ok(self.scans_dir().join(scan_ulid))
    }

    /// Path to `scans/<scan_ulid>/scan_spec.json` after validating `scan_ulid` against path traversal.
    pub fn scan_spec_file(&self, scan_ulid: &str) -> Result<PathBuf, ConfigError> {
        Ok(self
            .scan_dir(scan_ulid)?
            .join(crate::scan_spec::SCAN_SPEC_FILE_NAME))
    }

    /// Path to `scans/index.json`.
    #[must_use]
    pub fn scan_index_file(&self) -> PathBuf {
        self.scans_dir().join("index.json")
    }

    /// Path to `scans/.index.lock`.
    #[must_use]
    pub fn scan_index_lock_file(&self) -> PathBuf {
        self.scans_dir().join(".index.lock")
    }

    /// Path to `tmp/mask-stage/` under `data_dir` (never `config_dir` in `Installed` mode).
    #[must_use]
    pub fn mask_stage_dir(&self) -> PathBuf {
        self.data_dir().join("tmp").join("mask-stage")
    }

    /// Returns a deterministic workspace identifier derived from the canonicalized data directory path
    /// (stable before and after `init_dirs()`).
    #[must_use]
    pub fn workspace_id(&self) -> String {
        let canonical = canonicalize_with_nonexistent_tail(self.data_dir());
        let raw = canonical.to_string_lossy();
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in raw.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        format!("ads-ws-{hash:016x}")
    }

    /// Creates the standard workspace directory tree (`keys/`, `packs/`, `profiles/`, `jobs/`, `connections/`, `secrets/`, `scans/`).
    pub fn init_dirs(&self) -> Result<(), ConfigError> {
        let secrets_dir = self.secrets_dir();
        let dirs = [
            self.config_dir().to_path_buf(),
            self.data_dir().to_path_buf(),
            self.keys_dir(),
            self.packs_dir(),
            self.profiles_dir(),
            self.jobs_dir(),
            self.connections_dir(),
            self.dictionaries_dir(),
            self.rules_dir(),
            self.plugins_config_dir(),
            self.plugins_module_config_dir(),
            self.plugins_modules_dir(),
            secrets_dir.clone(),
            self.scans_dir(),
        ];
        for dir in dirs {
            fs::create_dir_all(&dir).map_err(|err| ConfigError::io(&dir, err))?;
        }
        #[cfg(unix)]
        fs::set_permissions(&secrets_dir, fs::Permissions::from_mode(0o700))
            .map_err(|err| ConfigError::io(&secrets_dir, err))?;
        Ok(())
    }
}

/// Validates a safe config/profile/job/scan identifier, blocking path-traversal and ambiguous path prefixes/suffixes.
pub fn validate_safe_id(id: &str) -> Result<(), ConfigError> {
    if id.is_empty() || id.trim().is_empty() {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not be empty"),
        });
    }
    if id != id.trim() {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not have leading or trailing whitespace"),
        });
    }
    if id.contains('\0') {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not contain NUL bytes"),
        });
    }
    if id == "." || id == ".." || id.contains("..") {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not contain '..' or '.'"),
        });
    }
    if id.starts_with('.') || id.starts_with('~') {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not start with '.' or '~'"),
        });
    }
    if id.contains('/') || id.contains('\\') || id.contains(':') {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not contain path separators"),
        });
    }
    if id.chars().any(char::is_control) {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not contain control characters"),
        });
    }
    if Path::new(id)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
    {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must not end with '.toml'"),
        });
    }
    let mut components = Path::new(id).components();
    if !matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(ConfigError::InvalidId {
            id: id.to_owned(),
            reason: String::from("identifier must be a single normal path segment"),
        });
    }
    Ok(())
}

fn canonicalize_with_nonexistent_tail(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        let Some(parent) = cur.parent() else {
            break;
        };
        tail.push(name.to_os_string());
        cur = parent;
    }

    let mut resolved = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for segment in tail.into_iter().rev() {
        resolved.push(segment);
    }
    resolved
}

/// Expands leading `~` / `~/` / `~\` via `HOME` or `USERPROFILE` using the current process environment.
#[must_use]
pub fn expand_tilde(raw: &str) -> PathBuf {
    expand_tilde_with(raw, |key| std::env::var(key).ok())
}

/// Expands leading `~` / `~/` / `~\` via `HOME` or `USERPROFILE` using a custom environment lookup.
#[must_use]
pub fn expand_tilde_with<F>(raw: &str, env: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let home = if cfg!(windows) {
        non_empty_env(&env, "USERPROFILE").or_else(|| non_empty_env(&env, "HOME"))
    } else {
        non_empty_env(&env, "HOME").or_else(|| non_empty_env(&env, "USERPROFILE"))
    };

    if raw == "~" {
        return home.map_or_else(|| PathBuf::from(raw), PathBuf::from);
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix(r"~\"))
        && let Some(home_dir) = home
    {
        return PathBuf::from(home_dir).join(rest);
    }
    PathBuf::from(raw)
}

/// Resolves a profile or job selector (`id_or_path`) either as a direct file path or `<dir>/<id>.toml`.
pub(crate) fn resolve_id_or_path(dir: &Path, id_or_path: &str) -> Result<PathBuf, ConfigError> {
    if id_or_path.is_empty() || id_or_path.trim().is_empty() || id_or_path.contains('\0') {
        return Err(ConfigError::InvalidId {
            id: id_or_path.to_owned(),
            reason: String::from("config selector must not be empty or contain NUL bytes"),
        });
    }

    if is_explicit_path(id_or_path) {
        return Ok(expand_tilde(id_or_path));
    }

    validate_safe_id(id_or_path)?;
    Ok(dir.join(format!("{id_or_path}.toml")))
}

pub(crate) fn is_explicit_path(raw: &str) -> bool {
    raw.contains('/')
        || raw.contains('\\')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || raw.to_ascii_lowercase().ends_with(".toml")
        || Path::new(raw).is_file()
}

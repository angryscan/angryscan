//! `.adspack` auto-discovery chain, Ed25519 trust store construction, and `--allow-untrusted-packs` loading.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use ads_pack::{Pack, PackLoadLimits, TrustStore, parse_pubkey_hex, parse_pubkeys_text};

use crate::atomic::read_toml_file;
use crate::error::ConfigError;
use crate::l10n::{FluentArgs, Localizer};
use crate::model::{TrustConfig, validate_trust_config};
use crate::paths::{WorkspacePaths, expand_tilde};

/// Discovery tier that supplied the loaded `.adspack` containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackDiscoveryOrigin {
    /// Loaded from explicit `--packs` CLI paths.
    Explicit,
    /// Loaded from `ADS_PACKS_DIR`.
    EnvVar,
    /// Loaded from `<workspace>/packs/`.
    Workspace,
    /// Loaded from `packs/` adjacent to the running executable.
    BinaryAdjacent,
    /// No `.adspack` files were found in any discovery location.
    None,
}

/// Non-fatal diagnostic emitted while loading `.adspack` files (intended for `stderr` reporting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackLoadWarning {
    /// An `.adspack` signed by an unknown Ed25519 key was loaded because `--allow-untrusted-packs` was enabled.
    UntrustedPackLoaded {
        /// Effective pack identifier (`pack.pack_id()`, or file name fallback when empty).
        pack_id: String,
        /// Filesystem path of the untrusted `.adspack` file.
        path: PathBuf,
        /// Lowercase 64-character hex `key_id` from the container header.
        key_id_hex: String,
    },
}

impl PackLoadWarning {
    /// Formats this warning using the supplied [`Localizer`] (for CLI `stderr` output).
    #[must_use]
    pub fn format_localized(&self, localizer: &Localizer) -> String {
        match self {
            Self::UntrustedPackLoaded {
                pack_id,
                path,
                key_id_hex,
            } => {
                let mut args = FluentArgs::new();
                args.set("pack_id", pack_id.as_str());
                args.set("path", path.display().to_string());
                args.set("key_id", key_id_hex.as_str());
                localizer.t_args("cli-warning-untrusted-pack", &args)
            }
        }
    }
}

impl fmt::Display for PackLoadWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_localized(&Localizer::new("en")))
    }
}

/// Options controlling `.adspack` discovery, Ed25519 trust anchors, and verification policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackDiscoveryOptions {
    /// Explicit `--packs` file or directory paths (highest priority).
    pub explicit_packs: Vec<PathBuf>,
    /// Explicit `--pubkey` values: each entry may be a 64-char hex Ed25519 public key or a path to a key file.
    pub explicit_pubkeys: Vec<String>,
    /// Enables loading `.adspack` files signed by unknown keys via [`Pack::load_file_allow_untrusted`].
    ///
    /// Invalid signatures for known trusted keys still fail with [`ads_pack::PackError::InvalidSignature`].
    pub allow_untrusted_packs: bool,
    /// Container framing and decompression limits passed to [`Pack::load_file`] / [`Pack::load_file_allow_untrusted`].
    pub limits: PackLoadLimits,
    /// Optional override for `ADS_PACKS_DIR` (`None` reads `std::env::var_os("ADS_PACKS_DIR")`,
    /// `Some(None)` treats it as unset, `Some(Some(path))` injects a deterministic path for tests).
    pub env_packs_dir_override: Option<Option<PathBuf>>,
    /// Optional override for `<exe_dir>/packs/` (`None` derives from `std::env::current_exe()`,
    /// `Some(None)` disables binary-adjacent lookup, `Some(Some(path))` injects a deterministic path for tests).
    pub binary_packs_dir_override: Option<Option<PathBuf>>,
}

/// Result of `.adspack` discovery and verification.
#[derive(Debug)]
pub struct LoadedPacks {
    /// Loaded `.adspack` containers in deterministic order.
    pub packs: Vec<Pack>,
    /// Filesystem paths from which `packs` were loaded (1-to-1 with `packs`).
    pub source_paths: Vec<PathBuf>,
    /// Discovery tier that supplied `packs`.
    pub origin: PackDiscoveryOrigin,
    /// Whether `--allow-untrusted-packs` was enabled for this load.
    ///
    /// Maps directly to `ScanMeta::untrusted_packs_allowed` and [`crate::ScanIndexEntry::untrusted_packs_allowed`].
    pub untrusted_packs_allowed: bool,
    /// Sorted, deduplicated identifiers (`pack.pack_id()`, falling back to file name when empty)
    /// for all loaded packs where `pack.is_untrusted() == true`.
    ///
    /// Maps directly to `ScanMeta::untrusted_pack_ids` and [`crate::ScanIndexEntry::untrusted_pack_ids`].
    pub untrusted_pack_ids: Vec<String>,
    /// Non-fatal warnings (such as untrusted pack loads) intended to be printed to `stderr`.
    pub warnings: Vec<PackLoadWarning>,
}

impl LoadedPacks {
    /// Returns `true` if at least one loaded pack has `is_untrusted() == true`.
    #[must_use]
    pub fn has_untrusted_packs(&self) -> bool {
        !self.untrusted_pack_ids.is_empty()
    }
}

/// Builds a [`TrustStore`] from `trust_config` (`packs/trust.toml`) and explicit `--pubkey` entries.
///
/// Each item in `explicit_pubkeys` may be either a 64-character hex Ed25519 public key or a filesystem
/// path to a text file containing one or more keys (parsed via [`ads_pack::parse_pubkeys_text`]).
pub fn build_trust_store(
    trust_config: &TrustConfig,
    explicit_pubkeys: &[String],
) -> Result<TrustStore, ConfigError> {
    let mut store = trust_config.to_trust_store()?;

    for raw_entry in explicit_pubkeys {
        let trimmed = raw_entry.trim();
        if trimmed.is_empty() {
            return Err(ConfigError::InvalidConfig {
                reason: String::from("explicit --pubkey entry must not be empty"),
            });
        }

        match parse_pubkey_hex(trimmed) {
            Ok(pk) => {
                store
                    .add_pubkey(&pk)
                    .map_err(|err| ConfigError::InvalidConfig {
                        reason: format!("failed to add --pubkey '{trimmed}': {err}"),
                    })?;
            }
            Err(hex_err) => {
                let candidate_path = expand_tilde(trimmed);
                if candidate_path.is_file() || looks_like_file_path(trimmed) {
                    add_pubkeys_from_file(&mut store, &candidate_path)?;
                } else {
                    return Err(ConfigError::InvalidConfig {
                        reason: format!("invalid --pubkey '{trimmed}': {hex_err}"),
                    });
                }
            }
        }
    }

    Ok(store)
}

/// Discovers `.adspack` files using the strict priority chain and loads them against `packs/trust.toml` + `--pubkey`.
///
/// Discovery priority:
/// 1. `options.explicit_packs` (`--packs`, if non-empty)
/// 2. `ADS_PACKS_DIR` (if set and non-empty)
/// 3. `<workspace>/packs/` (if it contains at least one `*.adspack` file)
/// 4. `<exe_dir>/packs/` (if it contains at least one `*.adspack` file)
pub fn discover_and_load_packs(
    paths: &WorkspacePaths,
    options: &PackDiscoveryOptions,
) -> Result<LoadedPacks, ConfigError> {
    let trust_config = load_trust_config_or_default(paths)?;
    let trust_store = build_trust_store(&trust_config, &options.explicit_pubkeys)?;
    let (origin, source_paths) = discover_pack_paths(paths, options)?;

    let mut packs = Vec::with_capacity(source_paths.len());
    let mut untrusted_ids = BTreeSet::new();
    let mut warnings = Vec::new();

    for path in &source_paths {
        let pack = if options.allow_untrusted_packs {
            Pack::load_file_allow_untrusted(path, &trust_store, &options.limits)
        } else {
            Pack::load_file(path, &trust_store, &options.limits)
        }
        .map_err(|err| ConfigError::pack(path, err))?;

        if pack.is_untrusted() {
            let pack_id = effective_pack_id(&pack, path);
            untrusted_ids.insert(pack_id.clone());
            warnings.push(PackLoadWarning::UntrustedPackLoaded {
                pack_id,
                path: path.clone(),
                key_id_hex: encode_hex_32(pack.key_id()),
            });
        }
        packs.push(pack);
    }

    Ok(LoadedPacks {
        packs,
        source_paths,
        origin,
        untrusted_packs_allowed: options.allow_untrusted_packs,
        untrusted_pack_ids: untrusted_ids.into_iter().collect(),
        warnings,
    })
}

pub(crate) fn load_trust_config_or_default(
    paths: &WorkspacePaths,
) -> Result<TrustConfig, ConfigError> {
    let path = paths.trust_file();
    match read_toml_file::<TrustConfig>(&path) {
        Ok(trust) => {
            validate_trust_config(&trust).map_err(|err| err.with_path(&path))?;
            Ok(trust)
        }
        Err(ConfigError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(TrustConfig::default())
        }
        Err(err) => Err(err),
    }
}

fn add_pubkeys_from_file(store: &mut TrustStore, path: &Path) -> Result<(), ConfigError> {
    let text = fs::read_to_string(path).map_err(|err| ConfigError::io(path, err))?;
    let keys = parse_pubkeys_text(&text).map_err(|err| ConfigError::InvalidConfig {
        reason: format!("invalid pubkey file {}: {err}", path.display()),
    })?;
    for pk in keys {
        store
            .add_pubkey(&pk)
            .map_err(|err| ConfigError::InvalidConfig {
                reason: format!("invalid Ed25519 key in {}: {err}", path.display()),
            })?;
    }
    Ok(())
}

fn looks_like_file_path(raw: &str) -> bool {
    raw.contains('/')
        || raw.contains('\\')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || Path::new(raw).extension().is_some()
}

fn discover_pack_paths(
    paths: &WorkspacePaths,
    options: &PackDiscoveryOptions,
) -> Result<(PackDiscoveryOrigin, Vec<PathBuf>), ConfigError> {
    if !options.explicit_packs.is_empty() {
        let mut collected = Vec::new();
        let mut seen = BTreeSet::new();
        for raw_path in &options.explicit_packs {
            collect_explicit_target(raw_path, &mut collected, &mut seen)?;
        }
        return Ok((PackDiscoveryOrigin::Explicit, collected));
    }

    if let Some(env_path) = resolve_env_packs_dir(options) {
        let mut collected = Vec::new();
        let mut seen = BTreeSet::new();
        collect_explicit_target(&env_path, &mut collected, &mut seen)?;
        return Ok((PackDiscoveryOrigin::EnvVar, collected));
    }

    let ws_packs_dir = paths.packs_dir();
    if ws_packs_dir.is_dir() {
        let ws_files = list_adspack_files(&ws_packs_dir)?;
        if !ws_files.is_empty() {
            return Ok((PackDiscoveryOrigin::Workspace, ws_files));
        }
    }

    if let Some(bin_packs_dir) = resolve_binary_packs_dir(options)
        && bin_packs_dir.is_dir()
    {
        let bin_files = list_adspack_files(&bin_packs_dir)?;
        if !bin_files.is_empty() {
            return Ok((PackDiscoveryOrigin::BinaryAdjacent, bin_files));
        }
    }

    Ok((PackDiscoveryOrigin::None, Vec::new()))
}

fn resolve_env_packs_dir(options: &PackDiscoveryOptions) -> Option<PathBuf> {
    let raw = match &options.env_packs_dir_override {
        Some(injected) => injected.clone()?,
        None => PathBuf::from(std::env::var_os("ADS_PACKS_DIR")?),
    };
    let s = raw.to_string_lossy();
    if s.trim().is_empty() {
        None
    } else {
        Some(raw)
    }
}

fn resolve_binary_packs_dir(options: &PackDiscoveryOptions) -> Option<PathBuf> {
    match &options.binary_packs_dir_override {
        Some(injected) => injected.clone(),
        None => std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("packs"))),
    }
}

fn collect_explicit_target(
    target: &Path,
    out: &mut Vec<PathBuf>,
    seen: &mut BTreeSet<PathBuf>,
) -> Result<(), ConfigError> {
    let meta = fs::metadata(target).map_err(|err| ConfigError::io(target, err))?;
    if meta.is_dir() {
        for file in list_adspack_files(target)? {
            push_unique_path(file, out, seen);
        }
        Ok(())
    } else if meta.is_file() {
        push_unique_path(target.to_path_buf(), out, seen);
        Ok(())
    } else {
        Err(ConfigError::InvalidConfig {
            reason: format!(
                "pack path {} is neither a regular file nor a directory",
                target.display()
            ),
        })
    }
}

fn push_unique_path(path: PathBuf, out: &mut Vec<PathBuf>, seen: &mut BTreeSet<PathBuf>) {
    let dedup_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if seen.insert(dedup_key) {
        out.push(path);
    }
}

fn list_adspack_files(dir: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    let mut entries_with_names: Vec<(OsString, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| ConfigError::io(dir, err))? {
        let entry = entry.map_err(|err| ConfigError::io(dir, err))?;
        let file_name = entry.file_name();
        if file_name.to_str().is_some_and(|s| s.starts_with('.')) {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_adspack = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("adspack"));
        if is_adspack {
            entries_with_names.push((file_name, path));
        }
    }
    entries_with_names.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(entries_with_names.into_iter().map(|(_, p)| p).collect())
}

fn effective_pack_id(pack: &Pack, path: &Path) -> String {
    if pack.pack_id().is_empty() {
        path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    } else {
        pack.pack_id().to_owned()
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

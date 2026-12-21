//! Shared verified plugin loader for ephemeral CLI commands (`eval-text`, `pack bench`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ads_app::plugins::{
    host_core_version, load_verified_config_schema_from_companions, load_verified_engine_from_lazy,
    load_verified_manifest_from_parts, validate_plugin_config_against_schema,
    verify_installed_module_auto_target_lazy,
};
use ads_app::{
    AnalyzerBackend, CandidateBackend, MemoryGovernor, MemoryProfile, PluginLoadWarning,
};
use ads_config::expand_tilde;
use ads_pack::{parse_pubkey_hex, parse_pubkeys_text};
use ads_plugin::{
    AnalyzerManifestMetadata, ExecutionMode, ExecutionPolicy, PluginError, PluginIsolation,
    PluginKind, RegistryTrustStore, select_execution_mode_with_policy,
};
use ads_plugin_runtime::{
    AnalyzerLaunchMode, OutOfProcessPoolConfig, PluginAnalyzerAdapter, PluginAnalyzerConfig,
    WasmSandboxConfig, current_native_target_triple,
};
use serde_json::Value;

use crate::commands::common::SimpleError;

const WASM_TARGET_TRIPLE: &str = "wasm32-wasip2";
const MAX_META_BYTES: usize = 1024 * 1024;

/// Result of loading verified ephemeral `Analyzer` and/or `Engine` plugins from `--plugin-dir`.
pub struct LoadedEphemeralPlugins {
    /// Loaded external `AnalyzerBackend`s.
    pub analyzers: Vec<Arc<dyn AnalyzerBackend>>,
    /// Loaded external `CandidateBackend`s (`PluginKind::Engine`).
    pub engines: Vec<Arc<dyn CandidateBackend>>,
    /// Non-fatal load-time warnings (e.g. engine isolation/ABI/platform/budget skips).
    pub warnings: Vec<PluginLoadWarning>,
}

/// Cryptographically verifies and loads `Analyzer` and/or `Engine` plugins from `--plugin-dir`
/// and `--plugin-pubkey` without touching any workspace store.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn load_ephemeral_plugins(
    plugin_dirs: &[PathBuf],
    plugin_pubkey_args: &[String],
    configs: &BTreeMap<String, Value>,
    load_analyzers: bool,
    load_engines: bool,
    allow_other_kinds: bool,
) -> Result<LoadedEphemeralPlugins, Box<dyn Error>> {
    if plugin_dirs.is_empty() {
        if let Some(unknown_id) = configs.keys().next() {
            return Err(Box::new(SimpleError(format!(
                "--plugin-config specifies unknown plugin '{unknown_id}' (no --plugin-dir provided)"
            ))));
        }
        return Ok(LoadedEphemeralPlugins {
            analyzers: Vec::new(),
            engines: Vec::new(),
            warnings: Vec::new(),
        });
    }

    if !load_analyzers && !load_engines {
        return Ok(LoadedEphemeralPlugins {
            analyzers: Vec::new(),
            engines: Vec::new(),
            warnings: Vec::new(),
        });
    }

    if plugin_pubkey_args.is_empty() {
        return Err(Box::new(SimpleError(String::from(
            "--plugin-dir requires --plugin-pubkey <PATH_OR_HEX> for cryptographic bundle verification",
        ))));
    }

    let keys = parse_pubkey_list(plugin_pubkey_args)?;
    let mut trust_store = RegistryTrustStore::empty();
    for key in keys {
        trust_store.add_admin_pubkey(&key)?;
    }

    let module_dirs = collect_plugin_module_dirs(plugin_dirs)?;
    if module_dirs.is_empty() {
        return Err(Box::new(SimpleError(String::from(
            "no unpacked plugin module directories containing bundle-index.json found in --plugin-dir",
        ))));
    }

    let core_version = host_core_version()?;
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let engine_db_budget_bytes = governor.plan().total_budget_bytes / 8;
    let engine_budget_mib = (governor.plan().total_budget_bytes / (1024 * 1024)) / 8;
    let mut used_engine_db_bytes: u64 = 0;

    let mut loaded_ids = BTreeSet::new();
    let mut analyzers: Vec<Arc<dyn AnalyzerBackend>> = Vec::new();
    let mut engines: Vec<Arc<dyn CandidateBackend>> = Vec::new();
    let mut warnings: Vec<PluginLoadWarning> = Vec::new();

    for module_dir in module_dirs {
        let module_id = infer_module_id_from_dir(&module_dir)?;
        let lazy = verify_installed_module_auto_target_lazy(&module_dir, &module_id, &trust_store)?;
        let kind = lazy.module().kind;
        let plugin_id = lazy.module().id.clone();

        if !loaded_ids.insert(plugin_id.clone()) {
            continue;
        }

        match kind {
            PluginKind::Analyzer if !load_analyzers => continue,
            PluginKind::Engine if !load_engines => continue,
            PluginKind::Analyzer | PluginKind::Engine => {}
            other => {
                if allow_other_kinds {
                    continue;
                }
                return Err(Box::new(SimpleError(format!(
                    "plugin '{plugin_id}' in '{}' has kind '{}' (expected 'analyzer' or 'engine')",
                    module_dir.display(),
                    other.as_str()
                ))));
            }
        }

        if !lazy.module().requires_core.matches(&core_version) {
            return Err(Box::new(SimpleError(format!(
                "plugin '{plugin_id}' requires core '{}', host is '{core_version}'",
                lazy.module().requires_core
            ))));
        }

        let manifest = load_verified_manifest_from_parts(lazy.module(), lazy.companion_paths())?;
        let config_val = configs
            .get(&plugin_id)
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        if let Some(schema) =
            load_verified_config_schema_from_companions(lazy.companion_paths(), manifest.as_ref())?
        {
            validate_plugin_config_against_schema(&config_val, &schema)?;
        }

        let cfg_json_bytes = serde_json::to_vec(&config_val)?;
        let manifest_iso = manifest
            .as_ref()
            .map_or(PluginIsolation::Auto, |m| m.isolation);
        let policy = ExecutionPolicy::with_override(manifest_iso, None);
        let mode =
            match select_execution_mode_with_policy(lazy.module().abi, lazy.trust_origin(), policy)
            {
                Ok(mode) => mode,
                Err(PluginError::IsolationPolicyViolation(_)) if kind == PluginKind::Engine => {
                    warnings.push(PluginLoadWarning::UnsupportedEngineIsolation { plugin_id });
                    continue;
                }
                Err(err) => return Err(Box::new(err)),
            };

        match kind {
            PluginKind::Analyzer => {
                let launch_mode = match mode {
                    ExecutionMode::NativeInProcess => AnalyzerLaunchMode::NativeInProcess,
                    ExecutionMode::NativeOutOfProcess => {
                        let oop_cfg = OutOfProcessPoolConfig {
                            effective_cpu_threads: governor.plan().cpu_threads,
                            memory_profile: MemoryProfile::Balanced,
                            ..OutOfProcessPoolConfig::default()
                        }
                        .for_kind(PluginKind::Analyzer);
                        AnalyzerLaunchMode::NativeOutOfProcess(oop_cfg)
                    }
                    ExecutionMode::WasmSandbox => {
                        AnalyzerLaunchMode::WasmSandbox(WasmSandboxConfig::default())
                    }
                };
                let analyzer_meta = manifest
                    .as_ref()
                    .and_then(|m| m.analyzer.clone())
                    .unwrap_or_else(AnalyzerManifestMetadata::default);
                let adapter = PluginAnalyzerAdapter::from_lazy_verified(
                    lazy,
                    analyzer_meta,
                    launch_mode,
                    cfg_json_bytes,
                    Arc::clone(&governor),
                    PluginAnalyzerConfig::default(),
                );
                analyzers.push(Arc::new(adapter));
            }
            PluginKind::Engine => {
                if let Some(adapter) = load_verified_engine_from_lazy(
                    &lazy,
                    manifest.as_ref(),
                    mode,
                    &cfg_json_bytes,
                    &governor,
                    engine_db_budget_bytes,
                    engine_budget_mib,
                    &mut used_engine_db_bytes,
                    &mut warnings,
                )? {
                    engines.push(adapter);
                }
            }
            _ => {}
        }
    }

    for cfg_id in configs.keys() {
        if !loaded_ids.contains(cfg_id) {
            return Err(Box::new(SimpleError(format!(
                "--plugin-config references unknown plugin '{cfg_id}'"
            ))));
        }
    }

    Ok(LoadedEphemeralPlugins {
        analyzers,
        engines,
        warnings,
    })
}

fn collect_plugin_module_dirs(plugin_dirs: &[PathBuf]) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut out = Vec::new();
    let mut seen_canonical = BTreeSet::new();
    let mut push_unique = |path: PathBuf| {
        let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if seen_canonical.insert(key) {
            out.push(path);
        }
    };
    for dir in plugin_dirs {
        if !dir.is_dir() {
            return Err(Box::new(SimpleError(format!(
                "--plugin-dir '{}' is not a directory",
                dir.display()
            ))));
        }
        if dir.join("bundle-index.json").is_file() {
            push_unique(dir.clone());
        } else {
            let mut subdirs = Vec::new();
            for entry in fs::read_dir(dir)? {
                let path = entry?.path();
                if path.is_dir() && path.join("bundle-index.json").is_file() {
                    subdirs.push(path);
                }
            }
            subdirs.sort();
            for sub in subdirs {
                push_unique(sub);
            }
        }
    }
    Ok(out)
}

fn infer_module_id_from_dir(module_dir: &Path) -> Result<String, Box<dyn Error>> {
    let index_path = module_dir.join("bundle-index.json");
    if let Ok(raw) = read_bounded_text(&index_path, MAX_META_BYTES)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(modules) = val.get("modules").and_then(Value::as_array)
    {
        let native_target = current_native_target_triple();
        let matching_ids: BTreeSet<&str> = modules
            .iter()
            .filter(|m| {
                m.get("target_triple")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t == native_target || t == WASM_TARGET_TRIPLE)
            })
            .filter_map(|m| m.get("id").and_then(Value::as_str))
            .filter(|id| !id.is_empty())
            .collect();
        if matching_ids.len() == 1
            && let Some(id) = matching_ids.into_iter().next()
        {
            return Ok(id.to_owned());
        }

        let all_ids: BTreeSet<&str> = modules
            .iter()
            .filter_map(|m| m.get("id").and_then(Value::as_str))
            .filter(|id| !id.is_empty())
            .collect();
        if all_ids.len() == 1
            && let Some(id) = all_ids.into_iter().next()
        {
            return Ok(id.to_owned());
        }
    }
    module_dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            Box::new(SimpleError(format!(
                "cannot infer plugin module id from directory '{}'",
                module_dir.display()
            ))) as Box<dyn Error>
        })
}

fn read_bounded_text(path: &Path, max_bytes: usize) -> Result<String, Box<dyn Error>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Box::new(SimpleError(format!(
            "refusing to read symlink or non-regular file '{}'",
            path.display()
        ))));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(Box::new(SimpleError(format!(
            "file '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ))));
    }
    let mut buf = Vec::new();
    File::open(path)?
        .take(max_u64.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(Box::new(SimpleError(format!(
            "file '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ))));
    }
    Ok(String::from_utf8(buf)?)
}

/// Parses a list of CLI public key arguments (64-hex strings, `.pub` files, or directories of `.pub` files).
pub fn parse_pubkey_list(args: &[String]) -> Result<Vec<[u8; 32]>, Box<dyn Error>> {
    let mut out = Vec::new();
    for raw in args {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Box::new(SimpleError(String::from(
                "public key argument must not be empty",
            ))));
        }
        if let Ok(pk) = parse_pubkey_hex(trimmed) {
            out.push(pk);
            continue;
        }
        let path = expand_tilde(trimmed);
        if path.is_dir() {
            let mut files = Vec::new();
            for entry in fs::read_dir(&path)? {
                let p = entry?.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("pub"))
                {
                    files.push(p);
                }
            }
            files.sort();
            for file in files {
                let text = fs::read_to_string(&file)?;
                out.extend(parse_pubkeys_text(&text)?);
            }
        } else if path.is_file() {
            let text = fs::read_to_string(&path)?;
            let keys = parse_pubkeys_text(&text)?;
            if keys.is_empty() {
                return Err(Box::new(SimpleError(format!(
                    "pubkey file '{}' contains no keys",
                    path.display()
                ))));
            }
            out.extend(keys);
        } else {
            return Err(Box::new(SimpleError(format!(
                "invalid public key or missing file '{trimmed}'"
            ))));
        }
    }
    Ok(out)
}

/// Reads process peak RSS (`VmHWM:` in KiB) from `/proc/self/status` on Linux; returns `None` elsewhere.
#[must_use]
pub fn read_peak_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:")
                    && let Some(tok) = rest.split_whitespace().next()
                    && let Ok(kib) = tok.parse::<u64>()
                {
                    return Some(kib);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

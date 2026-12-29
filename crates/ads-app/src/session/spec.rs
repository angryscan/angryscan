//! `ScanSpec` construction, source resolution, and resume option restoration helpers.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ads_config::{
    CONFIG_SCHEMA_VERSION, ConnectorScopeOverride, JobConfig, SCAN_SPEC_SCHEMA_VERSION,
    ScanIndexEntry, ScanLoadProfile, ScanProfileConfig, ScanSpec, ScanSpecSource, ScanTrigger,
};
use ads_flow::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, FsDataSource, FsDiscoveryConfig,
    OpenObjectOptions, OpenedObject, STDIN_SOURCE_URI, StdinDataSource,
};
use ads_plugin_runtime::{ConnectorDiscoverContext, PluginConnectorAdapter};
use ads_types::ReadPlan;

use crate::connector_scope::validate_scope_override_for_connection;
use crate::error::AppError;
use crate::secrets::SecretResolver;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::{LoadedPlanState, Workspace};

use super::types::{
    IncrementalMode, ResumeScanOptions, ScanSource, StallTimeoutOverride, StartScanOptions,
};

const MAX_DISPLAY_NAME_LEN: usize = 256;
const MAX_JOB_SELECTED_ROOTS: usize = 256;
const MAX_JOB_SELECTED_ROOTS_JSON_BYTES: usize = 65_536;
const DB_TABLE_MIME_HINT: &str = "application/x-ads-db-table";

pub(super) fn validate_optional_display_name(
    field: &str,
    name: Option<&str>,
) -> Result<(), AppError> {
    if let Some(raw) = name {
        if raw.trim().is_empty() {
            return Err(AppError::InvalidInput(format!(
                "{field} must not be empty when specified"
            )));
        }
        if raw.len() > MAX_DISPLAY_NAME_LEN {
            return Err(AppError::InvalidInput(format!(
                "{field} length {} exceeds max {MAX_DISPLAY_NAME_LEN} bytes",
                raw.len()
            )));
        }
        if raw.contains('\0') || raw.chars().any(char::is_control) {
            return Err(AppError::InvalidInput(format!(
                "{field} must not contain NUL or control characters"
            )));
        }
    }
    Ok(())
}

fn is_explicit_config_path(raw: &str) -> bool {
    raw.contains('/')
        || raw.contains('\\')
        || raw.starts_with('.')
        || raw.starts_with('~')
        || raw.to_ascii_lowercase().ends_with(".toml")
        || Path::new(raw).is_file()
}

fn validate_job_options_for_scan(job: &JobConfig) -> Result<(), AppError> {
    if job.schema_version != CONFIG_SCHEMA_VERSION {
        return Err(AppError::InvalidInput(format!(
            "unsupported job schema_version {} (expected {CONFIG_SCHEMA_VERSION})",
            job.schema_version
        )));
    }
    if job.id.trim().is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "job.id must not be empty",
        )));
    }
    validate_optional_display_name("job.name", job.name.as_deref())?;
    if let Some(depth) = job.archive_max_depth
        && !(1..=64).contains(&depth)
    {
        return Err(AppError::InvalidInput(format!(
            "job.archive_max_depth must be between 1 and 64 (got {depth})"
        )));
    }
    for pack_id in &job.disabled_packs {
        ads_config::validate_safe_id(pack_id).map_err(|err| {
            AppError::InvalidInput(format!(
                "invalid pack id '{pack_id}' in job.disabled_packs: {err}"
            ))
        })?;
    }
    if let Some(ref fmt) = job.export_format
        && fmt.trim().is_empty()
    {
        return Err(AppError::InvalidInput(String::from(
            "job.export_format must not be empty when specified",
        )));
    }
    Ok(())
}

fn validate_job_for_scan(job: &JobConfig) -> Result<(), AppError> {
    validate_job_options_for_scan(job)?;
    if !job.targets.is_empty() && job.connection_id.is_some() {
        return Err(AppError::InvalidInput(String::from(
            "job.targets and job.connection_id are mutually exclusive",
        )));
    }
    if !job.targets.is_empty() && !job.selected_roots.is_empty() {
        return Err(AppError::InvalidInput(String::from(
            "job.targets and job.selected_roots are mutually exclusive",
        )));
    }
    if job.targets.is_empty() && job.connection_id.is_none() {
        return Err(AppError::InvalidInput(String::from(
            "job must specify either targets or connection_id",
        )));
    }
    if !job.selected_roots.is_empty() {
        if job.connection_id.is_none() {
            return Err(AppError::InvalidInput(String::from(
                "job.selected_roots requires job.connection_id",
            )));
        }
        if job.selected_roots.len() > MAX_JOB_SELECTED_ROOTS {
            return Err(AppError::InvalidInput(format!(
                "job.selected_roots has {} entries (max {MAX_JOB_SELECTED_ROOTS})",
                job.selected_roots.len()
            )));
        }
        for (idx, root) in job.selected_roots.iter().enumerate() {
            if root.trim().is_empty()
                || root.contains('\0')
                || root.contains('\r')
                || root.contains('\n')
            {
                return Err(AppError::InvalidInput(format!(
                    "job.selected_roots[{idx}] must not be empty or contain NUL/CR/LF bytes"
                )));
            }
        }
        let serialized_len = serde_json::to_string(&job.selected_roots)
            .map_err(|err| {
                AppError::InvalidInput(format!("failed to serialize job.selected_roots: {err}"))
            })?
            .len();
        if serialized_len > MAX_JOB_SELECTED_ROOTS_JSON_BYTES {
            return Err(AppError::InvalidInput(format!(
                "serialized job.selected_roots JSON size {serialized_len} exceeds max {MAX_JOB_SELECTED_ROOTS_JSON_BYTES} bytes"
            )));
        }
    }
    if let Some(ref conn_sel) = job.connection_id {
        if conn_sel.is_empty() || conn_sel.trim().is_empty() || conn_sel.contains('\0') {
            return Err(AppError::InvalidInput(String::from(
                "job.connection_id must not be empty or contain NUL bytes",
            )));
        }
        if !is_explicit_config_path(conn_sel) {
            ads_config::validate_safe_id(conn_sel).map_err(|err| {
                AppError::InvalidInput(format!("invalid job.connection_id '{conn_sel}': {err}"))
            })?;
        }
    }
    Ok(())
}

/// Applies non-source [`JobConfig`] options onto `base_options`, preserving explicit caller
/// overrides already set in `base_options` (except `job.archive_max_depth`, which updates
/// `anti_bomb_limits.max_depth` while preserving all other [`ads_mem::AntiBombLimits`] fields).
///
/// Unlike [`prepare_scan_from_job`], this does not require `job.targets` or `job.connection_id`
/// to be set, allowing callers to combine a template job with an explicit source such as
/// [`ScanSource::Stdin`].
pub fn apply_job_options_to_start_options(
    job: &JobConfig,
    mut base_options: StartScanOptions,
) -> Result<StartScanOptions, AppError> {
    validate_job_options_for_scan(job)?;

    if base_options.job_id.is_none() {
        base_options.job_id = Some(job.id.clone());
    }
    if base_options.display_name.is_none() {
        base_options.display_name.clone_from(&job.name);
    }
    if base_options.profile_selector.is_none() {
        base_options.profile_selector.clone_from(&job.profile);
    }
    if base_options.read_plan.is_none() {
        base_options.read_plan = job.read_plan.map(|rp| rp.to_read_plan(1, 8, 65_536));
    }
    if base_options.ocr_enabled.is_none() {
        base_options.ocr_enabled = job.ocr;
    }
    if let Some(max_depth) = job.archive_max_depth {
        let mut limits = base_options.anti_bomb_limits.unwrap_or_default();
        limits.max_depth = max_depth;
        base_options.anti_bomb_limits = Some(limits);
    }
    if base_options.disabled_packs.is_empty() && !job.disabled_packs.is_empty() {
        base_options.disabled_packs.clone_from(&job.disabled_packs);
    }
    if base_options.load_profile.is_none() {
        base_options.load_profile = job.load_profile;
    }
    if matches!(base_options.incremental, IncrementalMode::Off) && job.incremental {
        base_options.incremental = IncrementalMode::LatestCompleted;
    }
    if base_options.export_format.is_none() {
        base_options.export_format.clone_from(&job.export_format);
    }
    if base_options.export_out.is_none() {
        base_options.export_out.clone_from(&job.export_out);
    }

    Ok(base_options)
}

/// Converts a [`JobConfig`] into a `(ScanSource, StartScanOptions)` pair, preserving
/// explicit caller overrides already set in `base_options` (except `job.archive_max_depth`,
/// which updates `anti_bomb_limits.max_depth` while preserving all other [`ads_mem::AntiBombLimits`] fields).
///
/// Filesystem discovery fields (`targets`, `include_globs`, `exclude_globs`, `max_file_size_bytes`,
/// `follow_symlinks`) apply to filesystem jobs, whereas `connection_id` and `selected_roots` apply
/// to connector jobs.
pub fn prepare_scan_from_job(
    job: &JobConfig,
    base_options: StartScanOptions,
) -> Result<(ScanSource, StartScanOptions), AppError> {
    validate_job_for_scan(job)?;

    let source = if let Some(ref connection_id) = job.connection_id {
        let scope_override = (!job.selected_roots.is_empty()).then(|| ConnectorScopeOverride {
            selected_roots: job.selected_roots.clone(),
        });
        ScanSource::Connector {
            connection_id: connection_id.clone(),
            scope_override,
        }
    } else {
        let fs_cfg = FsDiscoveryConfig::new(job.targets.clone())
            .with_include_globs(job.include_globs.clone())
            .with_exclude_globs(job.exclude_globs.clone())
            .with_max_file_size(job.max_file_size_bytes)
            .with_follow_symlinks(job.follow_symlinks);
        ScanSource::Fs(fs_cfg)
    };

    let options = apply_job_options_to_start_options(job, base_options)?;
    Ok((source, options))
}

struct CompositeFsDataSource {
    sources: Vec<FsDataSource>,
}

impl CompositeFsDataSource {
    fn new(
        configs: Vec<FsDiscoveryConfig>,
        follow_symlinks: bool,
    ) -> Result<Self, DataSourceError> {
        if configs.is_empty() {
            return Err(DataSourceError::Io(String::from(
                "empty composite FS source",
            )));
        }
        debug_assert!(configs.iter().all(|c| c.follow_symlinks == follow_symlinks));
        let mut sources = Vec::with_capacity(configs.len());
        for mut cfg in configs {
            cfg.follow_symlinks = follow_symlinks;
            sources.push(FsDataSource::new(cfg)?);
        }
        Ok(Self { sources })
    }
}

impl DataSource for CompositeFsDataSource {
    fn source_id(&self) -> &'static str {
        ads_flow::FS_SOURCE_ID
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let mut stopped = false;
        for src in &self.sources {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            if stopped {
                break;
            }
            src.discover(cancel, &mut |ev| {
                let keep_going = emit(ev);
                if !keep_going {
                    stopped = true;
                }
                keep_going
            })?;
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        // Guaranteed by `CompositeFsDataSource::new`: all inner `FsDataSource`s share the
        // same `follow_symlinks` setting (the only config field consulted by `FsDataSource::open`).
        self.sources
            .first()
            .ok_or_else(|| DataSourceError::Io(String::from("empty composite FS source")))?
            .open(object)
    }

    fn open_with_options(
        &self,
        object: &DiscoveredObject,
        opts: &OpenObjectOptions,
    ) -> Result<OpenedObject, DataSourceError> {
        self.sources
            .first()
            .ok_or_else(|| DataSourceError::Io(String::from("empty composite FS source")))?
            .open_with_options(object, opts)
    }
}

pub(super) struct TargetedConnectorTarget {
    pub(super) uri: String,
    pub(super) total_bytes: u64,
}

struct TargetedConnectorDataSource {
    adapter: Arc<PluginConnectorAdapter>,
    targets: Vec<TargetedConnectorTarget>,
}

fn extract_file_name_and_extension_from_uri(uri: &str) -> (Option<String>, Option<String>) {
    let without_query = uri.split(['?', '#']).next().unwrap_or(uri);
    let trimmed = without_query.trim_end_matches(['/', '\\']);
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let last_segment = without_scheme
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty());
    let file_name = last_segment.map(str::to_owned);
    let extension = last_segment
        .and_then(|seg| Path::new(seg).extension())
        .and_then(|ext| ext.to_str())
        .filter(|ext| !ext.is_empty())
        .map(str::to_ascii_lowercase);
    (file_name, extension)
}

impl DataSource for TargetedConnectorDataSource {
    fn source_id(&self) -> &str {
        self.adapter.source_id()
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        let supports_record_stream = self.adapter.capabilities().supports_record_stream();
        let source_id = self.adapter.source_id().to_owned();
        for target in &self.targets {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }
            match self.adapter.resolve_uri_to_key(&target.uri) {
                Ok(opaque_key) => {
                    let (file_name, extension) =
                        extract_file_name_and_extension_from_uri(&target.uri);
                    let mime_hint =
                        supports_record_stream.then(|| String::from(DB_TABLE_MIME_HINT));
                    let obj = DiscoveredObject {
                        uri: target.uri.clone(),
                        source_id: source_id.clone(),
                        file_name,
                        extension,
                        mime_hint,
                        total_bytes: target.total_bytes,
                        source_fingerprint: None,
                        opaque_key,
                    };
                    if !emit(DiscoveryEvent::Object(obj)) {
                        return Ok(());
                    }
                }
                Err(err) => {
                    let ds_err = err.into_data_source_error();
                    let error_kind = ds_err.to_error_kind().unwrap_or(ads_sink::ErrorKind::Io);
                    let message =
                        crate::sanitize::sanitize_error_or_detail_text(&ds_err.to_string());
                    if !emit(DiscoveryEvent::Error {
                        uri: target.uri.clone(),
                        source_id: source_id.clone(),
                        bytes: target.total_bytes,
                        error_kind,
                        message,
                    }) {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        self.adapter.open(object)
    }

    fn open_with_options(
        &self,
        object: &DiscoveredObject,
        opts: &OpenObjectOptions,
    ) -> Result<OpenedObject, DataSourceError> {
        self.adapter.open_with_options(object, opts)
    }
}

pub(super) fn validate_retryable_spec_source(
    parent_ulid: &str,
    source: &ScanSpecSource,
) -> Result<(), AppError> {
    if matches!(
        source,
        ScanSpecSource::Stdin | ScanSpecSource::Custom { .. }
    ) {
        return Err(AppError::InvalidInput(format!(
            "cannot retry errored objects from scan '{parent_ulid}': unsupported source type (Stdin/Custom)"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(super) fn resolve_retry_errored_source(
    workspace: &Workspace,
    parent_ulid: &str,
    parent_spec: &ScanSpec,
    errored_items: &[(String, u64)],
) -> Result<ResolvedScanSource, AppError> {
    validate_retryable_spec_source(parent_ulid, &parent_spec.source)?;
    match &parent_spec.source {
        ScanSpecSource::Stdin | ScanSpecSource::Custom { .. } => {
            unreachable!("validated above")
        }
        ScanSpecSource::Fs {
            include_globs,
            exclude_globs,
            min_file_size_bytes,
            max_file_size_bytes,
            follow_symlinks,
            one_file_system,
            ..
        } => {
            let mut file_paths = Vec::new();
            let mut dir_paths = Vec::new();
            let mut all_paths = Vec::with_capacity(errored_items.len());
            for (uri, _) in errored_items {
                let path = parse_file_uri_to_path(uri)?;
                let is_dir = if *follow_symlinks {
                    path.is_dir()
                } else {
                    std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir())
                };
                if is_dir {
                    dir_paths.push(path.clone());
                } else {
                    file_paths.push(path.clone());
                }
                all_paths.push(path);
            }

            let mut fs_configs = Vec::new();
            if !file_paths.is_empty() {
                // File URIs bypass exclude_globs (and include_globs) so the exact errored file is retried.
                fs_configs.push(FsDiscoveryConfig {
                    roots: file_paths,
                    include_globs: Vec::new(),
                    exclude_globs: Vec::new(),
                    min_file_size: None,
                    max_file_size: *max_file_size_bytes,
                    follow_symlinks: *follow_symlinks,
                    one_file_system: *one_file_system,
                });
            }
            if !dir_paths.is_empty() {
                // Directory URIs preserve the original include/exclude globs and traversal options.
                fs_configs.push(FsDiscoveryConfig {
                    roots: dir_paths.clone(),
                    include_globs: include_globs.clone(),
                    exclude_globs: exclude_globs.clone(),
                    min_file_size: *min_file_size_bytes,
                    max_file_size: *max_file_size_bytes,
                    follow_symlinks: *follow_symlinks,
                    one_file_system: *one_file_system,
                });
            }

            let boxed: Box<dyn DataSource + Send> = if fs_configs.len() == 1 {
                Box::new(FsDataSource::new(fs_configs.remove(0))?)
            } else {
                Box::new(CompositeFsDataSource::new(fs_configs, *follow_symlinks)?)
            };

            let target_labels = canonical_target_labels(&all_paths);
            let spec_roots = all_paths
                .iter()
                .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()))
                .collect();
            let spec_source = ScanSpecSource::Fs {
                roots: spec_roots,
                include_globs: if dir_paths.is_empty() {
                    Vec::new()
                } else {
                    include_globs.clone()
                },
                exclude_globs: if dir_paths.is_empty() {
                    Vec::new()
                } else {
                    exclude_globs.clone()
                },
                min_file_size_bytes: if dir_paths.is_empty() {
                    None
                } else {
                    *min_file_size_bytes
                },
                max_file_size_bytes: *max_file_size_bytes,
                follow_symlinks: *follow_symlinks,
                one_file_system: *one_file_system,
            };

            Ok(ResolvedScanSource {
                source: boxed,
                target_labels,
                spec_source,
            })
        }
        ScanSpecSource::Connector {
            plugin_id,
            connection_id,
            scope_override,
            exclude_globs,
            ..
        } => {
            let connections = workspace.connections();
            let conn = connections.get(connection_id)?;
            if conn.plugin_id != *plugin_id {
                return Err(AppError::InvalidInput(format!(
                    "connection '{}' references connector plugin '{}', expected '{}' from scan_spec.json",
                    connection_id, conn.plugin_id, plugin_id
                )));
            }
            let secret_resolver = SecretResolver::new().with_vault(workspace.try_secret_vault()?);
            let opened = workspace.connector_registry().open_loaded_connection(
                &connections,
                conn,
                &secret_resolver,
            )?;
            let targets: Vec<TargetedConnectorTarget> = errored_items
                .iter()
                .map(|(uri, total_bytes)| TargetedConnectorTarget {
                    uri: uri.clone(),
                    total_bytes: *total_bytes,
                })
                .collect();
            let label = format!("{}://{}", opened.plugin_id, opened.connection_id);
            let spec_source = ScanSpecSource::Connector {
                plugin_id: opened.plugin_id,
                connection_id: opened.connection_id,
                config_redacted: opened.config_redacted,
                scope_override: scope_override.clone(),
                exclude_globs: exclude_globs.clone(),
            };
            let boxed: Box<dyn DataSource + Send> = Box::new(TargetedConnectorDataSource {
                adapter: opened.adapter,
                targets,
            });
            Ok(ResolvedScanSource {
                source: boxed,
                target_labels: vec![label],
                spec_source,
            })
        }
    }
}

struct SharedConnectorDataSource(Arc<PluginConnectorAdapter>);

impl DataSource for SharedConnectorDataSource {
    fn source_id(&self) -> &str {
        self.0.source_id()
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        self.0.discover(cancel, emit)
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        self.0.open(object)
    }

    fn open_with_options(
        &self,
        object: &DiscoveredObject,
        opts: &OpenObjectOptions,
    ) -> Result<OpenedObject, DataSourceError> {
        self.0.open_with_options(object, opts)
    }
}

pub(super) struct StartScanSpecArgs<'a> {
    pub(super) spec_source: ScanSpecSource,
    pub(super) plan_state: &'a LoadedPlanState,
    pub(super) read_plan: ReadPlan,
    pub(super) include_raw_values: bool,
    pub(super) store_context_radius: Option<usize>,
    pub(super) object_stall_timeout_override: StallTimeoutOverride,
    pub(super) object_stall_timeout: Option<Duration>,
    pub(super) job_id: Option<String>,
    pub(super) trigger: ScanTrigger,
    pub(super) target_labels: Vec<String>,
    pub(super) disabled_packs: Vec<String>,
    pub(super) ocr_enabled: Option<bool>,
    pub(super) load_profile: Option<ScanLoadProfile>,
}

pub(super) fn spec_source_from_scan_source(source: &ScanSource) -> ScanSpecSource {
    match source {
        ScanSource::Fs(fs_cfg) => ScanSpecSource::Fs {
            roots: fs_cfg
                .roots
                .iter()
                .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone()))
                .collect(),
            include_globs: fs_cfg.include_globs.clone(),
            exclude_globs: fs_cfg.exclude_globs.clone(),
            min_file_size_bytes: fs_cfg.min_file_size,
            max_file_size_bytes: fs_cfg.max_file_size,
            follow_symlinks: fs_cfg.follow_symlinks,
            one_file_system: fs_cfg.one_file_system,
        },
        ScanSource::Stdin | ScanSource::Reader(_) => ScanSpecSource::Stdin,
        ScanSource::Custom { targets, .. } => ScanSpecSource::Custom {
            targets: targets
                .iter()
                .map(|t| ads_types::sanitize_uri(t).into_owned())
                .collect(),
        },
        ScanSource::Connector { .. } => {
            unreachable!("connector spec_source is resolved in resolve_scan_source_with_spec")
        }
        ScanSource::RetryErrored => {
            unreachable!("retry spec_source is resolved in resolve_retry_errored_source")
        }
    }
}

pub(super) fn canonical_target_labels(roots: &[PathBuf]) -> Vec<String> {
    roots
        .iter()
        .map(|p| {
            std::path::absolute(p)
                .unwrap_or_else(|_| p.clone())
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

pub(super) struct ResolvedScanSource {
    pub(super) source: Box<dyn DataSource + Send>,
    pub(super) target_labels: Vec<String>,
    pub(super) spec_source: ScanSpecSource,
}

fn merge_unique_globs(target: &mut Vec<String>, extra: &[String]) {
    for glob in extra {
        if !target.iter().any(|existing| existing == glob) {
            target.push(glob.clone());
        }
    }
}

fn apply_discover_context_to_adapter(
    adapter: Arc<PluginConnectorAdapter>,
    plugin_id: &str,
    selected_roots: Vec<String>,
    exclude_globs: Vec<String>,
) -> Result<Arc<PluginConnectorAdapter>, AppError> {
    if selected_roots.is_empty() && exclude_globs.is_empty() {
        return Ok(adapter);
    }
    if !selected_roots.is_empty() && !adapter.capabilities().supports_multi_root() {
        return Err(AppError::InvalidInput(format!(
            "connector plugin '{plugin_id}' does not support multi-root scope_override (CAP_MULTI_ROOT)"
        )));
    }
    match Arc::try_unwrap(adapter) {
        Ok(inner) => Ok(Arc::new(inner.with_discover_context(
            ConnectorDiscoverContext {
                selected_roots,
                exclude_globs,
                ..ConnectorDiscoverContext::default()
            },
        ))),
        Err(_) => Err(AppError::InvalidInput(String::from(
            "cannot apply discover context to a shared connector adapter instance",
        ))),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn resolve_scan_source_with_spec(
    workspace: &Workspace,
    mut source: ScanSource,
    has_store: bool,
    allowlist_ignored_paths: &[String],
) -> Result<ResolvedScanSource, AppError> {
    if let ScanSource::Connector {
        connection_id,
        scope_override,
    } = source
    {
        let connections = workspace.connections();
        let conn = connections.get(&connection_id)?;
        if has_store {
            let expected_ws_path = workspace
                .store()
                .paths()
                .connections_dir()
                .join(format!("{}.toml", conn.id));
            let is_external_path = connection_id != conn.id
                && (!expected_ws_path.is_file()
                    || std::fs::canonicalize(&connection_id).ok()
                        != std::fs::canonicalize(&expected_ws_path).ok());
            if is_external_path {
                return Err(AppError::InvalidInput(format!(
                    "connection '{}' was loaded from external path '{}' outside workspace connections/; register it with `angryscan connection create` or pass `--no-store`",
                    conn.id, connection_id
                )));
            }
        }
        let normalized_roots = match scope_override.as_ref() {
            Some(ov) if !ov.selected_roots.is_empty() => {
                validate_scope_override_for_connection(&conn, ov)?
            }
            _ => Vec::new(),
        };
        let secret_resolver = SecretResolver::new().with_vault(workspace.try_secret_vault()?);
        let opened = workspace.connector_registry().open_loaded_connection(
            &connections,
            conn,
            &secret_resolver,
        )?;
        let mut exclude_globs = Vec::new();
        merge_unique_globs(&mut exclude_globs, allowlist_ignored_paths);
        let adapter = apply_discover_context_to_adapter(
            opened.adapter,
            &opened.plugin_id,
            normalized_roots.clone(),
            exclude_globs.clone(),
        )?;
        let persisted_override = if normalized_roots.is_empty() {
            None
        } else {
            Some(ConnectorScopeOverride {
                selected_roots: normalized_roots,
            })
        };
        let label = format!("{}://{}", opened.plugin_id, opened.connection_id);
        let spec_source = ScanSpecSource::Connector {
            plugin_id: opened.plugin_id,
            connection_id: opened.connection_id,
            config_redacted: opened.config_redacted,
            scope_override: persisted_override,
            exclude_globs,
        };
        let boxed: Box<dyn DataSource + Send> = Box::new(SharedConnectorDataSource(adapter));
        return Ok(ResolvedScanSource {
            source: boxed,
            target_labels: vec![label],
            spec_source,
        });
    }

    if let ScanSource::Fs(ref mut fs_cfg) = source
        && !allowlist_ignored_paths.is_empty()
    {
        merge_unique_globs(&mut fs_cfg.exclude_globs, allowlist_ignored_paths);
    }

    let spec_source = spec_source_from_scan_source(&source);
    let (boxed, labels) = match source {
        ScanSource::Fs(fs_cfg) => {
            let labels = canonical_target_labels(&fs_cfg.roots);
            (
                Box::new(FsDataSource::new(fs_cfg)?) as Box<dyn DataSource + Send>,
                labels,
            )
        }
        ScanSource::Stdin => (
            Box::new(StdinDataSource::from_stdin()) as Box<dyn DataSource + Send>,
            vec![String::from(STDIN_SOURCE_URI)],
        ),
        ScanSource::Reader(reader) => (
            Box::new(StdinDataSource::from_boxed_reader(reader)) as Box<dyn DataSource + Send>,
            vec![String::from(STDIN_SOURCE_URI)],
        ),
        ScanSource::Custom { source, targets } => (
            source,
            targets
                .into_iter()
                .map(|t| ads_types::sanitize_uri(&t).into_owned())
                .collect(),
        ),
        ScanSource::Connector { .. } => unreachable!("handled above"),
        ScanSource::RetryErrored => unreachable!("handled in start_scan"),
    };
    Ok(ResolvedScanSource {
        source: boxed,
        target_labels: labels,
        spec_source,
    })
}

pub(super) fn resolve_resume_source(
    workspace: &Workspace,
    scan_ulid: &str,
    options: &mut ResumeScanOptions,
    scan_spec: Option<&ScanSpec>,
    stored_labels: Vec<String>,
    meta_targets: &[String],
) -> Result<(Box<dyn DataSource + Send>, Vec<String>), AppError> {
    let fallback_labels = if !stored_labels.is_empty() {
        stored_labels
    } else if !meta_targets.is_empty() {
        meta_targets.to_vec()
    } else {
        labels_from_spec(scan_spec)
    };

    if let Some(custom) = options.custom_source.take() {
        return Ok((custom, fallback_labels));
    }
    if let Some(fs_cfg) = options.fs_discovery_override.take() {
        let labels = canonical_target_labels(&fs_cfg.roots);
        return Ok((Box::new(FsDataSource::new(fs_cfg)?), labels));
    }
    if let Some(roots) = options.targets_override.take() {
        let labels = canonical_target_labels(&roots);
        let fs_cfg = fs_config_with_spec_filters(roots, scan_spec);
        return Ok((Box::new(FsDataSource::new(fs_cfg)?), labels));
    }

    if let Some(spec) = scan_spec {
        return resolve_resume_source_from_spec(workspace, scan_ulid, spec, fallback_labels);
    }

    if fallback_labels.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' has no recorded targets to resume; supply targets_override"
        )));
    }
    if fallback_labels.iter().any(|t| t == STDIN_SOURCE_URI) {
        return Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' originated from stdin and cannot be resumed"
        )));
    }
    let roots: Vec<PathBuf> = fallback_labels.iter().map(PathBuf::from).collect();
    Ok((
        Box::new(FsDataSource::new(FsDiscoveryConfig::new(roots))?),
        fallback_labels,
    ))
}

fn fs_config_with_spec_filters(roots: Vec<PathBuf>, spec: Option<&ScanSpec>) -> FsDiscoveryConfig {
    match spec.map(|s| &s.source) {
        Some(ScanSpecSource::Fs {
            include_globs,
            exclude_globs,
            min_file_size_bytes,
            max_file_size_bytes,
            follow_symlinks,
            one_file_system,
            ..
        }) => FsDiscoveryConfig {
            roots,
            include_globs: include_globs.clone(),
            exclude_globs: exclude_globs.clone(),
            min_file_size: *min_file_size_bytes,
            max_file_size: *max_file_size_bytes,
            follow_symlinks: *follow_symlinks,
            one_file_system: *one_file_system,
        },
        _ => FsDiscoveryConfig::new(roots),
    }
}

fn resolve_resume_source_from_spec(
    workspace: &Workspace,
    scan_ulid: &str,
    spec: &ScanSpec,
    fallback_labels: Vec<String>,
) -> Result<(Box<dyn DataSource + Send>, Vec<String>), AppError> {
    match &spec.source {
        ScanSpecSource::Fs { roots, .. } => {
            if roots.is_empty() {
                return Err(AppError::InvalidInput(format!(
                    "scan '{scan_ulid}' has empty roots in scan_spec.json; supply targets_override"
                )));
            }
            let fs_cfg = fs_config_with_spec_filters(roots.clone(), Some(spec));
            let labels = canonical_target_labels(&fs_cfg.roots);
            Ok((Box::new(FsDataSource::new(fs_cfg)?), labels))
        }
        ScanSpecSource::Stdin => Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' originated from stdin and cannot be resumed"
        ))),
        ScanSpecSource::Connector {
            plugin_id,
            connection_id,
            scope_override,
            exclude_globs,
            ..
        } => {
            let connections = workspace.connections();
            let conn = connections.get(connection_id)?;
            if conn.plugin_id != *plugin_id {
                return Err(AppError::InvalidInput(format!(
                    "connection '{}' references connector plugin '{}', expected '{}' from scan_spec.json",
                    connection_id, conn.plugin_id, plugin_id
                )));
            }
            let normalized_roots = match scope_override.as_ref() {
                Some(ov) if !ov.selected_roots.is_empty() => {
                    validate_scope_override_for_connection(&conn, ov)?
                }
                _ => Vec::new(),
            };
            let secret_resolver = SecretResolver::new().with_vault(workspace.try_secret_vault()?);
            let opened = workspace.connector_registry().open_loaded_connection(
                &connections,
                conn,
                &secret_resolver,
            )?;
            let adapter = apply_discover_context_to_adapter(
                opened.adapter,
                plugin_id,
                normalized_roots,
                exclude_globs.clone(),
            )?;
            let labels = if fallback_labels.is_empty() {
                vec![format!("{plugin_id}://{connection_id}")]
            } else {
                fallback_labels
            };
            Ok((Box::new(SharedConnectorDataSource(adapter)), labels))
        }
        ScanSpecSource::Custom { targets } => {
            if targets.iter().any(|t| t == STDIN_SOURCE_URI) {
                return Err(AppError::InvalidInput(format!(
                    "scan '{scan_ulid}' originated from stdin and cannot be resumed"
                )));
            }
            if let Some(roots) = parse_custom_fs_roots(targets) {
                let labels = if fallback_labels.is_empty() {
                    targets.clone()
                } else {
                    fallback_labels
                };
                Ok((
                    Box::new(FsDataSource::new(FsDiscoveryConfig::new(roots))?),
                    labels,
                ))
            } else {
                Err(AppError::InvalidInput(format!(
                    "scan '{scan_ulid}' originated from a custom source and requires custom_source (or targets_override) to resume"
                )))
            }
        }
    }
}

fn parse_custom_fs_roots(targets: &[String]) -> Option<Vec<PathBuf>> {
    if targets.is_empty() {
        return None;
    }
    let mut roots = Vec::with_capacity(targets.len());
    for target in targets {
        if target == STDIN_SOURCE_URI {
            return None;
        }
        let path = if target.starts_with("file://") {
            parse_file_uri_to_path(target).ok()?
        } else if target.contains("://") {
            return None;
        } else {
            PathBuf::from(target)
        };
        if !path.exists() {
            return None;
        }
        roots.push(path);
    }
    Some(roots)
}

pub(crate) fn labels_from_spec(spec: Option<&ScanSpec>) -> Vec<String> {
    match spec.map(|s| &s.source) {
        Some(ScanSpecSource::Fs { roots, .. }) => canonical_target_labels(roots),
        Some(ScanSpecSource::Custom { targets }) => targets.clone(),
        Some(ScanSpecSource::Stdin) => vec![String::from(STDIN_SOURCE_URI)],
        Some(ScanSpecSource::Connector {
            plugin_id,
            connection_id,
            ..
        }) => vec![format!("{plugin_id}://{connection_id}")],
        None => Vec::new(),
    }
}

pub(crate) fn read_plan_for_profile(profile: &ScanProfileConfig) -> ReadPlan {
    let window_size = profile
        .fast_scan_sample_bytes
        .map_or(65_536, |total| (total / 8).max(4096));
    profile.read_plan.to_read_plan(1, 8, window_size)
}

pub(super) fn resolve_start_run_options(
    options: &StartScanOptions,
    retry_parent_spec: Option<&ScanSpec>,
    profile: &ScanProfileConfig,
) -> (ReadPlan, bool, Option<usize>, Option<Duration>) {
    let read_plan = options.read_plan.unwrap_or_else(|| {
        retry_parent_spec.map_or_else(|| read_plan_for_profile(profile), |s| s.read_plan)
    });
    let include_raw_bool = options.include_raw_values.unwrap_or_else(|| {
        retry_parent_spec.map_or(profile.include_raw_values, |s| s.include_raw_values)
    });
    let context_radius = options
        .store_context_radius
        .or_else(|| retry_parent_spec.and_then(|s| s.store_context_radius))
        .or_else(|| retry_parent_spec.and_then(|s| s.profile_snapshot.store_context_radius))
        .or(profile.store_context_radius);
    let object_stall_timeout = match options.object_stall_timeout {
        StallTimeoutOverride::Disable | StallTimeoutOverride::Seconds(0) => None,
        StallTimeoutOverride::Seconds(n) => Some(Duration::from_secs(n)),
        StallTimeoutOverride::Inherit => match resolve_stall_timeout_secs(
            retry_parent_spec.and_then(|s| s.object_stall_timeout_secs),
        ) {
            ResolvedTimeout::Disabled => None,
            ResolvedTimeout::Seconds(d) => Some(d),
            ResolvedTimeout::Unspecified => match resolve_stall_timeout_secs(
                retry_parent_spec.and_then(|s| s.profile_snapshot.stall_timeout_secs),
            ) {
                ResolvedTimeout::Disabled => None,
                ResolvedTimeout::Seconds(d) => Some(d),
                ResolvedTimeout::Unspecified => {
                    secs_to_nonzero_duration(profile.stall_timeout_secs)
                }
            },
        },
    };
    (
        read_plan,
        include_raw_bool,
        context_radius,
        object_stall_timeout,
    )
}

pub(super) fn resolve_resume_runtime_overrides(
    options: &ResumeScanOptions,
    scan_spec: Option<&ScanSpec>,
    profile: &ScanProfileConfig,
) -> (Option<usize>, Option<Duration>) {
    let context_radius = options
        .store_context_radius
        .or_else(|| scan_spec.and_then(|s| s.store_context_radius))
        .or_else(|| scan_spec.and_then(|s| s.profile_snapshot.store_context_radius))
        .or(profile.store_context_radius);
    let object_stall_timeout = match options.object_stall_timeout {
        StallTimeoutOverride::Disable | StallTimeoutOverride::Seconds(0) => None,
        StallTimeoutOverride::Seconds(n) => Some(Duration::from_secs(n)),
        StallTimeoutOverride::Inherit => {
            match resolve_stall_timeout_secs(scan_spec.and_then(|s| s.object_stall_timeout_secs)) {
                ResolvedTimeout::Disabled => None,
                ResolvedTimeout::Seconds(d) => Some(d),
                ResolvedTimeout::Unspecified => match resolve_stall_timeout_secs(
                    scan_spec.and_then(|s| s.profile_snapshot.stall_timeout_secs),
                ) {
                    ResolvedTimeout::Disabled => None,
                    ResolvedTimeout::Seconds(d) => Some(d),
                    ResolvedTimeout::Unspecified => {
                        secs_to_nonzero_duration(profile.stall_timeout_secs)
                    }
                },
            }
        }
    };
    (context_radius, object_stall_timeout)
}

pub(super) fn encode_start_stall_timeout_secs(
    override_mode: StallTimeoutOverride,
    resolved_timeout: Option<Duration>,
) -> Option<u64> {
    match override_mode {
        StallTimeoutOverride::Disable | StallTimeoutOverride::Seconds(0) => Some(0),
        StallTimeoutOverride::Seconds(n) => Some(n),
        StallTimeoutOverride::Inherit => resolved_timeout
            .filter(|d| !d.is_zero())
            .map(|d| d.as_secs().max(1)),
    }
}

enum ResolvedTimeout {
    Unspecified,
    Disabled,
    Seconds(Duration),
}

const fn resolve_stall_timeout_secs(secs: Option<u64>) -> ResolvedTimeout {
    match secs {
        None => ResolvedTimeout::Unspecified,
        Some(0) => ResolvedTimeout::Disabled,
        Some(n) => ResolvedTimeout::Seconds(Duration::from_secs(n)),
    }
}

const fn secs_to_nonzero_duration(secs: Option<u64>) -> Option<Duration> {
    match secs {
        Some(n) if n > 0 => Some(Duration::from_secs(n)),
        _ => None,
    }
}

pub(super) fn persist_start_scan_metadata(
    workspace: &Workspace,
    store: &ads_store::ScanStore,
    args: StartScanSpecArgs<'_>,
) -> Result<(), AppError> {
    let meta = store.meta();
    let spec = ScanSpec {
        schema_version: SCAN_SPEC_SCHEMA_VERSION,
        source: args.spec_source,
        profile_snapshot: args.plan_state.materialized_profile.clone(),
        packs_snapshot: args.plan_state.packs_snapshot.clone(),
        untrusted_packs_allowed: args.plan_state.untrusted_packs_allowed,
        read_plan: args.read_plan,
        include_raw_values: args.include_raw_values,
        store_context_radius: args.store_context_radius,
        object_stall_timeout_secs: encode_start_stall_timeout_secs(
            args.object_stall_timeout_override,
            args.object_stall_timeout,
        ),
        distinct_spill_threshold_bytes: meta.distinct_spill_threshold_bytes,
        job_id: args.job_id,
        trigger: args.trigger,
        disabled_packs: args.disabled_packs,
        ocr_enabled: args.ocr_enabled,
        load_profile: args.load_profile,
    };
    workspace.store().save_scan_spec(&meta.scan_ulid, &spec)?;
    workspace
        .store()
        .register_scan(index_entry_from_meta(&meta, args.target_labels))?;
    Ok(())
}

pub(super) fn index_entry_from_meta(
    meta: &ads_store::ScanMeta,
    targets: Vec<String>,
) -> ScanIndexEntry {
    let sanitized_targets = targets
        .into_iter()
        .map(|t| match ads_types::sanitize_uri(&t) {
            std::borrow::Cow::Borrowed(_) => t,
            std::borrow::Cow::Owned(sanitized) => sanitized,
        })
        .collect();
    ScanIndexEntry {
        scan_ulid: meta.scan_ulid.clone(),
        started_at_ns: meta.started_at_ns,
        finished_at_ns: meta.finished_at_ns,
        status: meta.status,
        epoch: meta.epoch,
        scan_profile: meta.scan_profile.clone(),
        read_plan: meta.read_plan,
        untrusted_packs_allowed: meta.untrusted_packs_allowed,
        untrusted_pack_ids: meta.untrusted_pack_ids.clone(),
        include_raw_values: meta.include_raw_values,
        targets: sanitized_targets,
        display_name: meta.display_name.clone(),
        retry_of_scan_ulid: meta.retry_of_scan_ulid.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec_with_overrides(
        spec_radius: Option<usize>,
        snapshot_radius: Option<usize>,
        spec_stall_secs: Option<u64>,
        snapshot_stall_secs: Option<u64>,
    ) -> ScanSpec {
        ScanSpec {
            schema_version: SCAN_SPEC_SCHEMA_VERSION,
            source: ScanSpecSource::Stdin,
            profile_snapshot: ScanProfileConfig {
                store_context_radius: snapshot_radius,
                stall_timeout_secs: snapshot_stall_secs,
                ..ScanProfileConfig::default()
            },
            packs_snapshot: Vec::new(),
            untrusted_packs_allowed: false,
            read_plan: ReadPlan::Full,
            include_raw_values: false,
            store_context_radius: spec_radius,
            object_stall_timeout_secs: spec_stall_secs,
            distinct_spill_threshold_bytes: 1_048_576,
            job_id: None,
            trigger: ScanTrigger::Manual,
            disabled_packs: Vec::new(),
            ocr_enabled: None,
            load_profile: None,
        }
    }

    #[test]
    fn spec_source_absolutizes_relative_fs_roots_lexically() {
        let rel = PathBuf::from("./relative_corpus_dir");
        let expected_abs = std::path::absolute(&rel).expect("absolute path");
        let source = ScanSource::Fs(FsDiscoveryConfig::new(vec![rel]));
        let spec_source = spec_source_from_scan_source(&source);
        match spec_source {
            ScanSpecSource::Fs { roots, .. } => {
                assert_eq!(roots, vec![expected_abs]);
                assert!(roots[0].is_absolute());
            }
            other => panic!("expected Fs, got {other:?}"),
        }
    }

    #[test]
    fn encode_start_stall_timeout_secs_preserves_disable_zero_and_rounds_subsecond_inherit() {
        assert_eq!(
            encode_start_stall_timeout_secs(StallTimeoutOverride::Inherit, None),
            None
        );
        assert_eq!(
            encode_start_stall_timeout_secs(StallTimeoutOverride::Inherit, Some(Duration::ZERO)),
            None
        );
        assert_eq!(
            encode_start_stall_timeout_secs(
                StallTimeoutOverride::Inherit,
                Some(Duration::from_millis(500))
            ),
            Some(1)
        );
        assert_eq!(
            encode_start_stall_timeout_secs(StallTimeoutOverride::Disable, None),
            Some(0)
        );
        assert_eq!(
            encode_start_stall_timeout_secs(StallTimeoutOverride::Seconds(0), None),
            Some(0)
        );
        assert_eq!(
            encode_start_stall_timeout_secs(
                StallTimeoutOverride::Seconds(45),
                Some(Duration::from_secs(45))
            ),
            Some(45)
        );
    }

    #[test]
    fn resolve_start_run_options_handles_stall_timeout_override_and_spec_encoding() {
        let profile_with_stall = ScanProfileConfig {
            stall_timeout_secs: Some(60),
            ..ScanProfileConfig::default()
        };
        let profile_none = ScanProfileConfig::default();

        // Explicit Disable or Seconds(0) disables watchdog even when profile sets 60s,
        // and encodes Some(0) in scan_spec.json.
        for override_mode in [
            StallTimeoutOverride::Disable,
            StallTimeoutOverride::Seconds(0),
        ] {
            let opts = StartScanOptions {
                object_stall_timeout: override_mode,
                ..StartScanOptions::default()
            };
            let (_, _, _, resolved) = resolve_start_run_options(&opts, None, &profile_with_stall);
            assert_eq!(resolved, None);
            assert_eq!(
                encode_start_stall_timeout_secs(override_mode, resolved),
                Some(0)
            );
        }

        // Explicit Seconds(n) uses n seconds.
        let opts_sec = StartScanOptions {
            object_stall_timeout: StallTimeoutOverride::Seconds(45),
            ..StartScanOptions::default()
        };
        let (_, _, _, resolved) = resolve_start_run_options(&opts_sec, None, &profile_with_stall);
        assert_eq!(resolved, Some(Duration::from_secs(45)));
        assert_eq!(
            encode_start_stall_timeout_secs(opts_sec.object_stall_timeout, resolved),
            Some(45)
        );

        // Inherit uses profile.stall_timeout_secs (None -> None in both runtime and spec).
        let opts_inherit = StartScanOptions::default();
        let (_, _, _, resolved_none) =
            resolve_start_run_options(&opts_inherit, None, &profile_none);
        assert_eq!(resolved_none, None);
        assert_eq!(
            encode_start_stall_timeout_secs(opts_inherit.object_stall_timeout, resolved_none),
            None
        );

        let (_, _, _, resolved_60) =
            resolve_start_run_options(&opts_inherit, None, &profile_with_stall);
        assert_eq!(resolved_60, Some(Duration::from_secs(60)));
        assert_eq!(
            encode_start_stall_timeout_secs(opts_inherit.object_stall_timeout, resolved_60),
            Some(60)
        );
    }

    #[test]
    fn resolve_start_run_options_inherits_retry_parent_spec_with_explicit_overrides() {
        let profile = ScanProfileConfig {
            include_raw_values: false,
            store_context_radius: Some(8),
            stall_timeout_secs: Some(60),
            ..ScanProfileConfig::default()
        };
        let parent_fast = ReadPlan::FastScan {
            seed: 7,
            num_windows: 4,
            window_size: 4096,
        };
        let mut parent_spec = spec_with_overrides(Some(32), Some(16), Some(90), Some(45));
        parent_spec.read_plan = parent_fast;
        parent_spec.include_raw_values = true;

        // Default StartScanOptions inherits all 4 runtime fields from parent_spec.
        let default_opts = StartScanOptions::default();
        assert_eq!(
            resolve_start_run_options(&default_opts, Some(&parent_spec), &profile),
            (parent_fast, true, Some(32), Some(Duration::from_secs(90)))
        );

        // Explicit StartScanOptions overrides take precedence over parent_spec.
        let explicit_opts = StartScanOptions {
            read_plan: Some(ReadPlan::Full),
            include_raw_values: Some(false),
            store_context_radius: Some(12),
            object_stall_timeout: StallTimeoutOverride::Seconds(15),
            ..StartScanOptions::default()
        };
        assert_eq!(
            resolve_start_run_options(&explicit_opts, Some(&parent_spec), &profile),
            (
                ReadPlan::Full,
                false,
                Some(12),
                Some(Duration::from_secs(15))
            )
        );

        // Parent spec with object_stall_timeout_secs = Some(0) disables stall watchdog on Inherit.
        let parent_disabled = spec_with_overrides(None, Some(24), Some(0), Some(45));
        assert_eq!(
            resolve_start_run_options(&default_opts, Some(&parent_disabled), &profile),
            (ReadPlan::Full, false, Some(24), None)
        );
    }

    #[test]
    fn resolve_resume_runtime_overrides_respects_stall_timeout_override_and_fallbacks() {
        let active_profile = ScanProfileConfig {
            store_context_radius: Some(4),
            stall_timeout_secs: Some(40),
            ..ScanProfileConfig::default()
        };

        // 1. Explicit Disable / Seconds(0) overrides spec, snapshot, and active profile -> None.
        let spec_all = spec_with_overrides(Some(20), Some(30), Some(20), Some(30));
        for disable in [
            StallTimeoutOverride::Disable,
            StallTimeoutOverride::Seconds(0),
        ] {
            let opts = ResumeScanOptions {
                object_stall_timeout: disable,
                ..ResumeScanOptions::default()
            };
            assert_eq!(
                resolve_resume_runtime_overrides(&opts, Some(&spec_all), &active_profile),
                (Some(20), None)
            );
        }

        // 2. Explicit Seconds(10) overrides everything.
        let opts_override = ResumeScanOptions {
            store_context_radius: Some(10),
            object_stall_timeout: StallTimeoutOverride::Seconds(10),
            ..ResumeScanOptions::default()
        };
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_override, Some(&spec_all), &active_profile),
            (Some(10), Some(Duration::from_secs(10)))
        );

        // 3. Inherit respects scan_spec.json top-level Some(0) as explicit disable -> None
        //    (does NOT fall through to snapshot or active profile).
        let opts_default = ResumeScanOptions::default();
        let spec_explicit_disabled = spec_with_overrides(None, Some(30), Some(0), Some(30));
        assert_eq!(
            resolve_resume_runtime_overrides(
                &opts_default,
                Some(&spec_explicit_disabled),
                &active_profile
            ),
            (Some(30), None)
        );

        // 4. Inherit uses scan_spec top-level Some(20).
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, Some(&spec_all), &active_profile),
            (Some(20), Some(Duration::from_secs(20)))
        );

        // 5. Inherit falls back to profile_snapshot when scan_spec top-level is None.
        let spec_snapshot_only = spec_with_overrides(None, Some(30), None, Some(30));
        assert_eq!(
            resolve_resume_runtime_overrides(
                &opts_default,
                Some(&spec_snapshot_only),
                &active_profile
            ),
            (Some(30), Some(Duration::from_secs(30)))
        );

        // 6. Inherit falls back to active profile when scan_spec and snapshot are None.
        let spec_empty = spec_with_overrides(None, None, None, None);
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, Some(&spec_empty), &active_profile),
            (Some(4), Some(Duration::from_secs(40)))
        );
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, None, &active_profile),
            (Some(4), Some(Duration::from_secs(40)))
        );

        // 7. All None / 0 -> None.
        let zero_profile = ScanProfileConfig {
            store_context_radius: None,
            stall_timeout_secs: Some(0),
            ..ScanProfileConfig::default()
        };
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, Some(&spec_empty), &zero_profile),
            (None, None)
        );
    }

    #[test]
    fn spec_and_index_targets_sanitize_embedded_credentials_and_preserve_file_uri() {
        struct DummySource;
        impl ads_flow::DataSource for DummySource {
            fn source_id(&self) -> &'static str {
                "dummy"
            }

            fn discover(
                &self,
                _cancel: &dyn Fn() -> bool,
                _emit: &mut dyn FnMut(ads_flow::DiscoveryEvent) -> bool,
            ) -> Result<(), ads_flow::DataSourceError> {
                Ok(())
            }

            fn open(
                &self,
                _object: &ads_flow::DiscoveredObject,
            ) -> Result<ads_flow::OpenedObject, ads_flow::DataSourceError> {
                Err(ads_flow::DataSourceError::Io(String::from("no objects")))
            }
        }

        let raw_targets = vec![
            String::from("postgres://alice:p@ss@db.corp:5432/prod?token=tok_123"),
            String::from("file:///tmp/a?b#c@d.txt"),
            String::from(STDIN_SOURCE_URI),
        ];

        let source = ScanSource::Custom {
            source: Box::new(DummySource),
            targets: raw_targets.clone(),
        };
        let spec_source = spec_source_from_scan_source(&source);
        match spec_source {
            ScanSpecSource::Custom { targets } => {
                assert_eq!(
                    targets,
                    vec![
                        "postgres://db.corp:5432/prod?token=[REDACTED]",
                        "file:///tmp/a?b#c@d.txt",
                        "stdin://-",
                    ]
                );
            }
            other => panic!("expected Custom, got {other:?}"),
        }

        let meta = ads_store::ScanMeta {
            schema_version: ads_config::SCAN_META_SCHEMA_VERSION,
            scan_ulid: String::from("01TESTSANITIZE0000000000000"),
            started_at_ns: 1,
            finished_at_ns: Some(2),
            status: ads_sink::ScanLifecycleState::Completed,
            epoch: 0,
            key_id: [0u8; 32],
            plan_fingerprint: [0u8; 32],
            read_plan: ReadPlan::Full,
            scan_profile: String::from("default"),
            include_raw_values: false,
            distinct_spill_threshold_bytes: 1_048_576,
            detector_manifest: Vec::new(),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: Vec::new(),
            job_id: None,
            trigger: ScanTrigger::Manual,
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: Some(String::from("Nightly Audit")),
            retry_of_scan_ulid: Some(String::from("01TESTPREVIOUS000000000000")),
        };
        let entry = index_entry_from_meta(&meta, raw_targets);
        assert_eq!(entry.display_name.as_deref(), Some("Nightly Audit"));
        assert_eq!(
            entry.retry_of_scan_ulid.as_deref(),
            Some("01TESTPREVIOUS000000000000")
        );
        assert_eq!(
            entry.targets,
            vec![
                "postgres://db.corp:5432/prod?token=[REDACTED]",
                "file:///tmp/a?b#c@d.txt",
                "stdin://-",
            ]
        );
    }

    #[test]
    fn extract_file_name_and_extension_from_uri_handles_paths_queries_and_tables() {
        assert_eq!(
            extract_file_name_and_extension_from_uri("s3://bucket/corp/hr/Report.PDF?version=2"),
            (Some(String::from("Report.PDF")), Some(String::from("pdf")))
        );
        assert_eq!(
            extract_file_name_and_extension_from_uri("postgres://db.internal:5432/app/users"),
            (Some(String::from("users")), None)
        );
        assert_eq!(
            extract_file_name_and_extension_from_uri("smb://server/share/folder/"),
            (Some(String::from("folder")), None)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn targeted_connector_data_source_sets_db_mime_hint_and_continues_after_resolve_error() {
        use ads_plugin::ADS_CONNECTOR_CAP_RECORD_STREAM;
        use ads_plugin_runtime::{
            ConnectorCapabilities, ConnectorDiscoverContext, ConnectorListPage,
            ConnectorListRequest, ConnectorOpError, ConnectorOpenOptions, ConnectorRuntimeBackend,
            ConnectorRuntimeHandle, ConnectorWriteRequest, ConnectorWriteResult,
        };

        struct DummyDbBackend {
            caps: ConnectorCapabilities,
        }

        impl ConnectorRuntimeBackend for DummyDbBackend {
            fn capabilities(&self) -> &ConnectorCapabilities {
                &self.caps
            }
            fn test_connection(
                &self,
                _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
            ) -> Result<String, ConnectorOpError> {
                Ok(String::from("ok"))
            }
            fn discover(
                &self,
                _ctx: &ConnectorDiscoverContext,
                _cancel: &dyn Fn() -> bool,
                _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
            ) -> Result<(), ConnectorOpError> {
                Ok(())
            }
            fn open_object(
                &self,
                _opaque_key: &str,
                _opts: &ConnectorOpenOptions,
            ) -> Result<Box<dyn ConnectorRuntimeHandle>, ConnectorOpError> {
                Err(ConnectorOpError::Unsupported(String::from("not needed")))
            }
            fn fetch_locator_slice(
                &self,
                _uri: &str,
                _segments_json: &[u8],
            ) -> Result<Option<Vec<u8>>, ConnectorOpError> {
                Ok(None)
            }
            fn write_object(
                &self,
                _req: &ConnectorWriteRequest,
                _reader: &mut (dyn std::io::Read + Send),
                _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
            ) -> Result<ConnectorWriteResult, ConnectorOpError> {
                Err(ConnectorOpError::Unsupported(String::from("no write")))
            }
            fn resolve_uri_to_key(&self, uri: &str) -> Result<String, ConnectorOpError> {
                if uri.ends_with("/missing") {
                    Err(ConnectorOpError::NotFound(String::from("table dropped")))
                } else {
                    Ok(format!("key:{uri}"))
                }
            }
            fn list_children(
                &self,
                _req: &ConnectorListRequest,
                _cancel: Option<&(dyn Fn() -> bool + Send + Sync)>,
            ) -> Result<ConnectorListPage, ConnectorOpError> {
                Err(ConnectorOpError::Unsupported(String::from("no list")))
            }
        }

        let adapter = Arc::new(PluginConnectorAdapter::new(
            String::from("org.angryscan.postgres:pg-prod"),
            Arc::new(DummyDbBackend {
                caps: ConnectorCapabilities {
                    cap_flags: ADS_CONNECTOR_CAP_RECORD_STREAM,
                    max_concurrent_opens: 4,
                    uri_schemes: vec![String::from("postgres")],
                },
            }),
        ));
        let src = TargetedConnectorDataSource {
            adapter,
            targets: vec![
                TargetedConnectorTarget {
                    uri: String::from("postgres://db/app/missing"),
                    total_bytes: 100,
                },
                TargetedConnectorTarget {
                    uri: String::from("postgres://db/app/customers"),
                    total_bytes: 2048,
                },
            ],
        };

        let mut events = Vec::new();
        src.discover(&|| false, &mut |ev| {
            events.push(ev);
            true
        })
        .expect("discover must not abort on single resolve error");

        assert_eq!(events.len(), 2);
        assert!(matches!(
            &events[0],
            DiscoveryEvent::Error { uri, bytes: 100, .. } if uri == "postgres://db/app/missing"
        ));
        match &events[1] {
            DiscoveryEvent::Object(obj) => {
                assert_eq!(obj.uri, "postgres://db/app/customers");
                assert_eq!(obj.opaque_key, "key:postgres://db/app/customers");
                assert_eq!(obj.file_name.as_deref(), Some("customers"));
                assert_eq!(obj.extension, None);
                assert_eq!(obj.mime_hint.as_deref(), Some("application/x-ads-db-table"));
                assert_eq!(obj.total_bytes, 2048);
            }
            other => panic!("expected Object, got {other:?}"),
        }
    }
}

//! `ScanSpec` construction, source resolution, and resume option restoration helpers.

use std::path::PathBuf;
use std::time::Duration;

use ads_config::{
    SCAN_SPEC_SCHEMA_VERSION, ScanIndexEntry, ScanProfileConfig, ScanSpec, ScanSpecSource,
    ScanTrigger,
};
use ads_flow::{DataSource, FsDataSource, FsDiscoveryConfig, STDIN_SOURCE_URI, StdinDataSource};
use ads_types::ReadPlan;

use crate::error::AppError;
use crate::uri::parse_file_uri_to_path;
use crate::workspace::{LoadedPlanState, Workspace};

use super::types::{ResumeScanOptions, ScanSource, StartScanOptions};

pub(super) struct StartScanSpecArgs<'a> {
    pub(super) spec_source: ScanSpecSource,
    pub(super) plan_state: &'a LoadedPlanState,
    pub(super) read_plan: ReadPlan,
    pub(super) include_raw_values: bool,
    pub(super) store_context_radius: Option<usize>,
    pub(super) object_stall_timeout: Option<Duration>,
    pub(super) job_id: Option<String>,
    pub(super) trigger: ScanTrigger,
    pub(super) target_labels: Vec<String>,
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
            targets: targets.clone(),
        },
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

pub(super) fn resolve_scan_source(
    source: ScanSource,
) -> Result<(Box<dyn DataSource + Send>, Vec<String>), AppError> {
    match source {
        ScanSource::Fs(fs_cfg) => {
            let labels = canonical_target_labels(&fs_cfg.roots);
            Ok((Box::new(FsDataSource::new(fs_cfg)?), labels))
        }
        ScanSource::Stdin => Ok((
            Box::new(StdinDataSource::from_stdin()),
            vec![String::from(STDIN_SOURCE_URI)],
        )),
        ScanSource::Reader(reader) => Ok((
            Box::new(StdinDataSource::from_boxed_reader(reader)),
            vec![String::from(STDIN_SOURCE_URI)],
        )),
        ScanSource::Custom { source, targets } => Ok((source, targets)),
    }
}

pub(super) fn resolve_resume_source(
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
        return Ok((
            Box::new(FsDataSource::new(FsDiscoveryConfig::new(roots))?),
            labels,
        ));
    }

    if let Some(spec) = scan_spec {
        return resolve_resume_source_from_spec(scan_ulid, spec, fallback_labels);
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

fn resolve_resume_source_from_spec(
    scan_ulid: &str,
    spec: &ScanSpec,
    fallback_labels: Vec<String>,
) -> Result<(Box<dyn DataSource + Send>, Vec<String>), AppError> {
    match &spec.source {
        ScanSpecSource::Fs {
            roots,
            include_globs,
            exclude_globs,
            min_file_size_bytes,
            max_file_size_bytes,
            follow_symlinks,
            one_file_system,
        } => {
            if roots.is_empty() {
                return Err(AppError::InvalidInput(format!(
                    "scan '{scan_ulid}' has empty roots in scan_spec.json; supply targets_override"
                )));
            }
            let fs_cfg = FsDiscoveryConfig {
                roots: roots.clone(),
                include_globs: include_globs.clone(),
                exclude_globs: exclude_globs.clone(),
                min_file_size: *min_file_size_bytes,
                max_file_size: *max_file_size_bytes,
                follow_symlinks: *follow_symlinks,
                one_file_system: *one_file_system,
            };
            let labels = canonical_target_labels(&fs_cfg.roots);
            Ok((Box::new(FsDataSource::new(fs_cfg)?), labels))
        }
        ScanSpecSource::Stdin => Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' originated from stdin and cannot be resumed"
        ))),
        ScanSpecSource::Connector {
            plugin_id,
            connection_id,
            ..
        } => Err(AppError::InvalidInput(format!(
            "scan '{scan_ulid}' originated from connector '{plugin_id}' (connection '{connection_id}') whose secrets are redacted in scan_spec.json; supply custom_source to resume"
        ))),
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

fn labels_from_spec(spec: Option<&ScanSpec>) -> Vec<String> {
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

pub(super) fn resolve_start_run_options(
    options: &StartScanOptions,
    profile: &ScanProfileConfig,
) -> (ReadPlan, bool, Option<usize>, Option<Duration>) {
    let read_plan = options.read_plan.unwrap_or_else(|| {
        let window_size = profile
            .fast_scan_sample_bytes
            .map_or(65_536, |total| (total / 8).max(4096));
        profile.read_plan.to_read_plan(1, 8, window_size)
    });
    let include_raw_bool = options
        .include_raw_values
        .unwrap_or(profile.include_raw_values);
    let context_radius = options
        .store_context_radius
        .or(profile.store_context_radius);
    let object_stall_timeout = options
        .object_stall_timeout
        .filter(|d| !d.is_zero())
        .or_else(|| secs_to_nonzero_duration(profile.stall_timeout_secs));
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
    let object_stall_timeout = options
        .object_stall_timeout
        .filter(|d| !d.is_zero())
        .or_else(|| secs_to_nonzero_duration(scan_spec.and_then(|s| s.object_stall_timeout_secs)))
        .or_else(|| {
            secs_to_nonzero_duration(scan_spec.and_then(|s| s.profile_snapshot.stall_timeout_secs))
        })
        .or_else(|| secs_to_nonzero_duration(profile.stall_timeout_secs));
    (context_radius, object_stall_timeout)
}

pub(super) fn encode_object_stall_timeout_secs(timeout: Option<Duration>) -> Option<u64> {
    timeout.filter(|d| !d.is_zero()).map(|d| d.as_secs().max(1))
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
        profile_snapshot: args.plan_state.profile.clone(),
        packs_snapshot: args.plan_state.packs_snapshot.clone(),
        untrusted_packs_allowed: args.plan_state.untrusted_packs_allowed,
        read_plan: args.read_plan,
        include_raw_values: args.include_raw_values,
        store_context_radius: args.store_context_radius,
        object_stall_timeout_secs: encode_object_stall_timeout_secs(args.object_stall_timeout),
        distinct_spill_threshold_bytes: meta.distinct_spill_threshold_bytes,
        job_id: args.job_id,
        trigger: args.trigger,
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
        targets,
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
    fn encode_object_stall_timeout_secs_rounds_subsecond_up_and_omits_zero() {
        assert_eq!(encode_object_stall_timeout_secs(None), None);
        assert_eq!(encode_object_stall_timeout_secs(Some(Duration::ZERO)), None);
        assert_eq!(
            encode_object_stall_timeout_secs(Some(Duration::from_millis(500))),
            Some(1)
        );
        assert_eq!(
            encode_object_stall_timeout_secs(Some(Duration::from_secs(45))),
            Some(45)
        );
    }

    #[test]
    fn resolve_resume_runtime_overrides_respects_four_level_priority_and_ignores_zero_secs() {
        let active_profile = ScanProfileConfig {
            store_context_radius: Some(4),
            stall_timeout_secs: Some(40),
            ..ScanProfileConfig::default()
        };

        // 1. ResumeScanOptions overrides everything
        let opts_override = ResumeScanOptions {
            store_context_radius: Some(10),
            object_stall_timeout: Some(Duration::from_secs(10)),
            ..ResumeScanOptions::default()
        };
        let spec_all = spec_with_overrides(Some(20), Some(30), Some(20), Some(30));
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_override, Some(&spec_all), &active_profile),
            (Some(10), Some(Duration::from_secs(10)))
        );

        // 2. ScanSpec top-level overrides ScanSpec.profile_snapshot and active profile
        let opts_default = ResumeScanOptions::default();
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, Some(&spec_all), &active_profile),
            (Some(20), Some(Duration::from_secs(20)))
        );

        // 3. ScanSpec.profile_snapshot overrides active profile when ScanSpec top-level is None (or 0 secs)
        let spec_snapshot_only = spec_with_overrides(None, Some(30), Some(0), Some(30));
        assert_eq!(
            resolve_resume_runtime_overrides(
                &opts_default,
                Some(&spec_snapshot_only),
                &active_profile
            ),
            (Some(30), Some(Duration::from_secs(30)))
        );

        // 4. Active profile fallback when ScanSpec & snapshot are None (or 0 secs)
        let spec_empty = spec_with_overrides(None, None, Some(0), Some(0));
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, Some(&spec_empty), &active_profile),
            (Some(4), Some(Duration::from_secs(40)))
        );
        assert_eq!(
            resolve_resume_runtime_overrides(&opts_default, None, &active_profile),
            (Some(4), Some(Duration::from_secs(40)))
        );

        // 5. All zero / None -> None (never Duration::ZERO)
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
}

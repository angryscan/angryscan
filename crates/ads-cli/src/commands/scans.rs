//! `angryscan scans <list|show|diff|delete>` command definitions and handlers over `ads_app::ScanView`.

use std::collections::BTreeMap;
use std::error::Error;
use std::process::ExitCode;

use ads_app::{
    AppError, DiffOptions, DiscoveryStats, FacetCounts, ObjectStatus, PluginFaultSummary, ReadPlan,
    ScanDiff, ScanIndexEntry, ScanLifecycleState, ScanOverview, ScanSummary, Severity,
};
use ads_store::ValueDiffStatus;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, format_lifecycle_status, format_object_status,
    format_severity, localize_and_emit_app_hint, open_workspace_store, print_json,
    resolve_localizer,
};

/// `angryscan scans` command container.
#[derive(Debug, Args)]
pub struct ScansArgs {
    /// Pack and public key overrides (accepted for global flag consistency).
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,

    /// Scan history operation.
    #[command(subcommand)]
    pub command: ScansCommand,
}

/// Subcommands under `angryscan scans`.
#[derive(Debug, Subcommand)]
pub enum ScansCommand {
    /// List scans registered in `scans/index.json`.
    List,
    /// Show metadata, summary counters, discovery stats, facets, and plugin faults for a scan.
    Show {
        /// Scan ULID identifier.
        scan_ulid: String,
    },
    /// Compare paths and distinct value digests between two scans.
    Diff {
        /// Baseline scan ULID.
        base_ulid: String,
        /// Target (head) scan ULID.
        head_ulid: String,
        /// Include errored objects in path-level diff.
        #[arg(long)]
        include_errored: bool,
        /// Include skipped objects in path-level diff.
        #[arg(long)]
        include_skipped: bool,
    },
    /// Delete a scan directory and remove it from `scans/index.json`.
    Delete {
        /// Scan ULID identifier.
        scan_ulid: String,
    },
}

#[derive(Debug, Serialize)]
struct CliScanMetaJson<'a> {
    schema_version: u32,
    scan_ulid: &'a str,
    started_at_ns: u64,
    finished_at_ns: Option<u64>,
    status: ScanLifecycleState,
    epoch: u32,
    key_id: String,
    plan_fingerprint: String,
    read_plan: ReadPlan,
    scan_profile: &'a str,
    include_raw_values: bool,
    untrusted_packs_allowed: bool,
    untrusted_pack_ids: &'a [String],
}

#[derive(Debug, Serialize)]
struct CliScanOverviewJson<'a> {
    meta: CliScanMetaJson<'a>,
    summary: &'a ScanSummary,
    discovery_stats: Option<DiscoveryStats>,
    plugin_faults: &'a [PluginFaultSummary],
    facets: &'a FacetCounts,
    targets: &'a [String],
}

#[derive(Debug, Serialize)]
struct CliValueLeakEntry {
    detector_id: u16,
    detector_key: String,
    severity: Severity,
    masked_preview: String,
    total_count: u64,
    affected_object_count: u64,
}

#[derive(Debug, Serialize)]
struct CliPersistingLeakEntry {
    detector_id: u16,
    detector_key: String,
    severity: Severity,
    masked_preview: String,
    base_count: u64,
    target_count: u64,
    delta_count: i64,
    base_affected_objects: u64,
    target_affected_objects: u64,
}

#[derive(Debug, Serialize)]
#[allow(clippy::struct_field_names)]
struct CliValueDiff {
    new_leaks: Vec<CliValueLeakEntry>,
    persisting_leaks: Vec<CliPersistingLeakEntry>,
    remediated_leaks: Vec<CliValueLeakEntry>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum CliValueDiffStatus {
    Available(CliValueDiff),
    UnavailableKeyMismatch {
        base_key_id: String,
        target_key_id: String,
    },
}

/// JSON-safe representation of [`ScanDiff`] that structurally excludes `value_hmac`.
#[derive(Debug, Serialize)]
struct CliScanDiffJson<'a> {
    base_scan_ulid: &'a str,
    target_scan_ulid: &'a str,
    path_diff: &'a ads_store::PathDiff,
    value_diff: CliValueDiffStatus,
}

#[derive(Debug, Serialize)]
struct CliDeleteScanJson<'a> {
    scan_ulid: &'a str,
    deleted: bool,
}

/// Executes `angryscan scans <subcommand>`.
pub fn execute_scans(global: &GlobalArgs, args: ScansArgs) -> CmdResult {
    let store = open_workspace_store(global)?;
    let localizer = resolve_localizer(global, Some(&store));
    ads_app::reconcile_interrupted_scans(&store)
        .map_err(|err| localize_and_emit_app_hint(err, &localizer))?;
    let view = ads_app::ScanView::new(&store);

    match args.command {
        ScansCommand::List => {
            let entries = view
                .list_scans()
                .map_err(|err| localize_and_emit_app_hint(err, &localizer))?;
            print_scans_list(&entries, &localizer, global.json)?;
        }
        ScansCommand::Show { scan_ulid } => {
            let overview = view
                .show_scan(&scan_ulid)
                .map_err(|err| localize_and_emit_app_hint(err, &localizer))?;
            print_scan_overview(&overview, &localizer, global.json)?;
        }
        ScansCommand::Diff {
            base_ulid,
            head_ulid,
            include_errored,
            include_skipped,
        } => {
            let diff = view
                .diff_scans(
                    &base_ulid,
                    &head_ulid,
                    DiffOptions {
                        include_errored,
                        include_skipped,
                    },
                )
                .map_err(|err| localize_and_emit_app_hint(err, &localizer))?;
            print_scan_diff(&diff, global.json)?;
        }
        ScansCommand::Delete { scan_ulid } => {
            let deleted = view
                .delete_scan(&scan_ulid)
                .map_err(|err| localize_and_emit_app_hint(err, &localizer))?;
            if !deleted {
                return Err(localize_and_emit_app_hint(
                    AppError::ScanNotFound { scan_ulid },
                    &localizer,
                ));
            }
            if global.json {
                print_json(&CliDeleteScanJson {
                    scan_ulid: &scan_ulid,
                    deleted: true,
                })?;
            } else {
                println!("deleted scan {scan_ulid}");
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn print_scans_list(
    entries: &[ScanIndexEntry],
    localizer: &ads_app::Localizer,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if json {
        return print_json(&entries);
    }
    if entries.is_empty() {
        println!("no scans found");
        return Ok(());
    }
    println!(
        "{:<28} {:<12} {:<14} {:<7} TARGETS",
        "SCAN_ULID", "STATUS", "PROFILE", "EPOCH"
    );
    for entry in entries {
        println!(
            "{:<28} {:<12} {:<14} {:<7} {}",
            entry.scan_ulid,
            format_lifecycle_status(entry.status, localizer),
            entry.scan_profile,
            entry.epoch,
            entry.targets.join(", ")
        );
    }
    Ok(())
}

fn print_scan_overview(
    overview: &ScanOverview,
    localizer: &ads_app::Localizer,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    if json {
        let payload = CliScanOverviewJson {
            meta: CliScanMetaJson {
                schema_version: overview.meta.schema_version,
                scan_ulid: &overview.meta.scan_ulid,
                started_at_ns: overview.meta.started_at_ns,
                finished_at_ns: overview.meta.finished_at_ns,
                status: overview.meta.status,
                epoch: overview.meta.epoch,
                key_id: hex::encode(overview.meta.key_id),
                plan_fingerprint: hex::encode(overview.meta.plan_fingerprint),
                read_plan: overview.meta.read_plan,
                scan_profile: &overview.meta.scan_profile,
                include_raw_values: overview.meta.include_raw_values,
                untrusted_packs_allowed: overview.meta.untrusted_packs_allowed,
                untrusted_pack_ids: &overview.meta.untrusted_pack_ids,
            },
            summary: &overview.summary,
            discovery_stats: overview.discovery_stats,
            plugin_faults: &overview.plugin_faults,
            facets: &overview.facets,
            targets: &overview.targets,
        };
        return print_json(&payload);
    }

    print_overview_header(overview, localizer);
    print_overview_counters(overview, localizer);
    print_overview_facets_and_faults(overview, localizer);
    Ok(())
}

fn print_overview_header(overview: &ScanOverview, localizer: &ads_app::Localizer) {
    println!(
        "{}: {}",
        localizer.t("cli-summary-scan-id"),
        overview.meta.scan_ulid
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-status"),
        format_lifecycle_status(overview.meta.status, localizer)
    );
    println!("profile: {}", overview.meta.scan_profile);
    println!("epoch: {}", overview.meta.epoch);
    println!("read_plan: {:?}", overview.meta.read_plan);
    println!("include_raw_values: {}", overview.meta.include_raw_values);
    println!(
        "untrusted_packs_allowed: {}",
        overview.meta.untrusted_packs_allowed
    );
    if !overview.meta.untrusted_pack_ids.is_empty() {
        println!(
            "untrusted_pack_ids: {}",
            overview.meta.untrusted_pack_ids.join(", ")
        );
    }
    if !overview.targets.is_empty() {
        println!("targets: {}", overview.targets.join(", "));
    }
}

fn print_overview_counters(overview: &ScanOverview, localizer: &ads_app::Localizer) {
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-affected"),
        overview.summary.affected_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-clean"),
        overview.summary.clean_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-skipped"),
        overview.summary.skipped_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-errored"),
        overview.summary.errored_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-findings-total"),
        overview.summary.total_occurrences
    );
    if let Some(ds) = &overview.discovery_stats {
        println!(
            "discovered_total: {} ({} bytes)",
            ds.discovered_total.count, ds.discovered_total.bytes
        );
        println!(
            "selected_for_scan: {} ({} bytes)",
            ds.selected_for_scan.count, ds.selected_for_scan.bytes
        );
    }
}

fn print_overview_facets_and_faults(overview: &ScanOverview, localizer: &ads_app::Localizer) {
    if !overview.facets.by_status.is_empty() {
        let statuses = format_status_facets(&overview.facets.by_status, localizer);
        println!("facets.by_status: {statuses}");
    }
    if !overview.facets.by_severity.is_empty() {
        let sevs = format_severity_facets(&overview.facets.by_severity, localizer);
        println!("facets.by_severity: {sevs}");
    }
    if !overview.facets.by_format.is_empty() {
        let formats: Vec<String> = overview
            .facets
            .by_format
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        println!("facets.by_format: {}", formats.join(", "));
    }
    if !overview.plugin_faults.is_empty() {
        println!("plugin_faults: {}", overview.plugin_faults.len());
        for fault in &overview.plugin_faults {
            println!(
                "  plugin={} count={} disabled_faulted={} last_error={}",
                fault.plugin_id,
                fault.fault_count,
                fault.disabled_faulted,
                fault.last_error.as_deref().unwrap_or("-")
            );
        }
    }
}

fn format_status_facets(
    map: &BTreeMap<ObjectStatus, u64>,
    localizer: &ads_app::Localizer,
) -> String {
    map.iter()
        .map(|(k, v)| format!("{}={v}", format_object_status(*k, localizer)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_severity_facets(map: &BTreeMap<Severity, u64>, localizer: &ads_app::Localizer) -> String {
    map.iter()
        .map(|(k, v)| format!("{}={v}", format_severity(*k, localizer)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_scan_diff(diff: &ScanDiff, json: bool) -> Result<(), Box<dyn Error>> {
    let value_diff_json = build_cli_value_diff(&diff.value_diff);

    if json {
        let payload = CliScanDiffJson {
            base_scan_ulid: &diff.base_scan_ulid,
            target_scan_ulid: &diff.target_scan_ulid,
            path_diff: &diff.path_diff,
            value_diff: value_diff_json,
        };
        return print_json(&payload);
    }

    println!("diff {} -> {}", diff.base_scan_ulid, diff.target_scan_ulid);
    print_path_diff(&diff.path_diff);
    print_value_diff(&value_diff_json);

    Ok(())
}

fn build_cli_value_diff(status: &ValueDiffStatus) -> CliValueDiffStatus {
    match status {
        ValueDiffStatus::Available(vd) => CliValueDiffStatus::Available(CliValueDiff {
            new_leaks: vd.new_leaks.iter().map(leak_entry_json).collect(),
            persisting_leaks: vd
                .persisting_leaks
                .iter()
                .map(|e| CliPersistingLeakEntry {
                    detector_id: e.detector_id.as_u16(),
                    detector_key: e.detector_key.clone(),
                    severity: e.severity,
                    masked_preview: e.masked_preview.as_str().to_owned(),
                    base_count: e.base_count,
                    target_count: e.target_count,
                    delta_count: e.delta_count,
                    base_affected_objects: e.base_affected_objects,
                    target_affected_objects: e.target_affected_objects,
                })
                .collect(),
            remediated_leaks: vd.remediated_leaks.iter().map(leak_entry_json).collect(),
        }),
        ValueDiffStatus::UnavailableKeyMismatch {
            base_key_id,
            target_key_id,
        } => CliValueDiffStatus::UnavailableKeyMismatch {
            base_key_id: hex::encode(base_key_id),
            target_key_id: hex::encode(target_key_id),
        },
    }
}

fn leak_entry_json(e: &ads_store::ValueLeakEntry) -> CliValueLeakEntry {
    CliValueLeakEntry {
        detector_id: e.detector_id.as_u16(),
        detector_key: e.detector_key.clone(),
        severity: e.severity,
        masked_preview: e.masked_preview.as_str().to_owned(),
        total_count: e.total_count,
        affected_object_count: e.affected_object_count,
    }
}

fn print_path_diff(path_diff: &ads_store::PathDiff) {
    println!(
        "paths: added={} removed={} persisting={}",
        path_diff.added_paths.len(),
        path_diff.removed_paths.len(),
        path_diff.persisting_paths.len()
    );
    for item in &path_diff.added_paths {
        println!("  + {} (findings={})", item.uri, item.finding_count);
    }
    for item in &path_diff.removed_paths {
        println!("  - {} (findings={})", item.uri, item.finding_count);
    }
    for item in &path_diff.persisting_paths {
        println!(
            "  ~ {} (base={}, target={}, delta={})",
            item.uri, item.base_findings, item.target_findings, item.delta_findings
        );
    }
}

fn print_value_diff(value_diff: &CliValueDiffStatus) {
    match value_diff {
        CliValueDiffStatus::Available(vd) => {
            println!(
                "values: new={} persisting={} remediated={}",
                vd.new_leaks.len(),
                vd.persisting_leaks.len(),
                vd.remediated_leaks.len()
            );
            for leak in &vd.new_leaks {
                println!(
                    "  + [{}] {} preview={} count={}",
                    leak.severity, leak.detector_key, leak.masked_preview, leak.total_count
                );
            }
            for leak in &vd.remediated_leaks {
                println!(
                    "  - [{}] {} preview={} count={}",
                    leak.severity, leak.detector_key, leak.masked_preview, leak.total_count
                );
            }
        }
        CliValueDiffStatus::UnavailableKeyMismatch {
            base_key_id,
            target_key_id,
        } => {
            println!(
                "values: unavailable (key mismatch: base={base_key_id}, target={target_key_id})"
            );
        }
    }
}

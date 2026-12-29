//! `angryscan scan` command definition and execution over `ads_app::start_scan` / `resume_scan`.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use ads_app::{
    AppError, ConnectionService, DetectionPlanDiagnostics, ExportError, ExportFormat,
    ExportFormatSelector, ExportScanOptions, FsDiscoveryConfig, IncrementalMode, JobConfig,
    Localizer, ReadPlan, ResumeScanOptions, ScanLifecycleState, ScanOutputTarget, ScanRunOutcome,
    ScanSession, ScanSource, Severity, StallTimeoutOverride, StartScanOptions, StreamExportFormat,
    Workspace, WorkspaceStore, resume_scan, start_scan,
};
use clap::Args;
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, MemoryProfileArg, PackOverrideArgs, SeverityArg, SimpleError,
    format_lifecycle_status, localize_and_emit_app_hint, localize_config_error,
    open_workspace_store, open_workspace_with_scan_opts, print_json, resolve_localizer,
};
use crate::signals::{SignalController, StartingScanGuard};
use crate::terminal::{TerminalPolicy, consume_scan_events};

/// Clean scan completion (no findings `>= --fail-on`, no strict-mode errors).
pub const EXIT_OK: u8 = 0;
/// Fatal configuration, key, runtime, or finalization error.
pub const EXIT_ERROR: u8 = 1;
/// Findings reached or exceeded `--fail-on`.
pub const EXIT_FINDINGS: u8 = 2;
/// `--strict-errors` enabled and at least one object errored without `--fail-on` triggering.
pub const EXIT_STRICT_ERRORS: u8 = 3;
/// Interrupted by `SIGINT` or `SIGTERM`.
pub const EXIT_INTERRUPTED: u8 = 130;

/// Arguments for `angryscan scan`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct ScanArgs {
    /// Filesystem paths to scan, or `-` for standard input.
    #[arg(value_name = "PATHS")]
    pub paths: Vec<PathBuf>,

    /// Read input stream from stdin (`ScanSource::Stdin`).
    #[arg(long, conflicts_with = "resume")]
    pub stdin: bool,

    /// Load reusable job template by `<id>` or `.toml` file path.
    #[arg(long, value_name = "ID_OR_PATH", conflicts_with = "resume")]
    pub job: Option<String>,

    /// Scan a configured connector profile by `<id>` or `.toml` file path (`ScanSource::Connector`).
    #[arg(
        long,
        value_name = "ID_OR_PATH",
        conflicts_with_all = ["paths", "stdin", "resume", "job"]
    )]
    pub connection: Option<String>,

    /// Load scan profile by `<id>` or `.toml` file path.
    #[arg(long, value_name = "ID_OR_PATH")]
    pub profile: Option<String>,

    /// Stream findings in O(1) RAM directly during scan (`jsonl`, `csv`, `sarif`).
    #[arg(long, value_name = "FORMAT", conflicts_with = "resume")]
    pub stream_out: Option<String>,

    /// Output file path for `--stream-out` (defaults to stdout when omitted).
    #[arg(short = 'o', long, value_name = "PATH", requires = "stream_out")]
    pub out: Option<PathBuf>,

    /// Prepend UTF-8 BOM when streaming CSV output.
    #[arg(long)]
    pub excel_bom: bool,

    /// Persist scan store alongside `--stream-out` (`ScanOutputTarget::StoreAndStreaming`).
    #[arg(long, requires = "stream_out", conflicts_with = "no_store")]
    pub save_store: bool,

    /// Skip persisting `ScanStore` results to `<workspace>/scans/`.
    #[arg(long, conflicts_with_all = ["save_store", "resume"])]
    pub no_store: bool,

    /// Use stratified `FastScan` sampling read plan.
    #[arg(long, conflicts_with = "resume")]
    pub fast_scan: bool,

    /// Resume a paused or interrupted scan by its ULID.
    #[arg(long, value_name = "SCAN_ULID")]
    pub resume: Option<String>,

    /// Retry previously errored objects when resuming (`--resume`).
    #[arg(long, requires = "resume")]
    pub retry_errors: bool,

    /// Skip unchanged objects against the latest matching completed scan.
    #[arg(long, conflicts_with_all = ["resume", "incremental_from"])]
    pub incremental: bool,

    /// Skip unchanged objects against a specific baseline `<SCAN_ULID>`.
    #[arg(long, value_name = "SCAN_ULID", conflicts_with_all = ["resume", "incremental"])]
    pub incremental_from: Option<String>,

    /// Per-object progress stall watchdog timeout in seconds (0 disables stall watchdog).
    #[arg(long, value_name = "SECONDS")]
    pub stall_timeout: Option<u64>,

    /// Persist sanitized context windows of radius `N` chars alongside findings.
    #[arg(long, value_name = "RADIUS_CHARS")]
    pub store_context: Option<usize>,

    /// Persist raw matched values in `ScanStore` (`IncludeRawValues::Enabled`).
    #[arg(long, conflicts_with = "resume")]
    pub include_raw_values: bool,

    /// Include 64-character hex `value_hmac` in `--stream-out` and `--export` output (`false` by default).
    #[arg(long)]
    pub include_value_hmac: bool,

    /// Override workspace memory profile (`quiet`, `balanced`, `fast`).
    #[arg(long, value_enum, value_name = "quiet|balanced|fast")]
    pub memory_profile: Option<MemoryProfileArg>,

    /// Override CPU worker thread count (`0` = automatic).
    #[arg(long, value_name = "N")]
    pub threads: Option<usize>,

    /// Return exit code `2` if any finding reaches or exceeds `<SEVERITY>`.
    #[arg(long, value_enum, value_name = "low|medium|high|critical")]
    pub fail_on: Option<SeverityArg>,

    /// Return exit code `3` if any object errored (when `--fail-on` did not trigger).
    #[arg(long)]
    pub strict_errors: bool,

    /// Stream per-object telemetry JSONL (`O(1)` RAM, no `error_message` or raw PII).
    #[arg(long, value_name = "PATH")]
    pub object_telemetry: Option<PathBuf>,

    /// Automatically run post-scan export on `Completed` (`jsonl`, `csv`, `sarif`, `html`, `xlsx`, or plugin format).
    #[arg(long, value_name = "FORMAT")]
    pub export: Option<String>,

    /// Output file path for `--export` (required for non-streaming formats like `xlsx`/`parquet`).
    #[arg(long, value_name = "PATH")]
    pub export_out: Option<PathBuf>,

    /// Disable autoloading and execution of external `Analyzer` plugins (zero-ML mode).
    #[arg(long)]
    pub no_analyzers: bool,

    /// Disable autoloading and execution of external `Engine` plugins (pure-Rust engine only).
    #[arg(long)]
    pub no_engines: bool,

    /// Disable autoloading and execution of external `Validator` plugins.
    #[arg(long)]
    pub no_validators: bool,

    /// Pack and public key overrides.
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,
}

#[derive(Debug, Serialize)]
struct ScanSummaryJson<'a> {
    scan_ulid: Option<&'a str>,
    status: ScanLifecycleState,
    affected_objects: u64,
    clean_objects: u64,
    skipped_objects: u64,
    skipped_by_reason: &'a BTreeMap<String, u64>,
    errored_objects: u64,
    total_occurrences: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    distinct_values: Option<u64>,
    discovered_objects: u64,
    discovered_bytes: u64,
    skipped_pre_scan: u64,
    max_severity: Option<Severity>,
    duration_ms: u128,
    untrusted_packs_allowed: bool,
    untrusted_pack_ids: &'a [String],
    hybrid_gave_up_count: u64,
    engine_diagnostics: DetectionPlanDiagnostics,
}

/// Executes `angryscan scan`.
#[allow(clippy::too_many_lines)]
pub fn execute_scan(global: &GlobalArgs, args: &ScanArgs, policy: TerminalPolicy) -> CmdResult {
    let store = open_workspace_store(global)?;
    let pre_localizer = resolve_localizer(global, Some(&store));

    let job: Option<JobConfig> = match &args.job {
        Some(selector) => Some(
            store
                .load_job(selector)
                .map_err(|err| localize_config_error(err, &pre_localizer))?,
        ),
        None => None,
    };

    if let Some(conn_sel) = args.connection.as_deref() {
        check_connection_pre_open(&store, conn_sel, &pre_localizer)?;
    } else if let Some(conn_sel) = job.as_ref().and_then(|j| j.connection_id.as_deref()) {
        check_job_connection_pre_open(&store, args, conn_sel, &pre_localizer)?;
    }

    let effective_profile = args
        .profile
        .clone()
        .or_else(|| job.as_ref().and_then(|j| j.profile.clone()));

    let stream_format = parse_stream_format(args.stream_out.as_deref(), &pre_localizer)?;
    let streaming_to_stdout = stream_format.is_some() && args.out.is_none();

    let effective_export_format = args
        .export
        .clone()
        .or_else(|| job.as_ref().and_then(|j| j.export_format.clone()));
    let effective_export_out = args
        .export_out
        .clone()
        .or_else(|| job.as_ref().and_then(|j| j.export_out.clone()));

    if effective_export_out.is_some() && effective_export_format.is_none() {
        return Err(Box::new(SimpleError(String::from(
            "--export-out requires --export <FORMAT>",
        ))));
    }

    if effective_export_format.is_some() {
        if args.no_store {
            return Err(Box::new(SimpleError(String::from(
                "--export cannot be used with --no-store",
            ))));
        }
        if args.stream_out.is_some() && !args.save_store {
            return Err(Box::new(SimpleError(String::from(
                "--export with --stream-out requires --save-store",
            ))));
        }
    }

    let init_dirs =
        args.resume.is_none() && (!args.no_store && (args.stream_out.is_none() || args.save_store));
    let workspace = open_workspace_with_scan_opts(
        global,
        &args.pack_opts,
        effective_profile,
        init_dirs,
        args.no_engines,
        args.no_analyzers,
        args.no_validators,
        args.memory_profile.map(Into::into),
    )?;
    let localizer = workspace.localizer();

    let export_to_stdout = if let Some(ref fmt) = effective_export_format {
        let selector = ExportFormatSelector::parse_or_plugin(fmt);
        let registry = workspace.exporter_registry();
        let Some(exporter) = registry.get(selector.as_str()) else {
            return Err(localize_and_emit_app_hint(
                AppError::Export(ExportError::UnsupportedExportFormat {
                    format: selector.as_str().to_owned(),
                    available: registry.available_formats(),
                }),
                localizer,
            ));
        };
        if !exporter.supports_streaming() && effective_export_out.is_none() {
            return Err(Box::new(SimpleError(format!(
                "export format '{}' requires --export-out <PATH>",
                exporter.format_id()
            ))));
        }
        if effective_export_out.is_none() {
            if global.json {
                return Err(Box::new(SimpleError(String::from(
                    "streaming --export to stdout conflicts with --json; pass --export-out <PATH>",
                ))));
            }
            if streaming_to_stdout {
                return Err(Box::new(SimpleError(String::from(
                    "streaming --export to stdout conflicts with --stream-out to stdout; pass --export-out <PATH> or --out <PATH>",
                ))));
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    let signals = SignalController::global();
    if signals.was_interrupted() {
        return Ok(ExitCode::from(EXIT_INTERRUPTED));
    }

    let started = Instant::now();
    let outcome_res = if let Some(scan_ulid) = &args.resume {
        run_resume(&workspace, args, scan_ulid, policy, signals)
    } else {
        if workspace.plan().detector_count() == 0 {
            return Err(Box::new(SimpleError(
                localizer.t("cli-error-no-packs-found"),
            )));
        }
        run_new_scan(
            &workspace,
            args,
            job.as_ref(),
            stream_format,
            policy,
            signals,
        )
    };
    let elapsed = started.elapsed();

    let outcome = match outcome_res {
        Ok(outcome) => outcome,
        Err(err) => {
            if signals.was_interrupted() {
                return Ok(ExitCode::from(EXIT_INTERRUPTED));
            }
            return Err(err);
        }
    };

    if let Some(ref fmt) = effective_export_format
        && outcome.final_state == ScanLifecycleState::Completed
        && !signals.was_interrupted()
        && let Some(ref scan_ulid) = outcome.scan_ulid
    {
        run_post_scan_export(
            &workspace,
            scan_ulid,
            fmt,
            effective_export_out.as_deref(),
            args,
        )?;
    }

    if !streaming_to_stdout && !export_to_stdout {
        print_scan_outcome(&workspace, &outcome, elapsed, global.json)?;
    }

    let effective_fail_on: Option<Severity> = args
        .fail_on
        .map(Into::into)
        .or_else(|| job.as_ref().and_then(|j| j.fail_on));
    let effective_strict_errors =
        args.strict_errors || job.as_ref().is_some_and(|j| j.strict_errors);

    let code = resolve_scan_exit_code(
        signals.was_interrupted(),
        matches!(outcome.final_state, ScanLifecycleState::Failed),
        outcome.max_severity,
        effective_fail_on,
        effective_strict_errors,
        outcome.errored_objects,
    );
    Ok(ExitCode::from(code))
}

fn run_post_scan_export(
    workspace: &Workspace,
    scan_ulid: &str,
    format: &str,
    export_out: Option<&Path>,
    args: &ScanArgs,
) -> Result<(), Box<dyn Error>> {
    let selector = ExportFormatSelector::parse_or_plugin(format);
    let localizer = workspace.localizer();
    let export_svc = workspace.export_service();
    let options = ExportScanOptions {
        format: match &selector {
            ExportFormatSelector::Builtin(builtin) => *builtin,
            ExportFormatSelector::Plugin(_) => ExportFormat::Jsonl,
        },
        format_selector: Some(selector),
        excel_bom: args.excel_bom,
        include_raw_values: args.include_raw_values,
        include_value_hmac: args.include_value_hmac,
        tool_version: String::from(env!("CARGO_PKG_VERSION")),
        ..ExportScanOptions::default()
    };

    if let Some(out_path) = export_out {
        export_svc
            .export_scan_to_path(scan_ulid, out_path, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    } else {
        let writer = BufWriter::new(io::stdout());
        export_svc
            .export_scan_to_writer(scan_ulid, writer, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    }
    Ok(())
}

fn parse_stream_format(
    raw: Option<&str>,
    localizer: &Localizer,
) -> Result<Option<StreamExportFormat>, Box<dyn Error>> {
    let Some(fmt_str) = raw else {
        return Ok(None);
    };
    let export_fmt = ExportFormat::from_str(fmt_str)
        .map_err(|err| Box::new(SimpleError(err.to_string())) as Box<dyn Error>)?;
    let stream_fmt =
        StreamExportFormat::try_from_with_localizer(export_fmt, localizer).map_err(|err| {
            let msg = err.to_string();
            if let Some(hint) = err.localized_hint(localizer)
                && !msg.contains(&hint)
            {
                eprintln!("{hint}");
            }
            Box::new(SimpleError(msg)) as Box<dyn Error>
        })?;
    Ok(Some(stream_fmt))
}

fn check_connection_pre_open(
    store: &WorkspaceStore,
    conn_sel: &str,
    localizer: &Localizer,
) -> Result<(), Box<dyn Error>> {
    let conn = ConnectionService::new(store)
        .get(conn_sel)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
    let state = store
        .load_plugin_state()
        .map_err(|err| localize_config_error(err, localizer))?;
    let module_dir = store.paths().plugins_modules_dir().join(&conn.plugin_id);
    let enabled = state.enabled.iter().any(|id| id == &conn.plugin_id);
    if !enabled || !module_dir.is_dir() {
        return Err(localize_and_emit_app_hint(
            AppError::ConnectorNotInstalled {
                connection_id: conn.id,
                plugin_id: conn.plugin_id,
            },
            localizer,
        ));
    }
    Ok(())
}

fn check_job_connection_pre_open(
    store: &WorkspaceStore,
    args: &ScanArgs,
    conn_sel: &str,
    localizer: &Localizer,
) -> Result<(), Box<dyn Error>> {
    if !args.paths.is_empty() || args.stdin {
        return Err(Box::new(SimpleError(String::from(
            "cannot combine a connection-based --job with filesystem path arguments or --stdin",
        ))));
    }
    check_connection_pre_open(store, conn_sel, localizer)
}

fn run_resume(
    workspace: &Workspace,
    args: &ScanArgs,
    scan_ulid: &str,
    policy: TerminalPolicy,
    signals: &SignalController,
) -> Result<ScanRunOutcome, Box<dyn Error>> {
    let options = ResumeScanOptions {
        retry_errors: args.retry_errors,
        targets_override: (!args.paths.is_empty()).then(|| args.paths.clone()),
        memory_profile: args.memory_profile.map(Into::into),
        object_stall_timeout: map_stall_timeout(args.stall_timeout),
        store_context_radius: args.store_context,
        cpu_threads: map_threads(args.threads),
        object_telemetry_path: args.object_telemetry.clone(),
        ..ResumeScanOptions::default()
    };
    let starting_guard = signals.begin_starting_scan();
    let session = resume_scan(workspace, scan_ulid, options)
        .map_err(|err| localize_and_emit_app_hint(err, workspace.localizer()))?;
    await_session_with_ux(session, workspace, policy, signals, starting_guard)
}

fn run_new_scan(
    workspace: &Workspace,
    args: &ScanArgs,
    job: Option<&JobConfig>,
    stream_format: Option<StreamExportFormat>,
    policy: TerminalPolicy,
    signals: &SignalController,
) -> Result<ScanRunOutcome, Box<dyn Error>> {
    let output = build_output_target(args, stream_format)?;

    let incremental = if let Some(from_ulid) = &args.incremental_from {
        IncrementalMode::FromScan(from_ulid.clone())
    } else if args.incremental {
        IncrementalMode::LatestCompleted
    } else {
        IncrementalMode::Off
    };

    let read_plan = if args.fast_scan {
        let profile = workspace.active_profile();
        let window_size = profile
            .fast_scan_sample_bytes
            .map_or(65_536, |total| (total / 8).max(4096));
        Some(ReadPlan::FastScan {
            seed: 1,
            num_windows: 8,
            window_size,
        })
    } else {
        None
    };

    let base_options = StartScanOptions {
        output,
        read_plan,
        memory_profile: args.memory_profile.map(Into::into),
        include_raw_values: args.include_raw_values.then_some(true),
        store_context_radius: args.store_context,
        object_stall_timeout: map_stall_timeout(args.stall_timeout),
        incremental,
        cpu_threads: map_threads(args.threads),
        job_id: job.map(|j| j.id.clone()),
        trigger: ads_app::ScanTrigger::Cli,
        object_telemetry_path: args.object_telemetry.clone(),
        ..StartScanOptions::default()
    };

    let (source, mut options) = if let Some(j) = job {
        let dash_present = args.paths.iter().any(|p| p == Path::new("-"));
        if args.stdin || dash_present {
            let source = build_scan_source(args, Some(j))?;
            let job_options = ads_app::apply_job_options_to_start_options(j, base_options)
                .map_err(|err| localize_and_emit_app_hint(err, workspace.localizer()))?;
            (source, job_options)
        } else {
            let mut effective_job = j.clone();
            if !args.paths.is_empty() && effective_job.connection_id.is_none() {
                effective_job.targets.clone_from(&args.paths);
            }
            ads_app::prepare_scan_from_job(&effective_job, base_options)
                .map_err(|err| localize_and_emit_app_hint(err, workspace.localizer()))?
        }
    } else {
        (build_scan_source(args, None)?, base_options)
    };
    // Post-scan export is executed explicitly by `execute_scan` after `run_new_scan`
    // (preserving CLI `--excel-bom`, `--include-raw-values`, `--include-value-hmac`, and stdout streaming).
    options.export_format = None;
    options.export_out = None;

    let starting_guard = signals.begin_starting_scan();
    let session = start_scan(workspace, source, options)
        .map_err(|err| localize_and_emit_app_hint(err, workspace.localizer()))?;
    await_session_with_ux(session, workspace, policy, signals, starting_guard)
}

fn await_session_with_ux(
    session: ScanSession,
    workspace: &Workspace,
    policy: TerminalPolicy,
    signals: &SignalController,
    starting_guard: StartingScanGuard<'_>,
) -> Result<ScanRunOutcome, Box<dyn Error>> {
    let rx = session.subscribe_events();
    let session = Arc::new(session);
    let weak_session = Arc::downgrade(&session);
    let pause_requested = Arc::new(AtomicBool::new(false));
    let scan_guard = starting_guard.promote(pause_requested, move || {
        if let Some(active) = weak_session.upgrade() {
            active.pause();
        }
    });
    if signals.was_interrupted() {
        session.pause();
    }

    consume_scan_events(rx, policy);
    drop(scan_guard);

    let owned_session = Arc::try_unwrap(session).map_err(|_| {
        Box::new(SimpleError(String::from(
            "internal error: active scan session handle still referenced",
        ))) as Box<dyn Error>
    })?;
    owned_session
        .wait()
        .map_err(|err| localize_and_emit_app_hint(err, workspace.localizer()))
}

fn build_scan_source(
    args: &ScanArgs,
    job: Option<&JobConfig>,
) -> Result<ScanSource, Box<dyn Error>> {
    if let Some(conn_sel) = &args.connection {
        if !args.paths.is_empty() || args.stdin {
            return Err(Box::new(SimpleError(String::from(
                "cannot combine --connection with filesystem path arguments or --stdin",
            ))));
        }
        return Ok(ScanSource::Connector {
            connection_id: conn_sel.clone(),
            scope_override: None,
        });
    }
    if let Some((j, conn_sel)) = job.and_then(|j| j.connection_id.as_deref().map(|c| (j, c))) {
        let scope_override = if j.selected_roots.is_empty() {
            None
        } else {
            Some(ads_app::ConnectorScopeOverride {
                selected_roots: j.selected_roots.clone(),
            })
        };
        return Ok(ScanSource::Connector {
            connection_id: conn_sel.to_owned(),
            scope_override,
        });
    }

    let dash_present = args.paths.iter().any(|p| p == Path::new("-"));
    if args.stdin {
        if !args.paths.is_empty() {
            return Err(Box::new(SimpleError(String::from(
                "cannot combine --stdin with filesystem path arguments",
            ))));
        }
        return Ok(ScanSource::Stdin);
    }
    if dash_present {
        if args.paths.len() > 1 {
            return Err(Box::new(SimpleError(String::from(
                "cannot combine '-' stdin marker with other filesystem paths",
            ))));
        }
        return Ok(ScanSource::Stdin);
    }

    let roots = if !args.paths.is_empty() {
        args.paths.clone()
    } else if let Some(j) = job {
        j.targets.clone()
    } else {
        Vec::new()
    };

    if roots.is_empty() {
        return Err(Box::new(SimpleError(String::from(
            "no scan targets specified; pass PATHS, --stdin, '-', --connection, or --job with targets",
        ))));
    }

    let mut fs_cfg = FsDiscoveryConfig::new(roots);
    if let Some(j) = job {
        fs_cfg = fs_cfg
            .with_include_globs(j.include_globs.clone())
            .with_exclude_globs(j.exclude_globs.clone())
            .with_max_file_size(j.max_file_size_bytes)
            .with_follow_symlinks(j.follow_symlinks);
    }
    Ok(ScanSource::Fs(fs_cfg))
}

fn build_output_target(
    args: &ScanArgs,
    stream_format: Option<StreamExportFormat>,
) -> Result<ScanOutputTarget, Box<dyn Error>> {
    if let Some(format) = stream_format {
        let writer: Box<dyn Write + Send> = match &args.out {
            Some(out_path) => {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                Box::new(BufWriter::new(File::create(out_path)?))
            }
            None => Box::new(BufWriter::new(io::stdout())),
        };
        let tool_version = Some(String::from(env!("CARGO_PKG_VERSION")));
        if args.save_store {
            return Ok(ScanOutputTarget::StoreAndStreaming {
                format,
                writer,
                excel_bom: args.excel_bom,
                tool_version,
                include_value_hmac: args.include_value_hmac,
            });
        }
        return Ok(ScanOutputTarget::Streaming {
            format,
            writer,
            excel_bom: args.excel_bom,
            tool_version,
            include_value_hmac: args.include_value_hmac,
        });
    }

    if args.no_store {
        return Ok(ScanOutputTarget::Streaming {
            format: StreamExportFormat::Jsonl,
            writer: Box::new(io::sink()),
            excel_bom: false,
            tool_version: None,
            include_value_hmac: false,
        });
    }

    Ok(ScanOutputTarget::Store)
}

fn map_stall_timeout(seconds: Option<u64>) -> StallTimeoutOverride {
    match seconds {
        Some(0) => StallTimeoutOverride::Disable,
        Some(n) => StallTimeoutOverride::Seconds(n),
        None => StallTimeoutOverride::Inherit,
    }
}

fn map_threads(threads: Option<usize>) -> Option<usize> {
    threads.and_then(|n| (n > 0).then_some(n))
}

/// Resolves the CI exit code following strict priority `130 > 1 > 2 > 3 > 0`.
#[must_use]
pub fn resolve_scan_exit_code(
    interrupted: bool,
    fatal_error: bool,
    max_severity: Option<Severity>,
    fail_on: Option<Severity>,
    strict_errors: bool,
    errored_objects: u64,
) -> u8 {
    if interrupted {
        return EXIT_INTERRUPTED;
    }
    if fatal_error {
        return EXIT_ERROR;
    }
    if let Some(threshold) = fail_on
        && max_severity.is_some_and(|sev| sev >= threshold)
    {
        return EXIT_FINDINGS;
    }
    if strict_errors && errored_objects > 0 {
        return EXIT_STRICT_ERRORS;
    }
    EXIT_OK
}

fn print_scan_outcome(
    workspace: &Workspace,
    outcome: &ScanRunOutcome,
    elapsed: Duration,
    json: bool,
) -> Result<(), Box<dyn Error>> {
    let localizer = workspace.localizer();
    let plan_state = workspace.plan_state();
    let distinct_values = outcome.distinct_values;

    if json {
        let payload = ScanSummaryJson {
            scan_ulid: outcome.scan_ulid.as_deref(),
            status: outcome.final_state,
            affected_objects: outcome.summary.affected_objects,
            clean_objects: outcome.summary.clean_objects,
            skipped_objects: outcome.summary.skipped_objects,
            skipped_by_reason: &outcome.summary.skipped_by_reason,
            errored_objects: outcome.errored_objects,
            total_occurrences: outcome.summary.total_occurrences,
            distinct_values,
            discovered_objects: outcome.discovery_stats.discovered_total.count,
            discovered_bytes: outcome.discovery_stats.discovered_total.bytes,
            skipped_pre_scan: outcome.discovery_stats.skipped_pre_scan.count,
            max_severity: outcome.max_severity,
            duration_ms: elapsed.as_millis(),
            untrusted_packs_allowed: plan_state.untrusted_packs_allowed,
            untrusted_pack_ids: &plan_state.untrusted_pack_ids,
            hybrid_gave_up_count: outcome.summary.hybrid_gave_up_count,
            engine_diagnostics: workspace.plan_diagnostics(None),
        };
        return print_json(&payload);
    }

    println!("{}", localizer.t("cli-summary-title"));
    if let Some(ulid) = &outcome.scan_ulid {
        println!("{}: {ulid}", localizer.t("cli-summary-scan-id"));
    }
    println!(
        "{}: {}",
        localizer.t("cli-summary-status"),
        format_lifecycle_status(outcome.final_state, localizer)
    );
    let total_objects = outcome
        .summary
        .affected_objects
        .saturating_add(outcome.summary.clean_objects)
        .saturating_add(outcome.summary.skipped_objects)
        .saturating_add(outcome.summary.errored_objects);
    println!(
        "{}: {total_objects}",
        localizer.t("cli-summary-objects-total")
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-affected"),
        outcome.summary.affected_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-clean"),
        outcome.summary.clean_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-skipped"),
        outcome.summary.skipped_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-objects-errored"),
        outcome.errored_objects
    );
    println!(
        "{}: {}",
        localizer.t("cli-summary-findings-total"),
        outcome.summary.total_occurrences
    );
    if let Some(distinct) = distinct_values {
        println!("{}: {distinct}", localizer.t("cli-summary-distinct-values"));
    }
    println!(
        "{}: {:.3}s",
        localizer.t("cli-summary-duration"),
        elapsed.as_secs_f64()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_scan_exit_code_enforces_strict_precedence_130_1_2_3_0() {
        // 130 overrides fatal error, findings, strict_errors, and ok
        assert_eq!(
            resolve_scan_exit_code(
                true,
                true,
                Some(Severity::Critical),
                Some(Severity::Low),
                true,
                5
            ),
            EXIT_INTERRUPTED
        );
        assert_eq!(
            resolve_scan_exit_code(true, false, None, None, false, 0),
            EXIT_INTERRUPTED
        );

        // 1 overrides findings, strict_errors, and ok
        assert_eq!(
            resolve_scan_exit_code(
                false,
                true,
                Some(Severity::Critical),
                Some(Severity::Low),
                true,
                5
            ),
            EXIT_ERROR
        );
        assert_eq!(
            resolve_scan_exit_code(false, true, None, None, false, 0),
            EXIT_ERROR
        );

        // 2 overrides strict_errors and ok
        assert_eq!(
            resolve_scan_exit_code(
                false,
                false,
                Some(Severity::High),
                Some(Severity::High),
                true,
                3
            ),
            EXIT_FINDINGS
        );
        assert_eq!(
            resolve_scan_exit_code(
                false,
                false,
                Some(Severity::Critical),
                Some(Severity::High),
                false,
                0
            ),
            EXIT_FINDINGS
        );

        // 3 when strict_errors && errored_objects > 0 and fail_on did not trigger
        assert_eq!(
            resolve_scan_exit_code(
                false,
                false,
                Some(Severity::Medium),
                Some(Severity::High),
                true,
                1
            ),
            EXIT_STRICT_ERRORS
        );
        assert_eq!(
            resolve_scan_exit_code(false, false, None, None, true, 2),
            EXIT_STRICT_ERRORS
        );

        // 0 in all other cases (including errored_objects > 0 without --strict-errors)
        assert_eq!(
            resolve_scan_exit_code(false, false, None, None, false, 4),
            EXIT_OK
        );
        assert_eq!(
            resolve_scan_exit_code(
                false,
                false,
                Some(Severity::Low),
                Some(Severity::High),
                false,
                0
            ),
            EXIT_OK
        );
        assert_eq!(
            resolve_scan_exit_code(false, false, None, Some(Severity::Low), true, 0),
            EXIT_OK
        );
    }

    fn setup_passphrase_ws_without_packs() -> (tempfile::TempDir, PathBuf, ads_app::WorkspaceStore)
    {
        use ads_app::{WorkspaceConfig, WorkspaceStore};
        use ads_config::KeyProviderSetting;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let ws_root = tmp.path().join("ws");
        let store = WorkspaceStore::portable(&ws_root);
        store.init_dirs().expect("init_dirs");
        store
            .save_config(&WorkspaceConfig {
                locale: String::from("en"),
                key_provider: KeyProviderSetting::Passphrase { meta_path: None },
                ..WorkspaceConfig::default()
            })
            .expect("save_config");
        (tmp, ws_root, store)
    }

    fn parse_scan_for_ws(ws_root: &Path, extra: &[&str]) -> (GlobalArgs, ScanArgs) {
        use clap::Parser;

        use crate::commands::{Cli, TopCommand};

        let mut argv = vec![
            "angryscan",
            "--workspace",
            ws_root.to_str().expect("utf8 ws path"),
            "--lang",
            "en",
            "scan",
        ];
        argv.extend_from_slice(extra);
        let cli = Cli::try_parse_from(argv).expect("parse scan cli");
        match cli.command {
            TopCommand::Scan(scan_args) => (cli.global, scan_args),
            other => panic!("expected Scan command, got {other:?}"),
        }
    }

    #[test]
    fn scan_connection_job_checks_connection_before_open_workspace_without_packs_or_passphrase() {
        use ads_app::{ConnectionConfig, ConnectionService};
        use ads_config::CONFIG_SCHEMA_VERSION;

        let (_tmp, ws_root, store) = setup_passphrase_ws_without_packs();

        store
            .save_job(&JobConfig {
                id: String::from("missing_conn_job"),
                connection_id: Some(String::from("absent_conn")),
                ..JobConfig::default()
            })
            .expect("save missing_conn_job");

        let (global, args_missing) = parse_scan_for_ws(&ws_root, &["--job", "missing_conn_job"]);
        let err_missing = execute_scan(&global, &args_missing, TerminalPolicy::detect(true))
            .expect_err("missing connection must fail before open_workspace");
        assert!(
            err_missing
                .to_string()
                .contains("Connection profile 'absent_conn' was not found.")
        );

        let conn = ConnectionConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            id: String::from("s3_conn"),
            plugin_id: String::from("org.angryscan.s3"),
            ..ConnectionConfig::default()
        };
        ConnectionService::new(&store)
            .create(&conn)
            .expect("create connection");

        store
            .save_job(&JobConfig {
                id: String::from("s3_job"),
                connection_id: Some(String::from("s3_conn")),
                ..JobConfig::default()
            })
            .expect("save s3_job");

        let (global, args_conn) = parse_scan_for_ws(&ws_root, &["--job", "s3_job"]);
        let err_conn = execute_scan(&global, &args_conn, TerminalPolicy::detect(true)).expect_err(
            "existing connection must return ConnectorNotInstalled before open_workspace",
        );
        assert!(err_conn.to_string().contains(
            "Connector 'org.angryscan.s3' required by connection 's3_conn' is not installed."
        ));

        let raw_toml = r#"
schema_version = 1
id = "tampered"
plugin_id = "org.angryscan.s3"

[secrets]
access_key = "plaintext-secret-value"
"#;
        fs::write(
            store.paths().connections_dir().join("tampered.toml"),
            raw_toml,
        )
        .expect("write tampered connection");
        store
            .save_job(&JobConfig {
                id: String::from("tampered_job"),
                connection_id: Some(String::from("tampered")),
                ..JobConfig::default()
            })
            .expect("save tampered_job");

        let (global, args_tampered) = parse_scan_for_ws(&ws_root, &["--job", "tampered_job"]);
        let err_tampered = execute_scan(&global, &args_tampered, TerminalPolicy::detect(true))
            .expect_err("tampered connection must fail with PlaintextSecretRejected");
        let msg_tampered = err_tampered.to_string();
        assert!(msg_tampered.contains("Plaintext secret rejected:"));
        assert!(!msg_tampered.contains("plaintext-secret-value"));
    }

    #[test]
    fn scan_connection_job_rejects_mixing_with_paths_or_stdin_before_open_workspace() {
        let (_tmp, ws_root, store) = setup_passphrase_ws_without_packs();
        store
            .save_job(&JobConfig {
                id: String::from("s3_job"),
                connection_id: Some(String::from("s3_conn")),
                ..JobConfig::default()
            })
            .expect("save s3_job");

        let (global, args_mix_path) =
            parse_scan_for_ws(&ws_root, &["--job", "s3_job", "/tmp/some-target"]);
        let err_mix_path = execute_scan(&global, &args_mix_path, TerminalPolicy::detect(true))
            .expect_err("combining connection job with paths must fail");
        assert!(err_mix_path.to_string().contains("cannot combine"));

        let (global, args_mix_stdin) = parse_scan_for_ws(&ws_root, &["--job", "s3_job", "--stdin"]);
        let err_mix_stdin = execute_scan(&global, &args_mix_stdin, TerminalPolicy::detect(true))
            .expect_err("combining connection job with --stdin must fail");
        assert!(err_mix_stdin.to_string().contains("cannot combine"));
    }

    #[test]
    fn build_scan_source_forwards_job_selected_roots_to_connector_scope_override() {
        let (_tmp, ws_root, _store) = setup_passphrase_ws_without_packs();
        let (_global, args) = parse_scan_for_ws(&ws_root, &["--job", "s3_job"]);

        let job_with_roots = JobConfig {
            id: String::from("s3_job"),
            connection_id: Some(String::from("s3_conn")),
            selected_roots: vec![String::from("corp/hr/"), String::from("corp/legal/")],
            ..JobConfig::default()
        };
        let source = build_scan_source(&args, Some(&job_with_roots)).expect("build_scan_source");
        match source {
            ScanSource::Connector {
                connection_id,
                scope_override,
            } => {
                assert_eq!(connection_id, "s3_conn");
                assert_eq!(
                    scope_override,
                    Some(ads_app::ConnectorScopeOverride {
                        selected_roots: vec![String::from("corp/hr/"), String::from("corp/legal/")],
                    })
                );
            }
            other => panic!("expected ScanSource::Connector, got {other:?}"),
        }

        let job_empty_roots = JobConfig {
            id: String::from("s3_job_empty"),
            connection_id: Some(String::from("s3_conn")),
            ..JobConfig::default()
        };
        let source_empty =
            build_scan_source(&args, Some(&job_empty_roots)).expect("build_scan_source empty");
        match source_empty {
            ScanSource::Connector {
                connection_id,
                scope_override,
            } => {
                assert_eq!(connection_id, "s3_conn");
                assert_eq!(scope_override, None);
            }
            other => panic!("expected ScanSource::Connector, got {other:?}"),
        }
    }
}

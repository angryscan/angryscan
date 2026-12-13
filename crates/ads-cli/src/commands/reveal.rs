//! `angryscan reveal` command definition and execution over `ads_app::RevealContextService`.

use std::error::Error;
use std::process::ExitCode;

use ads_app::{
    AppError, ContextDisplayMode, FindingRecord, RevealContextOptions, RevealContextOutcome,
    Severity, SpanVerifyStatus, parse_file_uri_to_path,
};
use ads_reveal::{DEFAULT_CONTEXT_RADIUS_CHARS, ResolvedContextMeta};
use clap::{Args, ValueEnum};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, localize_and_emit_app_hint, open_workspace,
};

/// Context sanitization mode selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ContextModeArg {
    /// Sanitized mode: masks both target and any neighboring PII in the context window.
    #[value(name = "mask-all")]
    MaskAll,
    /// Masks only the target finding while keeping surrounding text unmasked.
    #[value(name = "mask-target")]
    MaskTarget,
    /// Reveals raw plaintext matched value and raw context window.
    #[value(name = "raw")]
    Raw,
}

impl From<ContextModeArg> for ContextDisplayMode {
    fn from(value: ContextModeArg) -> Self {
        match value {
            ContextModeArg::MaskAll => Self::MaskAllFindings,
            ContextModeArg::MaskTarget => Self::MaskTargetOnly,
            ContextModeArg::Raw => Self::Raw,
        }
    }
}

/// Arguments for `angryscan reveal`.
#[derive(Debug, Args)]
pub struct RevealArgs {
    /// Scan ULID identifier.
    #[arg(long, value_name = "SCAN_ULID")]
    pub scan: String,

    /// Runtime object ID within the scan.
    #[arg(long, value_name = "OBJECT_ID")]
    pub object: u64,

    /// Zero-based finding index within the object (reveals all findings when omitted).
    #[arg(long, value_name = "INDEX")]
    pub finding: Option<usize>,

    /// Show surrounding context around the finding (defaults to `mask-all`).
    #[arg(long)]
    pub context: bool,

    /// Context sanitization mode (`mask-all`, `mask-target`, or `raw`).
    #[arg(long, value_enum, value_name = "mask-all|mask-target|raw")]
    pub context_mode: Option<ContextModeArg>,

    /// Context window radius in characters around the finding.
    #[arg(long, value_name = "CHARS")]
    pub radius: Option<usize>,

    /// Pack and public key overrides.
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,
}

#[derive(Debug, Serialize)]
struct RevealMetadataJson<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    column_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sheet_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    row: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    col: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    part_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header_line: Option<&'a str>,
}

impl<'a> From<&'a ResolvedContextMeta> for RevealMetadataJson<'a> {
    fn from(meta: &'a ResolvedContextMeta) -> Self {
        Self {
            format: meta.format.as_deref(),
            column_name: meta.column_name.as_deref(),
            sheet_name: meta.sheet_name.as_deref(),
            row: meta.row,
            col: meta.col,
            archive_path: meta.archive_path.as_deref(),
            part_path: meta.part_path.as_deref(),
            line_number: meta.line_number,
            header_line: meta.header_line.as_deref(),
        }
    }
}

/// JSON DTO for a revealed finding — structurally excludes `value_hmac` and borrows
/// directly from `Zeroizing<String>` without cloning raw PII into heap `String`s.
#[derive(Serialize)]
struct RevealEntryJson<'a> {
    finding_index: usize,
    detector_id: u16,
    detector_key: &'a str,
    severity: Severity,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masked_preview: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_value: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<RevealMetadataJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

#[derive(Serialize)]
struct RevealResponseJson<'a> {
    scan_ulid: &'a str,
    object_id: u64,
    findings: Vec<RevealEntryJson<'a>>,
}

/// Executes `angryscan reveal`.
pub fn execute_reveal(global: &GlobalArgs, args: &RevealArgs) -> CmdResult {
    let workspace = open_workspace(global, &args.pack_opts, None, false)?;
    let localizer = workspace.localizer();

    let (mode, radius, show_context) = resolve_mode_and_radius(args);
    let options = RevealContextOptions {
        mode,
        context_radius_chars: radius,
        custom_validator: None,
    };

    let view = workspace.scan_view();
    let reveal_svc = workspace.reveal_service();
    let all_findings = view
        .object_findings(&args.scan, args.object)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

    let targets: Vec<(usize, &FindingRecord)> = match args.finding {
        Some(idx) => {
            let Some(finding) = all_findings.get(idx) else {
                return Err(localize_and_emit_app_hint(
                    AppError::InvalidInput(format!(
                        "finding index {idx} out of bounds (object {} has {} findings)",
                        args.object,
                        all_findings.len()
                    )),
                    localizer,
                ));
            };
            vec![(idx, finding)]
        }
        None => all_findings.iter().enumerate().collect(),
    };

    let mut entries = Vec::with_capacity(targets.len());
    let mut had_failure = false;

    if targets.len() > 1 {
        let overview = view
            .show_scan(&args.scan)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        let summary = view
            .object_summary(&args.scan, args.object)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?
            .ok_or_else(|| {
                localize_and_emit_app_hint(
                    AppError::ObjectNotFound {
                        scan_ulid: args.scan.clone(),
                        object_id: args.object,
                    },
                    localizer,
                )
            })?;
        let file_path = parse_file_uri_to_path(&summary.uri)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

        for (idx, finding) in targets {
            let outcome = if finding.detector_key.is_empty() {
                reveal_svc.reveal_finding_in_scan(&args.scan, args.object, finding, &options)
            } else {
                reveal_svc.reveal_finding_at_path(
                    &file_path,
                    finding,
                    overview.meta.key_id,
                    summary.encoding.clone(),
                    &options,
                )
            }
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
            if !matches!(outcome, RevealContextOutcome::Revealed { .. }) {
                had_failure = true;
            }
            entries.push((idx, finding, outcome));
        }
    } else if let Some((idx, finding)) = targets.into_iter().next() {
        let outcome = reveal_svc
            .reveal_finding_in_scan(&args.scan, args.object, finding, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        if !matches!(outcome, RevealContextOutcome::Revealed { .. }) {
            had_failure = true;
        }
        entries.push((idx, finding, outcome));
    }

    if global.json {
        print_reveal_json(&args.scan, args.object, &entries)?;
    } else {
        print_reveal_text(args, show_context, &entries);
    }

    if had_failure {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn resolve_mode_and_radius(args: &RevealArgs) -> (ContextDisplayMode, usize, bool) {
    let show_context = args.context || args.radius.is_some() || args.context_mode.is_some();
    let mode = match args.context_mode {
        Some(explicit) => explicit.into(),
        None if args.context || args.radius.is_some() => ContextDisplayMode::MaskAllFindings,
        None => ContextDisplayMode::Raw,
    };
    let radius = args.radius.unwrap_or(if show_context {
        DEFAULT_CONTEXT_RADIUS_CHARS
    } else {
        0
    });
    (mode, radius, show_context)
}

fn print_reveal_json(
    scan_ulid: &str,
    object_id: u64,
    entries: &[(usize, &FindingRecord, RevealContextOutcome)],
) -> Result<(), Box<dyn Error>> {
    let json_entries: Vec<RevealEntryJson<'_>> = entries
        .iter()
        .map(|(idx, finding, outcome)| match outcome {
            RevealContextOutcome::Revealed {
                snippet,
                matched_value,
                masked_preview,
                status,
                mode,
                metadata,
            } => RevealEntryJson {
                finding_index: *idx,
                detector_id: finding.detector_id.as_u16(),
                detector_key: &finding.detector_key,
                severity: finding.severity,
                outcome: "revealed",
                verify_status: Some(verify_status_label(*status)),
                mode: Some(context_mode_label(*mode)),
                masked_preview: Some(masked_preview.as_str()),
                matched_value: matched_value.as_deref().map(String::as_str),
                snippet: Some(snippet.as_str()),
                metadata: Some(RevealMetadataJson::from(metadata)),
                error: None,
            },
            RevealContextOutcome::UnsupportedLocator => {
                error_entry(*idx, finding, "unsupported_locator", None)
            }
            RevealContextOutcome::UnsupportedDetector => {
                error_entry(*idx, finding, "unsupported_detector", None)
            }
            RevealContextOutcome::KeyUnavailable => {
                error_entry(*idx, finding, "key_unavailable", None)
            }
            RevealContextOutcome::DetectorNotFound => {
                error_entry(*idx, finding, "detector_not_found", None)
            }
            RevealContextOutcome::IoError(msg) => {
                error_entry(*idx, finding, "io_error", Some(msg.as_str()))
            }
        })
        .collect();

    let response = RevealResponseJson {
        scan_ulid,
        object_id,
        findings: json_entries,
    };
    let serialized = Zeroizing::new(serde_json::to_string_pretty(&response)?);
    println!("{}", serialized.as_str());
    Ok(())
}

fn error_entry<'a>(
    idx: usize,
    finding: &'a FindingRecord,
    outcome: &'static str,
    error: Option<&'a str>,
) -> RevealEntryJson<'a> {
    RevealEntryJson {
        finding_index: idx,
        detector_id: finding.detector_id.as_u16(),
        detector_key: &finding.detector_key,
        severity: finding.severity,
        outcome,
        verify_status: None,
        mode: None,
        masked_preview: None,
        matched_value: None,
        snippet: None,
        metadata: None,
        error,
    }
}

fn print_reveal_text(
    args: &RevealArgs,
    show_context: bool,
    entries: &[(usize, &FindingRecord, RevealContextOutcome)],
) {
    if entries.is_empty() {
        println!(
            "no findings for object {} in scan {}",
            args.object, args.scan
        );
        return;
    }

    for (idx, finding, outcome) in entries {
        match outcome {
            RevealContextOutcome::Revealed {
                snippet,
                matched_value,
                masked_preview,
                status,
                mode,
                ..
            } => {
                println!(
                    "[finding #{idx}] detector={} severity={} verify={} mode={} preview={masked_preview}",
                    finding.detector_key,
                    finding.severity,
                    verify_status_label(*status),
                    context_mode_label(*mode),
                );
                if let Some(raw) = matched_value {
                    println!("  value: {}", raw.as_str());
                }
                if show_context || *mode != ContextDisplayMode::Raw {
                    println!("  context: {}", snippet.as_str());
                }
            }
            RevealContextOutcome::UnsupportedLocator => {
                println!(
                    "[finding #{idx}] detector={} outcome=unsupported_locator",
                    finding.detector_key
                );
            }
            RevealContextOutcome::UnsupportedDetector => {
                println!(
                    "[finding #{idx}] detector={} outcome=unsupported_detector",
                    finding.detector_key
                );
            }
            RevealContextOutcome::KeyUnavailable => {
                println!(
                    "[finding #{idx}] detector={} outcome=key_unavailable",
                    finding.detector_key
                );
            }
            RevealContextOutcome::DetectorNotFound => {
                println!(
                    "[finding #{idx}] detector={} outcome=detector_not_found",
                    finding.detector_key
                );
            }
            RevealContextOutcome::IoError(msg) => {
                println!(
                    "[finding #{idx}] detector={} outcome=io_error ({msg})",
                    finding.detector_key
                );
            }
        }
    }
}

const fn verify_status_label(status: SpanVerifyStatus) -> &'static str {
    match status {
        SpanVerifyStatus::Verified => "verified",
        SpanVerifyStatus::NotAMatch => "not_a_match",
        SpanVerifyStatus::ValueChanged => "value_changed",
        SpanVerifyStatus::BoundaryBroken => "boundary_broken",
        SpanVerifyStatus::UnverifiedPluginError => "unverified_plugin_error",
    }
}

const fn context_mode_label(mode: ContextDisplayMode) -> &'static str {
    match mode {
        ContextDisplayMode::MaskAllFindings => "mask-all",
        ContextDisplayMode::MaskTargetOnly => "mask-target",
        ContextDisplayMode::Raw => "raw",
    }
}

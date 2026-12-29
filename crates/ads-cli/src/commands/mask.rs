//! `angryscan mask` command definition and handler over `ads_app::MaskService`.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use ads_app::{
    MaskConfig, MaskMode, MaskObjectDisposition, MaskObjectResult, MaskOutcome, MaskRequestOptions,
    MaskScanReport, MaskWarning, Severity,
};
use clap::{ArgGroup, Args, ValueEnum};
use serde::Serialize;

use crate::commands::common::{
    CmdResult, GlobalArgs, PackOverrideArgs, SeverityArg, localize_and_emit_app_hint,
    open_workspace, print_json,
};

/// Optional mask strategy override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MaskStrategyArg {
    /// Mask every character of the matched value.
    Full,
    /// Preserve leading and trailing characters while masking the middle.
    #[value(name = "keep-edges")]
    KeepEdges,
    /// Replace the matched value with a canonical detector label such as `[CARD_PAN]`.
    #[value(name = "redact-label")]
    RedactLabel,
}

/// Arguments for `angryscan mask`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("mask_mode")
        .required(true)
        .multiple(false)
        .args(["dry_run", "out", "in_place"])
))]
#[allow(clippy::struct_excessive_bools)]
pub struct MaskArgs {
    /// Scan ULID identifier whose findings should be masked.
    #[arg(long, value_name = "SCAN_ULID")]
    pub scan: String,

    /// Restrict masking to specific runtime object ID(s).
    #[arg(long, action = clap::ArgAction::Append, value_name = "OBJECT_ID")]
    pub object: Vec<u64>,

    /// Restrict masking to specific canonical source URI(s).
    #[arg(long, action = clap::ArgAction::Append, value_name = "URI")]
    pub uri: Vec<String>,

    /// Restrict masking to specific detector key(s).
    #[arg(long, action = clap::ArgAction::Append, value_name = "KEY")]
    pub detector: Vec<String>,

    /// Restrict masking to findings with severity `>= <SEVERITY>`.
    #[arg(long, value_enum, value_name = "low|medium|high|critical")]
    pub min_severity: Option<SeverityArg>,

    /// Verify targets and report counts without modifying files or writing WAL events.
    #[arg(long)]
    pub dry_run: bool,

    /// Write masked copy to file (single --object) or directory (batch scan).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Atomically overwrite source file(s) in place and append `RemediationEvent` to WAL.
    #[arg(long)]
    pub in_place: bool,

    /// Create a backup copy with this extension before overwriting (only valid with `--in-place`).
    #[arg(
        long,
        requires = "in_place",
        conflicts_with_all = ["dry_run", "out"],
        value_name = "EXT"
    )]
    pub backup_ext: Option<String>,

    /// Write masked copies locally into `<DIR>` if remote `--in-place` write-back is unsupported or denied (only valid with `--in-place`).
    #[arg(
        long,
        requires = "in_place",
        conflicts_with_all = ["dry_run", "out"],
        value_name = "DIR"
    )]
    pub fallback_out: Option<PathBuf>,

    /// Allow overwriting existing files in `--out` mode (never implies `--allow-break-signatures`).
    #[arg(long)]
    pub force: bool,

    /// Explicitly allow stripping OOXML digital signatures (`_xmlsignatures/`) during masking.
    #[arg(long)]
    pub allow_break_signatures: bool,

    /// Override detector default masking strategy (`full`, `keep-edges`, `redact-label`).
    #[arg(long, value_enum, value_name = "full|keep-edges|redact-label")]
    pub mask_strategy: Option<MaskStrategyArg>,

    /// Override replacement mask character (defaults to `*` when `--mask-strategy` is set).
    #[arg(long, value_name = "CHAR")]
    pub mask_char: Option<char>,

    /// Pack and public key overrides.
    #[command(flatten)]
    pub pack_opts: PackOverrideArgs,
}

#[derive(Debug, Serialize)]
struct MaskObjectJson {
    object_id: u64,
    source_uri: String,
    source_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<String>,
    status: &'static str,
    replaced_count: usize,
    remediation_recorded: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct MaskReportJson {
    scan_ulid: String,
    mode: &'static str,
    masked_objects: usize,
    total_replaced: usize,
    no_match_objects: usize,
    aborted_objects: usize,
    unsupported_sources: usize,
    remediation_events_recorded: usize,
    objects: Vec<MaskObjectJson>,
}

/// Executes `angryscan mask`.
pub fn execute_mask(global: &GlobalArgs, args: &MaskArgs) -> CmdResult {
    let workspace = open_workspace(global, &args.pack_opts, None, false)?;
    let localizer = workspace.localizer();
    let mask_svc = workspace.mask_service();

    let mode = if args.dry_run {
        MaskMode::DryRun
    } else if let Some(out_path) = &args.out {
        MaskMode::Out {
            path: out_path.clone(),
            force: args.force,
        }
    } else {
        if args.backup_ext.is_some() {
            eprintln!(
                "warning: --backup-ext creates backup files that retain unmasked plaintext PII"
            );
        }
        MaskMode::InPlace {
            backup_ext: args.backup_ext.clone(),
            fallback_out: args.fallback_out.clone(),
        }
    };

    let mut options = MaskRequestOptions::new(mode);
    options.strip_digital_signatures = args.allow_break_signatures;
    options.detector_keys.clone_from(&args.detector);
    options.severities = expand_min_severity(args.min_severity);
    options.object_ids.clone_from(&args.object);
    options.uris.clone_from(&args.uri);
    options.mask_config = build_mask_config(args.mask_strategy, args.mask_char);
    options.mask_char_override = args.mask_char;

    let report = if args.object.len() == 1 && args.uri.is_empty() {
        let obj_res = mask_svc
            .mask_object_in_scan(&args.scan, args.object[0], &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer.as_ref()))?;
        single_result_to_report(&args.scan, options.mode, obj_res)
    } else {
        mask_svc
            .mask_scan(&args.scan, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer.as_ref()))?
    };

    emit_mask_stderr_diagnostics(&report, localizer.as_ref());

    if global.json {
        print_mask_json(&report)?;
    } else {
        print_mask_text(&report);
    }

    if report.aborted_objects > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn expand_min_severity(min: Option<SeverityArg>) -> Vec<Severity> {
    let Some(min_sev) = min.map(Severity::from) else {
        return Vec::new();
    };
    [
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ]
    .into_iter()
    .filter(|sev| *sev >= min_sev)
    .collect()
}

fn build_mask_config(
    strategy: Option<MaskStrategyArg>,
    mask_char: Option<char>,
) -> Option<MaskConfig> {
    let strategy = strategy?;
    let ch = mask_char.unwrap_or('*');
    Some(match strategy {
        MaskStrategyArg::Full => MaskConfig::redact(ch),
        MaskStrategyArg::KeepEdges => MaskConfig::preserve_format(2, 2, ch),
        MaskStrategyArg::RedactLabel => MaskConfig::redact_label(),
    })
}

fn single_result_to_report(
    scan_ulid: &str,
    mode: MaskMode,
    obj_res: MaskObjectResult,
) -> MaskScanReport {
    let mut masked_objects = 0usize;
    let mut total_replaced = 0usize;
    let mut no_match_objects = 0usize;
    let mut aborted_objects = 0usize;
    let mut unsupported_sources = 0usize;
    let remediation_events_recorded = usize::from(obj_res.remediation_recorded);

    match &obj_res.disposition {
        MaskObjectDisposition::NoMatches => no_match_objects = 1,
        MaskObjectDisposition::UnsupportedSource { .. } => unsupported_sources = 1,
        MaskObjectDisposition::Processed(MaskOutcome::Masked { replaced_count, .. }) => {
            masked_objects = 1;
            total_replaced = *replaced_count;
        }
        MaskObjectDisposition::Processed(_) => aborted_objects = 1,
    }

    MaskScanReport {
        scan_ulid: scan_ulid.to_owned(),
        mode,
        objects: vec![obj_res],
        masked_objects,
        total_replaced,
        no_match_objects,
        aborted_objects,
        unsupported_sources,
        remediation_events_recorded,
    }
}

fn emit_mask_stderr_diagnostics(report: &MaskScanReport, localizer: &ads_app::Localizer) {
    let mut emitted_sig_hint = false;
    for obj in &report.objects {
        match &obj.disposition {
            MaskObjectDisposition::Processed(MaskOutcome::Masked {
                resolved_path,
                warnings,
                ..
            }) => {
                for warning in warnings {
                    eprintln!(
                        "warning: {} ({})",
                        format_warning(warning),
                        resolved_path.display()
                    );
                }
            }
            MaskObjectDisposition::Processed(MaskOutcome::AbortedDigitallySigned)
                if !emitted_sig_hint =>
            {
                eprintln!("{}", localizer.t("cli-hint-allow-break-signatures"));
                emitted_sig_hint = true;
            }
            _ => {}
        }
    }
}

fn format_warning(warning: &MaskWarning) -> String {
    match warning {
        MaskWarning::BackupContainsRawPii { backup_path } => format!(
            "backup '{}' contains unmasked raw PII",
            backup_path.display()
        ),
        MaskWarning::FallbackWrittenLocally { output_path } => format!(
            "remote write-back unavailable; masked copy written locally to '{}'",
            output_path.display()
        ),
        MaskWarning::SharedStringStillReferenced {
            shared_string_index,
            remaining_refs,
        } => format!(
            "shared string #{shared_string_index} still referenced ({remaining_refs} remaining)"
        ),
        MaskWarning::PivotCacheModified { part_path } => {
            format!("pivot cache part '{part_path}' modified")
        }
        MaskWarning::TrackedChangesModified { part_path } => {
            format!("tracked changes part '{part_path}' modified")
        }
        MaskWarning::DigitalSignatureStripped => {
            String::from("DigitalSignatureStripped: OOXML digital signature was stripped")
        }
        MaskWarning::SharedHyperlinkRewritten {
            part_path,
            old_rel_id,
            new_rel_id,
        } => format!("shared hyperlink {old_rel_id} -> {new_rel_id} rewritten in '{part_path}'"),
    }
}

fn mode_label(mode: &MaskMode) -> &'static str {
    match mode {
        MaskMode::DryRun => "dry-run",
        MaskMode::Out { .. } => "out",
        MaskMode::InPlace { .. } => "in-place",
    }
}

fn outcome_parts(
    disposition: &MaskObjectDisposition,
) -> (&'static str, usize, Vec<String>, Option<String>) {
    match disposition {
        MaskObjectDisposition::NoMatches => ("no_matches", 0, Vec::new(), None),
        MaskObjectDisposition::UnsupportedSource { reason, .. } => {
            ("unsupported_source", 0, Vec::new(), Some(reason.clone()))
        }
        MaskObjectDisposition::Processed(outcome) => match outcome {
            MaskOutcome::Masked {
                replaced_count,
                warnings,
                ..
            } => (
                "masked",
                *replaced_count,
                warnings.iter().map(format_warning).collect(),
                None,
            ),
            MaskOutcome::UnsupportedLocator => ("unsupported_locator", 0, Vec::new(), None),
            MaskOutcome::UnsupportedDetector => ("unsupported_detector", 0, Vec::new(), None),
            MaskOutcome::DetectorNotFound => ("detector_not_found", 0, Vec::new(), None),
            MaskOutcome::AbortedKeyUnavailable => ("aborted_key_unavailable", 0, Vec::new(), None),
            MaskOutcome::AbortedMultiplyLinked => ("aborted_multiply_linked", 0, Vec::new(), None),
            MaskOutcome::AbortedOverlappingLocators => {
                ("aborted_overlapping_locators", 0, Vec::new(), None)
            }
            MaskOutcome::AbortedSourceModified => ("aborted_source_modified", 0, Vec::new(), None),
            MaskOutcome::AbortedUnverifiedPlugin => {
                ("aborted_unverified_plugin", 0, Vec::new(), None)
            }
            MaskOutcome::AbortedUnverifiable => ("aborted_unverifiable", 0, Vec::new(), None),
            MaskOutcome::AbortedReadOnly => ("aborted_read_only", 0, Vec::new(), None),
            MaskOutcome::AbortedFileLocked => ("aborted_file_locked", 0, Vec::new(), None),
            MaskOutcome::AbortedEncodingUnmappable {
                encoding,
                mask_char,
            } => (
                "aborted_encoding_unmappable",
                0,
                Vec::new(),
                Some(format!("cannot encode '{mask_char}' in {encoding}")),
            ),
            MaskOutcome::AbortedBackupExists { backup_path } => (
                "aborted_backup_exists",
                0,
                Vec::new(),
                Some(backup_path.display().to_string()),
            ),
            MaskOutcome::AbortedOutputExists { output_path } => (
                "aborted_output_exists",
                0,
                Vec::new(),
                Some(output_path.display().to_string()),
            ),
            MaskOutcome::AbortedInvalidOptions(msg) => {
                ("aborted_invalid_options", 0, Vec::new(), Some(msg.clone()))
            }
            MaskOutcome::AbortedCsvDelimiterInjection => {
                ("aborted_csv_delimiter_injection", 0, Vec::new(), None)
            }
            MaskOutcome::AbortedDigitallySigned => {
                ("aborted_digitally_signed", 0, Vec::new(), None)
            }
            MaskOutcome::AbortedUnsupportedCachedData(msg) => (
                "aborted_unsupported_cached_data",
                0,
                Vec::new(),
                Some(msg.clone()),
            ),
            MaskOutcome::AbortedTrackedChanges(msg) => {
                ("aborted_tracked_changes", 0, Vec::new(), Some(msg.clone()))
            }
            MaskOutcome::AbortedUnsupportedAlternateContent(msg) => (
                "aborted_unsupported_alternate_content",
                0,
                Vec::new(),
                Some(msg.clone()),
            ),
            MaskOutcome::UnsupportedEncryptedContainer => {
                ("unsupported_encrypted_container", 0, Vec::new(), None)
            }
            MaskOutcome::UnsupportedFormulaCell => {
                ("unsupported_formula_cell", 0, Vec::new(), None)
            }
            MaskOutcome::AbortedTruncatedForHmac => {
                ("aborted_truncated_for_hmac", 0, Vec::new(), None)
            }
            MaskOutcome::IoError(msg) => ("io_error", 0, Vec::new(), Some(msg.clone())),
        },
    }
}

fn print_mask_json(report: &MaskScanReport) -> Result<(), Box<dyn Error>> {
    let objects = report
        .objects
        .iter()
        .map(|obj| {
            let (status, replaced_count, warnings, detail) = outcome_parts(&obj.disposition);
            MaskObjectJson {
                object_id: obj.object_id,
                source_uri: obj.source_uri.clone(),
                source_path: obj.source_path.display().to_string(),
                output_path: obj.output_path.as_ref().map(|p| p.display().to_string()),
                status,
                replaced_count,
                remediation_recorded: obj.remediation_recorded,
                warnings,
                detail,
            }
        })
        .collect();

    let payload = MaskReportJson {
        scan_ulid: report.scan_ulid.clone(),
        mode: mode_label(&report.mode),
        masked_objects: report.masked_objects,
        total_replaced: report.total_replaced,
        no_match_objects: report.no_match_objects,
        aborted_objects: report.aborted_objects,
        unsupported_sources: report.unsupported_sources,
        remediation_events_recorded: report.remediation_events_recorded,
        objects,
    };
    print_json(&payload)
}

fn print_mask_text(report: &MaskScanReport) {
    println!(
        "mask scan={} mode={} masked_objects={} total_replaced={} no_match={} aborted={} unsupported_sources={} remediation_events={}",
        report.scan_ulid,
        mode_label(&report.mode),
        report.masked_objects,
        report.total_replaced,
        report.no_match_objects,
        report.aborted_objects,
        report.unsupported_sources,
        report.remediation_events_recorded
    );
    for obj in &report.objects {
        let (status, replaced_count, _, detail) = outcome_parts(&obj.disposition);
        let out_str = obj
            .output_path
            .as_ref()
            .map_or_else(String::new, |p| format!(" -> {}", p.display()));
        let detail_str = detail.map_or_else(String::new, |d| format!(" ({d})"));
        let display_target = if obj.source_path.as_os_str().is_empty() {
            obj.source_uri.as_str().to_owned()
        } else {
            obj.source_path.display().to_string()
        };
        println!(
            "  object={} status={status} replaced={replaced_count} remediation={} {display_target}{out_str}{detail_str}",
            obj.object_id, obj.remediation_recorded,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ads_app::{MaskObjectDisposition, MaskOutcome, MaskWarning};
    use clap::Parser;

    use crate::commands::{Cli, TopCommand};

    use super::{format_warning, outcome_parts};

    #[test]
    fn fallback_out_requires_in_place_and_conflicts_with_dry_run_and_out() {
        assert!(
            Cli::try_parse_from([
                "angryscan",
                "mask",
                "--scan",
                "01TEST00000000000000000000",
                "--dry-run",
                "--fallback-out",
                "/tmp/fallback",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "angryscan",
                "mask",
                "--scan",
                "01TEST00000000000000000000",
                "--out",
                "/tmp/out",
                "--fallback-out",
                "/tmp/fallback",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "angryscan",
                "mask",
                "--scan",
                "01TEST00000000000000000000",
                "--fallback-out",
                "/tmp/fallback",
            ])
            .is_err()
        );

        let parsed = Cli::try_parse_from([
            "angryscan",
            "mask",
            "--scan",
            "01TEST00000000000000000000",
            "--in-place",
            "--fallback-out",
            "/tmp/fallback",
        ])
        .expect("mask --in-place --fallback-out must parse");
        match parsed.command {
            TopCommand::Mask(args) => {
                assert!(args.in_place);
                assert_eq!(args.fallback_out, Some(PathBuf::from("/tmp/fallback")));
            }
            other => panic!("expected Mask command, got {other:?}"),
        }
    }

    #[test]
    fn format_warning_and_outcome_parts_render_fallback_written_locally() {
        let out_path = PathBuf::from("/tmp/fallback/s3_bucket/secret.txt");
        let warning = MaskWarning::FallbackWrittenLocally {
            output_path: out_path.clone(),
        };
        let rendered = format_warning(&warning);
        assert!(rendered.contains("masked copy written locally"));
        assert!(rendered.contains("/tmp/fallback/s3_bucket/secret.txt"));

        let (status, replaced, warnings, detail) =
            outcome_parts(&MaskObjectDisposition::Processed(MaskOutcome::Masked {
                resolved_path: out_path,
                replaced_count: 2,
                used_streaming_pass: false,
                new_fingerprint: ads_types::SourceFingerprint::default(),
                warnings: vec![warning],
            }));
        assert_eq!(status, "masked");
        assert_eq!(replaced, 2);
        assert_eq!(warnings, vec![rendered]);
        assert!(detail.is_none());
    }
}

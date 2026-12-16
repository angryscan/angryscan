//! `angryscan reveal` command definition and execution over `ads_app::RevealContextService`.

use std::borrow::Cow;
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use ads_app::{
    AppError, ContextDisplayMode, FindingRecord, ObjectFilter, ObjectPageRequest,
    ObjectScanSummary, ObjectSort, RevealContextOptions, RevealContextOutcome, ScanView, Severity,
    SpanVerifyStatus, parse_file_uri_to_path,
};
use ads_reveal::{DEFAULT_CONTEXT_RADIUS_CHARS, ResolvedContextMeta};
use clap::{ArgGroup, Args, ValueEnum};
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
#[command(group(
    ArgGroup::new("target")
        .required(true)
        .multiple(false)
        .args(["object", "uri"])
))]
pub struct RevealArgs {
    /// Scan ULID identifier.
    #[arg(long, value_name = "SCAN_ULID")]
    pub scan: String,

    /// Runtime object ID within the scan.
    #[arg(long, value_name = "OBJECT_ID")]
    pub object: Option<u64>,

    /// Canonical source URI or local filesystem path within the scan.
    #[arg(long, value_name = "URI")]
    pub uri: Option<String>,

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

/// JSON DTO for structural locator metadata emitted by `angryscan reveal --json`.
#[derive(Debug, Serialize)]
pub struct RevealMetadataJson<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    table: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    row_locator: Option<&'a str>,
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
            schema: meta.schema.as_deref(),
            table: meta.table.as_deref(),
            row_locator: meta.row_locator.as_deref(),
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

const URI_LOOKUP_PAGE_SIZE: usize = 512;

/// Executes `angryscan reveal`.
pub fn execute_reveal(global: &GlobalArgs, args: &RevealArgs) -> CmdResult {
    let workspace = open_workspace(global, &args.pack_opts, None, false)?;
    let localizer = workspace.localizer();

    let (mode, radius, show_context) = resolve_mode_and_radius(args);
    let options = RevealContextOptions {
        mode,
        context_radius_chars: radius,
        ..RevealContextOptions::default()
    };

    let view = workspace.scan_view();
    let reveal_svc = workspace.reveal_service();
    let (object_id, summary) = resolve_target_object(
        &view,
        &args.scan,
        args.object,
        args.uri.as_deref(),
        localizer,
    )?;
    let all_findings = view
        .object_findings(&args.scan, object_id)
        .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

    let targets: Vec<(usize, &FindingRecord)> = match args.finding {
        Some(idx) => {
            let Some(finding) = all_findings.get(idx) else {
                return Err(localize_and_emit_app_hint(
                    AppError::InvalidInput(format!(
                        "finding index {idx} out of bounds (object {object_id} has {} findings)",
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

        for (idx, finding) in targets {
            let outcome = if finding.detector_key.is_empty() {
                reveal_svc.reveal_finding_in_scan(&args.scan, object_id, finding, &options)
            } else {
                reveal_svc.reveal_finding_for_source(
                    &summary.uri,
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
            .reveal_finding_in_scan(&args.scan, object_id, finding, &options)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;
        if !matches!(outcome, RevealContextOutcome::Revealed { .. }) {
            had_failure = true;
        }
        entries.push((idx, finding, outcome));
    }

    if global.json {
        print_reveal_json(&args.scan, object_id, &entries)?;
    } else {
        print_reveal_text(&args.scan, object_id, show_context, &entries);
    }

    if had_failure {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn resolve_target_object(
    view: &ScanView<'_>,
    scan_ulid: &str,
    object: Option<u64>,
    uri: Option<&str>,
    localizer: &ads_app::Localizer,
) -> Result<(u64, ObjectScanSummary), Box<dyn Error>> {
    if let Some(object_id) = object {
        let summary = view
            .object_summary(scan_ulid, object_id)
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?
            .ok_or_else(|| {
                localize_and_emit_app_hint(
                    AppError::ObjectNotFound {
                        scan_ulid: scan_ulid.to_owned(),
                        object_id,
                    },
                    localizer,
                )
            })?;
        return Ok((object_id, summary));
    }

    let Some(raw_uri) = uri else {
        return Err(localize_and_emit_app_hint(
            AppError::InvalidInput(String::from("either --object or --uri must be provided")),
            localizer,
        ));
    };

    if raw_uri.is_empty() {
        eprintln!("object URI '{raw_uri}' not found in scan '{scan_ulid}'");
        return Err(localize_and_emit_app_hint(
            AppError::ObjectNotFound {
                scan_ulid: scan_ulid.to_owned(),
                object_id: 0,
            },
            localizer,
        ));
    }

    let canonical_uri = canonicalize_uri_for_lookup(raw_uri);
    let mut candidates: Vec<&str> = Vec::with_capacity(2);
    if let Some(canonical) = canonical_uri.as_deref()
        && !canonical.is_empty()
    {
        candidates.push(canonical);
    }
    if !candidates.contains(&raw_uri) {
        candidates.push(raw_uri);
    }

    for candidate in candidates {
        if let Some(found) = find_object_by_exact_uri(view, scan_ulid, candidate, localizer)? {
            return Ok(found);
        }
    }

    eprintln!("object URI '{raw_uri}' not found in scan '{scan_ulid}'");
    Err(localize_and_emit_app_hint(
        AppError::ObjectNotFound {
            scan_ulid: scan_ulid.to_owned(),
            object_id: 0,
        },
        localizer,
    ))
}

fn find_object_by_exact_uri(
    view: &ScanView<'_>,
    scan_ulid: &str,
    candidate_uri: &str,
    localizer: &ads_app::Localizer,
) -> Result<Option<(u64, ObjectScanSummary)>, Box<dyn Error>> {
    let mut offset = 0usize;
    loop {
        let page = view
            .query_objects(
                scan_ulid,
                &ObjectPageRequest {
                    filter: ObjectFilter {
                        uri_substring: Some(candidate_uri.to_owned()),
                        ..ObjectFilter::default()
                    },
                    sort: ObjectSort::ObjectIdAsc,
                    offset,
                    limit: URI_LOOKUP_PAGE_SIZE,
                    anchor_object_id: None,
                    include_facets: false,
                },
            )
            .map_err(|err| localize_and_emit_app_hint(err, localizer))?;

        if let Some(row) = page.rows.iter().find(|row| row.uri == candidate_uri) {
            let summary = view
                .object_summary(scan_ulid, row.object_id)
                .map_err(|err| localize_and_emit_app_hint(err, localizer))?
                .ok_or_else(|| {
                    localize_and_emit_app_hint(
                        AppError::ObjectNotFound {
                            scan_ulid: scan_ulid.to_owned(),
                            object_id: row.object_id,
                        },
                        localizer,
                    )
                })?;
            return Ok(Some((row.object_id, summary)));
        }

        offset = offset.saturating_add(page.rows.len());
        if page.rows.is_empty() || u64::try_from(offset).unwrap_or(u64::MAX) >= page.total_matches {
            break;
        }
    }
    Ok(None)
}

fn canonicalize_uri_for_lookup(raw_uri: &str) -> Option<String> {
    if raw_uri.starts_with("file://") {
        let parsed = parse_file_uri_to_path(raw_uri).ok()?;
        let abs = std::path::absolute(&parsed).unwrap_or(parsed);
        return Some(path_to_file_uri(&abs));
    }
    if raw_uri.contains("://") {
        return None;
    }
    let path = Path::new(raw_uri);
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    Some(path_to_file_uri(&abs))
}

fn path_to_file_uri(abs_path: &Path) -> String {
    let raw = abs_path.to_string_lossy();
    let (stripped, convert_backslash) = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!("file://{}", unc.replace('\\', "/"));
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        (rest, true)
    } else {
        (raw.as_ref(), cfg!(windows))
    };

    let slash: Cow<'_, str> = if convert_backslash && stripped.contains('\\') {
        Cow::Owned(stripped.replace('\\', "/"))
    } else {
        Cow::Borrowed(stripped)
    };

    if let Some(unc) = slash.strip_prefix("//") {
        format!("file://{unc}")
    } else if slash.starts_with('/') {
        format!("file://{slash}")
    } else {
        format!("file:///{slash}")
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
    scan_ulid: &str,
    object_id: u64,
    show_context: bool,
    entries: &[(usize, &FindingRecord, RevealContextOutcome)],
) {
    if entries.is_empty() {
        println!("no findings for object {object_id} in scan {scan_ulid}");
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
                metadata,
            } => {
                println!(
                    "[finding #{idx}] detector={} severity={} verify={} mode={} preview={masked_preview}",
                    finding.detector_key,
                    finding.severity,
                    verify_status_label(*status),
                    context_mode_label(*mode),
                );
                if metadata.schema.is_some()
                    || metadata.table.is_some()
                    || metadata.row_locator.is_some()
                {
                    let mut parts = Vec::new();
                    if let Some(schema) = &metadata.schema {
                        parts.push(format!("schema={schema}"));
                    }
                    if let Some(table) = &metadata.table {
                        parts.push(format!("table={table}"));
                    }
                    if let Some(row_locator) = &metadata.row_locator {
                        parts.push(format!("row_locator={row_locator}"));
                    }
                    if let Some(col) = &metadata.column_name {
                        parts.push(format!("column={col}"));
                    }
                    println!("  location: {}", parts.join(" "));
                }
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

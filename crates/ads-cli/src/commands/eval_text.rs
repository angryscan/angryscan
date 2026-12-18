//! Hidden ephemeral `angryscan eval-text` command for Boundary 1 JSONL evaluation
//! (zero `.angryscan` workspace/KeyStore footprint, verified packs + plugins, `ads-capi` parity).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, File};
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use ads_detect::{
    AnalyzerBackend, CalibrationCandidate, DetectError, DetectionPlan, DetectionScratch, Finding,
    PlanOptions, RecordField, ScanProfile, ScratchBudget, scan_record_candidates_with_analyzers,
    scan_record_with_analyzers, scan_text_candidates_with_analyzers, scan_text_with_analyzers,
};
use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_pack::{
    Pack, PackLoadLimits, PackSourceKind, TrustStore, parse_pubkey_hex, parse_pubkeys_text,
};
use ads_plugin::{
    AnalyzerManifestMetadata, ConfigSchema, ExecutionMode, ExecutionPolicy, PluginIsolation,
    PluginKind, PluginManifest, RegistryTrustStore, select_execution_mode_with_policy,
};
use ads_plugin_runtime::{
    AnalyzerLaunchMode, LazyVerifiedInstalledModule, OutOfProcessPoolConfig, PluginAnalyzerAdapter,
    PluginAnalyzerConfig, WasmSandboxConfig, current_native_target_triple,
    verify_installed_module_dir_lazy,
};
use ads_types::{DetectorId, FindingFlags, PluginFaultSummary, Severity};
use ads_validate::ValidatorStrength;
use clap::{Args, ValueEnum};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::commands::common::{CmdResult, GlobalArgs, SimpleError};
use crate::commands::scan::EXIT_OK;

const WASM_TARGET_TRIPLE: &str = "wasm32-wasip2";
const MAX_META_BYTES: usize = 1024 * 1024;
const DEFAULT_EVAL_SCRATCH_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_FALLBACK_CHUNK_BYTES: usize = 256 * 1024;
const DEFAULT_FALLBACK_OVERLAP_BYTES: usize = 4096;
const MIN_FALLBACK_CHUNK_BYTES: usize = 64;

/// Profile selector for `angryscan eval-text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum EvalProfileArg {
    /// Evaluate only `ScanProfile::Balanced`.
    #[default]
    Balanced,
    /// Evaluate only `ScanProfile::HighRecall`.
    #[value(name = "high_recall", alias = "high-recall")]
    HighRecall,
    /// Evaluate both `Balanced` and `HighRecall` per document.
    Both,
}

/// Arguments for hidden ephemeral `angryscan eval-text`.
#[derive(Debug, Args)]
pub struct EvalTextArgs {
    /// Directory containing `.adspack` files (or a single `.adspack` file).
    #[arg(long = "packs-dir", value_name = "DIR")]
    pub packs_dir: PathBuf,

    /// Ed25519 public key (64-hex string, `.pub` file, or directory of `.pub` files) for packs.
    #[arg(long = "pubkey", action = clap::ArgAction::Append, value_name = "PATH_OR_HEX")]
    pub pubkeys: Vec<String>,

    /// Unpacked installed plugin module directory (or parent directory of module directories).
    #[arg(long = "plugin-dir", action = clap::ArgAction::Append, value_name = "DIR")]
    pub plugin_dirs: Vec<PathBuf>,

    /// Ed25519 public key (64-hex string, `.pub` file, or directory of `.pub` files) for plugins.
    #[arg(long = "plugin-pubkey", action = clap::ArgAction::Append, value_name = "PATH_OR_HEX")]
    pub plugin_pubkeys: Vec<String>,

    /// Per-plugin JSON configuration override (`<plugin_id>=<json>`, repeatable).
    #[arg(long = "plugin-config", action = clap::ArgAction::Append, value_name = "PLUGIN_ID=JSON")]
    pub plugin_configs: Vec<String>,

    /// Detection scoring profile (`balanced`, `high_recall`, or `both`).
    #[arg(long, value_enum, default_value_t = EvalProfileArg::Balanced)]
    pub profile: EvalProfileArg,

    /// Include `candidates: Vec<CalibrationCandidate>` in output JSONL.
    #[arg(long)]
    pub scores: bool,

    /// Disable loading and running external analyzer plugins (pure-Rust parity mode).
    #[arg(long)]
    pub no_analyzers: bool,

    /// Maximum per-scan scratch budget in bytes (default: 64 MiB, matching `eval_boundary1.py`).
    #[arg(long = "max-scratch-bytes", default_value_t = DEFAULT_EVAL_SCRATCH_MAX_BYTES, value_name = "BYTES")]
    pub max_scratch_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct EvalDocInput {
    doc_id: String,
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    fields: Option<Vec<EvalFieldInput>>,
}

fn default_mode() -> String {
    String::from("text")
}

#[derive(Debug, Deserialize)]
struct EvalFieldInput {
    name: String,
    value: String,
}

#[derive(Debug, Clone, Serialize)]
struct EvalFindingJson {
    detector_key: String,
    detector_id: DetectorId,
    field_index: Option<u32>,
    start: usize,
    end: usize,
    confidence_bp: u16,
    severity: Severity,
    flags: FindingFlags,
    validator_strength: ValidatorStrength,
}

impl From<&Finding> for EvalFindingJson {
    fn from(f: &Finding) -> Self {
        Self {
            detector_key: f.detector_key.clone(),
            detector_id: f.detector_id,
            field_index: f.field_index,
            start: f.start,
            end: f.end,
            confidence_bp: f.confidence_bp,
            severity: f.severity,
            flags: f.flags,
            validator_strength: f.validator_strength,
        }
    }
}

#[derive(Debug, Serialize)]
struct EvalProfileOutput {
    findings: Vec<EvalFindingJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidates: Option<Vec<CalibrationCandidate>>,
}

#[derive(Debug, Serialize)]
struct EvalDocOutput {
    doc_id: String,
    scan_ns: u64,
    chunk_fallback: bool,
    resource_limit: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    balanced: Option<EvalProfileOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    high_recall: Option<EvalProfileOutput>,
    plugin_faults: Vec<PluginFaultSummary>,
}

#[derive(Debug, Serialize)]
struct EvalSummaryOutput {
    #[serde(rename = "type")]
    record_type: &'static str,
    ru_maxrss_kib: u64,
    docs: u64,
}

/// Executes hidden ephemeral `angryscan eval-text`.
pub fn execute_eval_text(global: &GlobalArgs, args: &EvalTextArgs) -> CmdResult {
    let packs = load_ephemeral_packs(&args.packs_dir, &args.pubkeys, global.allow_untrusted_packs)?;
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = packs
        .into_iter()
        .map(|pack| (PackSourceKind::External, Arc::new(pack)))
        .collect();
    let plan = DetectionPlan::from_sources_with_options(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
    )?;

    let parsed_configs = parse_plugin_config_args(&args.plugin_configs)?;

    let analyzers: Vec<Arc<dyn AnalyzerBackend>> = if args.no_analyzers {
        Vec::new()
    } else {
        load_ephemeral_analyzers(&args.plugin_dirs, &args.plugin_pubkeys, &parsed_configs)?
    };

    // Preflight initialize all active analyzers before reading stdin.
    for analyzer in &analyzers {
        if let Err(err) = analyzer.ensure_initialized() {
            return Err(Box::new(SimpleError(format!(
                "analyzer '{}' failed initialization: {err}",
                analyzer.backend_id()
            ))));
        }
    }

    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::new(args.max_scratch_bytes)?)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    let mut docs_processed: u64 = 0;

    for (line_no, line_res) in stdin.lock().lines().enumerate() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let doc: EvalDocInput = serde_json::from_str(trimmed).map_err(|err| {
            SimpleError(format!(
                "invalid JSONL input on line {}: {err}",
                line_no + 1
            ))
        })?;

        let out = eval_single_doc(
            &plan,
            &mut scratch,
            &doc,
            args.profile,
            args.scores,
            &analyzers,
        )?;
        serde_json::to_writer(&mut writer, &out)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        docs_processed = docs_processed.saturating_add(1);
    }

    let summary = EvalSummaryOutput {
        record_type: "summary",
        ru_maxrss_kib: read_peak_rss_kib(),
        docs: docs_processed,
    };
    serde_json::to_writer(&mut writer, &summary)?;
    writer.write_all(b"\n")?;
    writer.flush()?;

    Ok(ExitCode::from(EXIT_OK))
}

struct ProfileScanOutcome {
    output: EvalProfileOutput,
    chunk_fallback: bool,
    resource_limit: bool,
}

fn eval_single_doc(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    doc: &EvalDocInput,
    profile_arg: EvalProfileArg,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Result<EvalDocOutput, Box<dyn Error>> {
    let started = Instant::now();
    let mut chunk_fallback = false;
    let mut resource_limit = false;
    let mut plugin_faults: Vec<PluginFaultSummary> = Vec::new();

    let balanced = match profile_arg {
        EvalProfileArg::Balanced | EvalProfileArg::Both => {
            let outcome = eval_doc_for_profile(
                plan,
                scratch,
                doc,
                ScanProfile::Balanced,
                include_scores,
                analyzers,
                &mut plugin_faults,
            )?;
            chunk_fallback |= outcome.chunk_fallback;
            resource_limit |= outcome.resource_limit;
            Some(outcome.output)
        }
        EvalProfileArg::HighRecall => None,
    };

    let high_recall = match profile_arg {
        EvalProfileArg::HighRecall | EvalProfileArg::Both => {
            let outcome = eval_doc_for_profile(
                plan,
                scratch,
                doc,
                ScanProfile::HighRecall,
                include_scores,
                analyzers,
                &mut plugin_faults,
            )?;
            chunk_fallback |= outcome.chunk_fallback;
            resource_limit |= outcome.resource_limit;
            Some(outcome.output)
        }
        EvalProfileArg::Balanced => None,
    };

    let scan_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    Ok(EvalDocOutput {
        doc_id: doc.doc_id.clone(),
        scan_ns,
        chunk_fallback,
        resource_limit,
        balanced,
        high_recall,
        plugin_faults,
    })
}

fn eval_doc_for_profile(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    doc: &EvalDocInput,
    profile: ScanProfile,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    faults: &mut Vec<PluginFaultSummary>,
) -> Result<ProfileScanOutcome, Box<dyn Error>> {
    match doc.mode.as_str() {
        "text" => {
            let text = doc.text.as_deref().unwrap_or("");
            match scan_text_once(
                plan,
                scratch,
                text,
                profile,
                include_scores,
                analyzers,
                faults,
            ) {
                Ok(output) => Ok(ProfileScanOutcome {
                    output,
                    chunk_fallback: false,
                    resource_limit: false,
                }),
                Err(DetectError::ScratchLimitExceeded { .. }) => {
                    match scan_text_chunked(
                        plan,
                        scratch,
                        text,
                        profile,
                        include_scores,
                        analyzers,
                        faults,
                    ) {
                        Ok(output) => Ok(ProfileScanOutcome {
                            output,
                            chunk_fallback: true,
                            resource_limit: false,
                        }),
                        Err(DetectError::ScratchLimitExceeded { .. }) => Ok(ProfileScanOutcome {
                            output: EvalProfileOutput {
                                findings: Vec::new(),
                                candidates: include_scores.then(Vec::new),
                            },
                            chunk_fallback: true,
                            resource_limit: true,
                        }),
                        Err(err) => Err(Box::new(err)),
                    }
                }
                Err(err) => Err(Box::new(err)),
            }
        }
        "record" => {
            let raw_fields = doc.fields.as_deref().unwrap_or(&[]);
            let rec_fields: Vec<RecordField<'_>> = raw_fields
                .iter()
                .map(|f| RecordField {
                    name: f.name.as_str(),
                    value: f.value.as_str(),
                })
                .collect();
            match scan_record_once(
                plan,
                scratch,
                &rec_fields,
                profile,
                include_scores,
                analyzers,
                faults,
            ) {
                Ok(output) => Ok(ProfileScanOutcome {
                    output,
                    chunk_fallback: false,
                    resource_limit: false,
                }),
                Err(DetectError::ScratchLimitExceeded { .. }) => {
                    match scan_record_chunked(
                        plan,
                        scratch,
                        &rec_fields,
                        profile,
                        include_scores,
                        analyzers,
                        faults,
                    ) {
                        Ok(output) => Ok(ProfileScanOutcome {
                            output,
                            chunk_fallback: true,
                            resource_limit: false,
                        }),
                        Err(DetectError::ScratchLimitExceeded { .. }) => Ok(ProfileScanOutcome {
                            output: EvalProfileOutput {
                                findings: Vec::new(),
                                candidates: include_scores.then(Vec::new),
                            },
                            chunk_fallback: true,
                            resource_limit: true,
                        }),
                        Err(err) => Err(Box::new(err)),
                    }
                }
                Err(err) => Err(Box::new(err)),
            }
        }
        other => Err(Box::new(SimpleError(format!(
            "unsupported eval-text document mode '{other}' (expected 'text' or 'record')"
        )))),
    }
}

fn scan_text_once(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    faults: &mut Vec<PluginFaultSummary>,
) -> Result<EvalProfileOutput, DetectError> {
    if include_scores {
        let out =
            scan_text_candidates_with_analyzers(plan, scratch, text, profile, None, analyzers)?;
        merge_faults(faults, out.plugin_faults);
        Ok(EvalProfileOutput {
            findings: out.findings.iter().map(EvalFindingJson::from).collect(),
            candidates: Some(out.candidates),
        })
    } else {
        let out = scan_text_with_analyzers(plan, scratch, text, profile, None, analyzers)?;
        merge_faults(faults, out.plugin_faults);
        Ok(EvalProfileOutput {
            findings: out.findings.iter().map(EvalFindingJson::from).collect(),
            candidates: None,
        })
    }
}

fn scan_record_once(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    faults: &mut Vec<PluginFaultSummary>,
) -> Result<EvalProfileOutput, DetectError> {
    if include_scores {
        let out =
            scan_record_candidates_with_analyzers(plan, scratch, fields, profile, None, analyzers)?;
        merge_faults(faults, out.plugin_faults);
        Ok(EvalProfileOutput {
            findings: out.findings.iter().map(EvalFindingJson::from).collect(),
            candidates: Some(out.candidates),
        })
    } else {
        let out = scan_record_with_analyzers(plan, scratch, fields, profile, None, analyzers)?;
        merge_faults(faults, out.plugin_faults);
        Ok(EvalProfileOutput {
            findings: out.findings.iter().map(EvalFindingJson::from).collect(),
            candidates: None,
        })
    }
}

fn align_utf8_left(text: &str, idx: usize) -> usize {
    let mut pos = idx.min(text.len());
    while pos > 0 && !text.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn align_utf8_right(text: &str, idx: usize) -> usize {
    let mut pos = idx.min(text.len());
    while pos < text.len() && !text.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

/// Computes `(core_start, core_end, win_start, win_end)` UTF-8 overlapping windows matching
/// `eval_boundary1.py::compute_utf8_overlap_windows`.
fn compute_utf8_overlap_windows(
    text: &str,
    chunk_bytes: usize,
    overlap_bytes: usize,
) -> Vec<(usize, usize, usize, usize)> {
    let n = text.len();
    if n == 0 {
        return vec![(0, 0, 0, 0)];
    }
    let step = chunk_bytes.max(1);
    let mut windows = Vec::new();
    let mut pos = 0usize;
    while pos < n {
        let mut core_end = align_utf8_right(text, pos.saturating_add(step).min(n));
        if core_end <= pos {
            core_end = align_utf8_right(text, pos.saturating_add(1).min(n));
        }
        let win_start = if pos == 0 {
            0
        } else {
            align_utf8_left(text, pos.saturating_sub(overlap_bytes))
        };
        let win_end = if core_end == n {
            n
        } else {
            align_utf8_right(text, core_end.saturating_add(overlap_bytes).min(n))
        };
        windows.push((pos, core_end, win_start, win_end));
        pos = core_end;
    }
    windows
}

fn scan_text_chunked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    text: &str,
    profile: ScanProfile,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    faults: &mut Vec<PluginFaultSummary>,
) -> Result<EvalProfileOutput, DetectError> {
    let mut chunk_bytes = MIN_FALLBACK_CHUNK_BYTES
        .max(DEFAULT_FALLBACK_CHUNK_BYTES.min((text.len() / 2).max(MIN_FALLBACK_CHUNK_BYTES)));
    loop {
        let overlap = DEFAULT_FALLBACK_OVERLAP_BYTES.min((chunk_bytes / 4).max(32));
        let windows = compute_utf8_overlap_windows(text, chunk_bytes, overlap);
        let mut collected_findings = Vec::new();
        let mut collected_candidates = include_scores.then(Vec::new);
        let mut failed_limit = false;

        for (core_s, core_e, win_s, win_e) in windows {
            match scan_text_once(
                plan,
                scratch,
                &text[win_s..win_e],
                profile,
                include_scores,
                analyzers,
                faults,
            ) {
                Ok(out) => {
                    append_window_output(
                        out,
                        core_s,
                        core_e,
                        win_s,
                        None,
                        &mut collected_findings,
                        collected_candidates.as_mut(),
                    );
                }
                Err(DetectError::ScratchLimitExceeded { .. }) => {
                    failed_limit = true;
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        if !failed_limit {
            return Ok(EvalProfileOutput {
                findings: dedup_findings(collected_findings),
                candidates: collected_candidates.map(dedup_candidates),
            });
        }
        if chunk_bytes <= MIN_FALLBACK_CHUNK_BYTES {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: chunk_bytes,
                limit: scratch.budget().max_bytes(),
            });
        }
        chunk_bytes = (chunk_bytes / 2).max(MIN_FALLBACK_CHUNK_BYTES);
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_single_field_chunked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    orig_field_idx: u32,
    field: RecordField<'_>,
    profile: ScanProfile,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    faults: &mut Vec<PluginFaultSummary>,
) -> Result<EvalProfileOutput, DetectError> {
    let mut chunk_bytes = MIN_FALLBACK_CHUNK_BYTES.max(
        DEFAULT_FALLBACK_CHUNK_BYTES.min((field.value.len() / 2).max(MIN_FALLBACK_CHUNK_BYTES)),
    );
    loop {
        let overlap = DEFAULT_FALLBACK_OVERLAP_BYTES.min((chunk_bytes / 4).max(32));
        let windows = compute_utf8_overlap_windows(field.value, chunk_bytes, overlap);
        let mut collected_findings = Vec::new();
        let mut collected_candidates = include_scores.then(Vec::new);
        let mut failed_limit = false;

        for (core_s, core_e, win_s, win_e) in windows {
            let slice_field = [RecordField {
                name: field.name,
                value: &field.value[win_s..win_e],
            }];
            match scan_record_once(
                plan,
                scratch,
                &slice_field,
                profile,
                include_scores,
                analyzers,
                faults,
            ) {
                Ok(out) => {
                    append_window_output(
                        out,
                        core_s,
                        core_e,
                        win_s,
                        Some(orig_field_idx),
                        &mut collected_findings,
                        collected_candidates.as_mut(),
                    );
                }
                Err(DetectError::ScratchLimitExceeded { .. }) => {
                    failed_limit = true;
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        if !failed_limit {
            return Ok(EvalProfileOutput {
                findings: dedup_findings(collected_findings),
                candidates: collected_candidates.map(dedup_candidates),
            });
        }
        if chunk_bytes <= MIN_FALLBACK_CHUNK_BYTES {
            return Err(DetectError::ScratchLimitExceeded {
                used_or_requested: chunk_bytes,
                limit: scratch.budget().max_bytes(),
            });
        }
        chunk_bytes = (chunk_bytes / 2).max(MIN_FALLBACK_CHUNK_BYTES);
    }
}

fn scan_record_chunked(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    fields: &[RecordField<'_>],
    profile: ScanProfile,
    include_scores: bool,
    analyzers: &[Arc<dyn AnalyzerBackend>],
    faults: &mut Vec<PluginFaultSummary>,
) -> Result<EvalProfileOutput, DetectError> {
    let n = fields.len();
    let mut batch_size = (n / 2).max(1);
    let mut idx = 0usize;
    let mut collected_findings = Vec::new();
    let mut collected_candidates = include_scores.then(Vec::new);

    while idx < n {
        let end = n.min(idx + batch_size);
        let batch = &fields[idx..end];
        match scan_record_once(
            plan,
            scratch,
            batch,
            profile,
            include_scores,
            analyzers,
            faults,
        ) {
            Ok(out) => {
                let base_idx = u32::try_from(idx).unwrap_or(u32::MAX);
                for mut f in out.findings {
                    f.field_index = f.field_index.map(|i| base_idx.saturating_add(i));
                    collected_findings.push(f);
                }
                if let (Some(dst), Some(cands)) = (collected_candidates.as_mut(), out.candidates) {
                    for mut c in cands {
                        c.field_index = c.field_index.map(|i| base_idx.saturating_add(i));
                        dst.push(c);
                    }
                }
                idx = end;
            }
            Err(DetectError::ScratchLimitExceeded { .. }) => {
                if batch_size > 1 {
                    batch_size = (batch_size / 2).max(1);
                } else {
                    let orig_idx = u32::try_from(idx).unwrap_or(u32::MAX);
                    let single = scan_single_field_chunked(
                        plan,
                        scratch,
                        orig_idx,
                        fields[idx],
                        profile,
                        include_scores,
                        analyzers,
                        faults,
                    )?;
                    collected_findings.extend(single.findings);
                    if let (Some(dst), Some(cands)) =
                        (collected_candidates.as_mut(), single.candidates)
                    {
                        dst.extend(cands);
                    }
                    idx += 1;
                }
            }
            Err(err) => return Err(err),
        }
    }

    Ok(EvalProfileOutput {
        findings: dedup_findings(collected_findings),
        candidates: collected_candidates.map(dedup_candidates),
    })
}

fn append_window_output(
    out: EvalProfileOutput,
    core_s: usize,
    core_e: usize,
    win_s: usize,
    override_field_index: Option<u32>,
    dst_findings: &mut Vec<EvalFindingJson>,
    dst_candidates: Option<&mut Vec<CalibrationCandidate>>,
) {
    for mut f in out.findings {
        let abs_s = win_s.saturating_add(f.start);
        let abs_e = win_s.saturating_add(f.end);
        if (core_s <= abs_s && abs_s < core_e) || (core_s == core_e && abs_s == core_s) {
            f.start = abs_s;
            f.end = abs_e;
            if let Some(fi) = override_field_index {
                f.field_index = Some(fi);
            }
            dst_findings.push(f);
        }
    }
    if let (Some(dst), Some(cands)) = (dst_candidates, out.candidates) {
        for mut c in cands {
            let abs_s = win_s.saturating_add(c.start);
            let abs_e = win_s.saturating_add(c.end);
            if (core_s <= abs_s && abs_s < core_e) || (core_s == core_e && abs_s == core_s) {
                c.start = abs_s;
                c.end = abs_e;
                if let Some(fi) = override_field_index {
                    c.field_index = Some(fi);
                }
                dst.push(c);
            }
        }
    }
}

fn dedup_findings(findings: Vec<EvalFindingJson>) -> Vec<EvalFindingJson> {
    let mut best: BTreeMap<(Option<u32>, usize, usize, String), EvalFindingJson> = BTreeMap::new();
    for f in findings {
        let key = (f.field_index, f.start, f.end, f.detector_key.clone());
        match best.get(&key) {
            Some(prev) if prev.confidence_bp >= f.confidence_bp => {}
            _ => {
                best.insert(key, f);
            }
        }
    }
    best.into_values().collect()
}

fn dedup_candidates(candidates: Vec<CalibrationCandidate>) -> Vec<CalibrationCandidate> {
    let mut best: BTreeMap<(Option<u32>, usize, usize, String), CalibrationCandidate> =
        BTreeMap::new();
    for c in candidates {
        let key = (c.field_index, c.start, c.end, c.detector_key.clone());
        let rank = (c.survived_arbitration, c.passed_threshold, c.confidence_bp);
        match best.get(&key) {
            Some(prev)
                if (
                    prev.survived_arbitration,
                    prev.passed_threshold,
                    prev.confidence_bp,
                ) >= rank => {}
            _ => {
                best.insert(key, c);
            }
        }
    }
    best.into_values().collect()
}

fn merge_faults(dst: &mut Vec<PluginFaultSummary>, incoming: Vec<PluginFaultSummary>) {
    for fault in incoming {
        if let Some(existing) = dst.iter_mut().find(|f| f.plugin_id == fault.plugin_id) {
            existing.fault_count = existing.fault_count.max(fault.fault_count);
            existing.disabled_faulted |= fault.disabled_faulted;
            if fault.last_error.is_some() {
                existing.last_error = fault.last_error;
            }
        } else {
            dst.push(fault);
        }
    }
}

fn load_ephemeral_packs(
    packs_dir: &Path,
    pubkey_args: &[String],
    allow_untrusted_packs: bool,
) -> Result<Vec<Pack>, Box<dyn Error>> {
    if pubkey_args.is_empty() && !allow_untrusted_packs {
        return Err(Box::new(SimpleError(String::from(
            "eval-text requires --pubkey <PATH_OR_HEX> or explicit --allow-untrusted-packs",
        ))));
    }

    let keys = parse_pubkey_list(pubkey_args)?;
    let trust_store = TrustStore::new(false, &keys)?;
    let limits = PackLoadLimits::default();

    let mut pack_paths = Vec::new();
    if packs_dir.is_file() {
        pack_paths.push(packs_dir.to_path_buf());
    } else if packs_dir.is_dir() {
        for entry in fs::read_dir(packs_dir).map_err(|err| {
            SimpleError(format!(
                "failed to read --packs-dir '{}': {err}",
                packs_dir.display()
            ))
        })? {
            let path = entry?.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("adspack"))
            {
                pack_paths.push(path);
            }
        }
        pack_paths.sort();
    } else {
        return Err(Box::new(SimpleError(format!(
            "--packs-dir '{}' does not exist",
            packs_dir.display()
        ))));
    }

    if pack_paths.is_empty() {
        return Err(Box::new(SimpleError(format!(
            "no .adspack files found in '{}'",
            packs_dir.display()
        ))));
    }

    let mut packs = Vec::with_capacity(pack_paths.len());
    for path in pack_paths {
        let bytes = fs::read(&path).map_err(|err| {
            SimpleError(format!("failed to read pack '{}': {err}", path.display()))
        })?;
        let pack = if allow_untrusted_packs {
            Pack::from_bytes_allow_untrusted(&bytes, &trust_store, &limits)
        } else {
            Pack::from_bytes(&bytes, &trust_store, &limits)
        }
        .map_err(|err| SimpleError(format!("failed to load pack '{}': {err}", path.display())))?;
        packs.push(pack);
    }
    Ok(packs)
}

fn parse_plugin_config_args(
    raw_args: &[String],
) -> Result<BTreeMap<String, Value>, Box<dyn Error>> {
    let mut configs = BTreeMap::new();
    for raw in raw_args {
        let Some((plugin_id, json_str)) = raw.split_once('=') else {
            return Err(Box::new(SimpleError(format!(
                "invalid --plugin-config '{raw}': expected <plugin_id>=<json>"
            ))));
        };
        let plugin_id = plugin_id.trim();
        if plugin_id.is_empty() {
            return Err(Box::new(SimpleError(format!(
                "invalid --plugin-config '{raw}': empty plugin_id"
            ))));
        }
        let val: Value = serde_json::from_str(json_str).map_err(|err| {
            SimpleError(format!(
                "invalid JSON in --plugin-config for '{plugin_id}': {err}"
            ))
        })?;
        if !val.is_object() {
            return Err(Box::new(SimpleError(format!(
                "invalid --plugin-config for '{plugin_id}': JSON root must be an object"
            ))));
        }
        configs.insert(plugin_id.to_owned(), val);
    }
    Ok(configs)
}

#[allow(clippy::too_many_lines)]
fn load_ephemeral_analyzers(
    plugin_dirs: &[PathBuf],
    plugin_pubkey_args: &[String],
    configs: &BTreeMap<String, Value>,
) -> Result<Vec<Arc<dyn AnalyzerBackend>>, Box<dyn Error>> {
    if plugin_dirs.is_empty() {
        if let Some(unknown_id) = configs.keys().next() {
            return Err(Box::new(SimpleError(format!(
                "--plugin-config specifies unknown plugin '{unknown_id}' (no --plugin-dir provided)"
            ))));
        }
        return Ok(Vec::new());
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

    let core_version = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let mut loaded_ids = BTreeSet::new();
    let mut analyzers: Vec<Arc<dyn AnalyzerBackend>> = Vec::new();

    for module_dir in module_dirs {
        let module_id = infer_module_id_from_dir(&module_dir)?;
        let lazy = verify_module_lazy_auto_target(&module_dir, &module_id, &trust_store)?;
        if !loaded_ids.insert(lazy.module().id.clone()) {
            continue;
        }
        if lazy.module().kind != PluginKind::Analyzer {
            return Err(Box::new(SimpleError(format!(
                "plugin '{}' in '{}' has kind '{}' (expected 'analyzer')",
                lazy.module().id,
                module_dir.display(),
                lazy.module().kind.as_str()
            ))));
        }
        if !lazy.module().requires_core.matches(&core_version) {
            return Err(Box::new(SimpleError(format!(
                "plugin '{}' requires core '{}', host is '{core_version}'",
                lazy.module().id,
                lazy.module().requires_core
            ))));
        }

        let manifest = load_verified_manifest_lazy(&lazy, &core_version)?;
        let config_val = configs
            .get(&lazy.module().id)
            .cloned()
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        if let Some(schema) = load_verified_schema_lazy(&lazy, manifest.as_ref())? {
            schema.validate_value(&config_val)?;
        }

        let cfg_json_bytes = serde_json::to_vec(&config_val)?;
        let manifest_iso = manifest
            .as_ref()
            .map_or(PluginIsolation::Auto, |m| m.isolation);
        let policy = ExecutionPolicy::with_override(manifest_iso, None);
        let mode =
            select_execution_mode_with_policy(lazy.module().abi, lazy.trust_origin(), policy)?;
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

    for cfg_id in configs.keys() {
        if !loaded_ids.contains(cfg_id) {
            return Err(Box::new(SimpleError(format!(
                "--plugin-config references unknown plugin '{cfg_id}'"
            ))));
        }
    }

    Ok(analyzers)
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

fn verify_module_lazy_auto_target(
    module_dir: &Path,
    module_id: &str,
    trust_store: &RegistryTrustStore,
) -> Result<LazyVerifiedInstalledModule, Box<dyn Error>> {
    let native_target = current_native_target_triple();
    match verify_installed_module_dir_lazy(module_dir, module_id, native_target, trust_store) {
        Ok(v) => Ok(v),
        Err(ads_plugin::BundleError::InvalidRegistryIndex(msg))
            if msg.contains("not found in bundle-index.json") =>
        {
            Ok(verify_installed_module_dir_lazy(
                module_dir,
                module_id,
                WASM_TARGET_TRIPLE,
                trust_store,
            )?)
        }
        Err(err) => Err(Box::new(err)),
    }
}

fn load_verified_manifest_lazy(
    lazy: &LazyVerifiedInstalledModule,
    core_version: &Version,
) -> Result<Option<PluginManifest>, Box<dyn Error>> {
    let Some(path) = lazy.companion_paths().get("manifest.toml") else {
        return Ok(None);
    };
    let text = read_bounded_text(path, MAX_META_BYTES)?;
    let manifest = PluginManifest::from_toml_str(&text, core_version)?;
    if manifest.id != lazy.module().id {
        return Err(Box::new(SimpleError(format!(
            "manifest id '{}' does not match signed bundle module id '{}'",
            manifest.id,
            lazy.module().id
        ))));
    }
    if manifest.kind != lazy.module().kind {
        return Err(Box::new(SimpleError(format!(
            "manifest kind '{}' does not match signed bundle module kind '{}'",
            manifest.kind.as_str(),
            lazy.module().kind.as_str()
        ))));
    }
    if manifest.abi != lazy.module().abi {
        return Err(Box::new(SimpleError(format!(
            "manifest abi '{}' does not match signed bundle module abi '{}'",
            manifest.abi.as_str(),
            lazy.module().abi.as_str()
        ))));
    }
    Ok(Some(manifest))
}

fn load_verified_schema_lazy(
    lazy: &LazyVerifiedInstalledModule,
    manifest: Option<&PluginManifest>,
) -> Result<Option<ConfigSchema>, Box<dyn Error>> {
    if let Some(m) = manifest
        && let Some(val) = &m.config_schema
    {
        return Ok(Some(ConfigSchema::from_value(val.clone())?));
    }
    let Some(path) = lazy.companion_paths().get("config.schema.json") else {
        return Ok(None);
    };
    let text = read_bounded_text(path, MAX_META_BYTES)?;
    Ok(Some(ConfigSchema::from_json_str(&text)?))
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

fn parse_pubkey_list(args: &[String]) -> Result<Vec<[u8; 32]>, Box<dyn Error>> {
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
        let path = Path::new(trimmed);
        if path.is_dir() {
            let mut files = Vec::new();
            for entry in fs::read_dir(path)? {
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
            let text = fs::read_to_string(path)?;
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

fn read_peak_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    if let Some(tok) = rest.split_whitespace().next()
                        && let Ok(kib) = tok.parse::<u64>()
                    {
                        return kib;
                    }
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_faults_takes_max_for_cumulative_supervisor_fault_count() {
        let mut dst = vec![PluginFaultSummary {
            plugin_id: String::from("ner"),
            fault_count: 2,
            disabled_faulted: false,
            last_error: Some(String::from("err1")),
        }];
        merge_faults(
            &mut dst,
            vec![PluginFaultSummary {
                plugin_id: String::from("ner"),
                fault_count: 3,
                disabled_faulted: true,
                last_error: Some(String::from("err2")),
            }],
        );
        assert_eq!(dst.len(), 1);
        assert_eq!(dst[0].fault_count, 3);
        assert!(dst[0].disabled_faulted);
        assert_eq!(dst[0].last_error.as_deref(), Some("err2"));
    }
}

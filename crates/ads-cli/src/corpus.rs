//! JSONL corpus loading, evaluation, and TP/FP/FN/Precision/Recall/F1 reporting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use ads_detect::{
    DetectError, DetectionPlan, DetectionScratch, Engine, Finding, RecordField, ReferenceEngine,
    ReferencePlan, ReferenceScratch, RustEngine, ScanProfile, scan_text_striped_with_profile,
};
use serde::{Deserialize, Serialize};

pub(crate) const PARITY_STRIPE_SIZE: usize = 64;

/// Target medium in a JSONL corpus test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusMedium {
    /// Unstructured text (`scan_text_with_profile`).
    Text,
    /// Structured table record (`scan_record_with_profile`).
    Record,
}

/// Scan sensitivity profile in a JSONL corpus test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusProfile {
    /// Balanced threshold profile (default).
    #[default]
    Balanced,
    /// High-recall threshold profile.
    HighRecall,
}

/// Dataset split label in a JSONL corpus test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusSplit {
    /// Training split.
    Train,
    /// Development / validation split.
    Dev,
    /// Held-out blind evaluation split.
    Holdout,
}

impl From<CorpusProfile> for ScanProfile {
    fn from(value: CorpusProfile) -> Self {
        match value {
            CorpusProfile::Balanced => Self::Balanced,
            CorpusProfile::HighRecall => Self::HighRecall,
        }
    }
}

/// Named field in a `"record"` corpus case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CorpusField {
    /// Column name.
    pub name: String,
    /// Cell value.
    pub value: String,
}

/// Expected detection assertion inside a corpus case.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExpectedFinding {
    /// Expected canonical detector key.
    pub detector_key: String,
    /// Expected exact matched substring.
    pub value: String,
    /// Optional expected zero-based column index for `"record"` cases.
    #[serde(default)]
    pub field_index: Option<u32>,
    /// Optional expected inclusive start byte offset.
    #[serde(default)]
    pub start: Option<usize>,
    /// Optional expected exclusive end byte offset.
    #[serde(default)]
    pub end: Option<usize>,
}

/// Single JSONL corpus test case following `design.md` schema.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CorpusCase {
    /// Unique case identifier.
    pub id: String,
    /// Target medium (`"text"` or `"record"`).
    pub medium: CorpusMedium,
    /// Scan profile (`"balanced"` by default).
    #[serde(default)]
    pub profile: CorpusProfile,
    /// Optional dataset split label (`"train"`, `"dev"`, or `"holdout"`).
    #[serde(default)]
    pub split: Option<CorpusSplit>,
    /// Optional classification tags (for example `"tier1"`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Allows extra unmatched findings (other than `forbidden_detectors`) under strict-FP checks.
    #[serde(default)]
    pub allow_extra_findings: bool,
    /// Text payload for `"text"` medium.
    #[serde(default)]
    pub text: Option<String>,
    /// Record columns for `"record"` medium.
    #[serde(default)]
    pub fields: Option<Vec<CorpusField>>,
    /// Required detections (`FN == 0` required to pass).
    pub expected: Vec<ExpectedFinding>,
    /// Detectors forbidden from reporting in this case.
    #[serde(default)]
    pub forbidden_detectors: Vec<String>,
}

impl CorpusCase {
    /// Validates case-level invariants after JSONL deserialization.
    pub fn validate(&self, file: &Path, line_no: usize) -> Result<(), String> {
        for (idx, exp) in self.expected.iter().enumerate() {
            match (exp.start, exp.end) {
                (None, None) => {}
                (Some(start), Some(end)) if start < end => {}
                (Some(start), Some(end)) => {
                    return Err(format!(
                        "invalid expected[{idx}] span in {}:{line_no} (case '{}'): start ({start}) must be less than end ({end})",
                        file.display(),
                        self.id
                    ));
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(format!(
                        "invalid expected[{idx}] span in {}:{line_no} (case '{}'): both 'start' and 'end' must be specified together",
                        file.display(),
                        self.id
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Aggregated TP/FP/FN counts for a detector or summary row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DetectorMetrics {
    /// True positives matched against `expected`.
    pub tp: usize,
    /// False positives (unmatched or forbidden findings).
    pub fp: usize,
    /// False negatives (missed `expected` assertions).
    pub fn_count: usize,
}

impl DetectorMetrics {
    /// Precision `TP / (TP + FP)`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn precision(self) -> f64 {
        if self.tp + self.fp == 0 {
            if self.fn_count == 0 { 1.0 } else { 0.0 }
        } else {
            self.tp as f64 / (self.tp + self.fp) as f64
        }
    }

    /// Recall `TP / (TP + FN)`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn recall(self) -> f64 {
        if self.tp + self.fn_count == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.fn_count) as f64
        }
    }

    /// Harmonic mean `2 * P * R / (P + R)`.
    #[must_use]
    pub fn f1(self) -> f64 {
        let p = self.precision();
        let r = self.recall();
        if p + r == 0.0 {
            0.0
        } else {
            2.0 * p * r / (p + r)
        }
    }
}

/// Detailed description of a corpus assertion failure.
#[derive(Debug, Clone, Serialize)]
pub struct CorpusMiss {
    /// Source JSONL file path.
    pub file: PathBuf,
    /// 1-based line number inside the file.
    pub line: usize,
    /// Case `id`.
    pub case_id: String,
    /// Failure kind (`"FN"` or `"FP"`).
    pub kind: &'static str,
    /// Detector key involved.
    pub detector_key: String,
    /// Human-readable details.
    pub details: String,
}

impl fmt::Display for CorpusMiss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}:{} id='{}'] {} {}: {}",
            self.file.display(),
            self.line,
            self.case_id,
            self.kind,
            self.detector_key,
            self.details
        )
    }
}

/// Detailed description of a detection engine parity mismatch.
#[derive(Debug, Clone, Serialize)]
pub struct ParityMismatch {
    /// Source JSONL file path.
    pub file: PathBuf,
    /// 1-based line number inside the file.
    pub line: usize,
    /// Case `id`.
    pub case_id: String,
    /// Parity check kind (`"rust_vs_reference"` or `"full_vs_striped"`).
    pub check: &'static str,
    /// Human-readable mismatch details.
    pub details: String,
}

impl fmt::Display for ParityMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}:{} id='{}'] {} mismatch: {}",
            self.file.display(),
            self.line,
            self.case_id,
            self.check,
            self.details
        )
    }
}

/// Execution options for [`run_corpus_with_options`] and [`run_corpus_with_parity`].
#[derive(Debug, Clone, Default)]
pub struct CorpusRunOptions {
    /// Treat any unmatched finding on cases with `!allow_extra_findings` as a blocking FP.
    pub strict_fp: bool,
    /// If non-empty, only evaluate cases whose `split` is in this list.
    pub splits: Vec<CorpusSplit>,
    /// If non-empty, only evaluate cases with at least one tag in this list.
    pub tags: Vec<String>,
    /// Optional output path to stream per-finding JSONL score records.
    pub dump_scores: Option<PathBuf>,
    /// Optional active detector whitelist for subset runs (narrows `expected` and `forbidden_detectors`).
    pub active_detectors: Option<BTreeSet<String>>,
    /// Allow zero matched cases without returning an error (used for pack subsets).
    pub allow_empty: bool,
}

/// Complete corpus evaluation summary.
#[derive(Debug, Clone, Default)]
pub struct CorpusReport {
    /// Number of JSONL files processed.
    pub files_count: usize,
    /// Number of cases evaluated.
    pub cases_count: usize,
    /// Per-detector metrics sorted by detector key.
    pub per_detector: BTreeMap<String, DetectorMetrics>,
    /// Overall summary metrics across all detectors.
    pub summary: DetectorMetrics,
    /// Count of blocking false positives (forbidden detectors, negative traps, or `--strict-fp` hits).
    pub blocking_fp: usize,
    /// Count of blocking false positives caused by `forbidden_detectors`.
    pub forbidden_fp: usize,
    /// Count of blocking false positives caused by pure negative trap cases.
    pub negative_trap_fp: usize,
    /// Detailed misses for `FN` and blocking `FP`.
    pub misses: Vec<CorpusMiss>,
    /// Detailed engine parity mismatches collected when parity checking is enabled.
    pub parity_mismatches: Vec<ParityMismatch>,
    /// Canonical keys of detectors that had at least one `expected` assertion in the corpus.
    pub expected_detectors: BTreeSet<String>,
    /// 10-bin Expected Calibration Error over all emitted findings (`0.0` when `N == 0`).
    pub ece: f64,
    /// Mean squared confidence error over all emitted findings (`0.0` when `N == 0`).
    pub brier_score: f64,
    /// Total bytes across purely negative cases (`expected.is_empty()`).
    pub negative_bytes: usize,
    /// Total findings emitted across purely negative cases (`expected.is_empty()`).
    pub negative_fp: usize,
    /// False positives per MiB on purely negative cases (`None` when `negative_bytes == 0`).
    pub negative_fp_per_mib: Option<f64>,
}

impl CorpusReport {
    /// Returns `true` when all `expected` findings were hit (`FN == 0`), no blocking `FP` occurred,
    /// and no engine parity mismatches were recorded.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.summary.fn_count == 0 && self.blocking_fp == 0 && self.parity_mismatches.is_empty()
    }
}

/// Collects `.jsonl` corpus files from a single file or recursively from a directory, sorted by path.
pub fn collect_corpus_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        return Err(format!(
            "corpus path '{}' does not exist or is neither file nor directory",
            path.display()
        ));
    }
    let mut stack = vec![path.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in
            fs::read_dir(&dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?
        {
            let entry =
                entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
            let p = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("failed to inspect entry {}: {e}", p.display()))?;
            if ft.is_dir() {
                stack.push(p);
            } else if (ft.is_file() || (ft.is_symlink() && p.is_file()))
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
            {
                files.push(p);
            }
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "no *.jsonl corpus files found under '{}'",
            path.display()
        ));
    }
    Ok(files)
}

#[derive(Debug, Clone, Default)]
struct CalibrationAccumulator {
    count: usize,
    brier_sum: f64,
    bin_counts: [usize; 10],
    bin_conf_sum: [f64; 10],
    bin_tp_sum: [f64; 10],
}

impl CalibrationAccumulator {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn push(&mut self, confidence: f64, is_tp: bool) {
        let p = if confidence.is_finite() {
            confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let y = if is_tp { 1.0 } else { 0.0 };
        let diff = p - y;
        self.brier_sum += diff * diff;
        self.count += 1;

        let bin = ((p * 10.0).floor() as usize).min(9);
        self.bin_counts[bin] += 1;
        self.bin_conf_sum[bin] += p;
        self.bin_tp_sum[bin] += y;
    }

    #[allow(clippy::cast_precision_loss)]
    fn finish(&self) -> (f64, f64) {
        if self.count == 0 {
            return (0.0, 0.0);
        }
        let n = self.count as f64;
        let brier = self.brier_sum / n;
        let mut ece = 0.0;
        for m in 0..10 {
            let c = self.bin_counts[m];
            if c > 0 {
                let c_f = c as f64;
                let acc = self.bin_tp_sum[m] / c_f;
                let mean_conf = self.bin_conf_sum[m] / c_f;
                ece += (c_f / n) * (acc - mean_conf).abs();
            }
        }
        (ece, brier)
    }
}

#[cfg(test)]
fn compute_calibration_metrics(samples: &[(f64, bool)]) -> (f64, f64) {
    let mut acc = CalibrationAccumulator::default();
    for &(p, y) in samples {
        acc.push(p, y);
    }
    acc.finish()
}

#[derive(Serialize)]
struct ScoreRecord<'a> {
    case_id: &'a str,
    split: Option<CorpusSplit>,
    medium: CorpusMedium,
    profile: CorpusProfile,
    detector_key: &'a str,
    is_tp: bool,
    confidence: f64,
    confidence_bp: u16,
    start: usize,
    end: usize,
    field_index: Option<u32>,
}

fn case_matches_filters(case: &CorpusCase, options: &CorpusRunOptions) -> bool {
    if !options.splits.is_empty()
        && !case
            .split
            .is_some_and(|split| options.splits.contains(&split))
    {
        return false;
    }
    if !options.tags.is_empty() && !case.tags.iter().any(|tag| options.tags.contains(tag)) {
        return false;
    }
    true
}

fn open_score_writer(path: &Path) -> Result<BufWriter<File>, String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    let file = File::create(path)
        .map_err(|e| format!("failed to create score dump file {}: {e}", path.display()))?;
    Ok(BufWriter::new(file))
}

/// Evaluates all JSONL cases from `corpus_path` against `plan` and `scratch` using default options.
pub fn run_corpus(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    corpus_path: &Path,
) -> Result<CorpusReport, String> {
    run_corpus_with_options(plan, scratch, corpus_path, &CorpusRunOptions::default())
}

struct EvalState<'a, W: Write> {
    report: &'a mut CorpusReport,
    calibration: &'a mut CalibrationAccumulator,
    score_writer: Option<&'a mut W>,
}

enum CaseEvalError {
    Scan(String),
    ScoreWrite(String),
}

/// Evaluates JSONL cases from `corpus_path` against `plan` and `scratch` with custom options.
pub fn run_corpus_with_options(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    corpus_path: &Path,
    options: &CorpusRunOptions,
) -> Result<CorpusReport, String> {
    run_corpus_with_parity(plan, scratch, None, corpus_path, options)
}

#[derive(Clone, Copy)]
struct CaseRef<'a> {
    file: &'a Path,
    line_no: usize,
    case: &'a CorpusCase,
}

#[derive(Clone, Copy)]
struct CaseNegativity {
    is_originally_negative: bool,
    is_originally_pure_negative_trap: bool,
}

/// Evaluates JSONL cases from `corpus_path` against `plan` and `scratch` with optional parity checking.
pub fn run_corpus_with_parity(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    mut reference: Option<(&ReferencePlan, &mut ReferenceScratch)>,
    corpus_path: &Path,
    options: &CorpusRunOptions,
) -> Result<CorpusReport, String> {
    let files = collect_corpus_files(corpus_path)?;
    let mut report = CorpusReport {
        files_count: files.len(),
        ..CorpusReport::default()
    };
    let mut calibration = CalibrationAccumulator::default();
    let mut score_writer: Option<BufWriter<File>> = None;

    for file in files {
        let raw = fs::read_to_string(&file)
            .map_err(|e| format!("failed to read corpus file {}: {e}", file.display()))?;
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line_no = line_idx + 1;
            let mut case: CorpusCase = serde_json::from_str(trimmed)
                .map_err(|e| format!("invalid JSONL in {}:{line_no}: {e}", file.display()))?;
            case.validate(&file, line_no)?;
            if !case_matches_filters(&case, options) {
                continue;
            }

            let is_originally_negative = case.expected.is_empty();
            let is_originally_pure_negative_trap =
                is_originally_negative && case.forbidden_detectors.is_empty();
            let negativity = CaseNegativity {
                is_originally_negative,
                is_originally_pure_negative_trap,
            };
            if let Some(active) = options.active_detectors.as_ref() {
                let matches_subset = is_originally_negative
                    || case
                        .expected
                        .iter()
                        .any(|exp| active.contains(&exp.detector_key))
                    || case
                        .forbidden_detectors
                        .iter()
                        .any(|key| active.contains(key));
                if !matches_subset {
                    continue;
                }
                case.expected
                    .retain(|exp| active.contains(&exp.detector_key));
                case.forbidden_detectors.retain(|key| active.contains(key));
            }

            if score_writer.is_none()
                && let Some(dump_path) = options.dump_scores.as_deref()
            {
                score_writer = Some(open_score_writer(dump_path)?);
            }
            let mut state = EvalState {
                report: &mut report,
                calibration: &mut calibration,
                score_writer: score_writer.as_mut(),
            };
            let ref_pair = reference.as_mut().map(|(rp, rs)| (*rp, &mut **rs));
            let case_ref = CaseRef {
                file: &file,
                line_no,
                case: &case,
            };
            evaluate_case(
                plan,
                scratch,
                ref_pair,
                case_ref,
                negativity,
                options.strict_fp,
                &mut state,
            )
            .map_err(|err| match err {
                CaseEvalError::Scan(msg) => format!("scan error in {}: {msg}", file.display()),
                CaseEvalError::ScoreWrite(msg) => msg,
            })?;
            report.cases_count += 1;
        }
    }

    if report.cases_count == 0 && !options.allow_empty {
        return Err(String::from("no corpus cases matched filters"));
    }

    if let Some(writer) = score_writer.as_mut() {
        writer
            .flush()
            .map_err(|e| format!("failed to flush score dump file: {e}"))?;
    }

    let (ece, brier) = calibration.finish();
    report.ece = ece;
    report.brier_score = brier;
    #[allow(clippy::cast_precision_loss)]
    {
        report.negative_fp_per_mib = if report.negative_bytes == 0 {
            None
        } else {
            Some((report.negative_fp as f64) * 1_048_576.0 / (report.negative_bytes as f64))
        };
    }

    Ok(report)
}

fn scan_case_with_engine<E: Engine>(
    engine: &E,
    plan: &E::Program,
    scratch: &mut E::Scratch,
    case_ref: CaseRef<'_>,
) -> Result<ads_detect::ScanOutput, String> {
    let profile: ScanProfile = case_ref.case.profile.into();
    match case_ref.case.medium {
        CorpusMedium::Text => {
            let text = case_ref.case.text.as_deref().ok_or_else(|| {
                format!(
                    "case '{}' at {}:{} has medium='text' without 'text'",
                    case_ref.case.id,
                    case_ref.file.display(),
                    case_ref.line_no
                )
            })?;
            engine
                .scan_text_with_profile(plan, scratch, text, profile, None)
                .map_err(|e: DetectError| e.to_string())
        }
        CorpusMedium::Record => {
            let fields_vec = case_ref.case.fields.as_deref().ok_or_else(|| {
                format!(
                    "case '{}' at {}:{} has medium='record' without 'fields'",
                    case_ref.case.id,
                    case_ref.file.display(),
                    case_ref.line_no
                )
            })?;
            let record_fields: Vec<RecordField<'_>> = fields_vec
                .iter()
                .map(|f| RecordField {
                    name: f.name.as_str(),
                    value: f.value.as_str(),
                })
                .collect();
            engine
                .scan_record_with_profile(plan, scratch, &record_fields, profile, None)
                .map_err(|e: DetectError| e.to_string())
        }
    }
}

type ParityTuple<'a> = (&'a str, Option<u32>, usize, usize, u16, u32);

fn finding_tuple(finding: &Finding) -> ParityTuple<'_> {
    (
        finding.detector_key.as_str(),
        finding.field_index,
        finding.start,
        finding.end,
        finding.confidence_bp,
        finding.flags.bits(),
    )
}

pub(crate) fn compare_findings_parity(
    left_label: &str,
    left: &[Finding],
    right_label: &str,
    right: &[Finding],
) -> Option<String> {
    let left_tuples: Vec<ParityTuple<'_>> = left.iter().map(finding_tuple).collect();
    let right_tuples: Vec<ParityTuple<'_>> = right.iter().map(finding_tuple).collect();
    if left_tuples == right_tuples {
        return None;
    }
    for (idx, (l, r)) in left_tuples.iter().zip(right_tuples.iter()).enumerate() {
        if l != r {
            return Some(format!(
                "{left_label} emitted {} finding(s), {right_label} emitted {} finding(s); first mismatch at index {idx}: left={l:?}, right={r:?}",
                left_tuples.len(),
                right_tuples.len()
            ));
        }
    }
    Some(format!(
        "{left_label} emitted {} finding(s), {right_label} emitted {} finding(s); prefix matches up to index {}",
        left_tuples.len(),
        right_tuples.len(),
        left_tuples.len().min(right_tuples.len())
    ))
}

fn extract_finding_value<'a>(case: &'a CorpusCase, finding: &ads_detect::Finding) -> &'a str {
    match case.medium {
        CorpusMedium::Text => case
            .text
            .as_deref()
            .and_then(|text| text.get(finding.start..finding.end))
            .unwrap_or(""),
        CorpusMedium::Record => finding
            .field_index
            .and_then(|idx| {
                case.fields
                    .as_deref()
                    .and_then(|fields| fields.get(idx as usize))
                    .and_then(|col| col.value.get(finding.start..finding.end))
            })
            .unwrap_or(""),
    }
}

fn format_fn_miss_details(exp: &ExpectedFinding) -> String {
    match (exp.field_index, exp.start, exp.end) {
        (Some(idx), Some(s), Some(e)) => format!(
            "expected value '{}' in field_index={idx} (span={s}..{e}) not found",
            exp.value
        ),
        (None, Some(s), Some(e)) => {
            format!("expected value '{}' (span={s}..{e}) not found", exp.value)
        }
        (Some(idx), _, _) => format!(
            "expected value '{}' in field_index={idx} not found",
            exp.value
        ),
        (None, _, _) => format!("expected value '{}' not found", exp.value),
    }
}

fn record_negative_case_stats(
    case: &CorpusCase,
    is_originally_negative: bool,
    findings_len: usize,
    report: &mut CorpusReport,
) {
    if !is_originally_negative {
        return;
    }
    let case_bytes: usize = match case.medium {
        CorpusMedium::Text => case.text.as_deref().map_or(0, str::len),
        CorpusMedium::Record => case.fields.as_deref().map_or(0, |fields| {
            fields.iter().map(|f| f.name.len() + f.value.len()).sum()
        }),
    };
    report.negative_bytes += case_bytes;
    report.negative_fp += findings_len;
}

fn match_expected_findings(
    file: &Path,
    line_no: usize,
    case: &CorpusCase,
    findings: &[ads_detect::Finding],
    forbidden_set: &BTreeSet<&str>,
    report: &mut CorpusReport,
) -> Vec<bool> {
    let mut matched_findings = vec![false; findings.len()];
    let mut ordered_expected: Vec<&ExpectedFinding> = case.expected.iter().collect();
    ordered_expected.sort_by_key(|exp| {
        std::cmp::Reverse((
            exp.field_index.is_some(),
            exp.start.is_some() && exp.end.is_some(),
        ))
    });

    for exp in ordered_expected {
        report.expected_detectors.insert(exp.detector_key.clone());
        let hit_idx = findings.iter().enumerate().position(|(j, f)| {
            !matched_findings[j]
                && f.detector_key == exp.detector_key
                && !forbidden_set.contains(f.detector_key.as_str())
                && exp.field_index.is_none_or(|idx| f.field_index == Some(idx))
                && match (exp.start, exp.end) {
                    (Some(s), Some(e)) => f.start == s && f.end == e,
                    (None, None) => true,
                    _ => false,
                }
                && extract_finding_value(case, f) == exp.value
        });

        if let Some(j) = hit_idx {
            matched_findings[j] = true;
            report
                .per_detector
                .entry(exp.detector_key.clone())
                .or_default()
                .tp += 1;
            report.summary.tp += 1;
        } else {
            report
                .per_detector
                .entry(exp.detector_key.clone())
                .or_default()
                .fn_count += 1;
            report.summary.fn_count += 1;
            report.misses.push(CorpusMiss {
                file: file.to_path_buf(),
                line: line_no,
                case_id: case.id.clone(),
                kind: "FN",
                detector_key: exp.detector_key.clone(),
                details: format_fn_miss_details(exp),
            });
        }
    }
    matched_findings
}

fn write_score_record<W: Write>(
    writer: &mut W,
    case: &CorpusCase,
    finding: &ads_detect::Finding,
    is_tp: bool,
) -> Result<(), String> {
    let record = ScoreRecord {
        case_id: &case.id,
        split: case.split,
        medium: case.medium,
        profile: case.profile,
        detector_key: &finding.detector_key,
        is_tp,
        confidence: finding.confidence,
        confidence_bp: finding.confidence_bp,
        start: finding.start,
        end: finding.end,
        field_index: finding.field_index,
    };
    serde_json::to_writer(&mut *writer, &record)
        .map_err(|e| format!("failed to serialize score record: {e}"))?;
    writer
        .write_all(b"\n")
        .map_err(|e| format!("failed to write score record: {e}"))
}

fn check_case_parity(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    (ref_plan, ref_scratch): (&ReferencePlan, &mut ReferenceScratch),
    case_ref: CaseRef<'_>,
    rust_findings: &[Finding],
    report: &mut CorpusReport,
) -> Result<(), String> {
    let ref_output = scan_case_with_engine(&ReferenceEngine, ref_plan, ref_scratch, case_ref)?;
    if let Some(details) =
        compare_findings_parity("rust", rust_findings, "reference", &ref_output.findings)
    {
        report.parity_mismatches.push(ParityMismatch {
            file: case_ref.file.to_path_buf(),
            line: case_ref.line_no,
            case_id: case_ref.case.id.clone(),
            check: "rust_vs_reference",
            details,
        });
    }
    if case_ref.case.medium == CorpusMedium::Text {
        let text = case_ref.case.text.as_deref().ok_or_else(|| {
            format!(
                "case '{}' at {}:{} has medium='text' without 'text'",
                case_ref.case.id,
                case_ref.file.display(),
                case_ref.line_no
            )
        })?;
        let striped_output = scan_text_striped_with_profile(
            plan,
            scratch,
            text,
            PARITY_STRIPE_SIZE,
            case_ref.case.profile.into(),
            None,
        )
        .map_err(|e: DetectError| e.to_string())?;
        if let Some(details) = compare_findings_parity(
            "full",
            rust_findings,
            "striped(64)",
            &striped_output.findings,
        ) {
            report.parity_mismatches.push(ParityMismatch {
                file: case_ref.file.to_path_buf(),
                line: case_ref.line_no,
                case_id: case_ref.case.id.clone(),
                check: "full_vs_striped",
                details,
            });
        }
    }
    Ok(())
}

fn evaluate_case<W: Write>(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    reference: Option<(&ReferencePlan, &mut ReferenceScratch)>,
    case_ref: CaseRef<'_>,
    negativity: CaseNegativity,
    strict_fp: bool,
    state: &mut EvalState<'_, W>,
) -> Result<(), CaseEvalError> {
    let output =
        scan_case_with_engine(&RustEngine, plan, scratch, case_ref).map_err(CaseEvalError::Scan)?;

    if let Some(ref_pair) = reference {
        check_case_parity(
            plan,
            scratch,
            ref_pair,
            case_ref,
            &output.findings,
            state.report,
        )
        .map_err(CaseEvalError::Scan)?;
    }

    let case = case_ref.case;
    record_negative_case_stats(
        case,
        negativity.is_originally_negative,
        output.findings.len(),
        state.report,
    );

    let forbidden_set: BTreeSet<&str> = case
        .forbidden_detectors
        .iter()
        .map(String::as_str)
        .collect();
    let matched_findings = match_expected_findings(
        case_ref.file,
        case_ref.line_no,
        case,
        &output.findings,
        &forbidden_set,
        state.report,
    );

    let is_blocking_trap =
        negativity.is_originally_pure_negative_trap && !case.allow_extra_findings;
    let is_strict_fp = strict_fp && !case.allow_extra_findings;

    for (j, f) in output.findings.iter().enumerate() {
        let is_tp = matched_findings[j];
        state.calibration.push(f.confidence, is_tp);
        if let Some(writer) = state.score_writer.as_deref_mut() {
            write_score_record(writer, case, f, is_tp).map_err(CaseEvalError::ScoreWrite)?;
        }
        if is_tp {
            continue;
        }
        state
            .report
            .per_detector
            .entry(f.detector_key.clone())
            .or_default()
            .fp += 1;
        state.report.summary.fp += 1;

        let is_forbidden = forbidden_set.contains(f.detector_key.as_str());
        if is_forbidden || is_blocking_trap || is_strict_fp {
            state.report.blocking_fp += 1;
            if is_forbidden {
                state.report.forbidden_fp += 1;
            } else if is_blocking_trap {
                state.report.negative_trap_fp += 1;
            }
            let val = extract_finding_value(case, f);
            let reason = if is_forbidden {
                "forbidden detector triggered"
            } else if is_blocking_trap {
                "negative trap triggered"
            } else {
                "strict-fp unexpected finding"
            };
            state.report.misses.push(CorpusMiss {
                file: case_ref.file.to_path_buf(),
                line: case_ref.line_no,
                case_id: case.id.clone(),
                kind: "FP",
                detector_key: f.detector_key.clone(),
                details: match f.field_index {
                    Some(idx) => format!(
                        "{reason} on '{val}' (field_index={idx}, span={}..{})",
                        f.start, f.end
                    ),
                    None => format!("{reason} on '{val}' (span={}..{})", f.start, f.end),
                },
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use ads_detect::{DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget};
    use ads_pack::compiler::compile_pack_to_bytes;
    use ads_pack::{Pack, PackLoadLimits, PackSourceKind, TrustStore};
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    use super::{
        CorpusCase, CorpusMedium, CorpusProfile, CorpusRunOptions, CorpusSplit,
        compute_calibration_metrics, run_corpus, run_corpus_with_options,
    };

    const TEST_INN_YAML: &str = r#"key: "ru.inn.12"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "ru"
tags: ["tax", "id"]
pattern: '\d{12}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - WeightedMod:
      weights: [7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 10
  - WeightedMod:
      weights: [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 11
scoring:
  prior: -1.5
  report_threshold: 0.70
  high_recall_threshold: 0.35
  pattern_llr: 1.0
  full_cell_llr: 3.8
  field_weights:
    inn: 4.5
  field_token_weights:
    inn: 4.5
  context_weights:
    инн: 4.5
  left_ctx: 48
  right_ctx: 48
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "500100732259"
      field: "inn"
  fp:
    - text: "500100732250"
"#;

    fn build_inn_plan(tmp: &TempDir) -> (DetectionPlan, DetectionScratch) {
        let pack = build_pack_from_yaml(
            &tmp.path().join("pack"),
            "ads.test.inn",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
        );
        let plan = DetectionPlan::from_sources_with_options(
            vec![(PackSourceKind::External, pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        (plan, scratch)
    }

    #[test]
    fn legacy_jsonl_without_new_fields_deserializes_with_defaults() {
        let raw = r#"{"id":"legacy_1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#;
        let case: CorpusCase = serde_json::from_str(raw).unwrap();
        assert_eq!(case.id, "legacy_1");
        assert_eq!(case.medium, CorpusMedium::Text);
        assert_eq!(case.profile, CorpusProfile::Balanced);
        assert_eq!(case.split, None);
        assert_eq!(case.tags, Vec::<String>::new());
        assert!(!case.allow_extra_findings);
        assert_eq!(case.expected.len(), 1);
        assert_eq!(case.expected[0].start, None);
        assert_eq!(case.expected[0].end, None);
        case.validate(Path::new("legacy.jsonl"), 1).unwrap();
    }

    #[test]
    fn extended_jsonl_parses_split_tags_allow_extra_and_span() {
        for (split_str, expected_split) in [
            ("train", CorpusSplit::Train),
            ("dev", CorpusSplit::Dev),
            ("holdout", CorpusSplit::Holdout),
        ] {
            let raw = format!(
                r#"{{"id":"ext_{split_str}","medium":"text","split":"{split_str}","tags":["tier1","ru"],"allow_extra_findings":true,"text":"инн 500100732259","expected":[{{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}}]}}"#
            );
            let case: CorpusCase = serde_json::from_str(&raw).unwrap();
            assert_eq!(case.split, Some(expected_split));
            assert_eq!(case.tags, vec!["tier1".to_owned(), "ru".to_owned()]);
            assert!(case.allow_extra_findings);
            assert_eq!(case.expected[0].start, Some(7));
            assert_eq!(case.expected[0].end, Some(19));
            case.validate(Path::new("extended.jsonl"), 1).unwrap();
        }
    }

    #[test]
    fn validation_rejects_half_or_invalid_spans() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        let valid_line = r#"{"id":"ok_1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#;
        let bad_cases = [
            (
                "missing_end",
                r#"{"id":"case_missing_end","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7}]}"#,
            ),
            (
                "missing_start",
                r#"{"id":"case_missing_start","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","end":19}]}"#,
            ),
            (
                "empty_span",
                r#"{"id":"case_empty_span","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":7}]}"#,
            ),
            (
                "inverted_span",
                r#"{"id":"case_inverted_span","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":19,"end":7}]}"#,
            ),
        ];

        for (name, bad_line) in bad_cases {
            let corpus_path = tmp.path().join(format!("{name}.jsonl"));
            fs::write(&corpus_path, format!("{valid_line}\n{bad_line}\n")).unwrap();
            let err = run_corpus(&plan, &mut scratch, &corpus_path)
                .expect_err("invalid span must fail corpus validation");
            let file_str = corpus_path.display().to_string();
            let expected_loc = format!("{file_str}:2");
            assert!(
                err.contains(&expected_loc),
                "error '{err}' must contain '{expected_loc}'"
            );
            let expected_id = format!("case_{name}");
            assert!(
                err.contains(&expected_id),
                "error '{err}' must contain case id '{expected_id}'"
            );
        }
    }

    #[test]
    fn evaluate_case_requires_exact_span_when_provided() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        let exact_ok_path = tmp.path().join("exact_ok.jsonl");
        fs::write(
            &exact_ok_path,
            concat!(
                r#"{"id":"span_ok","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let ok_report = run_corpus(&plan, &mut scratch, &exact_ok_path).unwrap();
        assert_eq!(ok_report.summary.tp, 1);
        assert_eq!(ok_report.summary.fn_count, 0);
        assert_eq!(ok_report.summary.fp, 0);
        assert!(ok_report.is_pass());

        for (name, start, end) in [
            ("wrong_both", 0usize, 12usize),
            ("same_start_diff_end", 7, 18),
            ("diff_start_same_end", 8, 19),
        ] {
            let exact_miss_path = tmp.path().join(format!("exact_miss_{name}.jsonl"));
            fs::write(
                &exact_miss_path,
                format!(
                    "{{\"id\":\"span_{name}\",\"medium\":\"text\",\"text\":\"инн 500100732259\",\"expected\":[{{\"detector_key\":\"ru.inn.12\",\"value\":\"500100732259\",\"start\":{start},\"end\":{end}}}]}}\n"
                ),
            )
            .unwrap();
            let miss_report = run_corpus(&plan, &mut scratch, &exact_miss_path).unwrap();
            assert_eq!(miss_report.summary.tp, 0, "case {name}");
            assert_eq!(miss_report.summary.fn_count, 1, "case {name}");
            assert_eq!(miss_report.summary.fp, 1, "case {name}");
            assert!(!miss_report.is_pass(), "case {name}");
            assert_eq!(miss_report.misses.len(), 1, "case {name}");
            assert_eq!(miss_report.misses[0].kind, "FN", "case {name}");
            let expected_span = format!("span={start}..{end}");
            assert!(
                miss_report.misses[0].details.contains(&expected_span),
                "FN details '{}' must include expected {expected_span}",
                miss_report.misses[0].details
            );
        }
    }

    #[test]
    fn evaluate_case_matches_exact_span_before_wildcard_on_duplicate_values() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        let corpus_path = tmp.path().join("dup_spans.jsonl");
        // "инн " = 7 bytes (0..7), first INN = 7..19, " и " = 4 bytes (19..23), second INN = 23..35.
        // Wildcard expectation is listed BEFORE exact span targeting the first occurrence (7..19).
        fs::write(
            &corpus_path,
            concat!(
                r#"{"id":"dup_text_spans","medium":"text","text":"инн 500100732259 и 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"},{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
                "\n",
                r#"{"id":"dup_record_spans","medium":"record","fields":[{"name":"inn","value":"500100732259 500100732259"}],"expected":[{"detector_key":"ru.inn.12","value":"500100732259","field_index":0},{"detector_key":"ru.inn.12","value":"500100732259","field_index":0,"start":0,"end":12}]}"#,
                "\n"
            ),
        )
        .unwrap();

        let report = run_corpus(&plan, &mut scratch, &corpus_path).unwrap();
        assert_eq!(
            report.summary.tp, 4,
            "expected 4 TPs across both duplicate-span cases, misses={:?}",
            report.misses
        );
        assert_eq!(
            report.summary.fn_count, 0,
            "expected FN == 0, misses={:?}",
            report.misses
        );
        assert_eq!(
            report.summary.fp, 0,
            "expected FP == 0, misses={:?}",
            report.misses
        );
        assert!(report.is_pass());
    }

    #[test]
    fn strict_fp_blocks_unmatched_positive_fp_unless_allow_extra_findings_and_keeps_forbidden() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        // Two INNs in text, only one expected -> second INN is an unmatched FP.
        let strict_path = tmp.path().join("strict_pos.jsonl");
        fs::write(
            &strict_path,
            concat!(
                r#"{"id":"pos_extra_fp","medium":"text","text":"инн 500100732259 и 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
                "\n"
            ),
        )
        .unwrap();

        let non_strict = run_corpus_with_options(
            &plan,
            &mut scratch,
            &strict_path,
            &CorpusRunOptions::default(),
        )
        .unwrap();
        assert_eq!(non_strict.summary.tp, 1);
        assert_eq!(non_strict.summary.fp, 1);
        assert_eq!(non_strict.blocking_fp, 0);
        assert!(non_strict.is_pass());

        let strict_opts = CorpusRunOptions {
            strict_fp: true,
            ..CorpusRunOptions::default()
        };
        let strict_fail =
            run_corpus_with_options(&plan, &mut scratch, &strict_path, &strict_opts).unwrap();
        assert_eq!(strict_fail.summary.tp, 1);
        assert_eq!(strict_fail.summary.fp, 1);
        assert_eq!(strict_fail.blocking_fp, 1);
        assert_eq!(strict_fail.forbidden_fp, 0);
        assert_eq!(strict_fail.negative_trap_fp, 0);
        assert!(!strict_fail.is_pass());
        assert_eq!(strict_fail.misses.len(), 1);
        assert_eq!(strict_fail.misses[0].kind, "FP");

        // allow_extra_findings: true exempts unmatched findings from --strict-fp
        let allow_extra_path = tmp.path().join("allow_extra.jsonl");
        fs::write(
            &allow_extra_path,
            concat!(
                r#"{"id":"pos_allow_extra","medium":"text","allow_extra_findings":true,"text":"инн 500100732259 и 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let allow_report =
            run_corpus_with_options(&plan, &mut scratch, &allow_extra_path, &strict_opts).unwrap();
        assert_eq!(allow_report.summary.tp, 1);
        assert_eq!(allow_report.summary.fp, 1);
        assert_eq!(allow_report.blocking_fp, 0);
        assert!(allow_report.is_pass());

        // forbidden_detectors remains blocking even when allow_extra_findings: true
        let forbidden_path = tmp.path().join("allow_extra_forbidden.jsonl");
        fs::write(
            &forbidden_path,
            concat!(
                r#"{"id":"neg_allow_extra_forbidden","medium":"text","allow_extra_findings":true,"text":"инн 500100732259","expected":[],"forbidden_detectors":["ru.inn.12"]}"#,
                "\n"
            ),
        )
        .unwrap();
        let forbidden_report =
            run_corpus_with_options(&plan, &mut scratch, &forbidden_path, &strict_opts).unwrap();
        assert_eq!(forbidden_report.blocking_fp, 1);
        assert_eq!(forbidden_report.forbidden_fp, 1);
        assert_eq!(forbidden_report.negative_trap_fp, 0);
        assert!(!forbidden_report.is_pass());
        assert_eq!(forbidden_report.misses.len(), 1);
        assert_eq!(forbidden_report.misses[0].kind, "FP");
    }

    #[test]
    fn calibration_ece_and_brier_handle_unit_confidence_and_empty_findings() {
        // Empty findings (N == 0)
        let (ece_empty, brier_empty) = compute_calibration_metrics(&[]);
        assert_eq!(ece_empty, 0.0);
        assert_eq!(brier_empty, 0.0);

        // Non-empty including p == 1.0 landing in bin [0.9, 1.0]:
        // Sample 1: (p=1.0, y=true)  -> bin 9, brier=0.0
        // Sample 2: (p=0.95, y=false) -> bin 9, brier=0.9025
        // Sample 3: (p=0.05, y=false) -> bin 0, brier=0.0025
        // Bin 9: count=2, acc=0.5, mean_conf=0.975, diff=0.475 -> weighted (2/3)*0.475
        // Bin 0: count=1, acc=0.0, mean_conf=0.05, diff=0.05 -> weighted (1/3)*0.05
        // ECE = (2*0.475 + 1*0.05)/3 = 1.0/3.0
        // Brier = (0.0 + 0.9025 + 0.0025)/3 = 0.905/3.0
        let (ece, brier) =
            compute_calibration_metrics(&[(1.0, true), (0.95, false), (0.05, false)]);
        assert!((ece - (1.0 / 3.0)).abs() < 1e-12, "ece={ece}");
        assert!((brier - (0.905 / 3.0)).abs() < 1e-12, "brier={brier}");

        // End-to-end N == 0 via run_corpus_with_options on negative text without findings
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);
        let empty_hits_path = tmp.path().join("no_hits.jsonl");
        fs::write(
            &empty_hits_path,
            r#"{"id":"clean","medium":"text","text":"простой текст без цифр","expected":[]}"#,
        )
        .unwrap();
        let report = run_corpus_with_options(
            &plan,
            &mut scratch,
            &empty_hits_path,
            &CorpusRunOptions::default(),
        )
        .unwrap();
        assert_eq!(report.ece, 0.0);
        assert_eq!(report.brier_score, 0.0);
    }

    #[test]
    fn negative_fp_per_mib_is_none_without_negatives_and_exact_with_negatives() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        // No negative cases -> negative_bytes == 0, negative_fp_per_mib == None
        let pos_only_path = tmp.path().join("pos_only.jsonl");
        fs::write(
            &pos_only_path,
            r#"{"id":"pos","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
        )
        .unwrap();
        let pos_report = run_corpus_with_options(
            &plan,
            &mut scratch,
            &pos_only_path,
            &CorpusRunOptions::default(),
        )
        .unwrap();
        assert_eq!(pos_report.negative_bytes, 0);
        assert_eq!(pos_report.negative_fp, 0);
        assert_eq!(pos_report.negative_fp_per_mib, None);

        // Negative cases: text "abc" (3 bytes, 0 FP) + record {"name":"inn","value":"500100732259"} (3+12=15 bytes, 1 FP)
        let neg_path = tmp.path().join("neg_mixed.jsonl");
        fs::write(
            &neg_path,
            concat!(
                r#"{"id":"neg_text","medium":"text","text":"abc","expected":[]}"#,
                "\n",
                r#"{"id":"neg_rec","medium":"record","fields":[{"name":"inn","value":"500100732259"}],"expected":[]}"#,
                "\n"
            ),
        )
        .unwrap();
        let neg_report =
            run_corpus_with_options(&plan, &mut scratch, &neg_path, &CorpusRunOptions::default())
                .unwrap();
        assert_eq!(neg_report.negative_bytes, 18);
        assert_eq!(neg_report.negative_fp, 1);
        assert_eq!(neg_report.blocking_fp, 1);
        assert_eq!(neg_report.forbidden_fp, 0);
        assert_eq!(neg_report.negative_trap_fp, 1);
        let expected_fp_per_mib = 1_048_576.0 / 18.0;
        let actual = neg_report.negative_fp_per_mib.unwrap();
        assert!(
            (actual - expected_fp_per_mib).abs() < 1e-9,
            "expected {expected_fp_per_mib}, got {actual}"
        );
    }

    #[test]
    fn split_and_tag_filtering_and_empty_match_error() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        let corpus_path = tmp.path().join("filtered.jsonl");
        fs::write(
            &corpus_path,
            concat!(
                r#"{"id":"c_train","medium":"text","split":"train","tags":["tier1","ru"],"text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
                "\n",
                r#"{"id":"c_dev","medium":"text","split":"dev","tags":["tier1"],"text":"чистый текст","expected":[]}"#,
                "\n",
                r#"{"id":"c_holdout","medium":"text","split":"holdout","tags":["noise"],"text":"другой чистый текст","expected":[]}"#,
                "\n",
                r#"{"id":"c_unsplit","medium":"text","text":"без сплита","expected":[]}"#,
                "\n"
            ),
        )
        .unwrap();

        let split_opts = CorpusRunOptions {
            splits: vec![CorpusSplit::Train, CorpusSplit::Dev],
            ..CorpusRunOptions::default()
        };
        let split_report =
            run_corpus_with_options(&plan, &mut scratch, &corpus_path, &split_opts).unwrap();
        assert_eq!(split_report.cases_count, 2);
        assert_eq!(split_report.summary.tp, 1);

        let tag_opts = CorpusRunOptions {
            tags: vec![String::from("tier1")],
            ..CorpusRunOptions::default()
        };
        let tag_report =
            run_corpus_with_options(&plan, &mut scratch, &corpus_path, &tag_opts).unwrap();
        assert_eq!(tag_report.cases_count, 2);

        let empty_opts = CorpusRunOptions {
            splits: vec![CorpusSplit::Holdout],
            tags: vec![String::from("tier1")],
            ..CorpusRunOptions::default()
        };
        let err = run_corpus_with_options(&plan, &mut scratch, &corpus_path, &empty_opts)
            .expect_err("zero matched cases must error");
        assert!(
            err.contains("no corpus cases matched filters"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn dump_scores_writes_jsonl_per_finding() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);

        let corpus_path = tmp.path().join("scores_corpus.jsonl");
        fs::write(
            &corpus_path,
            concat!(
                r#"{"id":"t1","medium":"text","split":"train","text":"инн 500100732259 и 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
                "\n",
                r#"{"id":"r1","medium":"record","split":"dev","profile":"high_recall","fields":[{"name":"inn","value":"500100732259"}],"expected":[{"detector_key":"ru.inn.12","value":"500100732259","field_index":0}]}"#,
                "\n"
            ),
        )
        .unwrap();

        let scores_path = tmp.path().join("out/scores.jsonl");
        let opts = CorpusRunOptions {
            dump_scores: Some(scores_path.clone()),
            ..CorpusRunOptions::default()
        };
        let report = run_corpus_with_options(&plan, &mut scratch, &corpus_path, &opts).unwrap();
        assert_eq!(report.summary.tp, 2);
        assert_eq!(report.summary.fp, 1);

        let raw = fs::read_to_string(&scores_path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 3, "expected 3 score rows, got:\n{raw}");

        let rows: Vec<serde_json::Value> = lines
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows[0]["case_id"], "t1");
        assert_eq!(rows[0]["split"], "train");
        assert_eq!(rows[0]["medium"], "text");
        assert_eq!(rows[0]["profile"], "balanced");
        assert_eq!(rows[0]["detector_key"], "ru.inn.12");
        assert_eq!(rows[0]["is_tp"], true);
        assert_eq!(rows[0]["start"], 7);
        assert_eq!(rows[0]["end"], 19);
        assert!(rows[0]["field_index"].is_null());
        assert!(rows[0]["confidence"].as_f64().is_some());
        assert!(rows[0]["confidence_bp"].as_u64().is_some());

        assert_eq!(rows[1]["case_id"], "t1");
        assert_eq!(rows[1]["is_tp"], false);

        assert_eq!(rows[2]["case_id"], "r1");
        assert_eq!(rows[2]["split"], "dev");
        assert_eq!(rows[2]["medium"], "record");
        assert_eq!(rows[2]["profile"], "high_recall");
        assert_eq!(rows[2]["is_tp"], true);
        assert_eq!(rows[2]["field_index"], 0);
    }

    const TEST_TOKEN_YAML: &str = r#"key: "sec.api_token"
version: "1.0.0"
severity: "critical"
category: "secret"
jurisdiction: "global"
tags: ["token"]
pattern: 'TOK-[A-Z0-9]{8}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators:
  - ShannonEntropy:
      min_bits_per_char: 2.5
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "PreserveFormat"
  keep_first: 4
  keep_last: 2
  mask_char: "*"
tests:
  tp:
    - text: "TOK-A1B2C3D4"
  fp:
    - text: "TOK-11111111"
"#;

    fn build_pack_from_yaml(dir: &Path, pack_id: &str, file_name: &str, yaml: &str) -> Arc<Pack> {
        fs::create_dir_all(dir.join("detectors")).unwrap();
        fs::create_dir_all(dir.join("locales")).unwrap();
        fs::write(
            dir.join("pack.toml"),
            format!("pack_id = \"{pack_id}\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n"),
        )
        .unwrap();
        fs::write(dir.join("detectors").join(file_name), yaml).unwrap();
        let slug = file_name.trim_end_matches(".yaml").replace('_', "-");
        let key = yaml
            .lines()
            .find_map(|l| l.strip_prefix("key:"))
            .map_or(slug, |s| {
                s.trim().trim_matches('"').replace(['.', '_'], "-")
            });
        fs::write(
            dir.join("locales/en.ftl"),
            format!("detector-{key}-name = Test\ndetector-{key}-description = Test desc\n"),
        )
        .unwrap();
        fs::write(
            dir.join("locales/ru.ftl"),
            format!("detector-{key}-name = Тест\ndetector-{key}-description = Тест опис\n"),
        )
        .unwrap();

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let (bytes, _) = compile_pack_to_bytes(dir, None, &signing_key).unwrap();
        Arc::new(
            Pack::from_bytes_allow_untrusted(
                &bytes,
                &TrustStore::default(),
                &PackLoadLimits::default(),
            )
            .unwrap(),
        )
    }

    #[test]
    fn parity_check_passes_across_long_striped_text_and_record_cases() {
        use ads_detect::{ReferencePlan, ReferenceScratch};

        let tmp = TempDir::new().unwrap();
        let inn_pack = build_pack_from_yaml(
            &tmp.path().join("p_inn"),
            "ads.test.inn",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
        );
        let tok_pack = build_pack_from_yaml(
            &tmp.path().join("p_tok"),
            "ads.test.tok",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
        );
        let sources = vec![
            (PackSourceKind::External, inn_pack),
            (PackSourceKind::External, tok_pack),
        ];

        let plan = DetectionPlan::from_sources_with_options(
            sources.clone(),
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

        let ref_plan = ReferencePlan::from_sources_with_options(
            sources,
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut ref_scratch = ReferenceScratch::new(&ref_plan, ScratchBudget::default()).unwrap();

        // Text > 64 bytes so stripe_size = 64 splits across multiple windows.
        let long_prefix =
            "обычный нейтральный текст без цифр и секретов длиной более шестидесяти четырех байт ";
        let long_text =
            format!("{long_prefix}инн 500100732259 и токен TOK-A1B2C3D4 в конце строки");

        let corpus_path = tmp.path().join("parity_ok.jsonl");
        fs::write(
            &corpus_path,
            format!(
                concat!(
                    "{{\"id\":\"t_long\",\"medium\":\"text\",\"text\":{},\"expected\":[{{\"detector_key\":\"ru.inn.12\",\"value\":\"500100732259\"}},{{\"detector_key\":\"sec.api_token\",\"value\":\"TOK-A1B2C3D4\"}}]}}\n",
                    "{{\"id\":\"r_parity\",\"medium\":\"record\",\"profile\":\"high_recall\",\"fields\":[{{\"name\":\"inn\",\"value\":\"500100732259\"}},{{\"name\":\"note\",\"value\":\"TOK-A1B2C3D4\"}}],\"expected\":[{{\"detector_key\":\"ru.inn.12\",\"value\":\"500100732259\",\"field_index\":0}},{{\"detector_key\":\"sec.api_token\",\"value\":\"TOK-A1B2C3D4\",\"field_index\":1}}]}}\n"
                ),
                serde_json::to_string(&long_text).unwrap(),
            ),
        )
        .unwrap();

        let report = super::run_corpus_with_parity(
            &plan,
            &mut scratch,
            Some((&ref_plan, &mut ref_scratch)),
            &corpus_path,
            &CorpusRunOptions::default(),
        )
        .unwrap();

        assert!(
            report.parity_mismatches.is_empty(),
            "unexpected parity mismatches: {:?}",
            report.parity_mismatches
        );
        assert!(report.is_pass());
        assert_eq!(report.summary.tp, 4);
    }

    #[test]
    fn parity_check_records_rust_vs_reference_and_full_vs_striped_mismatches() {
        use ads_detect::{ReferencePlan, ReferenceScratch};

        let tmp = TempDir::new().unwrap();
        let inn_pack = build_pack_from_yaml(
            &tmp.path().join("p_inn"),
            "ads.test.inn",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
        );
        let tok_pack = build_pack_from_yaml(
            &tmp.path().join("p_tok"),
            "ads.test.tok",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
        );

        let plan = DetectionPlan::from_sources_with_options(
            vec![(PackSourceKind::External, inn_pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();

        // Intentionally different ReferencePlan to verify mismatch recording.
        let ref_plan = ReferencePlan::from_sources_with_options(
            vec![(PackSourceKind::External, tok_pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut ref_scratch = ReferenceScratch::new(&ref_plan, ScratchBudget::default()).unwrap();

        let corpus_path = tmp.path().join("parity_mismatch.jsonl");
        fs::write(
            &corpus_path,
            r#"{"id":"mismatch_1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
        )
        .unwrap();

        let report = super::run_corpus_with_parity(
            &plan,
            &mut scratch,
            Some((&ref_plan, &mut ref_scratch)),
            &corpus_path,
            &CorpusRunOptions::default(),
        )
        .unwrap();

        assert_eq!(report.parity_mismatches.len(), 1);
        assert!(!report.is_pass());
        let m = &report.parity_mismatches[0];
        assert_eq!(m.file, corpus_path);
        assert_eq!(m.line, 1);
        assert_eq!(m.case_id, "mismatch_1");
        assert_eq!(m.check, "rust_vs_reference");
        assert_ne!(m.details, "");

        // Also verify full_vs_striped mismatch detection helper directly.
        let left = vec![ads_detect::Finding {
            detector_id: ads_types::DetectorId(0),
            detector_key: String::from("ru.inn.12"),
            severity: ads_types::Severity::High,
            field_index: None,
            flags: ads_types::FindingFlags::EMPTY,
            validator_strength: ads_validate::ValidatorStrength::ChecksumOrCrypto,
            start: 7,
            end: 19,
            confidence: 0.9,
            confidence_bp: 9000,
        }];
        let diff = super::compare_findings_parity("full", &left, "striped(64)", &[]);
        assert!(diff.is_some());
    }

    #[test]
    fn subset_filtering_narrows_expectations_preserves_original_negativity_and_allows_empty() {
        let tmp = TempDir::new().unwrap();
        let inn_pack = build_pack_from_yaml(
            &tmp.path().join("p_inn"),
            "ads.test.inn",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
        );
        let tok_pack = build_pack_from_yaml(
            &tmp.path().join("p_tok"),
            "ads.test.tok",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
        );

        let inn_plan = DetectionPlan::from_sources_with_options(
            vec![(PackSourceKind::External, inn_pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut inn_scratch = DetectionScratch::new(&inn_plan, ScratchBudget::default()).unwrap();

        let tok_plan = DetectionPlan::from_sources_with_options(
            vec![(PackSourceKind::External, tok_pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut tok_scratch = DetectionScratch::new(&tok_plan, ScratchBudget::default()).unwrap();

        let corpus_path = tmp.path().join("subset_cases.jsonl");
        fs::write(
            &corpus_path,
            concat!(
                // Matches only inn when narrowed to {ru.inn.12}; sec.api_token is dropped from expected.
                r#"{"id":"both","medium":"text","text":"инн 500100732259 и TOK-A1B2C3D4","expected":[{"detector_key":"ru.inn.12","value":"500100732259"},{"detector_key":"sec.api_token","value":"TOK-A1B2C3D4"}]}"#,
                "\n",
                // Expected is sec.api_token and forbidden is ru.inn.12; under inn_plan ({ru.inn.12}),
                // expected narrows to [] without triggering ru.inn.12 or becoming a negative trap.
                r#"{"id":"pos_with_forbidden_inn_clean","medium":"text","text":"просто TOK-A1B2C3D4","expected":[{"detector_key":"sec.api_token","value":"TOK-A1B2C3D4"}],"forbidden_detectors":["ru.inn.12"]}"#,
                "\n",
                // Pure negative case always enters every subset.
                r#"{"id":"pure_neg","medium":"text","text":"чистый текст","expected":[]}"#,
                "\n"
            ),
        )
        .unwrap();

        let inn_active: BTreeSet<String> = [String::from("ru.inn.12")].into_iter().collect();
        let inn_opts = CorpusRunOptions {
            active_detectors: Some(inn_active),
            allow_empty: true,
            ..CorpusRunOptions::default()
        };
        let inn_report =
            run_corpus_with_options(&inn_plan, &mut inn_scratch, &corpus_path, &inn_opts).unwrap();
        assert_eq!(inn_report.cases_count, 3);
        assert_eq!(inn_report.summary.tp, 1);
        assert_eq!(inn_report.summary.fn_count, 0);
        assert_eq!(inn_report.blocking_fp, 0);
        assert!(inn_report.is_pass());
        // Only "pure_neg" ("чистый текст" = 23 bytes) counts towards negative_bytes!
        assert_eq!(inn_report.negative_bytes, "чистый текст".len());

        // Subset with 0 matching cases (allow_empty = true) returns Ok with cases_count == 0.
        let inn_only_corpus = tmp.path().join("inn_only.jsonl");
        fs::write(
            &inn_only_corpus,
            r#"{"id":"only_inn","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
        )
        .unwrap();
        let tok_active: BTreeSet<String> = [String::from("sec.api_token")].into_iter().collect();
        let empty_subset_report = run_corpus_with_options(
            &tok_plan,
            &mut tok_scratch,
            &inn_only_corpus,
            &CorpusRunOptions {
                active_detectors: Some(tok_active),
                allow_empty: true,
                ..CorpusRunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(empty_subset_report.cases_count, 0);
        assert!(empty_subset_report.is_pass());
    }

    #[test]
    fn subset_narrowed_positive_case_does_not_become_negative_trap() {
        let tmp = TempDir::new().unwrap();
        let inn_pack = build_pack_from_yaml(
            &tmp.path().join("p_inn2"),
            "ads.test.inn",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
        );
        let tok_pack = build_pack_from_yaml(
            &tmp.path().join("p_tok2"),
            "ads.test.tok",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
        );

        let trap_check_path = tmp.path().join("no_trap_promotion.jsonl");
        fs::write(
            &trap_check_path,
            concat!(
                r#"{"id":"narrowed_empty","medium":"text","text":"TOK-A1B2C3D4","expected":[{"detector_key":"other.det","value":"X"}],"forbidden_detectors":["ru.inn.12"]}"#,
                "\n"
            ),
        )
        .unwrap();
        let both_plan = DetectionPlan::from_sources_with_options(
            vec![
                (PackSourceKind::External, inn_pack),
                (PackSourceKind::External, tok_pack),
            ],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut both_scratch = DetectionScratch::new(&both_plan, ScratchBudget::default()).unwrap();
        let both_active: BTreeSet<String> =
            [String::from("ru.inn.12"), String::from("sec.api_token")]
                .into_iter()
                .collect();
        let non_strict_report = run_corpus_with_options(
            &both_plan,
            &mut both_scratch,
            &trap_check_path,
            &CorpusRunOptions {
                strict_fp: false,
                active_detectors: Some(both_active.clone()),
                allow_empty: true,
                ..CorpusRunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(non_strict_report.cases_count, 1);
        assert_eq!(non_strict_report.summary.fp, 1);
        assert_eq!(
            non_strict_report.blocking_fp, 0,
            "narrowed positive case must not become negative trap"
        );
        assert_eq!(non_strict_report.negative_bytes, 0);

        let strict_report = run_corpus_with_options(
            &both_plan,
            &mut both_scratch,
            &trap_check_path,
            &CorpusRunOptions {
                strict_fp: true,
                active_detectors: Some(both_active),
                allow_empty: true,
                ..CorpusRunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(strict_report.blocking_fp, 1);
        assert!(!strict_report.is_pass());
    }

    #[test]
    fn subset_targeted_negative_case_does_not_become_pure_negative_trap() {
        let tmp = TempDir::new().unwrap();
        let tok_pack = build_pack_from_yaml(
            &tmp.path().join("p_tok_f1"),
            "ads.test.tok",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
        );
        let tok_plan = DetectionPlan::from_sources_with_options(
            vec![(PackSourceKind::External, tok_pack)],
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .unwrap();
        let mut tok_scratch = DetectionScratch::new(&tok_plan, ScratchBudget::default()).unwrap();

        let corpus_path = tmp.path().join("targeted_neg.jsonl");
        fs::write(
            &corpus_path,
            r#"{"id":"targeted_neg","medium":"text","text":"TOK-A1B2C3D4","expected":[],"forbidden_detectors":["ru.inn.12"]}"#,
        )
        .unwrap();

        let tok_active: BTreeSet<String> = [String::from("sec.api_token")].into_iter().collect();
        let non_strict = run_corpus_with_options(
            &tok_plan,
            &mut tok_scratch,
            &corpus_path,
            &CorpusRunOptions {
                strict_fp: false,
                active_detectors: Some(tok_active.clone()),
                allow_empty: true,
                ..CorpusRunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(non_strict.cases_count, 1);
        assert_eq!(non_strict.summary.fp, 1);
        assert_eq!(
            non_strict.blocking_fp, 0,
            "targeted negative case with non-empty original forbidden_detectors must not become a pure negative trap"
        );
        assert!(non_strict.is_pass());

        let strict = run_corpus_with_options(
            &tok_plan,
            &mut tok_scratch,
            &corpus_path,
            &CorpusRunOptions {
                strict_fp: true,
                active_detectors: Some(tok_active),
                allow_empty: true,
                ..CorpusRunOptions::default()
            },
        )
        .unwrap();
        assert_eq!(strict.blocking_fp, 1);
        assert!(!strict.is_pass());
    }

    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn dump_scores_error_preserves_score_source_without_scan_error_prefix() {
        let tmp = TempDir::new().unwrap();
        let (plan, mut scratch) = build_inn_plan(&tmp);
        let corpus_path = tmp.path().join("corpus.jsonl");
        fs::write(
            &corpus_path,
            r#"{"id":"p1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
        )
        .unwrap();

        // Pass an existing directory as dump_scores -> File::create fails.
        let bad_dump_path = tmp.path().join("dir_as_file");
        fs::create_dir_all(&bad_dump_path).unwrap();
        let err = run_corpus_with_options(
            &plan,
            &mut scratch,
            &corpus_path,
            &CorpusRunOptions {
                dump_scores: Some(bad_dump_path),
                ..CorpusRunOptions::default()
            },
        )
        .expect_err("directory as dump_scores must fail");
        assert!(
            !err.contains("scan error in"),
            "score dump error must not be wrapped as scan error: {err}"
        );
        assert!(
            err.contains("score dump"),
            "expected score dump error context, got: {err}"
        );

        let mut report = super::CorpusReport::default();
        let mut cal = super::CalibrationAccumulator::default();
        let mut failing_writer = FailingWriter;
        let mut state = super::EvalState {
            report: &mut report,
            calibration: &mut cal,
            score_writer: Some(&mut failing_writer),
        };
        let case: CorpusCase = serde_json::from_str(
            r#"{"id":"p1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
        )
        .unwrap();
        let case_ref = super::CaseRef {
            file: &corpus_path,
            line_no: 1,
            case: &case,
        };
        let eval_err = super::evaluate_case(
            &plan,
            &mut scratch,
            None,
            case_ref,
            super::CaseNegativity {
                is_originally_negative: false,
                is_originally_pure_negative_trap: false,
            },
            false,
            &mut state,
        )
        .expect_err("write failure must return CaseEvalError::ScoreWrite");
        assert!(matches!(eval_err, super::CaseEvalError::ScoreWrite(_)));
    }
}

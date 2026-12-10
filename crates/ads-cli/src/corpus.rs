//! JSONL corpus loading, evaluation, and TP/FP/FN/Precision/Recall/F1 reporting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ads_detect::{
    DetectError, DetectionPlan, DetectionScratch, RecordField, ScanProfile,
    scan_record_with_profile, scan_text_with_profile,
};
use serde::Deserialize;

/// Target medium in a JSONL corpus test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusMedium {
    /// Unstructured text (`scan_text_with_profile`).
    Text,
    /// Structured table record (`scan_record_with_profile`).
    Record,
}

/// Scan sensitivity profile in a JSONL corpus test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusProfile {
    /// Balanced threshold profile (default).
    #[default]
    Balanced,
    /// High-recall threshold profile.
    HighRecall,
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
#[derive(Debug, Clone)]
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
    /// Count of blocking false positives (forbidden detectors or non-empty hits on negative traps).
    pub blocking_fp: usize,
    /// Detailed misses for `FN` and blocking `FP`.
    pub misses: Vec<CorpusMiss>,
    /// Canonical keys of detectors that had at least one `expected` assertion in the corpus.
    pub expected_detectors: BTreeSet<String>,
}

impl CorpusReport {
    /// Returns `true` when all `expected` findings were hit (`FN == 0`) and no blocking `FP` occurred.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        self.summary.fn_count == 0 && self.blocking_fp == 0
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

/// Evaluates all JSONL cases from `corpus_path` against `plan` and `scratch`.
pub fn run_corpus(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    corpus_path: &Path,
) -> Result<CorpusReport, String> {
    let files = collect_corpus_files(corpus_path)?;
    let mut report = CorpusReport {
        files_count: files.len(),
        ..CorpusReport::default()
    };

    for file in files {
        let raw = fs::read_to_string(&file)
            .map_err(|e| format!("failed to read corpus file {}: {e}", file.display()))?;
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line_no = line_idx + 1;
            let case: CorpusCase = serde_json::from_str(trimmed)
                .map_err(|e| format!("invalid JSONL in {}:{line_no}: {e}", file.display()))?;
            evaluate_case(plan, scratch, &file, line_no, &case, &mut report)
                .map_err(|e| format!("scan error in {}: {e}", file.display()))?;
            report.cases_count += 1;
        }
    }

    Ok(report)
}

fn scan_case(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    file: &Path,
    line_no: usize,
    case: &CorpusCase,
) -> Result<ads_detect::ScanOutput, String> {
    let profile: ScanProfile = case.profile.into();
    match case.medium {
        CorpusMedium::Text => {
            let text = case.text.as_deref().ok_or_else(|| {
                format!(
                    "case '{}' at {}:{line_no} has medium='text' without 'text'",
                    case.id,
                    file.display()
                )
            })?;
            scan_text_with_profile(plan, scratch, text, profile, None)
                .map_err(|e: DetectError| e.to_string())
        }
        CorpusMedium::Record => {
            let fields_vec = case.fields.as_deref().ok_or_else(|| {
                format!(
                    "case '{}' at {}:{line_no} has medium='record' without 'fields'",
                    case.id,
                    file.display()
                )
            })?;
            let record_fields: Vec<RecordField<'_>> = fields_vec
                .iter()
                .map(|f| RecordField {
                    name: f.name.as_str(),
                    value: f.value.as_str(),
                })
                .collect();
            scan_record_with_profile(plan, scratch, &record_fields, profile, None)
                .map_err(|e: DetectError| e.to_string())
        }
    }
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

fn evaluate_case(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    file: &Path,
    line_no: usize,
    case: &CorpusCase,
    report: &mut CorpusReport,
) -> Result<(), String> {
    let output = scan_case(plan, scratch, file, line_no, case)?;
    let forbidden_set: BTreeSet<&str> = case
        .forbidden_detectors
        .iter()
        .map(String::as_str)
        .collect();
    let mut matched_findings = vec![false; output.findings.len()];

    let ordered_expected = case
        .expected
        .iter()
        .filter(|exp| exp.field_index.is_some())
        .chain(case.expected.iter().filter(|exp| exp.field_index.is_none()));

    for exp in ordered_expected {
        report.expected_detectors.insert(exp.detector_key.clone());
        let hit_idx = output.findings.iter().enumerate().position(|(j, f)| {
            !matched_findings[j]
                && f.detector_key == exp.detector_key
                && !forbidden_set.contains(f.detector_key.as_str())
                && exp.field_index.is_none_or(|idx| f.field_index == Some(idx))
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
                details: match exp.field_index {
                    Some(idx) => {
                        format!(
                            "expected value '{}' in field_index={idx} not found",
                            exp.value
                        )
                    }
                    None => format!("expected value '{}' not found", exp.value),
                },
            });
        }
    }

    let is_pure_negative_trap = case.expected.is_empty() && case.forbidden_detectors.is_empty();
    for (j, f) in output.findings.iter().enumerate() {
        if matched_findings[j] {
            continue;
        }
        report
            .per_detector
            .entry(f.detector_key.clone())
            .or_default()
            .fp += 1;
        report.summary.fp += 1;

        let is_forbidden = forbidden_set.contains(f.detector_key.as_str());
        if is_pure_negative_trap || is_forbidden {
            report.blocking_fp += 1;
            let val = extract_finding_value(case, f);
            let reason = if is_forbidden {
                "forbidden detector triggered"
            } else {
                "negative trap triggered"
            };
            report.misses.push(CorpusMiss {
                file: file.to_path_buf(),
                line: line_no,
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

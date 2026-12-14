//! JSONL corpus loading, evaluation, and TP/FP/FN/Precision/Recall/F1 reporting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ads_detect::{
    DetectError, DetectionPlan, DetectionScratch, RecordField, ScanProfile,
    scan_record_with_profile, scan_text_with_profile,
};
use serde::{Deserialize, Serialize};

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
            case.validate(&file, line_no)?;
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

    let mut ordered_expected: Vec<&ExpectedFinding> = case.expected.iter().collect();
    ordered_expected.sort_by_key(|exp| {
        std::cmp::Reverse((
            exp.field_index.is_some(),
            exp.start.is_some() && exp.end.is_some(),
        ))
    });

    for exp in ordered_expected {
        report.expected_detectors.insert(exp.detector_key.clone());
        let hit_idx = output.findings.iter().enumerate().position(|(j, f)| {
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

    use super::{CorpusCase, CorpusMedium, CorpusProfile, CorpusSplit, run_corpus};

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
        let pack_dir = tmp.path().join("pack");
        fs::create_dir_all(pack_dir.join("detectors")).unwrap();
        fs::create_dir_all(pack_dir.join("locales")).unwrap();
        fs::write(
            pack_dir.join("pack.toml"),
            "pack_id = \"ads.test.inn\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
        )
        .unwrap();
        fs::write(pack_dir.join("detectors/ru_inn_12.yaml"), TEST_INN_YAML).unwrap();
        fs::write(
            pack_dir.join("locales/en.ftl"),
            "detector-ru-inn-12-name = INN 12\ndetector-ru-inn-12-description = Test INN 12\n",
        )
        .unwrap();
        fs::write(
            pack_dir.join("locales/ru.ftl"),
            "detector-ru-inn-12-name = ИНН 12\ndetector-ru-inn-12-description = Тестовый ИНН 12\n",
        )
        .unwrap();

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let (bytes, _) = compile_pack_to_bytes(&pack_dir, None, &signing_key).unwrap();
        let pack = Arc::new(
            Pack::from_bytes_allow_untrusted(
                &bytes,
                &TrustStore::default(),
                &PackLoadLimits::default(),
            )
            .unwrap(),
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
            assert!(
                err.contains(&file_str),
                "error '{err}' must contain path '{file_str}'"
            );
            assert!(
                err.contains(":2"),
                "error '{err}' must contain line number ':2'"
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

        let exact_miss_path = tmp.path().join("exact_miss.jsonl");
        fs::write(
            &exact_miss_path,
            concat!(
                r#"{"id":"span_wrong_offset","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":0,"end":12}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let miss_report = run_corpus(&plan, &mut scratch, &exact_miss_path).unwrap();
        assert_eq!(miss_report.summary.tp, 0);
        assert_eq!(miss_report.summary.fn_count, 1);
        assert_eq!(miss_report.summary.fp, 1);
        assert!(!miss_report.is_pass());
        assert_eq!(miss_report.misses.len(), 1);
        assert_eq!(miss_report.misses[0].kind, "FN");
        assert!(
            miss_report.misses[0].details.contains("span=0..12"),
            "FN details '{}' must include expected span=0..12",
            miss_report.misses[0].details
        );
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
}

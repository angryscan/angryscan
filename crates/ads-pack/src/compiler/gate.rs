//! YAML detector DTOs and L0 test-vector gate (`ads-pattern` + `BoundaryRule` + `ads-validate`).

use std::borrow::Cow;

use ads_mask::MaskConfig;
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
use ads_types::{Normalizer, Severity};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, Verdict, validate_chain};
use semver::Version;
use serde::{Deserialize, Serialize};

use crate::model::{
    ExternalPolicy, RecognizerSpec, ScoringConfig, contains_custom_validator, default_jurisdiction,
};

use super::error::{CompileError, CompileWarning};

/// Target medium for a detector test vector (`tests.{tp, fp}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestMedium {
    /// Unstructured text (`scan_text`).
    Text,
    /// Structured table cell (`scan_record`).
    Cell,
}

/// Scan sensitivity profile for a detector test vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestProfile {
    /// Default balanced profile.
    Balanced,
    /// High-recall profile.
    HighRecall,
}

/// Peer column `(name, value)` accompanying a tabular `scan_record` test vector.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestPeerField {
    /// Column name.
    pub name: String,
    /// Cell value.
    pub value: String,
}

/// Declarative positive (`tp`) or negative (`fp`) test vector declared in a detector YAML file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestVector {
    /// Input text or cell value.
    pub text: String,
    /// Optional column/field name for `scan_record`.
    #[serde(default)]
    pub field: Option<String>,
    /// Optional surrounding context phrase for `scan_text`.
    #[serde(default)]
    pub context: Option<String>,
    /// Optional explicit scan medium (`text` or `cell`).
    #[serde(default)]
    pub medium: Option<TestMedium>,
    /// Optional explicit scan profile (`balanced` or `high_recall`).
    #[serde(default)]
    pub profile: Option<TestProfile>,
    /// Optional peer columns for multi-column `scan_record` tests.
    #[serde(default)]
    pub peers: Vec<TestPeerField>,
}

impl TestVector {
    /// Returns the effective text evaluated by L0/L1 text gates:
    /// `"{context} {text}"` when `context` is non-empty and not already present in `text`,
    /// otherwise `text`.
    #[must_use]
    pub fn effective_text(&self) -> Cow<'_, str> {
        match self.context.as_deref() {
            Some(ctx) if !ctx.is_empty() && !self.text.contains(ctx) => {
                Cow::Owned(format!("{ctx} {}", self.text))
            }
            _ => Cow::Borrowed(&self.text),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum BoundaryYaml {
    Asymmetric {
        left: BoundarySpec,
        right: BoundarySpec,
    },
    Symmetric(BoundarySpec),
}

impl BoundaryYaml {
    pub(super) fn to_rule(&self) -> BoundaryRule {
        match self {
            Self::Asymmetric { left, right } => BoundaryRule::new(left.clone(), right.clone()),
            Self::Symmetric(spec) => BoundaryRule::symmetric(spec.clone()),
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct TestsYaml {
    pub tp: Vec<TestVector>,
    pub fp: Vec<TestVector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DetectorYaml {
    pub key: String,
    pub version: Version,
    pub severity: Severity,
    pub category: String,
    #[serde(default = "default_jurisdiction")]
    pub jurisdiction: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub pattern: String,
    #[serde(default)]
    pub capabilities_required: Vec<String>,
    #[serde(default)]
    pub max_match_bytes: Option<usize>,
    pub boundary: BoundaryYaml,
    pub normalizer: Normalizer,
    pub normalizer_version: u16,
    #[serde(default)]
    pub validators: Vec<ValidatorSpec>,
    #[serde(default)]
    pub recognizer: RecognizerSpec,
    pub scoring: ScoringConfig,
    pub mask_default: MaskConfig,
    #[serde(default)]
    pub external: Option<ExternalPolicy>,
    pub tests: TestsYaml,
}

fn collect_custom_plugins(validators: &[ValidatorSpec], out: &mut Vec<String>) {
    for spec in validators {
        match spec {
            ValidatorSpec::CustomValidator { plugin_id } => out.push(plugin_id.clone()),
            ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
                collect_custom_plugins(validators, out);
            }
            _ => {}
        }
    }
}

fn has_builtin_validator(spec: &ValidatorSpec) -> bool {
    match spec {
        ValidatorSpec::CustomValidator { .. } => false,
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            validators.iter().any(has_builtin_validator)
        }
        _ => true,
    }
}

fn fp_l1_deferral_reason(det: &DetectorYaml, fp: &TestVector) -> Option<&'static str> {
    if det.recognizer != RecognizerSpec::Regex {
        return Some("non-regex recognizer requires L1 evaluation");
    }
    if fp.field.is_some()
        || fp.context.is_some()
        || fp.medium.is_some()
        || fp.profile.is_some()
        || !fp.peers.is_empty()
    {
        return Some("contextual or tabular fp vector requires L1 evaluation");
    }
    None
}

pub(super) fn run_l0_test_gate(
    det: &DetectorYaml,
    pattern_spec: &PatternSpec,
    boundary: &BoundaryRule,
    dictionaries: &InMemoryDictionaryProvider,
    warnings: &mut Vec<CompileWarning>,
) -> Result<(), CompileError> {
    if det.tests.tp.is_empty() {
        return Err(CompileError::TestVectorGateFailed {
            detector_key: det.key.clone(),
            kind: "tp",
            index: 0,
            reason: String::from("at least one tp vector is required"),
        });
    }
    if det.tests.fp.is_empty() {
        return Err(CompileError::TestVectorGateFailed {
            detector_key: det.key.clone(),
            kind: "fp",
            index: 0,
            reason: String::from("at least one fp vector is required"),
        });
    }

    let mut custom_plugins = Vec::new();
    collect_custom_plugins(&det.validators, &mut custom_plugins);

    if let Some(ext) = &det.external
        && contains_custom_validator(&ext.standalone_validators)
    {
        return Err(CompileError::TestVectorGateFailed {
            detector_key: det.key.clone(),
            kind: "tp",
            index: 0,
            reason: String::from("external.standalone_validators must not contain CustomValidator"),
        });
    }

    if !custom_plugins.is_empty() {
        warnings.push(CompileWarning::CustomValidatorSkipped {
            detector_key: det.key.clone(),
            plugin_ids: custom_plugins,
        });
    }

    match pattern_spec {
        PatternSpec::Linear(linear) => {
            run_linear_test_gate(det, linear, boundary, dictionaries, warnings)
        }
        PatternSpec::Pcre2 { .. } => run_pcre2_test_gate(det, dictionaries, warnings),
    }
}

#[allow(clippy::too_many_lines)]
fn run_linear_test_gate(
    det: &DetectorYaml,
    linear: &LinearPattern,
    boundary: &BoundaryRule,
    dictionaries: &InMemoryDictionaryProvider,
    warnings: &mut Vec<CompileWarning>,
) -> Result<(), CompileError> {
    for (idx, tp) in det.tests.tp.iter().enumerate() {
        let eff = tp.effective_text();
        let boundary_valid: Vec<_> = linear
            .find_overlapping_matches(&eff)
            .into_iter()
            .filter(|s| boundary.check_boundaries(&eff, s.start, s.end, true, true))
            .collect();
        if boundary_valid.is_empty() {
            return Err(CompileError::TestVectorGateFailed {
                detector_key: det.key.clone(),
                kind: "tp",
                index: idx,
                reason: String::from("no match satisfied Pattern IR and BoundarySpec"),
            });
        }
        let standalone_validators = det
            .external
            .as_ref()
            .map_or(&[][..], |e| e.standalone_validators.as_slice());
        let passed = boundary_valid.iter().any(|s| {
            let normalized = det.normalizer.normalize(&eff[s.start..s.end]);
            let res = validate_chain(
                &det.validators,
                &det.key,
                normalized.as_bytes(),
                Some(dictionaries),
                None,
            );
            if !matches!(res.verdict, Verdict::Pass | Verdict::Unknown) {
                return false;
            }
            if !standalone_validators.is_empty() {
                let sa_res = validate_chain(
                    standalone_validators,
                    &det.key,
                    normalized.as_bytes(),
                    Some(dictionaries),
                    None,
                );
                if !matches!(sa_res.verdict, Verdict::Pass) {
                    return false;
                }
            }
            true
        });
        if !passed {
            return Err(CompileError::TestVectorGateFailed {
                detector_key: det.key.clone(),
                kind: "tp",
                index: idx,
                reason: String::from("matched span failed built-in validators"),
            });
        }
    }

    for (idx, fp) in det.tests.fp.iter().enumerate() {
        if let Some(reason) = fp_l1_deferral_reason(det, fp) {
            warnings.push(CompileWarning::TestVectorDeferredToL1 {
                detector_key: det.key.clone(),
                vector_index: idx,
                reason: String::from(reason),
            });
            continue;
        }

        let boundary_valid: Vec<_> = linear
            .find_overlapping_matches(&fp.text)
            .into_iter()
            .filter(|s| boundary.check_boundaries(&fp.text, s.start, s.end, true, true))
            .collect();
        if boundary_valid.is_empty() {
            continue;
        }
        let mut saw_unknown = false;
        for s in boundary_valid {
            let normalized = det.normalizer.normalize(&fp.text[s.start..s.end]);
            let res = validate_chain(
                &det.validators,
                &det.key,
                normalized.as_bytes(),
                Some(dictionaries),
                None,
            );
            match res.verdict {
                Verdict::Fail => {}
                Verdict::Unknown => {
                    saw_unknown = true;
                }
                Verdict::Pass => {
                    return Err(CompileError::TestVectorGateFailed {
                        detector_key: det.key.clone(),
                        kind: "fp",
                        index: idx,
                        reason: format!(
                            "false positive span '{}' unexpectedly passed L0 gate",
                            &fp.text[s.start..s.end]
                        ),
                    });
                }
            }
        }
        if saw_unknown {
            warnings.push(CompileWarning::TestVectorValidatorSkipped {
                detector_key: det.key.clone(),
                kind: "fp",
                index: idx,
                reason: String::from("matched span cannot be rejected without CustomValidator"),
            });
        }
    }

    Ok(())
}

fn run_pcre2_test_gate(
    det: &DetectorYaml,
    dictionaries: &InMemoryDictionaryProvider,
    warnings: &mut Vec<CompileWarning>,
) -> Result<(), CompileError> {
    warnings.push(CompileWarning::Pcre2MatchingSkipped {
        detector_key: det.key.clone(),
    });
    let standalone_validators = det
        .external
        .as_ref()
        .map_or(&[][..], |e| e.standalone_validators.as_slice());
    if !standalone_validators.is_empty() {
        for (idx, tp) in det.tests.tp.iter().enumerate() {
            let normalized = det.normalizer.normalize(&tp.text);
            let sa_res = validate_chain(
                standalone_validators,
                &det.key,
                normalized.as_bytes(),
                Some(dictionaries),
                None,
            );
            if !matches!(sa_res.verdict, Verdict::Pass) {
                return Err(CompileError::TestVectorGateFailed {
                    detector_key: det.key.clone(),
                    kind: "tp",
                    index: idx,
                    reason: String::from("PCRE2 tp vector failed standalone_validators"),
                });
            }
        }
    }
    let has_builtin = det.validators.iter().any(has_builtin_validator);
    if !has_builtin {
        warnings.push(CompileWarning::TestVectorValidatorSkipped {
            detector_key: det.key.clone(),
            kind: "tp/fp",
            index: 0,
            reason: String::from("no built-in validators to evaluate PCRE2 test vectors"),
        });
        return Ok(());
    }

    for (idx, tp) in det.tests.tp.iter().enumerate() {
        let normalized = det.normalizer.normalize(&tp.text);
        let res = validate_chain(
            &det.validators,
            &det.key,
            normalized.as_bytes(),
            Some(dictionaries),
            None,
        );
        if !matches!(res.verdict, Verdict::Pass | Verdict::Unknown) {
            return Err(CompileError::TestVectorGateFailed {
                detector_key: det.key.clone(),
                kind: "tp",
                index: idx,
                reason: String::from("PCRE2 tp vector failed built-in validators"),
            });
        }
    }

    for (idx, fp) in det.tests.fp.iter().enumerate() {
        if let Some(reason) = fp_l1_deferral_reason(det, fp) {
            warnings.push(CompileWarning::TestVectorDeferredToL1 {
                detector_key: det.key.clone(),
                vector_index: idx,
                reason: String::from(reason),
            });
            continue;
        }

        let normalized = det.normalizer.normalize(&fp.text);
        let res = validate_chain(
            &det.validators,
            &det.key,
            normalized.as_bytes(),
            Some(dictionaries),
            None,
        );
        match res.verdict {
            Verdict::Fail => {}
            Verdict::Unknown => {
                warnings.push(CompileWarning::TestVectorValidatorSkipped {
                    detector_key: det.key.clone(),
                    kind: "fp",
                    index: idx,
                    reason: String::from(
                        "PCRE2 fp vector cannot be rejected without CustomValidator",
                    ),
                });
            }
            Verdict::Pass => {
                return Err(CompileError::TestVectorGateFailed {
                    detector_key: det.key.clone(),
                    kind: "fp",
                    index: idx,
                    reason: String::from("PCRE2 fp vector unexpectedly passed built-in validators"),
                });
            }
        }
    }

    Ok(())
}

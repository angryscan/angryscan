//! YAML detector DTOs and L0 test-vector gate (`ads-pattern` + `BoundaryRule` + `ads-validate`).

use ads_mask::MaskConfig;
use ads_pattern::{BoundaryRule, BoundarySpec, LinearPattern, PatternSpec};
use ads_types::{Normalizer, Severity};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, Verdict, validate_chain};
use semver::Version;
use serde::Deserialize;

use crate::model::ScoringConfig;

use super::error::{CompileError, CompileWarning};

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
pub(super) struct TestVectorYaml {
    pub text: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub field: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub context: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct TestsYaml {
    pub tp: Vec<TestVectorYaml>,
    pub fp: Vec<TestVectorYaml>,
}

#[derive(Debug, Deserialize)]
pub(super) struct DetectorYaml {
    pub key: String,
    pub version: Version,
    pub severity: Severity,
    pub category: String,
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
    pub scoring: ScoringConfig,
    pub mask_default: MaskConfig,
    pub tests: TestsYaml,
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

    let mut builtin_validators = Vec::new();
    let mut custom_plugins = Vec::new();
    for spec in &det.validators {
        match spec {
            ValidatorSpec::CustomValidator { plugin_id } => {
                custom_plugins.push(plugin_id.clone());
            }
            other => builtin_validators.push(other.clone()),
        }
    }

    let has_custom = !custom_plugins.is_empty();
    if has_custom {
        warnings.push(CompileWarning::CustomValidatorSkipped {
            detector_key: det.key.clone(),
            plugin_ids: custom_plugins,
        });
    }

    match pattern_spec {
        PatternSpec::Linear(linear) => run_linear_test_gate(
            det,
            linear,
            boundary,
            &builtin_validators,
            has_custom,
            dictionaries,
            warnings,
        ),
        PatternSpec::Pcre2 { .. } => {
            run_pcre2_test_gate(det, &builtin_validators, dictionaries, warnings)
        }
    }
}

fn run_linear_test_gate(
    det: &DetectorYaml,
    linear: &LinearPattern,
    boundary: &BoundaryRule,
    builtin_validators: &[ValidatorSpec],
    has_custom: bool,
    dictionaries: &InMemoryDictionaryProvider,
    warnings: &mut Vec<CompileWarning>,
) -> Result<(), CompileError> {
    for (idx, tp) in det.tests.tp.iter().enumerate() {
        let boundary_valid: Vec<_> = linear
            .find_overlapping_matches(&tp.text)
            .into_iter()
            .filter(|s| boundary.check_boundaries(&tp.text, s.start, s.end, true, true))
            .collect();
        if boundary_valid.is_empty() {
            return Err(CompileError::TestVectorGateFailed {
                detector_key: det.key.clone(),
                kind: "tp",
                index: idx,
                reason: String::from("no match satisfied Pattern IR and BoundarySpec"),
            });
        }
        let passed = boundary_valid.iter().any(|s| {
            let normalized = det.normalizer.normalize(&tp.text[s.start..s.end]);
            let res = validate_chain(
                builtin_validators,
                &det.key,
                normalized.as_bytes(),
                Some(dictionaries),
                None,
            );
            res.verdict == Verdict::Pass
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
        let boundary_valid: Vec<_> = linear
            .find_overlapping_matches(&fp.text)
            .into_iter()
            .filter(|s| boundary.check_boundaries(&fp.text, s.start, s.end, true, true))
            .collect();
        if boundary_valid.is_empty() {
            continue;
        }
        if builtin_validators.is_empty() && has_custom {
            warnings.push(CompileWarning::TestVectorValidatorSkipped {
                detector_key: det.key.clone(),
                kind: "fp",
                index: idx,
                reason: String::from("matched span cannot be rejected without CustomValidator"),
            });
            continue;
        }
        for s in boundary_valid {
            let normalized = det.normalizer.normalize(&fp.text[s.start..s.end]);
            let res = validate_chain(
                builtin_validators,
                &det.key,
                normalized.as_bytes(),
                Some(dictionaries),
                None,
            );
            if res.verdict == Verdict::Pass {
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

    Ok(())
}

fn run_pcre2_test_gate(
    det: &DetectorYaml,
    builtin_validators: &[ValidatorSpec],
    dictionaries: &InMemoryDictionaryProvider,
    warnings: &mut Vec<CompileWarning>,
) -> Result<(), CompileError> {
    warnings.push(CompileWarning::Pcre2MatchingSkipped {
        detector_key: det.key.clone(),
    });
    if builtin_validators.is_empty() {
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
            builtin_validators,
            &det.key,
            normalized.as_bytes(),
            Some(dictionaries),
            None,
        );
        if res.verdict != Verdict::Pass {
            return Err(CompileError::TestVectorGateFailed {
                detector_key: det.key.clone(),
                kind: "tp",
                index: idx,
                reason: String::from("PCRE2 tp vector failed built-in validators"),
            });
        }
    }

    for (idx, fp) in det.tests.fp.iter().enumerate() {
        let normalized = det.normalizer.normalize(&fp.text);
        let res = validate_chain(
            builtin_validators,
            &det.key,
            normalized.as_bytes(),
            Some(dictionaries),
            None,
        );
        if res.verdict == Verdict::Pass {
            return Err(CompileError::TestVectorGateFailed {
                detector_key: det.key.clone(),
                kind: "fp",
                index: idx,
                reason: String::from("PCRE2 fp vector unexpectedly passed built-in validators"),
            });
        }
    }

    Ok(())
}

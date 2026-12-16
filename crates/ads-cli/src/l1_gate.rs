//! Mandatory L1 detection gate for `angryscan pack validate` and `angryscan pack build`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use ads_detect::scorer::sigmoid;
use ads_detect::{
    DetectError, DetectionPlan, DetectionScratch, RecordField, ScanProfile, ScratchBudget,
    scan_record_with_profile, scan_text_with_profile,
};
use ads_pack::PackError;
use ads_pack::compiler::{PackSource, TestMedium, TestProfile, TestVector};
use ads_types::FindingFlags;
use ads_validate::ValidatorSpec;

/// Non-fatal warning produced during L1 gate evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1Warning {
    /// Canonical detector key.
    pub detector_key: String,
    /// Diagnostic warning message.
    pub message: String,
}

impl fmt::Display for L1Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.detector_key, self.message)
    }
}

/// Summary produced by [`run_l1_gate`].
#[derive(Debug, Clone, Default)]
pub struct L1Report {
    /// Number of detectors compiled and evaluated in the L1 plan.
    pub checked_detectors: usize,
    /// Non-fatal L1 warnings (e.g. skipped `pcre2` or offline `CustomValidator` findings).
    pub warnings: Vec<L1Warning>,
}

/// Fatal L1 gate rejection error.
#[derive(Debug)]
pub enum L1Error {
    /// Failed to materialize runtime `Pack`.
    Pack(PackError),
    /// Failed to compile `DetectionPlan` or run scan in `ads-detect`.
    Detect(DetectError),
    /// Two distinct keys in a scoring map fold to the same lowercase Unicode key.
    UnicodeFoldingKeyCollision {
        /// Detector key.
        detector_key: String,
        /// Scoring map name (`field_weights`, `field_token_weights`, `context_weights`).
        map_name: &'static str,
        /// First raw key.
        first_key: String,
        /// Second colliding raw key.
        second_key: String,
        /// Shared lowercase folded key.
        folded: String,
    },
    /// Detector `report_threshold` is statically unreachable even with maximum positive LLR signals.
    UnreachableThreshold {
        /// Detector key.
        detector_key: String,
        /// Maximum achievable probability `sigmoid(max_logit)`.
        max_confidence: f64,
        /// Configured `report_threshold`.
        report_threshold: f64,
    },
    /// Positive (`tp`) test vector produced no matching finding at L1.
    TpMissed {
        /// Detector key.
        detector_key: String,
        /// Zero-based index in `tests.tp`.
        index: usize,
        /// Scan mode (`"text"` or `"cell"`).
        mode: &'static str,
    },
    /// Negative (`fp`) test vector unexpectedly produced a confirmed finding at L1.
    FpTriggered {
        /// Detector key.
        detector_key: String,
        /// Zero-based index in `tests.fp`.
        index: usize,
        /// Scan mode (`"text"` or `"cell"`).
        mode: &'static str,
        /// Matched substring.
        matched_value: String,
    },
}

impl fmt::Display for L1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pack(err) => write!(f, "L1 pack materialization failed: {err}"),
            Self::Detect(err) => write!(f, "L1 detection engine error: {err}"),
            Self::UnicodeFoldingKeyCollision {
                detector_key,
                map_name,
                first_key,
                second_key,
                folded,
            } => write!(
                f,
                "L1 gate failed for '{detector_key}': Unicode-folding key collision in {map_name}: '{first_key}' and '{second_key}' both fold to '{folded}'"
            ),
            Self::UnreachableThreshold {
                detector_key,
                max_confidence,
                report_threshold,
            } => write!(
                f,
                "L1 gate failed for '{detector_key}': unreachable threshold (max achievable confidence {max_confidence:.6} < report_threshold {report_threshold:.6})"
            ),
            Self::TpMissed {
                detector_key,
                index,
                mode,
            } => write!(
                f,
                "L1 gate failed for '{detector_key}' (tp[{index}] in {mode} mode): expected finding was not reported"
            ),
            Self::FpTriggered {
                detector_key,
                index,
                mode,
                matched_value,
            } => write!(
                f,
                "L1 gate failed for '{detector_key}' (fp[{index}] in {mode} mode): unexpected false positive '{matched_value}'"
            ),
        }
    }
}

impl std::error::Error for L1Error {}

impl From<PackError> for L1Error {
    fn from(err: PackError) -> Self {
        Self::Pack(err)
    }
}

impl From<DetectError> for L1Error {
    fn from(err: DetectError) -> Self {
        Self::Detect(err)
    }
}

/// Executes the mandatory L1 gate for a validated [`PackSource`].
pub fn run_l1_gate(source: &PackSource) -> Result<L1Report, L1Error> {
    let pack = Arc::new(source.to_runtime_pack()?);
    let plan = DetectionPlan::from_pack(Arc::clone(&pack), &BTreeSet::new())?;
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default())?;

    let mut report = L1Report::default();

    for src_det in &source.detectors {
        let det = &src_det.detector;
        if det.capabilities_required.iter().any(|c| c == "pcre2")
            || det.pattern.as_linear().is_none()
        {
            report.warnings.push(L1Warning {
                detector_key: det.key.clone(),
                message: String::from(
                    "skipping L1 gate for detector requiring non-linear 'pcre2' capability",
                ),
            });
            continue;
        }
        if plan.find_detector(&det.key).is_none() {
            report.warnings.push(L1Warning {
                detector_key: det.key.clone(),
                message: format!(
                    "skipping L1 gate for detector inactive under empty host capabilities (requires {:?})",
                    det.capabilities_required
                ),
            });
            continue;
        }

        check_unicode_folding_collisions(&det.key, "field_weights", &det.scoring.field_weights)?;
        check_unicode_folding_collisions(
            &det.key,
            "field_token_weights",
            &det.scoring.field_token_weights,
        )?;
        check_unicode_folding_collisions(
            &det.key,
            "context_weights",
            &det.scoring.context_weights,
        )?;

        check_threshold_reachability(det)?;

        let has_custom = has_custom_validator(&det.validators);

        for (idx, vec) in src_det.tp.iter().enumerate() {
            let (mode, matched) = evaluate_vector(&plan, &mut scratch, &det.key, vec)?;
            if matched.is_empty() {
                return Err(L1Error::TpMissed {
                    detector_key: det.key.clone(),
                    index: idx,
                    mode,
                });
            }
        }

        for (idx, vec) in src_det.fp.iter().enumerate() {
            let (mode, matched) = evaluate_vector(&plan, &mut scratch, &det.key, vec)?;
            if !matched.is_empty() {
                let all_unverified_custom = has_custom
                    && matched
                        .iter()
                        .all(|m| m.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
                if all_unverified_custom {
                    report.warnings.push(L1Warning {
                        detector_key: det.key.clone(),
                        message: format!(
                            "fp[{idx}] ({mode} mode) matched '{}' with UNVERIFIED_PLUGIN_ERROR (offline CustomValidator)",
                            matched[0].value
                        ),
                    });
                } else {
                    let offending = if has_custom {
                        matched
                            .iter()
                            .find(|m| !m.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR))
                            .unwrap_or(&matched[0])
                    } else {
                        &matched[0]
                    };
                    return Err(L1Error::FpTriggered {
                        detector_key: det.key.clone(),
                        index: idx,
                        mode,
                        matched_value: offending.value.clone(),
                    });
                }
            }
        }

        report.checked_detectors += 1;
    }

    Ok(report)
}

#[derive(Debug)]
struct MatchedFinding {
    value: String,
    flags: FindingFlags,
}

fn evaluate_vector(
    plan: &DetectionPlan,
    scratch: &mut DetectionScratch,
    detector_key: &str,
    vec: &TestVector,
) -> Result<(&'static str, Vec<MatchedFinding>), L1Error> {
    let profile = match vec.profile {
        Some(TestProfile::HighRecall) => ScanProfile::HighRecall,
        Some(TestProfile::Balanced) | None => ScanProfile::Balanced,
    };

    let is_cell = matches!(vec.medium, Some(TestMedium::Cell))
        || (vec.medium.is_none() && (vec.field.is_some() || !vec.peers.is_empty()));

    if is_cell {
        let mut fields = Vec::with_capacity(1 + vec.peers.len());
        fields.push(RecordField {
            name: vec.field.as_deref().unwrap_or(""),
            value: vec.text.as_str(),
        });
        for peer in &vec.peers {
            fields.push(RecordField {
                name: peer.name.as_str(),
                value: peer.value.as_str(),
            });
        }
        let out = scan_record_with_profile(plan, scratch, &fields, profile, None)?;
        let matched = out
            .findings
            .into_iter()
            .filter(|f| f.detector_key == detector_key && f.field_index == Some(0))
            .map(|f| MatchedFinding {
                value: vec.text[f.start..f.end].to_owned(),
                flags: f.flags,
            })
            .collect();
        Ok(("cell", matched))
    } else {
        let eff = vec.effective_text();
        let out = scan_text_with_profile(plan, scratch, &eff, profile, None)?;
        let matched = out
            .findings
            .into_iter()
            .filter(|f| f.detector_key == detector_key)
            .map(|f| MatchedFinding {
                value: eff[f.start..f.end].to_owned(),
                flags: f.flags,
            })
            .collect();
        Ok(("text", matched))
    }
}

fn check_unicode_folding_collisions(
    detector_key: &str,
    map_name: &'static str,
    map: &BTreeMap<String, f64>,
) -> Result<(), L1Error> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for raw_key in map.keys() {
        let folded = fold_lowercase(raw_key);
        if let Some(prev) = seen.insert(folded.clone(), raw_key.clone()) {
            return Err(L1Error::UnicodeFoldingKeyCollision {
                detector_key: detector_key.to_owned(),
                map_name,
                first_key: prev,
                second_key: raw_key.clone(),
                folded,
            });
        }
    }
    Ok(())
}

fn check_threshold_reachability(det: &ads_pack::Detector) -> Result<(), L1Error> {
    let s = &det.scoring;
    let max_exact_field = s
        .field_weights
        .values()
        .copied()
        .filter(|&w| w > 0.0)
        .fold(0.0_f64, f64::max);
    let sum_pos_field_tokens: f64 = s
        .field_token_weights
        .values()
        .copied()
        .filter(|&w| w > 0.0)
        .sum();
    let max_positive_field_llr = max_exact_field.max(sum_pos_field_tokens).max(0.0);

    let sum_positive_context_llr: f64 = s
        .context_weights
        .values()
        .copied()
        .filter(|&w| w > 0.0)
        .sum();
    let full_cell_pos = s.full_cell_llr.max(0.0);
    let sum_positive_peer_llr: f64 = s
        .peer_detector_weights
        .values()
        .copied()
        .filter(|&w| w > 0.0)
        .sum();

    let max_logit = s.prior
        + s.pattern_llr
        + max_positive_field_llr
        + sum_positive_context_llr
        + full_cell_pos
        + sum_positive_peer_llr;
    let max_confidence = sigmoid(max_logit);

    if max_confidence < s.report_threshold {
        return Err(L1Error::UnreachableThreshold {
            detector_key: det.key.clone(),
            max_confidence,
            report_threshold: s.report_threshold,
        });
    }
    Ok(())
}

fn has_custom_validator(validators: &[ValidatorSpec]) -> bool {
    validators.iter().any(|v| match v {
        ValidatorSpec::CustomValidator { .. } => true,
        ValidatorSpec::AnyOf { validators } | ValidatorSpec::AllOf { validators } => {
            has_custom_validator(validators)
        }
        _ => false,
    })
}

fn fold_lowercase(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut dst = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            dst.push(if b0.is_ascii_uppercase() { b0 + 32 } else { b0 });
            i += 1;
        } else if b0 == 0xD0 && i + 1 < bytes.len() {
            let b1 = bytes[i + 1];
            let (f0, f1) = match b1 {
                0x80..=0x8F => (0xD1, b1 + 0x10),
                0x90..=0x9F => (0xD0, b1 + 0x20),
                0xA0..=0xAF => (0xD1, b1 - 0x20),
                _ => (0xD0, b1),
            };
            dst.push(f0);
            dst.push(f1);
            i += 2;
        } else if let Some(ch) = src[i..].chars().next() {
            let mut utf8 = [0u8; 4];
            for lc in ch.to_lowercase() {
                let encoded = lc.encode_utf8(&mut utf8);
                dst.extend_from_slice(encoded.as_bytes());
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    String::from_utf8(dst).expect("Unicode lowercase folding preserves valid UTF-8")
}

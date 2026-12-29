//! Deterministic canonical `plan_fingerprint` calculation and `DetectionPlan` manifest helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

use ads_config::{
    ScanProfileConfig, UserRegexConfig, UserSignatureConfig, resolve_user_dictionary_rule,
};
use ads_detect::{
    AnalyzerBackend, AnalyzerFingerprintMeta, CompiledUserDictionary, CompiledUserRegex,
    DetectionPlan, PlanOptions, ScanProfile, UserDictionaryRule, UserRegexRule, UserSigBoundary,
    UserSignature,
};
use ads_pack::{MaskConfig, OverlayResolver, Pack, PackSourceKind, ResolvedDetector};
use ads_store::DetectorManifestEntry;
use ads_types::{DetectorId, NORMALIZER_VERSION_V1, Normalizer};
use sha2::{Digest, Sha256};

use crate::error::AppError;

const PLAN_FINGERPRINT_DOMAIN: &[u8] = b"ads.v1.plan_fingerprint\0";

/// Deterministic metadata identifying an active external validator plugin for `plan_fingerprint`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActiveValidatorFingerprintMeta {
    /// Plugin module identifier.
    pub plugin_id: String,
    /// Semantic version string of the verified validator module.
    pub version: String,
    /// Hex-encoded SHA-256 digest of the canonical JSON plugin configuration.
    pub config_sha256: String,
}

fn build_plan_options_base(
    profile: &ScanProfileConfig,
    user_dictionaries: Vec<UserDictionaryRule>,
) -> PlanOptions {
    let user_sigs_disabled = profile
        .disabled_categories
        .iter()
        .any(|c| c == "user_signature");
    let user_signatures = if user_sigs_disabled {
        Vec::new()
    } else {
        profile
            .user_signatures
            .iter()
            .filter(|sig| sig.enabled && profile.min_severity.is_none_or(|min| sig.severity >= min))
            .map(UserSignatureConfig::to_user_signature)
            .collect()
    };
    let user_regexes_disabled = profile
        .disabled_categories
        .iter()
        .any(|c| c == "user_regex");
    let user_regexes = if user_regexes_disabled {
        Vec::new()
    } else {
        profile
            .user_regexes
            .iter()
            .filter(|rule| {
                rule.enabled && profile.min_severity.is_none_or(|min| rule.severity >= min)
            })
            .map(UserRegexConfig::to_user_regex_rule)
            .collect()
    };
    PlanOptions {
        include_keys: profile.enabled_detectors.clone(),
        exclude_keys: profile.disabled_detectors.clone(),
        include_categories: profile.enabled_categories.clone(),
        include_jurisdictions: profile.enabled_jurisdictions.clone(),
        user_signatures,
        user_regexes,
        user_dictionaries,
    }
}

/// Converts a [`ScanProfileConfig`] into [`PlanOptions`] for [`DetectionPlan`] compilation,
/// filtering `user_signatures` by `enabled = false`, `disabled_categories` (`"user_signature"`),
/// and `min_severity`; `user_regexes` by `enabled = false`, `disabled_categories` (`"user_regex"`),
/// and `min_severity`; and inline `user_dictionaries` by `enabled = false`, `disabled_categories`
/// (`"user_dictionary"`), and `min_severity`.
///
/// Note: pack detector exclusions for `disabled_categories` and `min_severity`, as well as
/// path-backed `user_dictionaries`, require [`plan_options_for_sources_in_dir`].
#[must_use]
pub fn plan_options_from_profile(profile: &ScanProfileConfig) -> PlanOptions {
    let user_dicts_disabled = profile
        .disabled_categories
        .iter()
        .any(|c| c == "user_dictionary");
    let user_dictionaries = if user_dicts_disabled {
        Vec::new()
    } else {
        profile
            .user_dictionaries
            .iter()
            .filter(|dict| {
                dict.enabled
                    && dict.path.is_none()
                    && profile.min_severity.is_none_or(|min| dict.severity >= min)
            })
            .filter_map(|dict| {
                dict.entries.as_ref().map(|entries| UserDictionaryRule {
                    key: dict.key.clone(),
                    entries: entries.clone(),
                    severity: dict.severity,
                    boundary_mode: dict.boundary_mode.into(),
                    case_insensitive: dict.case_insensitive,
                    mask_default: dict.mask_default,
                })
            })
            .collect()
    };
    build_plan_options_base(profile, user_dictionaries)
}

/// Resolves [`PlanOptions`] from `profile` against `sources`, expanding `profile.disabled_categories`
/// and `profile.min_severity` into `PlanOptions.exclude_keys` for winning pack detectors and
/// loading any active file-backed `user_dictionaries` relative to `config_dir`.
///
/// User rules (`user_signatures`, `user_regexes`, and `user_dictionaries`) with `enabled = false`,
/// or excluded by `disabled_categories` / `min_severity`, are filtered out (and skipped before
/// touching the filesystem for file-backed `user_dictionaries`).
pub fn plan_options_for_sources_in_dir(
    profile: &ScanProfileConfig,
    config_dir: Option<&Path>,
    sources: &[(PackSourceKind, Arc<Pack>)],
    host_capabilities: &BTreeSet<String>,
) -> Result<PlanOptions, AppError> {
    let user_dicts_disabled = profile
        .disabled_categories
        .iter()
        .any(|c| c == "user_dictionary");
    let mut resolved_dicts = Vec::new();
    if !user_dicts_disabled {
        for dict in &profile.user_dictionaries {
            if !dict.enabled || profile.min_severity.is_some_and(|min| dict.severity < min) {
                continue;
            }
            resolved_dicts.push(resolve_user_dictionary_rule(dict, config_dir)?);
        }
    }
    let mut options = build_plan_options_base(profile, resolved_dicts);

    if profile.disabled_categories.is_empty() && profile.min_severity.is_none() {
        return Ok(options);
    }

    let supported_capabilities = ads_detect::filter_pure_rust_capabilities(host_capabilities);
    let catalog = OverlayResolver::resolve(sources.iter().cloned(), &supported_capabilities)
        .map_err(ads_detect::DetectError::from)?;
    let mut excluded: BTreeSet<String> = options.exclude_keys.into_iter().collect();
    for resolved in catalog.detectors() {
        let det = &resolved.detector;
        let cat_disabled = profile
            .disabled_categories
            .iter()
            .any(|c| c == &det.category);
        let below_min = profile.min_severity.is_some_and(|min| det.severity < min);
        if cat_disabled || below_min {
            excluded.insert(det.key.clone());
        }
    }
    options.exclude_keys = excluded.into_iter().collect();
    Ok(options)
}

/// Resolves [`PlanOptions`] from `profile` against `sources` without a workspace `config_dir`.
///
/// Relative `user_dictionaries[].path` entries fail with a configuration error; prefer
/// [`plan_options_for_sources_in_dir`] when a workspace `config_dir` is available.
pub fn plan_options_for_sources(
    profile: &ScanProfileConfig,
    sources: &[(PackSourceKind, Arc<Pack>)],
    host_capabilities: &BTreeSet<String>,
) -> Result<PlanOptions, AppError> {
    plan_options_for_sources_in_dir(profile, None, sources, host_capabilities)
}

/// Builds the [`DetectorManifestEntry`] snapshot persisted in `ScanMeta` for a compiled [`DetectionPlan`].
#[must_use]
pub fn detector_manifest_from_plan(plan: &DetectionPlan) -> Vec<DetectorManifestEntry> {
    let mut entries = Vec::with_capacity(
        plan.detectors().len()
            + plan.user_signatures().len()
            + plan.user_regexes().len()
            + plan.user_dictionaries().len(),
    );

    for resolved in plan.detectors() {
        let det = &resolved.detector;
        entries.push(DetectorManifestEntry {
            detector_id: resolved.id,
            key: det.key.clone(),
            category: det.category.clone(),
            severity: det.severity,
            jurisdiction: (!det.jurisdiction.is_empty()).then(|| det.jurisdiction.clone()),
            normalizer: det.normalizer,
            normalizer_version: det.normalizer_version,
        });
    }

    for sig in plan.user_signatures() {
        let Some(detector_id) = plan.find_detector(&sig.key) else {
            continue;
        };
        let normalizer = if sig.case_insensitive {
            Normalizer::UnicodeLowerCollapseWs
        } else {
            Normalizer::Raw
        };
        entries.push(DetectorManifestEntry {
            detector_id,
            key: sig.key.clone(),
            category: String::from("user_signature"),
            severity: sig.severity,
            jurisdiction: None,
            normalizer,
            normalizer_version: NORMALIZER_VERSION_V1,
        });
    }

    for compiled in plan.user_regexes() {
        let Some(detector_id) = plan.find_detector(&compiled.rule.key) else {
            continue;
        };
        entries.push(DetectorManifestEntry {
            detector_id,
            key: compiled.rule.key.clone(),
            category: String::from("user_regex"),
            severity: compiled.rule.severity,
            jurisdiction: None,
            normalizer: compiled.normalizer(),
            normalizer_version: NORMALIZER_VERSION_V1,
        });
    }

    for compiled in plan.user_dictionaries() {
        let Some(detector_id) = plan.find_detector(&compiled.rule.key) else {
            continue;
        };
        let normalizer = if compiled.rule.case_insensitive {
            Normalizer::UnicodeLowerCollapseWs
        } else {
            Normalizer::Raw
        };
        entries.push(DetectorManifestEntry {
            detector_id,
            key: compiled.rule.key.clone(),
            category: String::from("user_dictionary"),
            severity: compiled.rule.severity,
            jurisdiction: None,
            normalizer,
            normalizer_version: NORMALIZER_VERSION_V1,
        });
    }

    entries
}

/// Computes a deterministic 32-byte SHA-256 fingerprint over the canonical representation of:
/// - `scan_profile` (`Balanced` vs `HighRecall`)
/// - sorted active packs (`pack_id`, `version`, `key_id`, `is_untrusted`)
/// - active detectors (rules, patterns, boundaries, normalizers, validators, scoring weights, masks)
/// - canonicalized `PlanOptions` (`include_keys`, `exclude_keys`, `include_categories`, `include_jurisdictions`)
/// - sorted canonical `user_signatures`
///
/// Note: Unlike [`compute_profile_plan_fingerprint`] (which [`crate::Workspace::plan_fingerprint`]
/// uses), this function hashes empty `disabled_categories = &[]` and `min_severity = None`.
/// Use [`compute_profile_plan_fingerprint`] together with [`plan_options_for_sources`] when a
/// [`ScanProfileConfig`] sets `disabled_categories` or `min_severity`.
#[must_use]
pub fn compute_plan_fingerprint(
    plan: &DetectionPlan,
    options: &PlanOptions,
    scan_profile: ScanProfile,
) -> [u8; 32] {
    compute_plan_fingerprint_internal(plan, options, scan_profile, &[], None, &[], &[])
}

/// Computes a deterministic 32-byte SHA-256 fingerprint incorporating `profile.disabled_categories`
/// and `profile.min_severity` in addition to [`compute_plan_fingerprint`].
///
/// Delegates to [`compute_profile_plan_fingerprint_with_analyzers`] with `&[]` so scans without
/// external analyzers remain bit-for-bit identical to M3a even on v2 packs with `Detector.external`.
#[must_use]
pub fn compute_profile_plan_fingerprint(
    plan: &DetectionPlan,
    options: &PlanOptions,
    profile: &ScanProfileConfig,
) -> [u8; 32] {
    compute_profile_plan_fingerprint_with_analyzers(plan, options, profile, &[])
}

/// Computes a deterministic 32-byte SHA-256 fingerprint incorporating `profile.disabled_categories`,
/// `profile.min_severity`, and active external analyzers.
///
/// When `active_analyzers` is empty, neither `Detector.external` nor any analyzer section is
/// hashed, preserving exact bit-for-bit M3a fingerprint parity.
/// When `active_analyzers` is non-empty, both `Detector.external` for every active detector and
/// the sorted `active_analyzers` metadata (`plugin_id`, `version`, `config_sha256`,
/// `companion_digest_sha256`) are hashed so switching `--no-analyzers -> boost -> standalone ->
/// another model` deterministically invalidates `UnchangedIncremental`.
#[must_use]
pub fn compute_profile_plan_fingerprint_with_analyzers(
    plan: &DetectionPlan,
    options: &PlanOptions,
    profile: &ScanProfileConfig,
    active_analyzers: &[AnalyzerFingerprintMeta],
) -> [u8; 32] {
    compute_profile_plan_fingerprint_with_plugins(plan, options, profile, active_analyzers, &[])
}

/// Computes a deterministic 32-byte SHA-256 fingerprint incorporating `profile.disabled_categories`,
/// `profile.min_severity`, active external analyzers, and active external validators.
///
/// When `active_validators` is empty, zero bytes are appended to the fingerprint preimage,
/// preserving exact bit-for-bit compatibility with earlier plans.
#[must_use]
pub fn compute_profile_plan_fingerprint_with_plugins(
    plan: &DetectionPlan,
    options: &PlanOptions,
    profile: &ScanProfileConfig,
    active_analyzers: &[AnalyzerFingerprintMeta],
    active_validators: &[ActiveValidatorFingerprintMeta],
) -> [u8; 32] {
    compute_plan_fingerprint_internal(
        plan,
        options,
        profile.scan_profile.into(),
        &profile.disabled_categories,
        profile.min_severity,
        active_analyzers,
        active_validators,
    )
}

/// Collects deterministic, sorted [`AnalyzerFingerprintMeta`] entries from active analyzer backends.
#[must_use]
pub(crate) fn collect_active_analyzer_fingerprint_meta(
    analyzers: &[Arc<dyn AnalyzerBackend>],
) -> Vec<AnalyzerFingerprintMeta> {
    let mut metas: Vec<AnalyzerFingerprintMeta> = analyzers
        .iter()
        .filter_map(|backend| backend.fingerprint_meta())
        .collect();
    metas.sort_by(|a, b| {
        a.plugin_id
            .cmp(&b.plugin_id)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.config_sha256.cmp(&b.config_sha256))
            .then_with(|| a.companion_digest_sha256.cmp(&b.companion_digest_sha256))
    });
    metas.dedup();
    metas
}

fn compute_plan_fingerprint_internal(
    plan: &DetectionPlan,
    options: &PlanOptions,
    scan_profile: ScanProfile,
    disabled_categories: &[String],
    min_severity: Option<ads_types::Severity>,
    active_analyzers: &[AnalyzerFingerprintMeta],
    active_validators: &[ActiveValidatorFingerprintMeta],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PLAN_FINGERPRINT_DOMAIN);

    // 1. ScanProfile
    hash_u8(
        &mut hasher,
        match scan_profile {
            ScanProfile::Balanced => 0,
            ScanProfile::HighRecall => 1,
        },
    );

    // 2. Sorted unique active packs
    let mut active_packs: Vec<(&str, String, &[u8; 32], bool)> = Vec::new();
    let mut seen_pack_ptrs = BTreeSet::new();
    for resolved in plan.detectors() {
        let ptr = Arc::as_ptr(&resolved.source_pack) as usize;
        if seen_pack_ptrs.insert(ptr) {
            let p: &Pack = &resolved.source_pack;
            active_packs.push((
                p.pack_id(),
                p.pack_version().to_string(),
                p.key_id(),
                p.is_untrusted(),
            ));
        }
    }
    active_packs.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    active_packs.dedup();
    hash_usize(&mut hasher, active_packs.len());
    for (pack_id, version, key_id, is_untrusted) in active_packs {
        hash_str(&mut hasher, pack_id);
        hash_str(&mut hasher, &version);
        hasher.update(key_id);
        hash_bool(&mut hasher, is_untrusted);
    }

    // 3. Sorted active detectors
    let mut detectors: Vec<&ResolvedDetector> = plan.detectors().iter().collect();
    detectors.sort_by(|a, b| a.detector.key.cmp(&b.detector.key));
    hash_usize(&mut hasher, detectors.len());
    for resolved in &detectors {
        hash_resolved_detector(&mut hasher, resolved);
    }

    // 4. Canonical PlanOptions filters + profile category/severity bounds
    hash_sorted_strings(&mut hasher, &options.include_keys);
    hash_sorted_strings(&mut hasher, &options.exclude_keys);
    hash_sorted_strings(&mut hasher, &options.include_categories);
    hash_sorted_strings(&mut hasher, &options.include_jurisdictions);
    hash_sorted_strings(&mut hasher, disabled_categories);
    match min_severity {
        Some(sev) => {
            hash_u8(&mut hasher, 1);
            hash_u16(&mut hasher, sev.as_u16());
        }
        None => hash_u8(&mut hasher, 0),
    }

    // 5. Canonical sorted user signatures (both from plan and options to remain invariant-safe)
    let mut plan_sigs: Vec<&UserSignature> = plan.user_signatures().iter().collect();
    plan_sigs.sort_by(|a, b| a.key.cmp(&b.key));
    hash_usize(&mut hasher, plan_sigs.len());
    for sig in plan_sigs {
        hash_user_signature(&mut hasher, sig);
    }

    let mut opt_sigs: Vec<&UserSignature> = options.user_signatures.iter().collect();
    opt_sigs.sort_by(|a, b| a.key.cmp(&b.key));
    hash_usize(&mut hasher, opt_sigs.len());
    for sig in opt_sigs {
        hash_user_signature(&mut hasher, sig);
    }

    // 6. Canonical sorted user regexes (hashed with explicit discriminant byte only when non-empty
    //    so profiles with empty `user_regexes` remain bit-for-bit identical to `m2-5a`).
    if !plan.user_regexes().is_empty() || !options.user_regexes.is_empty() {
        hash_u8(&mut hasher, 1);
        let mut plan_regexes: Vec<&CompiledUserRegex> = plan.user_regexes().iter().collect();
        plan_regexes.sort_by(|a, b| a.rule.key.cmp(&b.rule.key));
        hash_usize(&mut hasher, plan_regexes.len());
        for compiled in plan_regexes {
            hash_user_regex_rule(&mut hasher, &compiled.rule);
        }

        let mut opt_regexes: Vec<&UserRegexRule> = options.user_regexes.iter().collect();
        opt_regexes.sort_by(|a, b| a.key.cmp(&b.key));
        hash_usize(&mut hasher, opt_regexes.len());
        for rule in opt_regexes {
            hash_user_regex_rule(&mut hasher, rule);
        }
    }

    // 7. ExternalPolicy + active analyzers (hashed STRICTLY when `!active_analyzers.is_empty()`
    //    so zero-ML / `--no-analyzers` scans remain bit-for-bit identical to M3a even on v2 packs).
    if !active_analyzers.is_empty() {
        hash_active_analyzers(&mut hasher, &detectors, active_analyzers);
    }

    // 8. Canonical sorted user dictionaries (hashed STRICTLY when non-empty so profiles without
    //    `user_dictionaries` remain bit-for-bit identical to `m2-5a`..`m3c-1`).
    if !plan.user_dictionaries().is_empty() || !options.user_dictionaries.is_empty() {
        hash_user_dictionaries(
            &mut hasher,
            plan.user_dictionaries(),
            &options.user_dictionaries,
        );
    }

    // 9. Active external validators (hashed STRICTLY when `!active_validators.is_empty()`
    //    so plans without active autoloaded validators preserve exact preimage parity).
    if !active_validators.is_empty() {
        hash_active_validators(&mut hasher, active_validators);
    }

    hasher.finalize().into()
}

fn hash_active_validators(
    hasher: &mut Sha256,
    active_validators: &[ActiveValidatorFingerprintMeta],
) {
    hasher.update(b"ads.v1.active_validators\0");
    let mut sorted: Vec<&ActiveValidatorFingerprintMeta> = active_validators.iter().collect();
    sorted.sort_by(|a, b| {
        a.plugin_id
            .cmp(&b.plugin_id)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.config_sha256.cmp(&b.config_sha256))
    });
    sorted.dedup();
    hash_usize(hasher, sorted.len());
    for meta in sorted {
        hash_str(hasher, &meta.plugin_id);
        hash_str(hasher, &meta.version);
        hash_str(hasher, &meta.config_sha256);
    }
}

fn hash_active_analyzers(
    hasher: &mut Sha256,
    detectors: &[&ResolvedDetector],
    active_analyzers: &[AnalyzerFingerprintMeta],
) {
    hasher.update(b"ads.v1.active_analyzers\0");
    hash_usize(hasher, detectors.len());
    for resolved in detectors {
        hash_str(hasher, &resolved.detector.key);
        hash_json(hasher, &resolved.detector.external);
    }

    let mut sorted_analyzers: Vec<&AnalyzerFingerprintMeta> = active_analyzers.iter().collect();
    sorted_analyzers.sort_by(|a, b| {
        a.plugin_id
            .cmp(&b.plugin_id)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.config_sha256.cmp(&b.config_sha256))
            .then_with(|| a.companion_digest_sha256.cmp(&b.companion_digest_sha256))
    });
    sorted_analyzers.dedup();
    hash_usize(hasher, sorted_analyzers.len());
    for meta in sorted_analyzers {
        hash_str(hasher, &meta.plugin_id);
        hash_str(hasher, &meta.version);
        hash_str(hasher, &meta.config_sha256);
        hash_str(hasher, &meta.companion_digest_sha256);
    }
}

fn hash_detector_definition(hasher: &mut Sha256, det: &ads_pack::Detector) {
    hash_str(hasher, &det.key);
    hash_str(hasher, &det.version.to_string());
    hash_u16(hasher, det.severity.as_u16());
    hash_str(hasher, &det.category);
    hash_str(hasher, &det.jurisdiction);
    hash_sorted_strings(hasher, &det.tags);

    hash_bool(hasher, det.pattern.is_pcre2());
    hash_str(hasher, det.pattern.raw_pattern());
    hash_usize(hasher, det.pattern.max_match_bytes());
    hash_sorted_strings(hasher, &det.capabilities_required);

    hash_json(hasher, &det.boundary);
    hash_json(hasher, &det.normalizer);
    hash_u16(hasher, det.normalizer_version);
    hash_json(hasher, &det.validators);
    hash_json(hasher, &det.recognizer);
    hash_scoring(hasher, &det.scoring);
    hash_mask_config(hasher, &det.mask_default);
}

fn hash_resolved_detector(hasher: &mut Sha256, resolved: &ResolvedDetector) {
    hash_detector_definition(hasher, &resolved.detector);

    // Owning pack identity
    hash_str(hasher, resolved.source_pack.pack_id());
    hash_str(hasher, &resolved.source_pack.pack_version().to_string());
    hasher.update(resolved.source_pack.key_id());
    hash_bool(hasher, resolved.source_pack.is_untrusted());
}

/// Computes a deterministic SHA-256 hex digest from an already-loaded and verified in-memory [`Pack`].
#[must_use]
pub(crate) fn compute_pack_snapshot_digest_hex(pack: &Pack) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ads.v1.pack_snapshot\0");
    hash_str(&mut hasher, pack.pack_id());
    hash_str(&mut hasher, &pack.pack_version().to_string());
    hash_u16(&mut hasher, pack.min_engine_abi());
    hasher.update(pack.key_id());
    hash_bool(&mut hasher, pack.is_untrusted());
    hash_usize(&mut hasher, pack.detectors().len());
    for det in pack.detectors() {
        hash_detector_definition(&mut hasher, det);
    }
    let locales: Vec<String> = pack.locales().into_iter().map(str::to_owned).collect();
    hash_sorted_strings(&mut hasher, &locales);

    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hash_scoring(hasher: &mut Sha256, scoring: &ads_pack::ScoringConfig) {
    hash_f64(hasher, scoring.prior);
    hash_f64(hasher, scoring.report_threshold);
    hash_f64(hasher, scoring.pattern_llr);
    hash_weight_map(hasher, &scoring.field_weights);
    hash_weight_map(hasher, &scoring.context_weights);
    hash_usize(hasher, scoring.left_ctx);
    hash_usize(hasher, scoring.right_ctx);
    hash_f64(hasher, scoring.full_cell_llr);
    hash_weight_map(hasher, &scoring.field_token_weights);
    hash_weight_map(hasher, &scoring.peer_detector_weights);
    match scoring.high_recall_threshold {
        Some(v) => {
            hash_u8(hasher, 1);
            hash_f64(hasher, v);
        }
        None => hash_u8(hasher, 0),
    }
    if (scoring.external_llr_weight - 1.0).abs() > f64::EPSILON {
        hash_u8(hasher, 1);
        hash_f64(hasher, scoring.external_llr_weight);
    }
}

fn hash_weight_map(hasher: &mut Sha256, map: &BTreeMap<String, f64>) {
    hash_usize(hasher, map.len());
    for (k, &v) in map {
        hash_str(hasher, k);
        hash_f64(hasher, v);
    }
}

fn hash_user_signature(hasher: &mut Sha256, sig: &UserSignature) {
    hash_str(hasher, &sig.key);
    hash_str(hasher, &sig.literal);
    hash_u16(hasher, sig.severity.as_u16());
    hash_u8(
        hasher,
        match sig.boundary_mode {
            UserSigBoundary::Substring => 0,
            UserSigBoundary::WordPrefix => 1,
            UserSigBoundary::WholeWord => 2,
        },
    );
    hash_bool(hasher, sig.case_insensitive);
    hash_mask_config(hasher, &sig.mask_default);
}

fn hash_user_regex_rule(hasher: &mut Sha256, rule: &UserRegexRule) {
    hash_str(hasher, &rule.key);
    hash_str(hasher, &rule.pattern);
    hash_u16(hasher, rule.severity.as_u16());
    hash_u8(
        hasher,
        match rule.boundary_mode {
            UserSigBoundary::Substring => 0,
            UserSigBoundary::WordPrefix => 1,
            UserSigBoundary::WholeWord => 2,
        },
    );
    hash_bool(hasher, rule.case_insensitive);
    hash_mask_config(hasher, &rule.mask_default);
}

fn hash_user_dictionaries(
    hasher: &mut Sha256,
    plan_user_dicts: &[CompiledUserDictionary],
    opt_user_dicts: &[UserDictionaryRule],
) {
    hasher.update(b"ads.v1.user_dictionaries\0");
    let mut plan_dicts: Vec<&CompiledUserDictionary> = plan_user_dicts.iter().collect();
    plan_dicts.sort_by(|a, b| a.rule.key.cmp(&b.rule.key));
    hash_usize(hasher, plan_dicts.len());
    for compiled in plan_dicts {
        hash_user_dictionary_rule(hasher, &compiled.rule);
    }

    let mut opt_dicts: Vec<&UserDictionaryRule> = opt_user_dicts.iter().collect();
    opt_dicts.sort_by(|a, b| a.key.cmp(&b.key));
    hash_usize(hasher, opt_dicts.len());
    for rule in opt_dicts {
        hash_user_dictionary_rule(hasher, rule);
    }
}

fn hash_user_dictionary_rule(hasher: &mut Sha256, rule: &UserDictionaryRule) {
    hash_str(hasher, &rule.key);
    hash_u16(hasher, rule.severity.as_u16());
    hash_u8(
        hasher,
        match rule.boundary_mode {
            UserSigBoundary::Substring => 0,
            UserSigBoundary::WordPrefix => 1,
            UserSigBoundary::WholeWord => 2,
        },
    );
    hash_bool(hasher, rule.case_insensitive);
    hash_mask_config(hasher, &rule.mask_default);
    hash_sorted_strings(hasher, &rule.entries);
}

fn hash_mask_config(hasher: &mut Sha256, mask: &MaskConfig) {
    hash_json(hasher, mask);
}

fn hash_sorted_strings(hasher: &mut Sha256, items: &[String]) {
    let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    hash_usize(hasher, sorted.len());
    for s in sorted {
        hash_str(hasher, s);
    }
}

fn hash_json<T: serde::Serialize>(hasher: &mut Sha256, value: &T) {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    hash_usize(hasher, bytes.len());
    hasher.update(&bytes);
}

fn hash_str(hasher: &mut Sha256, s: &str) {
    hash_usize(hasher, s.len());
    hasher.update(s.as_bytes());
}

fn hash_usize(hasher: &mut Sha256, v: usize) {
    hash_u64(hasher, u64::try_from(v).unwrap_or(u64::MAX));
}

fn hash_u64(hasher: &mut Sha256, v: u64) {
    hasher.update(v.to_le_bytes());
}

fn hash_u16(hasher: &mut Sha256, v: u16) {
    hasher.update(v.to_le_bytes());
}

fn hash_u8(hasher: &mut Sha256, v: u8) {
    hasher.update([v]);
}

fn hash_bool(hasher: &mut Sha256, v: bool) {
    hash_u8(hasher, u8::from(v));
}

fn hash_f64(hasher: &mut Sha256, v: f64) {
    let canonical = if v == 0.0 {
        0.0f64.to_bits()
    } else {
        v.to_bits()
    };
    hash_u64(hasher, canonical);
}

/// Helper resolving `detector_key` from a `FindingRecord` with manifest and plan fallbacks.
#[must_use]
pub(crate) fn resolve_detector_key<'a>(
    finding_key: &'a str,
    detector_id: DetectorId,
    manifest: &'a [DetectorManifestEntry],
    plan: &'a DetectionPlan,
) -> &'a str {
    if !finding_key.is_empty() {
        return finding_key;
    }
    if let Some(entry) = manifest.iter().find(|e| e.detector_id == detector_id) {
        return entry.key.as_str();
    }
    plan.detector_key(detector_id).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_user_regexes_preserves_exact_m2_5a_fingerprint_bytes() {
        let profile = ScanProfileConfig::default();
        let options = plan_options_from_profile(&profile);
        let plan = DetectionPlan::from_sources_with_options(Vec::new(), &BTreeSet::new(), &options)
            .expect("empty plan");

        let actual = compute_profile_plan_fingerprint(&plan, &options, &profile);

        // Exact m2-5a preimage without any user_regexes discriminant byte.
        let mut legacy_hasher = Sha256::new();
        legacy_hasher.update(PLAN_FINGERPRINT_DOMAIN);
        hash_u8(&mut legacy_hasher, 0); // Balanced
        hash_usize(&mut legacy_hasher, 0); // active_packs
        hash_usize(&mut legacy_hasher, 0); // detectors
        hash_usize(&mut legacy_hasher, 0); // include_keys
        hash_usize(&mut legacy_hasher, 0); // exclude_keys
        hash_usize(&mut legacy_hasher, 0); // include_categories
        hash_usize(&mut legacy_hasher, 0); // include_jurisdictions
        hash_usize(&mut legacy_hasher, 0); // disabled_categories
        hash_u8(&mut legacy_hasher, 0); // min_severity = None
        hash_usize(&mut legacy_hasher, 0); // plan user_signatures
        hash_usize(&mut legacy_hasher, 0); // options user_signatures
        let expected_legacy: [u8; 32] = legacy_hasher.finalize().into();

        assert_eq!(actual, expected_legacy);
    }
}

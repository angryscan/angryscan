//! Detector pack compiler (`pack.toml` + YAML + JSON Schema + L0 test gate + `.adspack` encoder).

mod dictionaries;
pub mod error;
mod gate;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ads_pattern::{BoundaryRule, PatternSpec};
use ads_types::{DetectorId, MAX_DETECTORS, NORMALIZER_VERSION_V1};
use ads_validate::InMemoryDictionaryProvider;
use ed25519_dalek::{Signer, SigningKey};
use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;
use rand::Rng;
use semver::Version;
use serde::Deserialize;
use unic_langid::LanguageIdentifier;

use crate::PackError;
use crate::format::{ADSPACK_FIXED_HEADER_LEN, ADSPACK_MAGIC};
use crate::model::{
    Detector, DetectorWire, PackPayloadWire, default_legacy_engine_abi, validate_any_of_depth,
    validate_external_policy, validate_recognizer_spec, validate_scoring_config,
};
use crate::pack::{Pack, detector_ftl_slug};
use crate::trust::{compute_pack_key_id, parse_seed_hex};

use dictionaries::compile_dictionaries;
pub use error::{CompileError, CompileWarning};
use gate::{DetectorYaml, run_l0_test_gate};
pub use gate::{TestMedium, TestPeerField, TestProfile, TestVector};

const DETECTOR_SCHEMA_JSON: &str = include_str!("../../../../spec/schema/detector.schema.json");
const ZSTD_COMPRESSION_LEVEL: i32 = 3;
const REQUIRED_LOCALES: [&str; 2] = ["ru", "en"];

/// Options controlling pack validation and compilation in [`crate::compiler`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PackCompileOptions {
    /// Require both `ru` and `en` `.ftl` locales with non-empty
    /// `detector-<slug>-name` and `detector-<slug>-description` keys for every detector.
    pub require_locales: bool,
}

/// Summary returned by [`validate_pack_dir`].
#[derive(Debug, Clone)]
pub struct ValidatedPack {
    /// Canonical `pack_id` from `pack.toml` (`""` if omitted).
    pub pack_id: String,
    /// Parsed `pack_version` from `pack.toml`.
    pub pack_version: Version,
    /// Minimum engine ABI declared in `pack.toml` (`1` by default).
    pub min_engine_abi: u16,
    /// Number of validated detectors.
    pub detectors_count: usize,
    /// Non-fatal warnings collected during the L0 gate.
    pub warnings: Vec<CompileWarning>,
}

/// Key source for signing a compiled `.adspack`.
pub enum SigningSource {
    /// Generate a fresh random ephemeral Ed25519 keypair.
    Ephemeral,
    /// Use a loaded Ed25519 [`SigningKey`].
    Key(Box<SigningKey>),
}

impl fmt::Debug for SigningSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ephemeral => f.write_str("Ephemeral"),
            Self::Key(_) => f.write_str("Key([REDACTED])"),
        }
    }
}

/// Options controlling [`build_pack_to_file`].
#[derive(Debug)]
pub struct BuildOptions<'a> {
    /// Optional `SemVer` overriding `pack.toml`'s `pack_version`.
    pub pack_version_override: Option<&'a Version>,
    /// Key source used to sign the container.
    pub signing_source: SigningSource,
    /// Optional path where the 64-char lowercase hex Ed25519 public key is written.
    pub pubkey_out: Option<&'a Path>,
    /// Require complete `ru` and `en` Fluent localization keys for every detector.
    pub require_locales: bool,
}

/// Summary returned after building and signing an `.adspack` file.
#[derive(Debug, Clone)]
pub struct BuildResult {
    /// Canonical `pack_id` written into the pack.
    pub pack_id: String,
    /// Effective `pack_version` written into the pack.
    pub pack_version: Version,
    /// Minimum engine ABI written into the pack.
    pub min_engine_abi: u16,
    /// Number of detectors compiled.
    pub detectors_count: usize,
    /// `key_id` (`SHA-256(b"ads.v1.pack_key_id" || pubkey)`).
    pub key_id: [u8; 32],
    /// Raw 32-byte Ed25519 verifying key.
    pub pubkey: [u8; 32],
    /// Compressed CBOR payload size in bytes.
    pub compressed_bytes: usize,
    /// Uncompressed CBOR payload size in bytes.
    pub uncompressed_bytes: usize,
    /// Non-fatal L0 gate warnings.
    pub warnings: Vec<CompileWarning>,
}

/// Parsed, L0-validated detector paired with its `tests.{tp, fp}` vectors for L1 gating.
#[derive(Debug, Clone)]
pub struct PackSourceDetector {
    /// Runtime-ready [`Detector`] sorted by `key` with deterministic `DetectorId(0..N-1)`.
    pub detector: Detector,
    /// Positive (`tp`) test vectors declared in YAML.
    pub tp: Vec<TestVector>,
    /// Negative (`fp`) test vectors declared in YAML.
    pub fp: Vec<TestVector>,
}

/// Validated pack source directory ready for L1 `ads-detect` gating without re-parsing YAML.
#[derive(Debug, Clone)]
pub struct PackSource {
    /// Canonical `pack_id` from `pack.toml` (`""` if omitted).
    pub pack_id: String,
    /// Effective `pack_version`.
    pub pack_version: Version,
    /// Minimum engine ABI declared in `pack.toml` (`1` by default).
    pub min_engine_abi: u16,
    /// Validated detectors sorted lexicographically by `key`.
    pub detectors: Vec<PackSourceDetector>,
    /// Compiled pack-local dictionaries (`BinTable` and `FstSet`).
    pub dictionaries: InMemoryDictionaryProvider,
    /// Validated Fluent `.ftl` sources keyed by canonical BCP-47 tag.
    pub locales: BTreeMap<String, String>,
    /// Non-fatal warnings collected during the L0 gate.
    pub warnings: Vec<CompileWarning>,
}

impl PackSource {
    /// Materializes an in-memory runtime [`Pack`] for L1 corpus gating before signing.
    pub fn to_runtime_pack(&self) -> Result<Pack, PackError> {
        let detectors = self.detectors.iter().map(|d| d.detector.clone()).collect();
        Pack::from_compiled_parts(
            self.pack_id.clone(),
            self.pack_version.clone(),
            self.min_engine_abi,
            detectors,
            self.dictionaries.clone(),
            self.locales.clone(),
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackManifestToml {
    #[serde(default)]
    pack_id: String,
    pack_version: String,
    #[serde(default = "default_legacy_engine_abi")]
    min_engine_abi: u16,
}

struct PreparedDetector {
    wire: DetectorWire,
    pattern: PatternSpec,
    tp: Vec<TestVector>,
    fp: Vec<TestVector>,
}

struct PreparedPack {
    pack_id: String,
    pack_version: Version,
    min_engine_abi: u16,
    detectors: Vec<PreparedDetector>,
    dictionaries: InMemoryDictionaryProvider,
    locales: BTreeMap<String, String>,
    warnings: Vec<CompileWarning>,
}

/// Reads a 64-character hex UTF-8 32-byte Ed25519 seed from `path` (allowing optional `\r?\n`).
pub fn read_signing_key_file(path: impl AsRef<Path>) -> Result<SigningKey, CompileError> {
    let raw = fs::read_to_string(path)?;
    let seed = parse_seed_hex(&raw)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Loads, validates (schema, `Pattern IR`, dictionaries, locales, L0 test gate), and returns
/// the full [`PackSource`] including `tests.{tp, fp}` vectors for downstream L1 gating.
pub fn load_pack_source(
    dir: impl AsRef<Path>,
    pack_version_override: Option<&Version>,
) -> Result<PackSource, CompileError> {
    load_pack_source_impl(
        dir.as_ref(),
        pack_version_override,
        PackCompileOptions::default(),
    )
}

/// Loads, validates, and returns [`PackSource`] with explicit [`PackCompileOptions`].
pub fn load_pack_source_with_options(
    dir: impl AsRef<Path>,
    options: PackCompileOptions,
) -> Result<PackSource, CompileError> {
    load_pack_source_impl(dir.as_ref(), None, options)
}

fn load_pack_source_impl(
    dir: &Path,
    pack_version_override: Option<&Version>,
    options: PackCompileOptions,
) -> Result<PackSource, CompileError> {
    let prepared = prepare_pack(dir, pack_version_override, options)?;
    let mut source_detectors = Vec::with_capacity(prepared.detectors.len());

    for (idx, item) in prepared.detectors.into_iter().enumerate() {
        let raw_id = u16::try_from(idx).map_err(|_| CompileError::TooManyDetectors {
            count: idx + 1,
            max: MAX_DETECTORS,
        })?;
        let id = DetectorId::new(raw_id).ok_or(CompileError::TooManyDetectors {
            count: idx + 1,
            max: MAX_DETECTORS,
        })?;
        let w = item.wire;
        source_detectors.push(PackSourceDetector {
            detector: Detector {
                id,
                key: w.key,
                version: w.version,
                severity: w.severity,
                category: w.category,
                jurisdiction: w.jurisdiction,
                tags: w.tags,
                pattern: item.pattern,
                capabilities_required: w.capabilities_required,
                boundary: w.boundary,
                normalizer: w.normalizer,
                normalizer_version: w.normalizer_version,
                validators: w.validators,
                recognizer: w.recognizer,
                scoring: w.scoring,
                mask_default: w.mask_default,
                external: w.external,
            },
            tp: item.tp,
            fp: item.fp,
        });
    }

    Ok(PackSource {
        pack_id: prepared.pack_id,
        pack_version: prepared.pack_version,
        min_engine_abi: prepared.min_engine_abi,
        detectors: source_detectors,
        dictionaries: prepared.dictionaries,
        locales: prepared.locales,
        warnings: prepared.warnings,
    })
}

/// Validates a pack source directory (manifest, schema, `Pattern IR`, dictionaries, locales, L0 test gate).
pub fn validate_pack_dir(dir: impl AsRef<Path>) -> Result<ValidatedPack, CompileError> {
    validate_pack_dir_with_options(dir, PackCompileOptions::default())
}

/// Validates a pack source directory with explicit [`PackCompileOptions`].
pub fn validate_pack_dir_with_options(
    dir: impl AsRef<Path>,
    options: PackCompileOptions,
) -> Result<ValidatedPack, CompileError> {
    let prepared = prepare_pack(dir.as_ref(), None, options)?;
    Ok(ValidatedPack {
        pack_id: prepared.pack_id,
        pack_version: prepared.pack_version,
        min_engine_abi: prepared.min_engine_abi,
        detectors_count: prepared.detectors.len(),
        warnings: prepared.warnings,
    })
}

/// Compiles and signs a pack source directory into `.adspack` bytes in memory.
pub fn compile_pack_to_bytes(
    dir: impl AsRef<Path>,
    pack_version_override: Option<&Version>,
    signing_key: &SigningKey,
) -> Result<(Vec<u8>, BuildResult), CompileError> {
    compile_pack_to_bytes_impl(
        dir.as_ref(),
        pack_version_override,
        signing_key,
        PackCompileOptions::default(),
    )
}

/// Compiles and signs a pack source directory into `.adspack` bytes in memory with explicit [`PackCompileOptions`].
pub fn compile_pack_to_bytes_with_options(
    dir: impl AsRef<Path>,
    signing_key: &SigningKey,
    options: PackCompileOptions,
) -> Result<Vec<u8>, CompileError> {
    let (bytes, _) = compile_pack_to_bytes_impl(dir.as_ref(), None, signing_key, options)?;
    Ok(bytes)
}

fn compile_pack_to_bytes_impl(
    dir: &Path,
    pack_version_override: Option<&Version>,
    signing_key: &SigningKey,
    options: PackCompileOptions,
) -> Result<(Vec<u8>, BuildResult), CompileError> {
    let prepared = prepare_pack(dir, pack_version_override, options)?;
    let detectors_count = prepared.detectors.len();
    let pack_id = prepared.pack_id.clone();
    let pack_version = prepared.pack_version.clone();
    let min_engine_abi = prepared.min_engine_abi;
    let warnings = prepared.warnings;

    let wire_detectors: Vec<DetectorWire> =
        prepared.detectors.into_iter().map(|d| d.wire).collect();

    let payload = PackPayloadWire {
        pack_id: prepared.pack_id,
        pack_version: prepared.pack_version,
        min_engine_abi: prepared.min_engine_abi,
        detectors: wire_detectors,
        dictionaries: prepared.dictionaries,
        locales: prepared.locales,
    };

    let mut cbor = Vec::new();
    ciborium::into_writer(&payload, &mut cbor)
        .map_err(|e| CompileError::Encoding(format!("CBOR serialization error: {e}")))?;

    let compressed = zstd::stream::encode_all(cbor.as_slice(), ZSTD_COMPRESSION_LEVEL)
        .map_err(|e| CompileError::Encoding(format!("zstd compression error: {e}")))?;

    let verifying_key = signing_key.verifying_key();
    let pubkey = verifying_key.to_bytes();
    let key_id = compute_pack_key_id(&pubkey);

    let header_len = u32::try_from(ADSPACK_FIXED_HEADER_LEN)
        .map_err(|_| CompileError::Encoding(String::from("header_len overflow")))?;
    let flags = 0u32;
    let uncompressed_len = cbor.len() as u64;
    let compressed_len = compressed.len() as u64;

    let mut header = Vec::with_capacity(ADSPACK_FIXED_HEADER_LEN);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&header_len.to_le_bytes());
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&uncompressed_len.to_le_bytes());
    header.extend_from_slice(&compressed_len.to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let signature = signing_key.sign(&signed_msg);

    let mut out = Vec::with_capacity(header.len() + 64 + compressed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&signature.to_bytes());
    out.extend_from_slice(&compressed);

    let result = BuildResult {
        pack_id,
        pack_version,
        min_engine_abi,
        detectors_count,
        key_id,
        pubkey,
        compressed_bytes: compressed.len(),
        uncompressed_bytes: cbor.len(),
        warnings,
    };

    Ok((out, result))
}

/// Compiles, signs, and writes an `.adspack` container to `out_path` (and optional public key hex).
pub fn build_pack_to_file(
    dir: impl AsRef<Path>,
    out_path: impl AsRef<Path>,
    options: &BuildOptions<'_>,
) -> Result<BuildResult, CompileError> {
    let ephemeral_key;
    let signing_key = match &options.signing_source {
        SigningSource::Ephemeral => {
            let mut seed = [0u8; 32];
            rand::rng().fill_bytes(&mut seed);
            ephemeral_key = SigningKey::from_bytes(&seed);
            seed.fill(0);
            &ephemeral_key
        }
        SigningSource::Key(sk) => sk.as_ref(),
    };

    let (bytes, result) = compile_pack_to_bytes_impl(
        dir.as_ref(),
        options.pack_version_override,
        signing_key,
        PackCompileOptions {
            require_locales: options.require_locales,
        },
    )?;

    if let Some(parent) = out_path.as_ref().parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, bytes)?;

    if let Some(pubkey_path) = options.pubkey_out {
        if let Some(parent) = pubkey_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(pubkey_path, hex::encode(result.pubkey))?;
    }

    Ok(result)
}

fn load_manifest(
    root: &Path,
    pack_version_override: Option<&Version>,
) -> Result<(String, Version, u16), CompileError> {
    let manifest_path = root.join("pack.toml");
    let manifest_str = fs::read_to_string(&manifest_path).map_err(|e| {
        CompileError::InvalidManifest(format!("failed to read {}: {e}", manifest_path.display()))
    })?;
    let manifest: PackManifestToml = toml::from_str(&manifest_str)
        .map_err(|e| CompileError::InvalidManifest(format!("TOML parse error: {e}")))?;
    let manifest_version = Version::parse(&manifest.pack_version).map_err(|e| {
        CompileError::InvalidManifest(format!(
            "invalid pack_version '{}': {e}",
            manifest.pack_version
        ))
    })?;
    if manifest.min_engine_abi == 0 {
        return Err(CompileError::InvalidManifest(String::from(
            "min_engine_abi must be >= 1",
        )));
    }
    Ok((
        manifest.pack_id,
        pack_version_override.cloned().unwrap_or(manifest_version),
        manifest.min_engine_abi,
    ))
}

fn parse_detector_file(
    file: &Path,
    schema_validator: &jsonschema::Validator,
    seen_keys: &mut BTreeSet<String>,
) -> Result<(DetectorYaml, PatternSpec, BoundaryRule), CompileError> {
    let content = fs::read_to_string(file)?;
    let json_val: serde_json::Value =
        serde_yaml_ng::from_str(&content).map_err(|e| CompileError::InvalidYaml {
            file: file.to_path_buf(),
            details: e.to_string(),
        })?;

    let schema_errors: Vec<String> = schema_validator
        .iter_errors(&json_val)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    if !schema_errors.is_empty() {
        return Err(CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details: schema_errors.join("; "),
        });
    }

    let det: DetectorYaml =
        serde_json::from_value(json_val).map_err(|e| CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details: e.to_string(),
        })?;

    if !seen_keys.insert(det.key.clone()) {
        return Err(CompileError::DuplicateDetectorKey(det.key));
    }
    if det.normalizer_version != NORMALIZER_VERSION_V1 {
        return Err(CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details: format!(
                "normalizer_version must be {NORMALIZER_VERSION_V1}, got {}",
                det.normalizer_version
            ),
        });
    }
    validate_scoring_config(&det.key, &det.scoring).map_err(|details| {
        CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details,
        }
    })?;
    validate_any_of_depth(&det.key, &det.validators).map_err(|details| {
        CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details,
        }
    })?;
    validate_recognizer_spec(&det.key, &det.recognizer).map_err(|details| {
        CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details,
        }
    })?;
    if let Some(ext) = &det.external {
        validate_external_policy(&det.key, ext).map_err(|details| CompileError::InvalidSchema {
            file: file.to_path_buf(),
            details,
        })?;
    }

    let pattern_spec = PatternSpec::parse(
        &det.pattern,
        &det.capabilities_required,
        det.max_match_bytes,
    )
    .map_err(|source| CompileError::InvalidPattern {
        file: file.to_path_buf(),
        key: det.key.clone(),
        source,
    })?;

    let boundary = det.boundary.to_rule();
    Ok((det, pattern_spec, boundary))
}

fn prepare_pack(
    root: &Path,
    pack_version_override: Option<&Version>,
    options: PackCompileOptions,
) -> Result<PreparedPack, CompileError> {
    let (pack_id, pack_version, min_engine_abi) = load_manifest(root, pack_version_override)?;

    let schema_json: serde_json::Value =
        serde_json::from_str(DETECTOR_SCHEMA_JSON).map_err(|e| {
            CompileError::Encoding(format!("internal detector schema JSON invalid: {e}"))
        })?;
    let schema_validator = jsonschema::validator_for(&schema_json).map_err(|e| {
        CompileError::Encoding(format!("internal detector schema compile error: {e}"))
    })?;

    let detectors_dir = root.join("detectors");
    let yaml_files = collect_files_recursive(&detectors_dir, &["yaml", "yml"])?;
    if yaml_files.is_empty() {
        return Err(CompileError::NoDetectorsFound);
    }
    if yaml_files.len() > MAX_DETECTORS {
        return Err(CompileError::TooManyDetectors {
            count: yaml_files.len(),
            max: MAX_DETECTORS,
        });
    }

    let mut seen_keys = BTreeSet::new();
    let mut parsed_detectors = Vec::with_capacity(yaml_files.len());
    for file in yaml_files {
        parsed_detectors.push(parse_detector_file(
            &file,
            &schema_validator,
            &mut seen_keys,
        )?);
    }

    let dictionaries = compile_dictionaries(root, &parsed_detectors)?;
    let (locales, bundles) = compile_locales(root)?;
    if options.require_locales {
        validate_required_locales(&bundles, &seen_keys)?;
    }

    let mut warnings = Vec::new();
    let mut prepared_detectors = Vec::with_capacity(parsed_detectors.len());

    for (det, pattern_spec, boundary) in parsed_detectors {
        run_l0_test_gate(&det, &pattern_spec, &boundary, &dictionaries, &mut warnings)?;

        prepared_detectors.push(PreparedDetector {
            wire: DetectorWire {
                key: det.key,
                version: det.version,
                severity: det.severity,
                category: det.category,
                jurisdiction: det.jurisdiction,
                tags: det.tags,
                pattern: det.pattern,
                capabilities_required: det.capabilities_required,
                max_match_bytes: det.max_match_bytes,
                boundary,
                normalizer: det.normalizer,
                normalizer_version: det.normalizer_version,
                validators: det.validators,
                recognizer: det.recognizer,
                scoring: det.scoring,
                mask_default: det.mask_default,
                external: det.external,
            },
            pattern: pattern_spec,
            tp: det.tests.tp,
            fp: det.tests.fp,
        });
    }

    prepared_detectors.sort_by(|a, b| a.wire.key.cmp(&b.wire.key));

    let any_detector_has_external = prepared_detectors
        .iter()
        .any(|d| d.wire.external.is_some());
    let effective_min_engine_abi =
        min_engine_abi.max(if any_detector_has_external { 2 } else { 1 });

    Ok(PreparedPack {
        pack_id,
        pack_version,
        min_engine_abi: effective_min_engine_abi,
        detectors: prepared_detectors,
        dictionaries,
        locales,
        warnings,
    })
}

type CompiledLocales = (
    BTreeMap<String, String>,
    BTreeMap<String, (PathBuf, FluentBundle<FluentResource>)>,
);

fn compile_locales(root: &Path) -> Result<CompiledLocales, CompileError> {
    let locales_dir = root.join("locales");
    if !locales_dir.exists() {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }
    let ftl_files = collect_files_recursive(&locales_dir, &["ftl"])?;
    let mut locales = BTreeMap::new();
    let mut bundles = BTreeMap::new();

    for file in ftl_files {
        let raw_stem = file.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
            CompileError::InvalidLocale {
                file: file.clone(),
                details: String::from("non-UTF-8 locale filename"),
            }
        })?;
        let langid: LanguageIdentifier =
            raw_stem.parse().map_err(|e| CompileError::InvalidLocale {
                file: file.clone(),
                details: format!("invalid BCP-47 locale tag '{raw_stem}': {e}"),
            })?;
        let canonical_tag = langid.to_string();
        if locales.contains_key(&canonical_tag) {
            return Err(CompileError::InvalidLocale {
                file: file.clone(),
                details: format!("duplicate locale '{canonical_tag}'"),
            });
        }
        let source = fs::read_to_string(&file)?;
        let resource = FluentResource::try_new(source.clone()).map_err(|(_, errs)| {
            CompileError::InvalidLocale {
                file: file.clone(),
                details: format!("Fluent parse errors: {errs:?}"),
            }
        })?;
        let mut bundle = FluentBundle::new_concurrent(vec![langid]);
        bundle.set_use_isolating(false);
        bundle
            .add_resource(resource)
            .map_err(|errs| CompileError::InvalidLocale {
                file: file.clone(),
                details: format!("Fluent bundle error: {errs:?}"),
            })?;
        locales.insert(canonical_tag.clone(), source);
        bundles.insert(canonical_tag, (file, bundle));
    }

    Ok((locales, bundles))
}

fn validate_required_locales(
    bundles: &BTreeMap<String, (PathBuf, FluentBundle<FluentResource>)>,
    detector_keys: &BTreeSet<String>,
) -> Result<(), CompileError> {
    for locale in REQUIRED_LOCALES {
        if !bundles.contains_key(locale) {
            return Err(CompileError::MissingLocaleFile {
                locale: String::from(locale),
            });
        }
    }

    for detector_key in detector_keys {
        let slug = detector_ftl_slug(detector_key);
        for locale in REQUIRED_LOCALES {
            let (file, bundle) = &bundles[locale];
            for suffix in ["name", "description"] {
                let message_id = format!("detector-{slug}-{suffix}");
                let Some(pattern) = bundle.get_message(&message_id).and_then(|msg| msg.value())
                else {
                    return Err(CompileError::MissingLocaleKey {
                        locale: String::from(locale),
                        detector_key: detector_key.clone(),
                        message_id,
                    });
                };
                let mut errors = Vec::new();
                let formatted = bundle.format_pattern(pattern, None, &mut errors);
                if !errors.is_empty() {
                    return Err(CompileError::InvalidLocale {
                        file: file.clone(),
                        details: format!(
                            "Fluent formatting errors for '{message_id}' (detector '{detector_key}'): {errors:?}"
                        ),
                    });
                }
                if formatted.trim().is_empty() {
                    return Err(CompileError::MissingLocaleKey {
                        locale: String::from(locale),
                        detector_key: detector_key.clone(),
                        message_id,
                    });
                }
            }
        }
    }

    Ok(())
}

fn collect_files_recursive(dir: &Path, extensions: &[&str]) -> Result<Vec<PathBuf>, CompileError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut stack = vec![dir.to_path_buf()];
    let mut files = Vec::new();

    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let path = entry.path();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file()
                && let Some(ext) = path.extension().and_then(|e| e.to_str())
                && extensions
                    .iter()
                    .any(|allowed| ext.eq_ignore_ascii_case(allowed))
            {
                files.push(path);
            }
        }
    }

    files.sort();
    Ok(files)
}

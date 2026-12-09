//! Detector pack compiler (`pack.toml` + YAML + JSON Schema + L0 test gate + `.adspack` encoder).

pub mod error;
mod gate;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use ads_pattern::{BoundaryRule, PatternSpec};
use ads_types::{MAX_DETECTORS, NORMALIZER_VERSION_V1};
use ads_validate::{BinTable, FstSet, InMemoryDictionaryProvider, ValidatorSpec};
use ed25519_dalek::{Signer, SigningKey};
use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;
use rand::Rng;
use semver::Version;
use serde::Deserialize;
use unic_langid::LanguageIdentifier;

use crate::format::{ADSPACK_FIXED_HEADER_LEN, ADSPACK_MAGIC};
use crate::model::{DetectorWire, PackPayloadWire};
use crate::trust::{compute_pack_key_id, parse_seed_hex};

pub use error::{CompileError, CompileWarning};
use gate::{DetectorYaml, run_l0_test_gate};

const DETECTOR_SCHEMA_JSON: &str = include_str!("../../../../spec/schema/detector.schema.json");
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

/// Summary returned by [`validate_pack_dir`].
#[derive(Debug, Clone)]
pub struct ValidatedPack {
    /// Parsed `pack_version` from `pack.toml`.
    pub pack_version: Version,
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
}

/// Summary returned after building and signing an `.adspack` file.
#[derive(Debug, Clone)]
pub struct BuildResult {
    /// Effective `pack_version` written into the pack.
    pub pack_version: Version,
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

#[derive(Debug, Deserialize)]
struct PackManifestToml {
    pack_version: String,
}

struct PreparedPack {
    pack_version: Version,
    detectors: Vec<DetectorWire>,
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

/// Validates a pack source directory (manifest, schema, `Pattern IR`, dictionaries, locales, L0 test gate).
pub fn validate_pack_dir(dir: impl AsRef<Path>) -> Result<ValidatedPack, CompileError> {
    let prepared = prepare_pack(dir.as_ref(), None)?;
    Ok(ValidatedPack {
        pack_version: prepared.pack_version,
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
    let prepared = prepare_pack(dir.as_ref(), pack_version_override)?;
    let detectors_count = prepared.detectors.len();
    let pack_version = prepared.pack_version.clone();
    let warnings = prepared.warnings;

    let payload = PackPayloadWire {
        pack_version: prepared.pack_version,
        detectors: prepared.detectors,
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
        pack_version,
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

    let (bytes, result) = compile_pack_to_bytes(dir, options.pack_version_override, signing_key)?;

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

fn load_manifest_version(
    root: &Path,
    pack_version_override: Option<&Version>,
) -> Result<Version, CompileError> {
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
    Ok(pack_version_override.cloned().unwrap_or(manifest_version))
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
) -> Result<PreparedPack, CompileError> {
    let pack_version = load_manifest_version(root, pack_version_override)?;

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
    let locales = compile_locales(root)?;

    let mut warnings = Vec::new();
    let mut wire_detectors = Vec::with_capacity(parsed_detectors.len());

    for (det, pattern_spec, boundary) in parsed_detectors {
        run_l0_test_gate(&det, &pattern_spec, &boundary, &dictionaries, &mut warnings)?;

        wire_detectors.push(DetectorWire {
            key: det.key,
            version: det.version,
            severity: det.severity,
            category: det.category,
            pattern: det.pattern,
            capabilities_required: det.capabilities_required,
            max_match_bytes: det.max_match_bytes,
            boundary,
            normalizer: det.normalizer,
            normalizer_version: det.normalizer_version,
            validators: det.validators,
            scoring: det.scoring,
            mask_default: det.mask_default,
        });
    }

    wire_detectors.sort_by(|a, b| a.key.cmp(&b.key));

    Ok(PreparedPack {
        pack_version,
        detectors: wire_detectors,
        dictionaries,
        locales,
        warnings,
    })
}

fn compile_dictionaries(
    root: &Path,
    detectors: &[(DetectorYaml, PatternSpec, BoundaryRule)],
) -> Result<InMemoryDictionaryProvider, CompileError> {
    let dict_dir = root.join("dictionaries");
    let mut bin_refs = BTreeSet::new();
    let mut fst_refs = BTreeSet::new();

    for (det, _, _) in detectors {
        for val in &det.validators {
            match val {
                ValidatorSpec::BinTableLookup { dict_ref, .. } => {
                    validate_dict_ref(&det.key, dict_ref)?;
                    bin_refs.insert(dict_ref.clone());
                }
                ValidatorSpec::FstSetMember { dict_ref, .. } => {
                    validate_dict_ref(&det.key, dict_ref)?;
                    fst_refs.insert(dict_ref.clone());
                }
                _ => {}
            }
        }
    }

    let mut provider = InMemoryDictionaryProvider::new();
    let mut parsed_entries: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();

    for dict_ref in bin_refs.union(&fst_refs) {
        let path = dict_dir.join(format!("{dict_ref}.txt"));
        if !path.is_file() {
            let owner = detectors
                .iter()
                .find(|(d, _, _)| {
                    d.validators.iter().any(|v| match v {
                        ValidatorSpec::BinTableLookup { dict_ref: r, .. }
                        | ValidatorSpec::FstSetMember { dict_ref: r, .. } => r == dict_ref,
                        _ => false,
                    })
                })
                .map_or_else(String::new, |(d, _, _)| d.key.clone());
            return Err(CompileError::MissingDictionary {
                detector_key: owner,
                dict_ref: dict_ref.clone(),
                path,
            });
        }
        let raw = fs::read_to_string(&path)?;
        let entries: Vec<Vec<u8>> = raw
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.as_bytes().to_vec())
            .collect();
        parsed_entries.insert(dict_ref.clone(), entries);
    }

    for dict_ref in &bin_refs {
        if let Some(entries) = parsed_entries.get(dict_ref) {
            provider.insert_bin_table(dict_ref.clone(), BinTable::from_entries(entries));
        }
    }
    for dict_ref in &fst_refs {
        if let Some(entries) = parsed_entries.get(dict_ref) {
            provider.insert_fst_set(dict_ref.clone(), FstSet::from_entries(entries));
        }
    }

    Ok(provider)
}

fn validate_dict_ref(detector_key: &str, dict_ref: &str) -> Result<(), CompileError> {
    let valid_component = !dict_ref.is_empty()
        && !dict_ref.contains(['/', '\\', ':', '\0'])
        && dict_ref != "."
        && !dict_ref.contains("..")
        && matches!(
            Path::new(dict_ref)
                .components()
                .collect::<Vec<_>>()
                .as_slice(),
            [Component::Normal(_)]
        );
    if !valid_component {
        return Err(CompileError::InvalidDictionaryRef {
            detector_key: detector_key.to_owned(),
            dict_ref: dict_ref.to_owned(),
        });
    }
    Ok(())
}

fn compile_locales(root: &Path) -> Result<BTreeMap<String, String>, CompileError> {
    let locales_dir = root.join("locales");
    if !locales_dir.exists() {
        return Ok(BTreeMap::new());
    }
    let ftl_files = collect_files_recursive(&locales_dir, &["ftl"])?;
    let mut locales = BTreeMap::new();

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
        bundle
            .add_resource(resource)
            .map_err(|errs| CompileError::InvalidLocale {
                file: file.clone(),
                details: format!("Fluent bundle error: {errs:?}"),
            })?;
        locales.insert(canonical_tag, source);
    }

    Ok(locales)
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

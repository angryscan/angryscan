//! Pure-Rust `.adspack` verifier, `ruzstd` streaming loader, and Fluent localization runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use ads_pattern::PatternSpec;
use ads_types::{DetectorId, MAX_DETECTORS, NORMALIZER_VERSION_V1};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ed25519_dalek::Signature;
use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource};
use ruzstd::decoding::StreamingDecoder;
use semver::Version;
use serde::Deserialize;
use unic_langid::LanguageIdentifier;

use crate::error::PackError;
use crate::format::{
    ADSPACK_FIXED_HEADER_LEN, ADSPACK_MAGIC, ADSPACK_SIGNATURE_LEN, PackLoadLimits,
};
use crate::model::{
    CURRENT_ENGINE_ABI, Detector, DetectorWire, ExternalPolicy, PackPayloadWire, RecognizerSpec,
    ScoringConfig, default_legacy_engine_abi, validate_any_of_depth, validate_external_policy,
    validate_recognizer_spec, validate_scoring_config,
};
use crate::trust::TrustStore;

struct LocaleBundle {
    bundle: FluentBundle<FluentResource>,
}

impl fmt::Debug for LocaleBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocaleBundle").finish_non_exhaustive()
    }
}

/// Verified, immutable `.adspack` knowledge container loaded into memory.
#[derive(Debug)]
pub struct Pack {
    id: String,
    version: Version,
    min_engine_abi: u16,
    key_id: [u8; 32],
    untrusted: bool,
    detectors: Vec<Detector>,
    dictionaries: InMemoryDictionaryProvider,
    locales: BTreeMap<String, LocaleBundle>,
}

impl Pack {
    /// Verifies and loads an `.adspack` container from an in-memory byte slice.
    ///
    /// Verification strictly runs in pre-decompression order:
    /// 1. Framing, magic, `header_len`, and `flags == 0`.
    /// 2. `compressed_len <= limits.max_compressed_pack_bytes`.
    /// 3. Exact total length (`header_len + 64 + compressed_len`).
    /// 4. `key_id` lookup in `trust_store`.
    /// 5. Ed25519 signature verification over `header || compressed_payload`.
    /// 6. Bounded streaming decompression via pure-Rust `ruzstd` (`<= max_decompressed_pack_bytes`).
    /// 7. Exact decompressed length check against `uncompressed_len`.
    /// 8. CBOR decode, schema/IR validation, deterministic `DetectorId` assignment, and Fluent FTL parsing.
    pub fn from_bytes(
        bytes: &[u8],
        trust_store: &TrustStore,
        limits: &PackLoadLimits,
    ) -> Result<Self, PackError> {
        Self::from_bytes_inner(bytes, trust_store, limits, false)
    }

    /// Loads an `.adspack` container from an in-memory byte slice, allowing unknown signing keys.
    ///
    /// If `header.key_id` is present in `trust_store`, the Ed25519 signature is still strictly
    /// verified (returning [`PackError::InvalidSignature`] if invalid and `is_untrusted() == false`
    /// if valid). Only when `header.key_id` is absent from `trust_store` is signature verification
    /// bypassed, returning a [`Pack`] with `is_untrusted() == true`. All framing, size limits,
    /// `min_engine_abi`, `MAX_DETECTORS`, and detector invariant checks remain strictly enforced.
    pub fn from_bytes_allow_untrusted(
        bytes: &[u8],
        trust_store: &TrustStore,
        limits: &PackLoadLimits,
    ) -> Result<Self, PackError> {
        Self::from_bytes_inner(bytes, trust_store, limits, true)
    }

    /// Reads and verifies an `.adspack` file from disk while enforcing `limits` before full buffering.
    pub fn load_file(
        path: impl AsRef<Path>,
        trust_store: &TrustStore,
        limits: &PackLoadLimits,
    ) -> Result<Self, PackError> {
        Self::load_file_inner(path.as_ref(), trust_store, limits, false)
    }

    /// Reads an `.adspack` file from disk while enforcing `limits`, allowing unknown signing keys.
    ///
    /// See [`Pack::from_bytes_allow_untrusted`] for the exact verification and trust semantics.
    pub fn load_file_allow_untrusted(
        path: impl AsRef<Path>,
        trust_store: &TrustStore,
        limits: &PackLoadLimits,
    ) -> Result<Self, PackError> {
        Self::load_file_inner(path.as_ref(), trust_store, limits, true)
    }

    fn from_bytes_inner(
        bytes: &[u8],
        trust_store: &TrustStore,
        limits: &PackLoadLimits,
        allow_untrusted: bool,
    ) -> Result<Self, PackError> {
        let header = parse_fixed_header(bytes, limits)?;

        if bytes.len() < header.expected_total {
            return Err(PackError::Truncated);
        }
        if bytes.len() > header.expected_total {
            return Err(PackError::TrailingBytes);
        }

        let header_bytes = &bytes[..header.header_len];
        let sig_bytes = &bytes[header.header_len..header.header_len + ADSPACK_SIGNATURE_LEN];
        let compressed_payload = &bytes[header.header_len + ADSPACK_SIGNATURE_LEN..];

        let untrusted = if let Some(verifying_key) = trust_store.get(&header.key_id) {
            let signature =
                Signature::from_slice(sig_bytes).map_err(|_| PackError::InvalidSignature)?;
            let mut signed_msg = Vec::with_capacity(header_bytes.len() + compressed_payload.len());
            signed_msg.extend_from_slice(header_bytes);
            signed_msg.extend_from_slice(compressed_payload);
            verifying_key
                .verify_strict(&signed_msg, &signature)
                .map_err(|_| PackError::InvalidSignature)?;
            false
        } else if allow_untrusted {
            true
        } else {
            return Err(PackError::UnknownSigningKey(header.key_id));
        };

        if header.uncompressed_len > limits.max_decompressed_pack_bytes as u64 {
            return Err(PackError::PackTooLarge {
                actual: header.uncompressed_len,
                limit: limits.max_decompressed_pack_bytes,
            });
        }

        let decompressed = decompress_bounded(
            compressed_payload,
            header.uncompressed_len,
            limits.max_decompressed_pack_bytes,
        )?;

        let actual_len = decompressed.len() as u64;
        if actual_len != header.uncompressed_len {
            return Err(PackError::LengthMismatch {
                expected: header.uncompressed_len,
                actual: actual_len,
            });
        }

        Self::from_cbor_bytes(&decompressed, header.key_id, untrusted)
    }

    fn load_file_inner(
        path: &Path,
        trust_store: &TrustStore,
        limits: &PackLoadLimits,
        allow_untrusted: bool,
    ) -> Result<Self, PackError> {
        let mut file = File::open(path)?;
        let mut fixed_hdr = [0u8; ADSPACK_FIXED_HEADER_LEN];
        let mut read_so_far = 0usize;
        while read_so_far < ADSPACK_FIXED_HEADER_LEN {
            match file.read(&mut fixed_hdr[read_so_far..]) {
                Ok(0) => return Err(PackError::Truncated),
                Ok(n) => read_so_far += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(PackError::Io(e)),
            }
        }

        let header = parse_fixed_header(&fixed_hdr, limits)?;
        let remaining_needed = header
            .expected_total
            .saturating_sub(ADSPACK_FIXED_HEADER_LEN);
        let mut bytes = Vec::with_capacity(header.expected_total.min(1024 * 1024));
        bytes.extend_from_slice(&fixed_hdr);
        file.take((remaining_needed as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;

        Self::from_bytes_inner(&bytes, trust_store, limits, allow_untrusted)
    }

    fn from_cbor_bytes(
        cbor_bytes: &[u8],
        key_id: [u8; 32],
        untrusted: bool,
    ) -> Result<Self, PackError> {
        #[derive(Deserialize)]
        struct PackAbiProbe {
            #[serde(default = "default_legacy_engine_abi")]
            min_engine_abi: u16,
        }

        let mut probe_cursor = cbor_bytes;
        if let Ok(probe) = ciborium::from_reader::<PackAbiProbe, _>(&mut probe_cursor)
            && probe_cursor.is_empty()
        {
            if probe.min_engine_abi == 0 {
                return Err(PackError::CorruptCbor(String::from(
                    "min_engine_abi must be >= 1",
                )));
            }
            if probe.min_engine_abi > CURRENT_ENGINE_ABI {
                return Err(PackError::UnsupportedEngineAbi {
                    required: probe.min_engine_abi,
                    supported: CURRENT_ENGINE_ABI,
                });
            }
        }

        let mut cursor = cbor_bytes;
        let payload: PackPayloadWire =
            ciborium::from_reader(&mut cursor).map_err(|decode_err| {
                PackError::CorruptCbor(format!("CBOR decode error: {decode_err}"))
            })?;
        if !cursor.is_empty() {
            return Err(PackError::CorruptCbor(String::from(
                "unexpected trailing bytes after CBOR payload",
            )));
        }

        if payload.min_engine_abi == 0 {
            return Err(PackError::CorruptCbor(String::from(
                "min_engine_abi must be >= 1",
            )));
        }
        if payload.min_engine_abi > CURRENT_ENGINE_ABI {
            return Err(PackError::UnsupportedEngineAbi {
                required: payload.min_engine_abi,
                supported: CURRENT_ENGINE_ABI,
            });
        }

        if payload.detectors.len() > MAX_DETECTORS {
            return Err(PackError::TooManyDetectors {
                count: payload.detectors.len(),
                max: MAX_DETECTORS,
            });
        }

        let mut seen_keys = BTreeSet::new();
        let mut detectors = Vec::with_capacity(payload.detectors.len());

        for raw in payload.detectors {
            detectors.push(build_detector_from_wire(raw, &mut seen_keys)?);
        }

        let detectors = sort_and_index_detectors(detectors)?;
        let locales = build_locale_bundles(payload.locales)?;

        Ok(Self {
            id: payload.pack_id,
            version: payload.pack_version,
            min_engine_abi: payload.min_engine_abi,
            key_id,
            untrusted,
            detectors,
            dictionaries: payload.dictionaries,
            locales,
        })
    }

    #[cfg(feature = "compiler")]
    pub(crate) fn from_compiled_parts(
        pack_id: String,
        version: Version,
        min_engine_abi: u16,
        detectors: Vec<Detector>,
        dictionaries: InMemoryDictionaryProvider,
        raw_locales: BTreeMap<String, String>,
    ) -> Result<Self, PackError> {
        if min_engine_abi == 0 {
            return Err(PackError::CorruptCbor(String::from(
                "min_engine_abi must be >= 1",
            )));
        }
        if min_engine_abi > CURRENT_ENGINE_ABI {
            return Err(PackError::UnsupportedEngineAbi {
                required: min_engine_abi,
                supported: CURRENT_ENGINE_ABI,
            });
        }
        if detectors.len() > MAX_DETECTORS {
            return Err(PackError::TooManyDetectors {
                count: detectors.len(),
                max: MAX_DETECTORS,
            });
        }
        let mut seen_keys = BTreeSet::new();
        for det in &detectors {
            validate_detector_invariants(
                &det.key,
                &det.category,
                &det.jurisdiction,
                det.normalizer_version,
                &det.scoring,
                &det.validators,
                &det.recognizer,
                det.external.as_ref(),
                &mut seen_keys,
            )?;
        }
        let detectors = sort_and_index_detectors(detectors)?;
        let locales = build_locale_bundles(raw_locales)?;
        Ok(Self {
            id: pack_id,
            version,
            min_engine_abi,
            key_id: [0u8; 32],
            untrusted: false,
            detectors,
            dictionaries,
            locales,
        })
    }

    /// Returns the canonical pack identifier (`""` for legacy M0 packs).
    #[must_use]
    pub fn pack_id(&self) -> &str {
        &self.id
    }

    /// Returns the minimum engine ABI version declared by this pack (`1` for M0/M1).
    #[must_use]
    pub const fn min_engine_abi(&self) -> u16 {
        self.min_engine_abi
    }

    /// Returns the semantic version of this pack.
    #[must_use]
    pub const fn pack_version(&self) -> &Version {
        &self.version
    }

    /// Returns the `key_id` of the Ed25519 key that signed this pack.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// Returns `true` if this pack was loaded via an `*_allow_untrusted` API with an unknown `key_id`.
    #[must_use]
    pub const fn is_untrusted(&self) -> bool {
        self.untrusted
    }

    /// Returns the number of detectors contained in this pack.
    #[must_use]
    pub fn detector_count(&self) -> usize {
        self.detectors.len()
    }

    /// Looks up a detector's dense [`DetectorId`] by canonical `key`.
    #[must_use]
    pub fn find_detector(&self, key: &str) -> Option<DetectorId> {
        self.detectors
            .binary_search_by(|d| d.key.as_str().cmp(key))
            .ok()
            .map(|idx| self.detectors[idx].id)
    }

    /// Returns the [`Detector`] for `id`, if present.
    #[must_use]
    pub fn detector(&self, id: DetectorId) -> Option<&Detector> {
        self.detectors.get(id.as_usize())
    }

    /// Returns all detectors sorted lexicographically by `key` (`DetectorId(0..N-1)`).
    #[must_use]
    pub fn detectors(&self) -> &[Detector] {
        &self.detectors
    }

    /// Returns the pack-local compiled dictionaries (`BinTable` and `FstSet`).
    #[must_use]
    pub const fn dictionaries(&self) -> &InMemoryDictionaryProvider {
        &self.dictionaries
    }

    /// Returns the sorted list of locale tags bundled in this pack.
    #[must_use]
    pub fn locales(&self) -> Vec<&str> {
        self.locales.keys().map(String::as_str).collect()
    }

    /// Resolves and formats a Fluent message by `locale` and `message_id` with fallback to `"en"`.
    #[must_use]
    pub fn localize(&self, locale: &str, message_id: &str) -> Option<String> {
        self.localize_with_args(locale, message_id, None)
    }

    /// Resolves the localized display name of `detector_key` (`detector-<slug>-name`) with BCP-47 and `"en"` fallback.
    #[must_use]
    pub fn detector_name(&self, locale: &str, detector_key: &str) -> Option<String> {
        self.detector_locale_field(locale, detector_key, "name")
    }

    /// Resolves the localized description of `detector_key` (`detector-<slug>-description`) with BCP-47 and `"en"` fallback.
    #[must_use]
    pub fn detector_description(&self, locale: &str, detector_key: &str) -> Option<String> {
        self.detector_locale_field(locale, detector_key, "description")
    }

    fn detector_locale_field(
        &self,
        locale: &str,
        detector_key: &str,
        suffix: &str,
    ) -> Option<String> {
        let slug = detector_ftl_slug(detector_key);
        let message_id = format!("detector-{slug}-{suffix}");
        self.localize(locale, &message_id)
    }

    /// Resolves and formats a Fluent message with optional [`FluentArgs`] and fallback to `"en"`.
    #[must_use]
    pub fn localize_with_args(
        &self,
        locale: &str,
        message_id: &str,
        args: Option<&FluentArgs<'_>>,
    ) -> Option<String> {
        if let Some(formatted) = self.format_in_locale(locale, message_id, args) {
            return Some(formatted);
        }

        let mut fallback_to_en = locale != "en";
        if let Ok(parsed) = locale.parse::<LanguageIdentifier>() {
            let canonical = parsed.to_string();
            if canonical != locale
                && let Some(formatted) = self.format_in_locale(&canonical, message_id, args)
            {
                return Some(formatted);
            }
            let lang_only = parsed.language.as_str();
            if lang_only != locale
                && lang_only != canonical
                && let Some(formatted) = self.format_in_locale(lang_only, message_id, args)
            {
                return Some(formatted);
            }
            if canonical == "en" || lang_only == "en" {
                fallback_to_en = false;
            }
        }

        if fallback_to_en {
            return self.format_in_locale("en", message_id, args);
        }

        None
    }

    fn format_in_locale(
        &self,
        locale: &str,
        message_id: &str,
        args: Option<&FluentArgs<'_>>,
    ) -> Option<String> {
        let entry = self.locales.get(locale)?;
        let msg = entry.bundle.get_message(message_id)?;
        let pattern = msg.value()?;
        let mut errors = Vec::new();
        let value = entry.bundle.format_pattern(pattern, args, &mut errors);
        Some(value.into_owned())
    }
}

/// Converts a canonical detector key (e.g. `"ru.inn_12"`) into a Fluent message slug (`"ru-inn-12"`).
#[must_use]
pub fn detector_ftl_slug(detector_key: &str) -> String {
    detector_key.replace(['.', '_'], "-")
}

fn sort_and_index_detectors(mut detectors: Vec<Detector>) -> Result<Vec<Detector>, PackError> {
    detectors.sort_by(|a, b| a.key.cmp(&b.key));
    for (idx, det) in detectors.iter_mut().enumerate() {
        let raw_id = u16::try_from(idx).map_err(|_| PackError::TooManyDetectors {
            count: idx + 1,
            max: MAX_DETECTORS,
        })?;
        det.id = DetectorId::new(raw_id).ok_or(PackError::TooManyDetectors {
            count: idx + 1,
            max: MAX_DETECTORS,
        })?;
    }
    Ok(detectors)
}

#[allow(clippy::too_many_arguments)]
fn validate_detector_invariants(
    key: &str,
    category: &str,
    jurisdiction: &str,
    normalizer_version: u16,
    scoring: &ScoringConfig,
    validators: &[ValidatorSpec],
    recognizer: &RecognizerSpec,
    external: Option<&ExternalPolicy>,
    seen_keys: &mut BTreeSet<String>,
) -> Result<(), PackError> {
    if key.is_empty() {
        return Err(PackError::CorruptCbor(String::from(
            "detector key cannot be empty",
        )));
    }
    if !seen_keys.insert(key.to_owned()) {
        return Err(PackError::DuplicateDetectorKey(key.to_owned()));
    }
    if category.is_empty() {
        return Err(PackError::CorruptCbor(format!(
            "detector '{key}' category cannot be empty"
        )));
    }
    if jurisdiction.is_empty() {
        return Err(PackError::CorruptCbor(format!(
            "detector '{key}' jurisdiction cannot be empty"
        )));
    }
    if normalizer_version != NORMALIZER_VERSION_V1 {
        return Err(PackError::CorruptCbor(format!(
            "detector '{key}' has unsupported normalizer_version {normalizer_version} (expected {NORMALIZER_VERSION_V1})"
        )));
    }
    validate_scoring_config(key, scoring).map_err(PackError::CorruptCbor)?;
    validate_any_of_depth(key, validators).map_err(PackError::CorruptCbor)?;
    validate_recognizer_spec(key, recognizer).map_err(PackError::CorruptCbor)?;
    if let Some(ext) = external {
        validate_external_policy(key, ext).map_err(PackError::CorruptCbor)?;
    }
    Ok(())
}

fn build_detector_from_wire(
    raw: DetectorWire,
    seen_keys: &mut BTreeSet<String>,
) -> Result<Detector, PackError> {
    validate_detector_invariants(
        &raw.key,
        &raw.category,
        &raw.jurisdiction,
        raw.normalizer_version,
        &raw.scoring,
        &raw.validators,
        &raw.recognizer,
        raw.external.as_ref(),
        seen_keys,
    )?;

    let pattern = PatternSpec::parse(
        &raw.pattern,
        &raw.capabilities_required,
        raw.max_match_bytes,
    )
    .map_err(|e| PackError::CorruptCbor(format!("detector '{}' invalid pattern: {e}", raw.key)))?;

    Ok(Detector {
        id: DetectorId(0),
        key: raw.key,
        version: raw.version,
        severity: raw.severity,
        category: raw.category,
        jurisdiction: raw.jurisdiction,
        tags: raw.tags,
        pattern,
        capabilities_required: raw.capabilities_required,
        boundary: raw.boundary,
        normalizer: raw.normalizer,
        normalizer_version: raw.normalizer_version,
        validators: raw.validators,
        recognizer: raw.recognizer,
        scoring: raw.scoring,
        mask_default: raw.mask_default,
        external: raw.external,
    })
}

fn build_locale_bundles(
    raw_locales: BTreeMap<String, String>,
) -> Result<BTreeMap<String, LocaleBundle>, PackError> {
    let mut locales = BTreeMap::new();
    for (locale_tag, ftl_source) in raw_locales {
        let langid: LanguageIdentifier = locale_tag.parse().map_err(|e| {
            PackError::CorruptCbor(format!("invalid locale tag '{locale_tag}': {e}"))
        })?;
        let canonical_tag = langid.to_string();
        if locales.contains_key(&canonical_tag) {
            return Err(PackError::CorruptCbor(format!(
                "duplicate locale '{canonical_tag}'"
            )));
        }
        let resource = FluentResource::try_new(ftl_source).map_err(|(_, errs)| {
            PackError::CorruptCbor(format!(
                "invalid Fluent resource for locale '{canonical_tag}': {errs:?}"
            ))
        })?;
        let mut bundle = FluentBundle::new_concurrent(vec![langid]);
        bundle.set_use_isolating(false);
        bundle.add_resource(resource).map_err(|errs| {
            PackError::CorruptCbor(format!(
                "duplicate Fluent entries in locale '{canonical_tag}': {errs:?}"
            ))
        })?;
        locales.insert(canonical_tag, LocaleBundle { bundle });
    }
    Ok(locales)
}

fn decompress_bounded(
    compressed: &[u8],
    uncompressed_len_hint: u64,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, PackError> {
    let initial_cap = usize::try_from(uncompressed_len_hint)
        .unwrap_or(max_decompressed_bytes)
        .min(max_decompressed_bytes)
        .min(1024 * 1024);
    let mut out = Vec::with_capacity(initial_cap);
    let mut cursor = compressed;
    let mut buf = vec![0u8; 32 * 1024];

    while !cursor.is_empty() {
        let mut decoder = StreamingDecoder::new(&mut cursor)
            .map_err(|e| PackError::CorruptCbor(format!("zstd frame header error: {e}")))?;

        loop {
            let n = decoder
                .read(&mut buf)
                .map_err(|e| PackError::CorruptCbor(format!("zstd decode error: {e}")))?;
            if n == 0 {
                break;
            }
            let new_len = out.len().checked_add(n).ok_or(PackError::PackTooLarge {
                actual: u64::MAX,
                limit: max_decompressed_bytes,
            })?;
            if new_len > max_decompressed_bytes {
                return Err(PackError::PackTooLarge {
                    actual: new_len as u64,
                    limit: max_decompressed_bytes,
                });
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    Ok(out)
}

struct ParsedHeader {
    header_len: usize,
    key_id: [u8; 32],
    uncompressed_len: u64,
    expected_total: usize,
}

fn parse_fixed_header(bytes: &[u8], limits: &PackLoadLimits) -> Result<ParsedHeader, PackError> {
    if bytes.len() < ADSPACK_FIXED_HEADER_LEN {
        return Err(PackError::Truncated);
    }

    if &bytes[0..8] != ADSPACK_MAGIC {
        return Err(PackError::MalformedHeader(String::from("invalid magic")));
    }

    let header_len =
        u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| PackError::Truncated)?) as usize;
    if header_len < ADSPACK_FIXED_HEADER_LEN || header_len > limits.max_header_len {
        return Err(PackError::MalformedHeader(format!(
            "header_len {header_len} outside valid range {ADSPACK_FIXED_HEADER_LEN}..={}",
            limits.max_header_len
        )));
    }

    let flags = u32::from_le_bytes(bytes[12..16].try_into().map_err(|_| PackError::Truncated)?);
    if flags != 0 {
        return Err(PackError::UnsupportedFlags(flags));
    }

    let key_id: [u8; 32] = bytes[16..48].try_into().map_err(|_| PackError::Truncated)?;
    let uncompressed_len =
        u64::from_le_bytes(bytes[48..56].try_into().map_err(|_| PackError::Truncated)?);
    let compressed_len =
        u64::from_le_bytes(bytes[56..64].try_into().map_err(|_| PackError::Truncated)?);

    if compressed_len > limits.max_compressed_pack_bytes as u64 {
        return Err(PackError::PackTooLarge {
            actual: compressed_len,
            limit: limits.max_compressed_pack_bytes,
        });
    }

    let expected_total_u64 = (header_len as u64)
        .checked_add(ADSPACK_SIGNATURE_LEN as u64)
        .and_then(|v| v.checked_add(compressed_len))
        .ok_or_else(|| PackError::MalformedHeader(String::from("container length overflow")))?;
    let expected_total = usize::try_from(expected_total_u64)
        .map_err(|_| PackError::MalformedHeader(String::from("container length exceeds usize")))?;

    Ok(ParsedHeader {
        header_len,
        key_id,
        uncompressed_len,
        expected_total,
    })
}

//! On-Demand Reveal coordinator with live 4-step verification and streaming truncated-locator pass.

use std::borrow::Cow;
use std::fmt;
use std::fs::{self, File};
use std::io::{Cursor, Seek, SeekFrom};
use std::path::Path;

use ads_types::{Hmac256, Locator, ObjectFlags};
use ads_validate::CustomValidator;
use zeroize::Zeroizing;

use crate::key::{KeyLookup, LedgerMasterKey};
use crate::source_provider::{
    SourceLocatorProvider, SourceProviderError, SourceProviderReader, is_non_file_uri,
    parse_file_uri_to_path, resolve_span_bounds_in_slice,
};
use crate::verify::{
    DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog, ResolvedCatalogRule, SpanVerifyStatus,
    StreamTarget, WindowVerifyError, extract_flat_file_range, lookup_catalog_rule,
    resolve_bytes_codec, resolve_file_codec, resolve_slice_codec,
    stream_find_matching_spans_with_codec, verify_file_span_window, verify_slice_span_window,
};

/// Single-locator request for [`OnDemandReveal::reveal`].
#[derive(Debug, Clone)]
pub struct RevealRequest<'a> {
    /// Source file path to inspect.
    pub file_path: &'a Path,
    /// Optional canonical source URI (used to route non-`file://` schemes via [`SourceLocatorProvider`]).
    pub source_uri: Option<&'a str>,
    /// Finding locator (must be flat `[FileByteRange]` in M0).
    pub locator: &'a Locator,
    /// Canonical detector key.
    pub detector_key: &'a str,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
    /// Optional explicit text encoding label (e.g. `"windows-1251"`, `"KOI8-R"`, `"UTF-16LE"`).
    /// When `None`, BOM auto-detection (`UTF-8` / `UTF-16LE` / `UTF-16BE`) is used, defaulting to UTF-8.
    pub encoding: Option<String>,
}

/// Object-level request for [`OnDemandReveal::reveal_object`] supporting `LOCATORS_TRUNCATED`.
#[derive(Debug, Clone)]
pub struct ObjectRevealRequest<'a> {
    /// Source file path to inspect.
    pub file_path: &'a Path,
    /// Optional canonical source URI (used to route non-`file://` schemes via [`SourceLocatorProvider`]).
    pub source_uri: Option<&'a str>,
    /// Object-level flags (when `LOCATORS_TRUNCATED` is set, triggers a streaming pass).
    pub object_flags: ObjectFlags,
    /// Stored locators for this object (may be truncated when `LOCATORS_TRUNCATED` is set).
    pub locators: &'a [Locator],
    /// Canonical detector key.
    pub detector_key: &'a str,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
    /// Optional explicit text encoding label (`None` auto-detects BOM or defaults to UTF-8).
    pub encoding: Option<String>,
}

/// Execution options for [`OnDemandReveal`].
#[derive(Default)]
pub struct RevealOptions<'a> {
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional streaming chunk size override for `LOCATORS_TRUNCATED` passes.
    pub streaming_chunk_bytes: Option<usize>,
    /// Optional URI-agnostic source slice/byte provider for non-`file://` URIs.
    pub source_provider: Option<&'a dyn SourceLocatorProvider>,
}

impl fmt::Debug for RevealOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealOptions")
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("streaming_chunk_bytes", &self.streaming_chunk_bytes)
            .field("has_source_provider", &self.source_provider.is_some())
            .finish()
    }
}

/// Outcome of revealing a single locator.
#[derive(Clone, PartialEq, Eq)]
pub enum RevealOutcome {
    /// Live span read from the file together with its verification status.
    Revealed {
        /// Revealed text (zeroized on drop, redacted in `Debug`).
        value: Zeroizing<String>,
        /// Outcome of the 4-step live span+boundary+HMAC verification.
        status: SpanVerifyStatus,
    },
    /// Locator points inside an archive/document/spreadsheet/DB/JSONPath or has `segments.len() != 1`.
    UnsupportedLocator,
    /// Detector requires `pcre2` (no linear L0 matcher); zero bytes are revealed.
    UnsupportedDetector,
    /// Master key for `key_id` is unavailable (e.g. deleted ephemeral key).
    KeyUnavailable,
    /// Detector key was not found in the provided [`DetectorCatalog`].
    DetectorNotFound,
    /// Filesystem I/O failure while reading the source file.
    IoError(String),
}

impl fmt::Debug for RevealOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revealed { value: _, status } => f
                .debug_struct("Revealed")
                .field("value", &"[REDACTED]")
                .field("status", status)
                .finish(),
            Self::UnsupportedLocator => f.write_str("UnsupportedLocator"),
            Self::UnsupportedDetector => f.write_str("UnsupportedDetector"),
            Self::KeyUnavailable => f.write_str("KeyUnavailable"),
            Self::DetectorNotFound => f.write_str("DetectorNotFound"),
            Self::IoError(msg) => f.debug_tuple("IoError").field(msg).finish(),
        }
    }
}

/// Single revealed occurrence discovered during a streaming or multi-locator reveal pass.
#[derive(Clone, PartialEq, Eq)]
pub struct RevealedOccurrence {
    /// Inclusive UTF-8 start byte offset in the file.
    pub start: u64,
    /// Exclusive UTF-8 end byte offset in the file.
    pub end: u64,
    /// Revealed live text (zeroized on drop, redacted in `Debug`).
    pub value: Zeroizing<String>,
    /// Live verification status (`Verified` or `UnverifiedPluginError`).
    pub status: SpanVerifyStatus,
}

impl fmt::Debug for RevealedOccurrence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedOccurrence")
            .field("start", &self.start)
            .field("end", &self.end)
            .field("value", &"[REDACTED]")
            .field("status", &self.status)
            .finish()
    }
}

/// Outcome of revealing all occurrences for an object (supports `ObjectFlags::LOCATORS_TRUNCATED`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectRevealOutcome {
    /// One or more occurrences verified/revealed.
    Revealed {
        /// Revealed occurrences ordered by `(start ASC, end ASC)`.
        occurrences: Vec<RevealedOccurrence>,
        /// `true` when `ObjectFlags::LOCATORS_TRUNCATED` selected the streaming pass.
        used_streaming_pass: bool,
    },
    /// At least one provided locator is not a flat `[FileByteRange]`.
    UnsupportedLocator,
    /// Detector requires `pcre2` (no linear L0 matcher); zero bytes are revealed.
    UnsupportedDetector,
    /// Master key for `key_id` is unavailable.
    KeyUnavailable,
    /// Detector key was not found in the provided [`DetectorCatalog`].
    DetectorNotFound,
    /// Filesystem I/O failure while reading the source file.
    IoError(String),
}

/// On-Demand Reveal coordinator enforcing key availability, flat locators, linear detectors,
/// and 4-step live span+boundary+HMAC verification.
#[derive(Debug, Clone, Copy, Default)]
pub struct OnDemandReveal;

impl OnDemandReveal {
    /// Reveals and live-verifies a single finding locator against the file on disk.
    #[must_use]
    pub fn reveal(
        request: &RevealRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        custom_validator: Option<&dyn CustomValidator>,
    ) -> RevealOutcome {
        Self::reveal_with_options(
            request,
            catalog,
            keys,
            &RevealOptions {
                custom_validator,
                ..RevealOptions::default()
            },
        )
    }

    /// Reveals and live-verifies a single finding locator using explicit [`RevealOptions`]
    /// (including [`SourceLocatorProvider`] routing for non-`file://` URIs or any URI supported
    /// by `options.source_provider`).
    #[must_use]
    pub fn reveal_with_options(
        request: &RevealRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &RevealOptions<'_>,
    ) -> RevealOutcome {
        if let Some(uri) = request.source_uri
            && (is_non_file_uri(uri)
                || options
                    .source_provider
                    .is_some_and(|p| p.supports(uri, request.locator)))
        {
            let Some(provider) = options.source_provider else {
                return RevealOutcome::UnsupportedLocator;
            };
            if !provider.supports(uri, request.locator) {
                return RevealOutcome::UnsupportedLocator;
            }
            let Some(rule) = lookup_catalog_rule(catalog, request.detector_key) else {
                return RevealOutcome::DetectorNotFound;
            };
            if rule.is_pcre2() {
                return RevealOutcome::UnsupportedDetector;
            }
            let Some(master_key) = keys.lookup_key(&request.key_id) else {
                return RevealOutcome::KeyUnavailable;
            };
            return reveal_single_from_provider(
                provider,
                uri,
                request,
                rule,
                &master_key,
                options.custom_validator,
            );
        }

        let Some((raw_start, raw_end)) = extract_flat_file_range(request.locator) else {
            return RevealOutcome::UnsupportedLocator;
        };

        let Some(rule) = lookup_catalog_rule(catalog, request.detector_key) else {
            return RevealOutcome::DetectorNotFound;
        };

        if rule.is_pcre2() {
            return RevealOutcome::UnsupportedDetector;
        }

        let Some(master_key) = keys.lookup_key(&request.key_id) else {
            return RevealOutcome::KeyUnavailable;
        };

        let Some(target_path) = resolve_local_request_path(request.file_path, request.source_uri)
        else {
            return RevealOutcome::UnsupportedLocator;
        };

        let resolved_path = match fs::canonicalize(target_path.as_ref()) {
            Ok(p) => p,
            Err(e) => return RevealOutcome::IoError(e.to_string()),
        };

        let mut file = match File::open(&resolved_path) {
            Ok(f) => f,
            Err(e) => return RevealOutcome::IoError(e.to_string()),
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(e) => return RevealOutcome::IoError(e.to_string()),
        };
        let codec = match resolve_file_codec(request.encoding.as_deref(), &mut file) {
            Ok(Ok(c)) => c,
            Ok(Err(msg)) => return RevealOutcome::IoError(msg),
            Err(e) => return RevealOutcome::IoError(e.to_string()),
        };

        match verify_file_span_window(
            &mut file,
            file_len,
            raw_start,
            raw_end,
            codec,
            rule,
            options.custom_validator,
            &master_key,
            request.expected_value_hmac,
        ) {
            Ok((value, status)) => RevealOutcome::Revealed { value, status },
            Err(WindowVerifyError::UnsupportedDetector) => RevealOutcome::UnsupportedDetector,
            Err(WindowVerifyError::Io(e)) => RevealOutcome::IoError(e.to_string()),
        }
    }

    /// Reveals all occurrences for an object, automatically selecting the bounded-memory
    /// streaming pass when `ObjectFlags::LOCATORS_TRUNCATED` is set.
    #[must_use]
    pub fn reveal_object(
        request: &ObjectRevealRequest<'_>,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &RevealOptions<'_>,
    ) -> ObjectRevealOutcome {
        if let Some(uri) = request.source_uri {
            if is_non_file_uri(uri) {
                let Some(provider) = options.source_provider else {
                    return ObjectRevealOutcome::UnsupportedLocator;
                };
                if !request.locators.is_empty()
                    && !request.locators.iter().all(|loc| provider.supports(uri, loc))
                {
                    return ObjectRevealOutcome::UnsupportedLocator;
                }
                return reveal_object_with_provider(provider, uri, request, catalog, keys, options);
            }

            if let Some(provider) = options.source_provider {
                if !request.locators.is_empty()
                    && request.locators.iter().all(|loc| provider.supports(uri, loc))
                {
                    return reveal_object_with_provider(
                        provider, uri, request, catalog, keys, options,
                    );
                }

                if request.locators.is_empty()
                    && request
                        .object_flags
                        .contains(ObjectFlags::LOCATORS_TRUNCATED)
                {
                    let (rule, master_key) =
                        match preflight_object_rule_and_key(request, catalog, keys) {
                            Ok(pair) => pair,
                            Err(outcome) => return outcome,
                        };
                    return reveal_streaming_with_provider_mode(
                        provider,
                        uri,
                        request,
                        rule,
                        &master_key,
                        options,
                        true,
                    );
                }
            }
        }

        for loc in request.locators {
            if extract_flat_file_range(loc).is_none() {
                return ObjectRevealOutcome::UnsupportedLocator;
            }
        }

        let (rule, master_key) = match preflight_object_rule_and_key(request, catalog, keys) {
            Ok(pair) => pair,
            Err(outcome) => return outcome,
        };

        if request
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
        {
            return reveal_streaming(request, rule, &master_key, options);
        }

        reveal_direct_locators(request, rule, &master_key, options.custom_validator)
    }
}

fn preflight_object_rule_and_key<'a>(
    request: &ObjectRevealRequest<'_>,
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> Result<(ResolvedCatalogRule<'a>, LedgerMasterKey), ObjectRevealOutcome> {
    let Some(rule) = lookup_catalog_rule(catalog, request.detector_key) else {
        return Err(ObjectRevealOutcome::DetectorNotFound);
    };

    if rule.is_pcre2() {
        return Err(ObjectRevealOutcome::UnsupportedDetector);
    }

    let Some(master_key) = keys.lookup_key(&request.key_id) else {
        return Err(ObjectRevealOutcome::KeyUnavailable);
    };

    Ok((rule, master_key))
}

fn reveal_object_with_provider(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    request: &ObjectRevealRequest<'_>,
    catalog: &dyn DetectorCatalog,
    keys: &dyn KeyLookup,
    options: &RevealOptions<'_>,
) -> ObjectRevealOutcome {
    let (rule, master_key) = match preflight_object_rule_and_key(request, catalog, keys) {
        Ok(pair) => pair,
        Err(outcome) => return outcome,
    };

    if request
        .object_flags
        .contains(ObjectFlags::LOCATORS_TRUNCATED)
    {
        return reveal_streaming_with_provider_mode(
            provider,
            uri,
            request,
            rule,
            &master_key,
            options,
            false,
        );
    }

    reveal_direct_locators_with_provider(
        provider,
        uri,
        request,
        rule,
        &master_key,
        options.custom_validator,
    )
}

fn resolve_local_request_path<'a>(
    file_path: &'a Path,
    source_uri: Option<&str>,
) -> Option<Cow<'a, Path>> {
    if !file_path.as_os_str().is_empty() {
        return Some(Cow::Borrowed(file_path));
    }
    source_uri
        .and_then(parse_file_uri_to_path)
        .map(Cow::Owned)
}

enum ProviderVerifyOutcome {
    Matched {
        raw_start: u64,
        raw_end: u64,
        value: Zeroizing<String>,
        status: SpanVerifyStatus,
    },
    UnsupportedLocator,
    UnsupportedDetector,
    IoError(String),
}

#[allow(clippy::too_many_arguments)]
fn verify_locator_from_provider(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    locator: &Locator,
    encoding: Option<&str>,
    rule: ResolvedCatalogRule<'_>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> ProviderVerifyOutcome {
    let slice = match provider.read_locator_slice(uri, locator, 16) {
        Ok(s) => s,
        Err(SourceProviderError::UnsupportedLocator) => {
            return ProviderVerifyOutcome::UnsupportedLocator;
        }
        Err(SourceProviderError::Io(msg)) => return ProviderVerifyOutcome::IoError(msg),
    };
    let Some((raw_start, raw_end)) = resolve_span_bounds_in_slice(locator, &slice) else {
        return ProviderVerifyOutcome::UnsupportedLocator;
    };
    let codec = match resolve_slice_codec(provider, uri, encoding, &slice) {
        Ok(c) => c,
        Err(msg) => return ProviderVerifyOutcome::IoError(msg),
    };
    match verify_slice_span_window(
        &slice,
        raw_start,
        raw_end,
        codec,
        rule,
        custom_validator,
        master_key,
        expected_value_hmac,
    ) {
        Ok((value, status)) => ProviderVerifyOutcome::Matched {
            raw_start,
            raw_end,
            value,
            status,
        },
        Err(WindowVerifyError::UnsupportedDetector) => ProviderVerifyOutcome::UnsupportedDetector,
        Err(WindowVerifyError::Io(e)) => ProviderVerifyOutcome::IoError(e.to_string()),
    }
}

fn reveal_single_from_provider(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    request: &RevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    custom_validator: Option<&dyn CustomValidator>,
) -> RevealOutcome {
    match verify_locator_from_provider(
        provider,
        uri,
        request.locator,
        request.encoding.as_deref(),
        rule,
        custom_validator,
        master_key,
        request.expected_value_hmac,
    ) {
        ProviderVerifyOutcome::Matched { value, status, .. } => {
            RevealOutcome::Revealed { value, status }
        }
        ProviderVerifyOutcome::UnsupportedLocator => RevealOutcome::UnsupportedLocator,
        ProviderVerifyOutcome::UnsupportedDetector => RevealOutcome::UnsupportedDetector,
        ProviderVerifyOutcome::IoError(msg) => RevealOutcome::IoError(msg),
    }
}

fn reveal_direct_locators_with_provider(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    request: &ObjectRevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    custom_validator: Option<&dyn CustomValidator>,
) -> ObjectRevealOutcome {
    let mut occurrences = Vec::with_capacity(request.locators.len());
    for loc in request.locators {
        match verify_locator_from_provider(
            provider,
            uri,
            loc,
            request.encoding.as_deref(),
            rule,
            custom_validator,
            master_key,
            request.expected_value_hmac,
        ) {
            ProviderVerifyOutcome::Matched {
                raw_start,
                raw_end,
                value,
                status,
            } => occurrences.push(RevealedOccurrence {
                start: raw_start,
                end: raw_end,
                value,
                status,
            }),
            ProviderVerifyOutcome::UnsupportedLocator => {
                return ObjectRevealOutcome::UnsupportedLocator;
            }
            ProviderVerifyOutcome::UnsupportedDetector => {
                return ObjectRevealOutcome::UnsupportedDetector;
            }
            ProviderVerifyOutcome::IoError(msg) => return ObjectRevealOutcome::IoError(msg),
        }
    }
    occurrences.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    ObjectRevealOutcome::Revealed {
        occurrences,
        used_streaming_pass: false,
    }
}

fn reveal_streaming_with_provider_mode(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    request: &ObjectRevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    options: &RevealOptions<'_>,
    fallback_to_local_fs: bool,
) -> ObjectRevealOutcome {
    match provider.content_len(uri) {
        Ok(Some(total_len)) => reveal_streaming_from_known_len(
            provider, uri, request, rule, master_key, options, total_len,
        ),
        Err(SourceProviderError::Io(msg)) => ObjectRevealOutcome::IoError(msg),
        Ok(None) => {
            if fallback_to_local_fs && !provider.supports(uri, &Locator::new(uri, Vec::new())) {
                return reveal_streaming(request, rule, master_key, options);
            }
            stream_from_slice_provider_for_rule(provider, uri, request, rule, master_key, options)
        }
        Err(SourceProviderError::UnsupportedLocator) => {
            if fallback_to_local_fs {
                if provider.supports(uri, &Locator::new(uri, Vec::new())) {
                    stream_from_slice_provider_for_rule(
                        provider, uri, request, rule, master_key, options,
                    )
                } else {
                    reveal_streaming(request, rule, master_key, options)
                }
            } else {
                ObjectRevealOutcome::UnsupportedLocator
            }
        }
    }
}

fn reveal_streaming_from_known_len(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    request: &ObjectRevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    options: &RevealOptions<'_>,
    total_len: u64,
) -> ObjectRevealOutcome {
    let targets = [StreamTarget {
        target_index: 0,
        rule,
        master_key,
        expected_value_hmac: request.expected_value_hmac,
    }];
    let chunk_bytes = options
        .streaming_chunk_bytes
        .unwrap_or(DEFAULT_STREAMING_CHUNK_BYTES);
    let head = match provider.read_at(uri, 0, 3) {
        Ok(Some(b)) => Zeroizing::new(b),
        Ok(None) => return ObjectRevealOutcome::UnsupportedLocator,
        Err(SourceProviderError::UnsupportedLocator) => {
            return ObjectRevealOutcome::UnsupportedLocator;
        }
        Err(SourceProviderError::Io(msg)) => return ObjectRevealOutcome::IoError(msg),
    };
    let codec = match resolve_bytes_codec(request.encoding.as_deref(), &head) {
        Ok(c) => c,
        Err(msg) => return ObjectRevealOutcome::IoError(msg),
    };
    let mut reader = SourceProviderReader::new(provider, uri, total_len);
    run_streaming_reader(
        &mut reader,
        codec,
        &targets,
        options.custom_validator,
        chunk_bytes,
        0,
    )
}

fn stream_from_slice_provider_for_rule(
    provider: &dyn SourceLocatorProvider,
    uri: &str,
    request: &ObjectRevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    options: &RevealOptions<'_>,
) -> ObjectRevealOutcome {
    let targets = [StreamTarget {
        target_index: 0,
        rule,
        master_key,
        expected_value_hmac: request.expected_value_hmac,
    }];
    let chunk_bytes = options
        .streaming_chunk_bytes
        .unwrap_or(DEFAULT_STREAMING_CHUNK_BYTES);
    let fallback_loc;
    let probe_loc = if let Some(first) = request.locators.first() {
        first
    } else {
        fallback_loc = Locator::new(uri, Vec::new());
        &fallback_loc
    };
    if !provider.supports(uri, probe_loc) {
        return ObjectRevealOutcome::UnsupportedLocator;
    }
    let slice = match provider.read_locator_slice(uri, probe_loc, usize::MAX) {
        Ok(s) => s,
        Err(SourceProviderError::UnsupportedLocator) => {
            return ObjectRevealOutcome::UnsupportedLocator;
        }
        Err(SourceProviderError::Io(msg)) => return ObjectRevealOutcome::IoError(msg),
    };
    let codec = match resolve_slice_codec(provider, uri, request.encoding.as_deref(), &slice) {
        Ok(c) => c,
        Err(msg) => return ObjectRevealOutcome::IoError(msg),
    };
    let mut cursor = Cursor::new(slice.bytes.as_slice());
    run_streaming_reader(
        &mut cursor,
        codec,
        &targets,
        options.custom_validator,
        chunk_bytes,
        slice.base_offset,
    )
}

fn run_streaming_reader<R: std::io::Read>(
    reader: &mut R,
    codec: crate::verify::TextCodec,
    targets: &[StreamTarget<'_>],
    custom_validator: Option<&dyn CustomValidator>,
    chunk_bytes: usize,
    base_offset: u64,
) -> ObjectRevealOutcome {
    let matched = match stream_find_matching_spans_with_codec(
        reader,
        codec,
        targets,
        custom_validator,
        chunk_bytes,
    ) {
        Ok(m) => m,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };
    let occurrences = matched
        .into_iter()
        .map(|m| RevealedOccurrence {
            start: base_offset.saturating_add(m.start),
            end: base_offset.saturating_add(m.end),
            value: m.value,
            status: m.status,
        })
        .collect();
    ObjectRevealOutcome::Revealed {
        occurrences,
        used_streaming_pass: true,
    }
}

fn reveal_streaming(
    request: &ObjectRevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    options: &RevealOptions<'_>,
) -> ObjectRevealOutcome {
    let Some(target_path) = resolve_local_request_path(request.file_path, request.source_uri)
    else {
        return ObjectRevealOutcome::UnsupportedLocator;
    };
    let resolved_path = match fs::canonicalize(target_path.as_ref()) {
        Ok(p) => p,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };

    let mut file = match File::open(&resolved_path) {
        Ok(f) => f,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };
    let codec = match resolve_file_codec(request.encoding.as_deref(), &mut file) {
        Ok(Ok(c)) => c,
        Ok(Err(msg)) => return ObjectRevealOutcome::IoError(msg),
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };
    if let Err(e) = file.seek(SeekFrom::Start(0)) {
        return ObjectRevealOutcome::IoError(e.to_string());
    }

    let targets = [StreamTarget {
        target_index: 0,
        rule,
        master_key,
        expected_value_hmac: request.expected_value_hmac,
    }];
    let chunk_bytes = options
        .streaming_chunk_bytes
        .unwrap_or(DEFAULT_STREAMING_CHUNK_BYTES);
    let matched = match stream_find_matching_spans_with_codec(
        &mut file,
        codec,
        &targets,
        options.custom_validator,
        chunk_bytes,
    ) {
        Ok(m) => m,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };
    let occurrences = matched
        .into_iter()
        .map(|m| RevealedOccurrence {
            start: m.start,
            end: m.end,
            value: m.value,
            status: m.status,
        })
        .collect();
    ObjectRevealOutcome::Revealed {
        occurrences,
        used_streaming_pass: true,
    }
}

fn reveal_direct_locators(
    request: &ObjectRevealRequest<'_>,
    rule: ResolvedCatalogRule<'_>,
    master_key: &LedgerMasterKey,
    custom_validator: Option<&dyn CustomValidator>,
) -> ObjectRevealOutcome {
    let Some(target_path) = resolve_local_request_path(request.file_path, request.source_uri)
    else {
        return ObjectRevealOutcome::UnsupportedLocator;
    };
    let resolved_path = match fs::canonicalize(target_path.as_ref()) {
        Ok(p) => p,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };

    let mut file = match File::open(&resolved_path) {
        Ok(f) => f,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };
    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };
    let codec = match resolve_file_codec(request.encoding.as_deref(), &mut file) {
        Ok(Ok(c)) => c,
        Ok(Err(msg)) => return ObjectRevealOutcome::IoError(msg),
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };

    let mut occurrences = Vec::with_capacity(request.locators.len());
    for loc in request.locators {
        let Some((raw_start, raw_end)) = extract_flat_file_range(loc) else {
            return ObjectRevealOutcome::UnsupportedLocator;
        };
        match verify_file_span_window(
            &mut file,
            file_len,
            raw_start,
            raw_end,
            codec,
            rule,
            custom_validator,
            master_key,
            request.expected_value_hmac,
        ) {
            Ok((value, status)) => occurrences.push(RevealedOccurrence {
                start: raw_start,
                end: raw_end,
                value,
                status,
            }),
            Err(WindowVerifyError::UnsupportedDetector) => {
                return ObjectRevealOutcome::UnsupportedDetector;
            }
            Err(WindowVerifyError::Io(e)) => return ObjectRevealOutcome::IoError(e.to_string()),
        }
    }

    occurrences.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));

    ObjectRevealOutcome::Revealed {
        occurrences,
        used_streaming_pass: false,
    }
}

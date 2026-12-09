//! On-Demand Reveal coordinator with live 4-step verification and streaming truncated-locator pass.

use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use ads_pack::Detector;
use ads_types::{Hmac256, Locator, ObjectFlags};
use ads_validate::{CustomValidator, DictionaryProvider};
use zeroize::Zeroizing;

use crate::key::{KeyLookup, LedgerMasterKey};
use crate::verify::{
    ByteWindowSlice, DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog, SpanVerifyStatus,
    StreamTarget, extract_flat_file_range, stream_find_matching_spans, verify_live_span_window,
};

/// Single-locator request for [`OnDemandReveal::reveal`].
#[derive(Debug, Clone)]
pub struct RevealRequest<'a> {
    /// Source file path to inspect.
    pub file_path: &'a Path,
    /// Finding locator (must be flat `[FileByteRange]` in M0).
    pub locator: &'a Locator,
    /// Canonical detector key.
    pub detector_key: &'a str,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
}

/// Object-level request for [`OnDemandReveal::reveal_object`] supporting `LOCATORS_TRUNCATED`.
#[derive(Debug, Clone)]
pub struct ObjectRevealRequest<'a> {
    /// Source file path to inspect.
    pub file_path: &'a Path,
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
}

/// Execution options for [`OnDemandReveal`].
#[derive(Default)]
pub struct RevealOptions<'a> {
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional streaming chunk size override for `LOCATORS_TRUNCATED` passes.
    pub streaming_chunk_bytes: Option<usize>,
}

impl fmt::Debug for RevealOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealOptions")
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("streaming_chunk_bytes", &self.streaming_chunk_bytes)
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
        let Some((raw_start, raw_end)) = extract_flat_file_range(request.locator) else {
            return RevealOutcome::UnsupportedLocator;
        };

        let Some((detector, dictionaries)) = catalog.get_detector(request.detector_key) else {
            return RevealOutcome::DetectorNotFound;
        };

        if detector.pattern.is_pcre2() {
            return RevealOutcome::UnsupportedDetector;
        }

        let Some(master_key) = keys.lookup_key(&request.key_id) else {
            return RevealOutcome::KeyUnavailable;
        };

        let resolved_path = match fs::canonicalize(request.file_path) {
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

        let Some(linear) = detector.pattern.as_linear() else {
            return RevealOutcome::UnsupportedDetector;
        };

        match reveal_windowed_span(
            &mut file,
            file_len,
            raw_start,
            raw_end,
            linear.max_match_bytes(),
            detector,
            dictionaries,
            custom_validator,
            &master_key,
            request.expected_value_hmac,
        ) {
            Ok((value, status)) => RevealOutcome::Revealed { value, status },
            Err(msg) => RevealOutcome::IoError(msg),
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
        for loc in request.locators {
            if extract_flat_file_range(loc).is_none() {
                return ObjectRevealOutcome::UnsupportedLocator;
            }
        }

        let Some((detector, dictionaries)) = catalog.get_detector(request.detector_key) else {
            return ObjectRevealOutcome::DetectorNotFound;
        };

        if detector.pattern.is_pcre2() {
            return ObjectRevealOutcome::UnsupportedDetector;
        }

        let Some(master_key) = keys.lookup_key(&request.key_id) else {
            return ObjectRevealOutcome::KeyUnavailable;
        };

        if request
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
        {
            return reveal_streaming(request, detector, dictionaries, &master_key, options);
        }

        reveal_direct_locators(
            request,
            detector,
            dictionaries,
            &master_key,
            options.custom_validator,
        )
    }
}

fn reveal_streaming(
    request: &ObjectRevealRequest<'_>,
    detector: &Detector,
    dictionaries: Option<&dyn DictionaryProvider>,
    master_key: &LedgerMasterKey,
    options: &RevealOptions<'_>,
) -> ObjectRevealOutcome {
    let Some(linear) = detector.pattern.as_linear() else {
        return ObjectRevealOutcome::UnsupportedDetector;
    };

    let resolved_path = match fs::canonicalize(request.file_path) {
        Ok(p) => p,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };

    let mut file = match File::open(&resolved_path) {
        Ok(f) => f,
        Err(e) => return ObjectRevealOutcome::IoError(e.to_string()),
    };

    let targets = [StreamTarget {
        target_index: 0,
        detector,
        linear,
        dictionaries,
        master_key,
        expected_value_hmac: request.expected_value_hmac,
    }];
    let chunk_bytes = options
        .streaming_chunk_bytes
        .unwrap_or(DEFAULT_STREAMING_CHUNK_BYTES);
    let matched = match stream_find_matching_spans(
        &mut file,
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
    detector: &Detector,
    dictionaries: Option<&dyn DictionaryProvider>,
    master_key: &LedgerMasterKey,
    custom_validator: Option<&dyn CustomValidator>,
) -> ObjectRevealOutcome {
    let Some(linear) = detector.pattern.as_linear() else {
        return ObjectRevealOutcome::UnsupportedDetector;
    };

    let resolved_path = match fs::canonicalize(request.file_path) {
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

    let mut occurrences = Vec::with_capacity(request.locators.len());
    for loc in request.locators {
        let Some((raw_start, raw_end)) = extract_flat_file_range(loc) else {
            return ObjectRevealOutcome::UnsupportedLocator;
        };
        match reveal_windowed_span(
            &mut file,
            file_len,
            raw_start,
            raw_end,
            linear.max_match_bytes(),
            detector,
            dictionaries,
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
            Err(msg) => return ObjectRevealOutcome::IoError(msg),
        }
    }

    occurrences.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));

    ObjectRevealOutcome::Revealed {
        occurrences,
        used_streaming_pass: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn reveal_windowed_span(
    file: &mut File,
    file_len: u64,
    raw_start: u64,
    raw_end: u64,
    max_match_bytes: usize,
    detector: &Detector,
    dictionaries: Option<&dyn DictionaryProvider>,
    custom_validator: Option<&dyn CustomValidator>,
    master_key: &LedgerMasterKey,
    expected_value_hmac: Hmac256,
) -> Result<(Zeroizing<String>, SpanVerifyStatus), String> {
    if raw_start > raw_end || raw_end > file_len {
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    }

    let span_len = raw_end - raw_start;
    if span_len > max_match_bytes as u64 {
        // Beyond max_match_bytes, anchored L0 match is impossible; read at most 0 bytes for span
        // (avoid allocating multi-GB buffers for bogus locators).
        return Ok((Zeroizing::new(String::new()), SpanVerifyStatus::NotAMatch));
    }

    let window_start = raw_start.saturating_sub(4);
    let window_end = raw_end.saturating_add(4).min(file_len);
    let window_len = usize::try_from(window_end - window_start).map_err(|e| e.to_string())?;

    file.seek(SeekFrom::Start(window_start))
        .map_err(|e| e.to_string())?;
    let mut window_bytes = Zeroizing::new(Vec::with_capacity(window_len));
    file.by_ref()
        .take(window_end - window_start)
        .read_to_end(&mut window_bytes)
        .map_err(|e| e.to_string())?;

    let span_start = usize::try_from(raw_start - window_start).map_err(|e| e.to_string())?;
    let span_end = usize::try_from(raw_end - window_start).map_err(|e| e.to_string())?;

    let window = ByteWindowSlice {
        bytes: &window_bytes,
        span: span_start..span_end,
        at_file_start: window_start == 0,
        at_file_end: window_end == file_len,
    };

    let status = verify_live_span_window(
        &window,
        detector,
        dictionaries,
        custom_validator,
        master_key,
        expected_value_hmac,
    )
    .map_err(|_| String::from("unsupported pcre2 detector"))?;

    Ok((
        extract_span_string(&window_bytes, span_start, span_end),
        status,
    ))
}

fn extract_span_string(bytes: &[u8], start: usize, end: usize) -> Zeroizing<String> {
    if start <= end && end <= bytes.len() {
        match std::str::from_utf8(&bytes[start..end]) {
            Ok(s) => Zeroizing::new(String::from(s)),
            Err(_) => Zeroizing::new(String::from_utf8_lossy(&bytes[start..end]).into_owned()),
        }
    } else {
        Zeroizing::new(String::new())
    }
}

//! Value normalization v1, injective `value_hmac` hashing, aggregation, and external report projections.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::domain::{
    DetectorId, FindingFlags, Hmac256, MaskedPreview, ObjectFlags, PluginFaultSummary, Severity,
};
use crate::locator::Locator;

/// Normalizer contract version for `Locator` / `DistinctValue` v1.
pub const NORMALIZER_VERSION_V1: u16 = 1;

/// Default maximum number of [`Occurrence`] locators retained per source object.
pub const DEFAULT_MAX_LOCATORS_PER_OBJECT: usize = 100_000;

/// Domain separation prefix for injective `value_hmac` calculation.
const VALUE_HMAC_DOMAIN_V1: &[u8] = b"ads.v1";

/// Domain separation input for deriving `key_id` from a 32-byte master key.
const KEY_ID_DOMAIN_V1: &[u8] = b"ads.v1.key_id";

/// Canonical value normalizer applied before computing `value_hmac`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum Normalizer {
    /// Preserves the input string verbatim.
    #[default]
    Raw,
    /// Keeps only ASCII digits (`0..=9`).
    DigitsOnly,
    /// Converts ASCII uppercase `A..=Z` to `a..=z`, leaving all other bytes unchanged.
    AsciiLower,
    /// Strips leading and trailing Unicode whitespace (`char::is_whitespace`).
    TrimWhitespace,
    /// Removes separators `' '`, `'\t'`, `'\u{00A0}'`, `'\u{202F}'`, `'-'`, `'_'`, `'.'`, `'/'`, `'('`, `')'`.
    StripSeparators,
    /// Removes separators (`' '`, `'\t'`, `'\u{00A0}'`, `'\u{202F}'`, `'-'`, `'_'`, `'.'`, `'/'`, `'('`, `')'`) and
    /// converts all remaining characters to lowercase via full Unicode [`char::to_lowercase`].
    StripSeparatorsLower,
    /// Trims leading and trailing Unicode whitespace (`char::is_whitespace`), collapses each
    /// internal run of Unicode whitespace into a single ASCII space `' '`, and converts all
    /// remaining characters to lowercase via full Unicode [`char::to_lowercase`].
    UnicodeLowerCollapseWs,
}

const fn is_separator(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\u{00A0}' | '\u{202F}' | '-' | '_' | '.' | '/' | '(' | ')'
    )
}

#[inline]
fn is_already_unicode_lower(ch: char) -> bool {
    if ch.is_ascii() {
        !ch.is_ascii_uppercase()
    } else {
        ch.to_lowercase().eq(core::iter::once(ch))
    }
}

#[inline]
fn is_collapsed_unicode_lower(trimmed: &str) -> bool {
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' {
            if prev_space {
                return false;
            }
            prev_space = true;
        } else {
            if ch.is_whitespace() || !is_already_unicode_lower(ch) {
                return false;
            }
            prev_space = false;
        }
    }
    true
}

impl Normalizer {
    /// Applies this normalizer's v1 transformation to `input`.
    #[must_use]
    pub fn normalize(self, input: &str) -> String {
        let mut out = String::new();
        self.normalize_into(input, &mut out);
        out
    }

    /// Applies this normalizer's v1 transformation to `input`, clearing `out` and writing
    /// the normalized v1 output into `out` while reusing its existing buffer capacity.
    pub fn normalize_into(self, input: &str, out: &mut String) {
        out.clear();
        match self {
            Self::Raw => out.push_str(input),
            Self::DigitsOnly => {
                if input.as_bytes().iter().all(u8::is_ascii_digit) {
                    out.push_str(input);
                } else {
                    out.reserve(input.len());
                    for ch in input.chars() {
                        if ch.is_ascii_digit() {
                            out.push(ch);
                        }
                    }
                }
            }
            Self::AsciiLower => {
                out.push_str(input);
                out.make_ascii_lowercase();
            }
            Self::TrimWhitespace => out.push_str(input.trim()),
            Self::StripSeparators => {
                if input.chars().any(is_separator) {
                    out.reserve(input.len());
                    for ch in input.chars() {
                        if !is_separator(ch) {
                            out.push(ch);
                        }
                    }
                } else {
                    out.push_str(input);
                }
            }
            Self::StripSeparatorsLower => {
                out.reserve(input.len());
                for ch in input.chars() {
                    if !is_separator(ch) {
                        out.extend(ch.to_lowercase());
                    }
                }
            }
            Self::UnicodeLowerCollapseWs => {
                let trimmed = input.trim();
                out.reserve(trimmed.len());
                for word in trimmed.split_whitespace() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    for ch in word.chars() {
                        out.extend(ch.to_lowercase());
                    }
                }
            }
        }
    }

    /// Applies this normalizer's v1 transformation to `input`, returning [`Cow::Borrowed`]
    /// when no allocation is needed and [`Cow::Owned`] otherwise.
    #[must_use]
    pub fn normalize_cow(self, input: &str) -> Cow<'_, str> {
        match self {
            Self::Raw => Cow::Borrowed(input),
            Self::DigitsOnly => {
                if input.as_bytes().iter().all(u8::is_ascii_digit) {
                    Cow::Borrowed(input)
                } else {
                    let mut out = String::with_capacity(input.len());
                    for ch in input.chars() {
                        if ch.is_ascii_digit() {
                            out.push(ch);
                        }
                    }
                    Cow::Owned(out)
                }
            }
            Self::AsciiLower => {
                if input.as_bytes().iter().any(u8::is_ascii_uppercase) {
                    Cow::Owned(input.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(input)
                }
            }
            Self::TrimWhitespace => Cow::Borrowed(input.trim()),
            Self::StripSeparators => {
                if input.chars().any(is_separator) {
                    let mut out = String::with_capacity(input.len());
                    for ch in input.chars() {
                        if !is_separator(ch) {
                            out.push(ch);
                        }
                    }
                    Cow::Owned(out)
                } else {
                    Cow::Borrowed(input)
                }
            }
            Self::StripSeparatorsLower => {
                if input
                    .chars()
                    .all(|ch| !is_separator(ch) && is_already_unicode_lower(ch))
                {
                    Cow::Borrowed(input)
                } else {
                    let mut out = String::with_capacity(input.len());
                    for ch in input.chars() {
                        if !is_separator(ch) {
                            out.extend(ch.to_lowercase());
                        }
                    }
                    Cow::Owned(out)
                }
            }
            Self::UnicodeLowerCollapseWs => {
                let trimmed = input.trim();
                if is_collapsed_unicode_lower(trimmed) {
                    Cow::Borrowed(trimmed)
                } else {
                    let mut out = String::with_capacity(trimmed.len());
                    for word in trimmed.split_whitespace() {
                        if !out.is_empty() {
                            out.push(' ');
                        }
                        for ch in word.chars() {
                            out.extend(ch.to_lowercase());
                        }
                    }
                    Cow::Owned(out)
                }
            }
        }
    }
}

/// Pre-keyed injective `value_hmac` hasher avoiding per-finding `HMAC-SHA256` key-schedule setup.
///
/// Produces digests bit-for-bit identical to [`compute_value_hmac`], while pre-computing the
/// `HMAC-SHA256` inner/outer key midstates and domain prefix (`b"ads.v1" || key_id`) once at
/// construction time.
#[derive(Clone)]
pub struct ValueHmacHasher {
    base_mac: Hmac<Sha256>,
    key_id: [u8; 32],
}

impl core::fmt::Debug for ValueHmacHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ValueHmacHasher")
            .field("base_mac", &"[REDACTED]")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ValueHmacHasher {
    /// Creates a pre-keyed [`ValueHmacHasher`] from `master_key`, deriving `key_id` via
    /// [`compute_key_id`].
    #[must_use]
    pub fn new(master_key: &[u8; 32]) -> Self {
        let key_id = compute_key_id(master_key);
        Self::with_key_id(master_key, key_id)
    }

    /// Creates a pre-keyed [`ValueHmacHasher`] from `master_key` and an explicit `key_id`.
    #[must_use]
    pub fn with_key_id(master_key: &[u8; 32], key_id: [u8; 32]) -> Self {
        let mut base_mac =
            Hmac::<Sha256>::new_from_slice(master_key).expect("HMAC-SHA256 accepts a 32-byte key");
        base_mac.update(VALUE_HMAC_DOMAIN_V1);
        base_mac.update(&key_id);
        Self { base_mac, key_id }
    }

    /// Returns the 32-byte `key_id` bound into this hasher's domain prefix.
    #[must_use]
    pub const fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// Computes the injective `value_hmac` for `(detector_key, normalizer_version, normalized_bytes)`,
    /// producing a digest identical to [`compute_value_hmac`].
    #[must_use]
    pub fn compute(
        &self,
        detector_key: &str,
        normalizer_version: u16,
        normalized_bytes: &[u8],
    ) -> Hmac256 {
        let detector_key_len =
            u32::try_from(detector_key.len()).expect("detector_key length must fit within u32");
        let normalized_len = u64::try_from(normalized_bytes.len())
            .expect("normalized_bytes length must fit within u64");

        let mut mac = self.base_mac.clone();
        mac.update(&detector_key_len.to_le_bytes());
        mac.update(detector_key.as_bytes());
        mac.update(&normalizer_version.to_le_bytes());
        mac.update(&normalized_len.to_le_bytes());
        mac.update(normalized_bytes);

        let digest: [u8; 32] = mac.finalize().into_bytes().into();
        Hmac256(digest)
    }
}

/// Computes `key_id = HMAC-SHA256(master_key, b"ads.v1.key_id")`.
#[must_use]
pub fn compute_key_id(master_key: &[u8; 32]) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(master_key).expect("HMAC-SHA256 accepts a 32-byte key");
    mac.update(KEY_ID_DOMAIN_V1);
    mac.finalize().into_bytes().into()
}

/// Computes the injective `value_hmac` for a normalized finding value.
///
/// Message layout:
/// `b"ads.v1" || key_id (32B) || (detector_key.len() as u32).to_le_bytes() || detector_key.as_bytes() || normalizer_version.to_le_bytes() || (normalized_bytes.len() as u64).to_le_bytes() || normalized_bytes`.
#[must_use]
pub fn compute_value_hmac(
    master_key: &[u8; 32],
    key_id: &[u8; 32],
    detector_key: &str,
    normalizer_version: u16,
    normalized_bytes: &[u8],
) -> Hmac256 {
    let detector_key_len =
        u32::try_from(detector_key.len()).expect("detector_key length must fit within u32");
    let normalized_len =
        u64::try_from(normalized_bytes.len()).expect("normalized_bytes length must fit within u64");

    let mut mac =
        Hmac::<Sha256>::new_from_slice(master_key).expect("HMAC-SHA256 accepts a 32-byte key");
    mac.update(VALUE_HMAC_DOMAIN_V1);
    mac.update(key_id);
    mac.update(&detector_key_len.to_le_bytes());
    mac.update(detector_key.as_bytes());
    mac.update(&normalizer_version.to_le_bytes());
    mac.update(&normalized_len.to_le_bytes());
    mac.update(normalized_bytes);

    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    Hmac256(digest)
}

/// Controls whether raw finding text may be retained or emitted in reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum IncludeRawValues {
    /// Never retain or include raw matched values (default).
    #[default]
    Disabled,
    /// Explicitly retain and include raw matched values.
    Enabled,
}

/// Deduplicated normalized value record keyed by a single `value_hmac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistinctValue {
    /// Injective keyed HMAC-SHA256 of the normalized value.
    pub value_hmac: Hmac256,
    /// Active detector identifier from the scan plan.
    pub detector_id: DetectorId,
    /// Canonical detector key string.
    pub detector_key: String,
    /// Highest observed severity for this distinct value.
    pub severity: Severity,
    /// Normalizer applied before computing `value_hmac`.
    pub normalizer: Normalizer,
    /// Normalizer schema version (v1 = `1`).
    pub normalizer_version: u16,
    /// Redacted preview suitable for user-facing display.
    pub masked_preview: MaskedPreview,
    /// Optional raw matched value (always `None` under [`IncludeRawValues::Disabled`]).
    pub raw_value: Option<String>,
    /// Aggregated finding flags across occurrences.
    pub flags: FindingFlags,
    /// Exact total number of occurrences across all scanned objects.
    pub total_count: u64,
}

/// Per-object occurrence summary for a single distinct `value_hmac`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectValueSummary {
    /// Source object URI.
    pub source_uri: String,
    /// Injective keyed HMAC-SHA256 of the normalized value.
    pub value_hmac: Hmac256,
    /// Exact number of occurrences of this value within `source_uri`.
    pub count: u64,
    /// Per-object flags (including [`ObjectFlags::LOCATORS_TRUNCATED`]).
    pub flags: ObjectFlags,
}

/// Individual finding occurrence linking a `value_hmac` to a compact [`Locator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrence {
    /// Injective keyed HMAC-SHA256 of the normalized value.
    pub value_hmac: Hmac256,
    /// Location of this occurrence inside the source object.
    pub locator: Locator,
    /// Calibrated confidence score in basis points (`0..=10_000`).
    pub confidence_bp: u16,
    /// Finding flags for this occurrence.
    pub flags: FindingFlags,
}

/// Input finding fed into [`ValueAggregator::record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingInput<'a> {
    /// Active detector identifier.
    pub detector_id: DetectorId,
    /// Canonical detector key.
    pub detector_key: &'a str,
    /// Finding severity.
    pub severity: Severity,
    /// Normalizer used to canonicalize `raw_value`.
    pub normalizer: Normalizer,
    /// Normalizer schema version.
    pub normalizer_version: u16,
    /// Matched raw text (used to compute `value_hmac` and discarded unless `IncludeRawValues::Enabled`).
    pub raw_value: &'a str,
    /// Pre-masked display preview.
    pub masked_preview: MaskedPreview,
    /// Compact location of this occurrence.
    pub locator: Locator,
    /// Confidence score in basis points.
    pub confidence_bp: u16,
    /// Per-finding flags.
    pub flags: FindingFlags,
}

/// Per-locator entry in a user-facing external report projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalReportLocation {
    /// Compact locator path.
    pub locator: Locator,
    /// Confidence score in basis points.
    pub confidence_bp: u16,
    /// Finding flags for this occurrence.
    pub flags: FindingFlags,
    /// Object-level flags (e.g., [`ObjectFlags::LOCATORS_TRUNCATED`]).
    pub object_flags: ObjectFlags,
}

/// User-facing external report finding projection.
///
/// Never contains `value_hmac`, and omits `raw_value` unless [`IncludeRawValues::Enabled`]
/// is explicitly requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalReportFinding {
    /// Active detector identifier.
    pub detector_id: DetectorId,
    /// Canonical detector key.
    pub detector_key: String,
    /// Finding severity.
    pub severity: Severity,
    /// Normalizer used for deduplication.
    pub normalizer: Normalizer,
    /// Normalizer version.
    pub normalizer_version: u16,
    /// Masked preview string.
    pub masked_preview: MaskedPreview,
    /// Optional raw matched value; skipped during serialization when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_value: Option<String>,
    /// Aggregated finding flags.
    pub flags: FindingFlags,
    /// Combined object flags across objects containing this finding.
    pub object_flags: ObjectFlags,
    /// Exact total occurrence count.
    pub total_count: u64,
    /// Retained locators (capped per object at `max_locators_per_object`).
    pub locators: Vec<ExternalReportLocation>,
}

/// Top-level user-facing external report summary projection.
///
/// Safe for `JSONL`/`CSV`/`SARIF`/`HTML`/`XLSX` export without leaking `value_hmac`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExternalReportSummary {
    /// Deduplicated external findings without `value_hmac`.
    pub findings: Vec<ExternalReportFinding>,
    /// Plugin fault diagnostics observed during the scan.
    pub plugin_faults: Vec<PluginFaultSummary>,
}

/// Deduplicates normalized findings by `value_hmac` and enforces per-object locator caps.
#[derive(Clone)]
pub struct ValueAggregator {
    master_key: [u8; 32],
    key_id: [u8; 32],
    max_locators_per_object: usize,
    include_raw_values: IncludeRawValues,
    distinct: BTreeMap<Hmac256, DistinctValue>,
    distinct_order: Vec<Hmac256>,
    object_summaries: BTreeMap<(String, Hmac256), ObjectValueSummary>,
    object_locator_counts: BTreeMap<String, usize>,
    object_flags: BTreeMap<String, ObjectFlags>,
    occurrences: Vec<Occurrence>,
    plugin_faults: Vec<PluginFaultSummary>,
}

impl core::fmt::Debug for ValueAggregator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ValueAggregator")
            .field("master_key", &"[REDACTED]")
            .field("key_id", &self.key_id)
            .field("max_locators_per_object", &self.max_locators_per_object)
            .field("include_raw_values", &self.include_raw_values)
            .field("distinct_count", &self.distinct.len())
            .field("object_summary_count", &self.object_summaries.len())
            .field("object_locator_counts", &self.object_locator_counts)
            .field("object_flags", &self.object_flags)
            .field("occurrence_count", &self.occurrences.len())
            .field("plugin_fault_count", &self.plugin_faults.len())
            .finish_non_exhaustive()
    }
}

impl ValueAggregator {
    /// Creates a new aggregator with `DEFAULT_MAX_LOCATORS_PER_OBJECT` (`100_000`) and
    /// `IncludeRawValues::Disabled`.
    #[must_use]
    pub const fn new(master_key: [u8; 32], key_id: [u8; 32]) -> Self {
        Self {
            master_key,
            key_id,
            max_locators_per_object: DEFAULT_MAX_LOCATORS_PER_OBJECT,
            include_raw_values: IncludeRawValues::Disabled,
            distinct: BTreeMap::new(),
            distinct_order: Vec::new(),
            object_summaries: BTreeMap::new(),
            object_locator_counts: BTreeMap::new(),
            object_flags: BTreeMap::new(),
            occurrences: Vec::new(),
            plugin_faults: Vec::new(),
        }
    }

    /// Sets the per-object `Occurrence` locator retention limit.
    #[must_use]
    pub const fn with_max_locators_per_object(mut self, max_locators: usize) -> Self {
        self.max_locators_per_object = max_locators;
        self
    }

    /// Sets whether raw matched values may be retained in memory.
    #[must_use]
    pub const fn with_include_raw_values(mut self, include_raw: IncludeRawValues) -> Self {
        self.include_raw_values = include_raw;
        self
    }

    /// Normalizes and records an occurrence, returning its injective `value_hmac`.
    pub fn record(&mut self, input: FindingInput<'_>) -> Hmac256 {
        let normalized = input.normalizer.normalize_cow(input.raw_value);
        let value_hmac = compute_value_hmac(
            &self.master_key,
            &self.key_id,
            input.detector_key,
            input.normalizer_version,
            normalized.as_bytes(),
        );

        if let Some(existing) = self.distinct.get_mut(&value_hmac) {
            existing.total_count = existing.total_count.saturating_add(1);
            existing.flags |= input.flags;
            if input.severity > existing.severity {
                existing.severity = input.severity;
            }
        } else {
            let raw_value = match self.include_raw_values {
                IncludeRawValues::Disabled => None,
                IncludeRawValues::Enabled => Some(String::from(input.raw_value)),
            };
            self.distinct.insert(
                value_hmac,
                DistinctValue {
                    value_hmac,
                    detector_id: input.detector_id,
                    detector_key: String::from(input.detector_key),
                    severity: input.severity,
                    normalizer: input.normalizer,
                    normalizer_version: input.normalizer_version,
                    masked_preview: input.masked_preview,
                    raw_value,
                    flags: input.flags,
                    total_count: 1,
                },
            );
            self.distinct_order.push(value_hmac);
        }

        let source_uri = input.locator.source_uri.clone();
        let stored_count = self
            .object_locator_counts
            .get(&source_uri)
            .copied()
            .unwrap_or(0);

        let truncated = stored_count >= self.max_locators_per_object;
        if truncated {
            let flags_entry = self.object_flags.entry(source_uri.clone()).or_default();
            if !flags_entry.contains(ObjectFlags::LOCATORS_TRUNCATED) {
                flags_entry.insert(ObjectFlags::LOCATORS_TRUNCATED);
                // Backfill previously inserted summaries for this object once on transition.
                let start_key = (source_uri.clone(), Hmac256([0u8; 32]));
                let end_key = (source_uri.clone(), Hmac256([0xFFu8; 32]));
                for (_, summary) in self.object_summaries.range_mut(start_key..=end_key) {
                    summary.flags.insert(ObjectFlags::LOCATORS_TRUNCATED);
                }
            }
        } else {
            self.object_locator_counts
                .insert(source_uri.clone(), stored_count + 1);
            self.occurrences.push(Occurrence {
                value_hmac,
                locator: input.locator,
                confidence_bp: input.confidence_bp,
                flags: input.flags,
            });
        }

        let current_object_flags = self
            .object_flags
            .get(&source_uri)
            .copied()
            .unwrap_or(ObjectFlags::EMPTY);

        let summary_key = (source_uri, value_hmac);
        if let Some(summary) = self.object_summaries.get_mut(&summary_key) {
            summary.count = summary.count.saturating_add(1);
            summary.flags |= current_object_flags;
        } else {
            let (uri, hmac) = summary_key;
            self.object_summaries.insert(
                (uri.clone(), hmac),
                ObjectValueSummary {
                    source_uri: uri,
                    value_hmac: hmac,
                    count: 1,
                    flags: current_object_flags,
                },
            );
        }

        value_hmac
    }

    /// Appends a [`PluginFaultSummary`] to the aggregator diagnostics.
    pub fn record_plugin_fault(&mut self, fault: PluginFaultSummary) {
        self.plugin_faults.push(fault);
    }

    /// Iterates over all deduplicated [`DistinctValue`] records.
    pub fn distinct_values(&self) -> impl Iterator<Item = &DistinctValue> {
        self.distinct.values()
    }

    /// Looks up a [`DistinctValue`] by its `value_hmac`.
    #[must_use]
    pub fn distinct_value(&self, value_hmac: &Hmac256) -> Option<&DistinctValue> {
        self.distinct.get(value_hmac)
    }

    /// Iterates over all per-object [`ObjectValueSummary`] records.
    pub fn object_summaries(&self) -> impl Iterator<Item = &ObjectValueSummary> {
        self.object_summaries.values()
    }

    /// Looks up the [`ObjectValueSummary`] for `(source_uri, value_hmac)`.
    #[must_use]
    pub fn object_summary(
        &self,
        source_uri: &str,
        value_hmac: &Hmac256,
    ) -> Option<&ObjectValueSummary> {
        self.object_summaries
            .get(&(String::from(source_uri), *value_hmac))
    }

    /// Returns the accumulated [`ObjectFlags`] for `source_uri`.
    #[must_use]
    pub fn object_flags(&self, source_uri: &str) -> ObjectFlags {
        self.object_flags
            .get(source_uri)
            .copied()
            .unwrap_or(ObjectFlags::EMPTY)
    }

    /// Returns all retained [`Occurrence`] locators (capped per object).
    #[must_use]
    pub fn occurrences(&self) -> &[Occurrence] {
        &self.occurrences
    }

    /// Projects aggregated findings into an external report using the aggregator's configured
    /// [`IncludeRawValues`] policy (defaults to [`IncludeRawValues::Disabled`]).
    #[must_use]
    pub fn to_external_report(&self) -> ExternalReportSummary {
        self.to_external_report_with(self.include_raw_values)
    }

    /// Projects aggregated findings into an external report with an explicit [`IncludeRawValues`]
    /// policy, guaranteed never to include `value_hmac`.
    #[must_use]
    pub fn to_external_report_with(&self, include_raw: IncludeRawValues) -> ExternalReportSummary {
        let mut locators_by_hmac: BTreeMap<Hmac256, Vec<ExternalReportLocation>> = BTreeMap::new();
        for occ in &self.occurrences {
            let obj_flags = self.object_flags(&occ.locator.source_uri);
            locators_by_hmac
                .entry(occ.value_hmac)
                .or_default()
                .push(ExternalReportLocation {
                    locator: occ.locator.clone(),
                    confidence_bp: occ.confidence_bp,
                    flags: occ.flags,
                    object_flags: obj_flags,
                });
        }

        let mut flags_by_hmac: BTreeMap<Hmac256, ObjectFlags> = BTreeMap::new();
        for summary in self.object_summaries.values() {
            let entry = flags_by_hmac.entry(summary.value_hmac).or_default();
            *entry |= summary.flags;
        }

        let mut findings: Vec<ExternalReportFinding> = self
            .distinct_order
            .iter()
            .filter_map(|hmac| self.distinct.get(hmac))
            .map(|dv| {
                let raw_value = match include_raw {
                    IncludeRawValues::Disabled => None,
                    IncludeRawValues::Enabled => dv.raw_value.clone(),
                };
                ExternalReportFinding {
                    detector_id: dv.detector_id,
                    detector_key: dv.detector_key.clone(),
                    severity: dv.severity,
                    normalizer: dv.normalizer,
                    normalizer_version: dv.normalizer_version,
                    masked_preview: dv.masked_preview.clone(),
                    raw_value,
                    flags: dv.flags,
                    object_flags: flags_by_hmac
                        .get(&dv.value_hmac)
                        .copied()
                        .unwrap_or(ObjectFlags::EMPTY),
                    total_count: dv.total_count,
                    locators: locators_by_hmac.remove(&dv.value_hmac).unwrap_or_default(),
                }
            })
            .collect();

        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.detector_key.cmp(&b.detector_key))
                .then_with(|| b.total_count.cmp(&a.total_count))
                .then_with(|| a.masked_preview.cmp(&b.masked_preview))
        });

        ExternalReportSummary {
            findings,
            plugin_faults: self.plugin_faults.clone(),
        }
    }
}

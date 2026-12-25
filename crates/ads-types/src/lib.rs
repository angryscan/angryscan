//! Core `no_std` domain types, locators, normalized findings, and chunking contracts.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod domain;
pub mod locator;
pub mod normalize;
pub mod read_plan;
pub mod uri_sanitize;

pub use domain::{
    DetectorId, FindingFlags, Hmac256, MAX_DETECTORS, MaskedPreview, ObjectFlags,
    PluginFaultSummary, RecordField, Severity,
};
pub use locator::{Locator, LocatorSegment, SourceFingerprint};
pub use normalize::{
    DEFAULT_MAX_LOCATORS_PER_OBJECT, DistinctValue, ExternalReportFinding, ExternalReportLocation,
    ExternalReportSummary, FindingInput, IncludeRawValues, NORMALIZER_VERSION_V1, Normalizer,
    ObjectValueSummary, Occurrence, ValueAggregator, ValueHmacHasher, compute_key_id,
    compute_value_hmac,
};
pub use read_plan::{
    ByteWindow, CoreOverlapWindow, CoreRange, PlannedReads, ReadPlan, ReadPlanError,
    StreamOverlapWindow, align_stream_stripe_window, compute_core_overlap_window,
    split_utf8_core_ranges, split_utf8_overlap_windows,
};
pub use uri_sanitize::{
    dsn_has_embedded_credentials, sanitize_connection_string, sanitize_uri,
    uri_has_embedded_credentials,
};

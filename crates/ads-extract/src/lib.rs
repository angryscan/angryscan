//! Extensible pure-Rust format extractor registry, event contracts, and
//! zero-double-count tiered escalation protocol for Angry Data Scanner (`ads-extract`).

#![forbid(unsafe_code)]

pub mod context;
pub mod contracts;
pub mod emitter;
pub mod registry;
pub mod source;

pub use context::{CancelToken, ExtractContext};
pub use contracts::{
    ChildStreamData, EscalateReason, ExtractError, ExtractEvent, ExtractOutcome,
    ExtractRouteOutcome, ExtractorCapabilities, ExtractorTier, FormatExtractor, OwnedRecordField,
    ProbeMatch,
};
pub use emitter::{AttemptEmitter, ExtractSink};
pub use registry::{
    AttemptObserver, CandidateMatch, ExtractorRegistry, NoopAttemptObserver,
    SupervisorAttemptObserver,
};
pub use source::{
    DEFAULT_SEQUENTIAL_REPLAY_CAP, ExtractInput, PROBE_HEAD_MAX_BYTES, ProbeInfo,
    RandomAccessSource,
};

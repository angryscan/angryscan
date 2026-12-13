//! Workspace master key provider and live span+boundary verifier for Reveal and Masker.

pub mod key;
pub mod masker;
pub mod reveal;
pub mod verify;
#[cfg(windows)]
mod windows_acl;

pub use key::{
    ARGON2_SALT_LEN, ARGON2ID_M_COST_KIB, ARGON2ID_P_COST, ARGON2ID_T_COST,
    DEFAULT_KEYSTORE_SERVICE, InMemoryKeystoreBackend, KeyLookup, KeyProviderConfig,
    KeyProviderError, KeyProviderResult, KeyProviderWarning, KeySource, KeyStore, LedgerMasterKey,
    OsKeystoreBackend, SystemKeystoreBackend, WINDOWS_SID_BUILTIN_ADMINS,
    WINDOWS_SID_LOCAL_SYSTEM, WindowsAceDescriptor, WindowsAceKind, WindowsDaclDescriptor,
    evaluate_windows_dacl,
};
pub use masker::{
    MaskItem, MaskOptions, MaskOutcome, STREAMING_MASK_THRESHOLD_BYTES, TransactionalMasker,
    TruncatedMaskTarget,
};
pub use reveal::{
    ObjectRevealOutcome, ObjectRevealRequest, OnDemandReveal, RevealOptions, RevealOutcome,
    RevealRequest, RevealedOccurrence,
};
pub use verify::{
    DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog, InMemoryDetectorCatalog, SpanVerifyStatus,
    UnsupportedDetectorError, UserSigBoundary, UserSignatureSpec, extract_flat_file_range,
    verify_live_span,
};

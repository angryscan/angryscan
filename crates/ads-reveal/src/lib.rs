//! Workspace master key provider and live span+boundary verifier for Reveal and Masker.

pub mod context;
pub mod key;
pub mod masker;
pub mod resolver;
pub mod reveal;
pub mod rewriter;
pub mod verify;
#[cfg(windows)]
mod windows_acl;

pub use ads_mask::MaskConfig;
pub use context::{
    ContextDisplayMode, DEFAULT_SCAN_MARGIN_CHARS, DetectionPlanCatalog, RevealContextOutcome,
    RevealContextRequest, RevealContextService,
};
pub use key::{
    ARGON2_SALT_LEN, ARGON2ID_M_COST_KIB, ARGON2ID_P_COST, ARGON2ID_T_COST,
    DEFAULT_KEYSTORE_SERVICE, InMemoryKeystoreBackend, KeyLookup, KeyProviderConfig,
    KeyProviderError, KeyProviderResult, KeyProviderWarning, KeySource, KeyStore, LedgerMasterKey,
    OsKeystoreBackend, SystemKeystoreBackend, WINDOWS_SID_BUILTIN_ADMINS, WINDOWS_SID_LOCAL_SYSTEM,
    WindowsAceDescriptor, WindowsAceKind, WindowsDaclDescriptor, evaluate_windows_dacl,
};
pub use masker::{
    MaskItem, MaskOptions, MaskOutcome, MaskWarning, STREAMING_MASK_THRESHOLD_BYTES,
    TransactionalMasker, TruncatedMaskTarget, WINDOWS_DACL_SECURITY_INFORMATION,
    WINDOWS_PERSIST_RETRY_DELAYS_MS, WINDOWS_PROTECTED_DACL_SECURITY_INFORMATION,
    WINDOWS_SE_DACL_PROTECTED, WINDOWS_UNPROTECTED_DACL_SECURITY_INFORMATION, apply_mask,
    apply_mask_for_detector, has_windows_readonly_attribute, is_ignorable_dir_sync_error,
    is_windows_file_locked_os_error, persist_with_retry, select_dacl_security_info,
    windows_dacl_security_info,
};
pub use resolver::{
    DEFAULT_CONTEXT_RADIUS_CHARS, FlatFileLocatorResolver, LocatorResolver, ResolveLocatorRequest,
    ResolveOutcome, ResolvedContextMeta, ResolvedLocatorSpan,
};
pub use reveal::{
    ObjectRevealOutcome, ObjectRevealRequest, OnDemandReveal, RevealOptions, RevealOutcome,
    RevealRequest, RevealedOccurrence,
};
pub use rewriter::{FlatFileRewriter, FormatRewriter, MaskDispatcher};
pub use verify::{
    DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog, InMemoryDetectorCatalog, SpanVerifyStatus,
    UnsupportedDetectorError, UserSigBoundary, UserSignatureSpec, extract_flat_file_range,
    verify_live_span,
};

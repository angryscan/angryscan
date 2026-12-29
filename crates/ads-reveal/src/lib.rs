//! Workspace master key provider and live span+boundary verifier for Reveal and Masker.

pub mod context;
pub mod fs_util;
pub mod key;
pub mod masker;
pub mod resolver;
pub mod reveal;
pub mod rewriter;
pub mod source_provider;
pub mod vault;
pub mod verify;
#[cfg(windows)]
mod windows_acl;
#[cfg(windows)]
pub use windows_acl::set_restricted_file_dacl;

pub use ads_mask::MaskConfig;
pub use context::{
    CONTEXT_REDACTED_ML_LEDGER_UNAVAILABLE, ContextDisplayMode, DEFAULT_SCAN_MARGIN_CHARS,
    DetectionPlanCatalog, RevealContextOutcome, RevealContextRequest, RevealContextService,
    SiblingFindingSpan,
};
pub use fs_util::{FileLockGuard, sync_dir};
pub use key::{
    ARGON2_SALT_LEN, ARGON2ID_M_COST_KIB, ARGON2ID_P_COST, ARGON2ID_T_COST,
    DEFAULT_KEYSTORE_SERVICE, InMemoryKeystoreBackend, KeyLookup, KeyProviderConfig,
    KeyProviderError, KeyProviderResult, KeyProviderWarning, KeySource, KeyStore, LedgerMasterKey,
    OsKeystoreBackend, SystemKeystoreBackend, WINDOWS_SID_BUILTIN_ADMINS, WINDOWS_SID_LOCAL_SYSTEM,
    WindowsAceDescriptor, WindowsAceKind, WindowsDaclDescriptor, evaluate_windows_dacl,
    load_and_verify_key_file,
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
    DEFAULT_CONTEXT_RADIUS_CHARS, FlatFileLocatorResolver, LocatorResolver,
    REVEAL_CANCELLED_MESSAGE, ResolveLocatorRequest, ResolveOutcome, ResolvedContextMeta,
    ResolvedLocatorSpan, resolve_with_source_provider, uri_name_hint_path,
};
pub use reveal::{
    ObjectRevealOutcome, ObjectRevealRequest, OnDemandReveal, RevealOptions, RevealOutcome,
    RevealRequest, RevealedOccurrence,
};
pub use rewriter::{FlatFileRewriter, FormatRewriter, MaskDispatcher};
pub use source_provider::{
    CompositeSourceLocatorProvider, LocalFileSourceProvider, SourceLocatorProvider,
    SourceProviderError, SourceSlice, is_non_file_uri, parse_file_uri_to_path,
};
pub use vault::{
    MAX_VAULT_FILE_BYTES, RotateReport, SecretEntryMeta, SecretVault, SecretVaultError,
    VAULT_AEAD_XCHACHA20_POLY1305, VAULT_FORMAT_VERSION, VAULT_HEADER_LEN, VAULT_KDF_HKDF_SHA256,
    VAULT_MAGIC, validate_secret_key,
};
pub use verify::{
    CompiledRuleMatcher, DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog,
    EXTERNAL_ANALYZER_MAX_SPAN_BYTES, InMemoryDetectorCatalog, ResolvedCatalogRule, RuleCandidate,
    RuleSearchError, SpanVerifyStatus, UnsupportedDetectorError, UserDictionarySpec, UserRegexSpec,
    UserSigBoundary, UserSignatureSpec, extract_flat_file_range, extract_leaf_and_byte_range,
    has_trailing_utf8_span, is_external_analyzer_locator, is_external_analyzer_segments,
    lookup_catalog_rule, search_and_verify_rule_in_text, strip_trailing_utf8_span,
    trailing_utf8_span, verify_live_span, verify_live_span_with_flags,
    verify_rule_utf8_span_window,
};

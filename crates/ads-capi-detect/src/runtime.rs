//! Shared pure-Rust runtime implementation, TLS error slot, and C-ABI types for `ads-capi-detect` and `ads-capi`.

use std::cell::RefCell;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::Arc;

use ads_mask::{MaskConfig, mask_str, mask_str_with_label};
use ads_pack::{Pack, PackError, PackLoadLimits, TrustStore};
use ads_pattern::{Dialect, PatternError};
use ads_types::{DetectorId, Normalizer};
use ads_validate::validate_chain;

/// C-ABI status code type (`int32_t`).
#[allow(non_camel_case_types)]
pub type ads_status_t = i32;

/// Operation succeeded.
pub const ADS_OK: ads_status_t = 0;
/// Invalid pointer, length, UTF-8, enum discriminant, or index.
pub const ADS_ERR_INVALID_ARGUMENT: ads_status_t = 1;
/// Provided output buffer capacity was smaller than required.
pub const ADS_ERR_BUFFER_TOO_SMALL: ads_status_t = 2;
/// Ed25519 signature verification failed.
pub const ADS_ERR_INVALID_SIGNATURE: ads_status_t = 3;
/// Pack signing `key_id` is not present in the trust store.
pub const ADS_ERR_UNKNOWN_SIGNING_KEY: ads_status_t = 4;
/// Container framing, CBOR payload, or detector catalog limit error.
pub const ADS_ERR_PACK_FORMAT: ads_status_t = 5;
/// Compressed or decompressed pack exceeded configured size limits.
pub const ADS_ERR_PACK_TOO_LARGE: ads_status_t = 6;
/// No built-in pack was embedded at compile time.
pub const ADS_ERR_NO_BUILTIN_PACK: ads_status_t = 7;
/// Requested `detector_id` or `detector_key` does not exist.
pub const ADS_ERR_DETECTOR_NOT_FOUND: ads_status_t = 8;
/// Span failed pattern match or adjacent boundary verification.
pub const ADS_ERR_BOUNDARY_MISMATCH: ads_status_t = 9;
/// Detector or feature cannot be exported/evaluated in the requested dialect.
pub const ADS_ERR_UNSUPPORTED_DIALECT: ads_status_t = 10;
/// Underlying filesystem I/O error.
pub const ADS_ERR_IO: ads_status_t = 11;
/// Scratch budget limit was invalid or exceeded during scan.
pub const ADS_ERR_RESOURCE_LIMIT: ads_status_t = 12;
/// ABI version mismatch.
pub const ADS_ERR_ABI_VERSION: ads_status_t = 13;
/// Invalid struct size.
pub const ADS_ERR_INVALID_STRUCT_SIZE: ads_status_t = 14;
/// Unexpected Rust panic caught across the FFI boundary.
pub const ADS_ERR_INTERNAL_PANIC: ads_status_t = 255;

/// C-ABI version returned by `ads_abi_version`.
pub const ADS_ABI_VERSION_V1: u32 = 1;

/// Trust anchor mode: replace built-in release key.
pub const ADS_TRUST_REPLACE_BUILTIN: u32 = 0;
/// Trust anchor mode: include built-in release key alongside custom keys.
pub const ADS_TRUST_INCLUDE_BUILTIN: u32 = 1;

/// Span refinement flag: trim at most one leading/trailing wrapper character.
pub const ADS_REFINE_TRIM_WRAPPER: u32 = 1 << 0;

/// Finding flag: external `CustomValidator` returned `Unknown` (fail-open).
pub const ADS_FLAG_UNVERIFIED_PLUGIN_ERROR: u32 = 1 << 0;
/// Candidate flag: candidate passed the active profile confidence threshold.
pub const ADS_CANDIDATE_FLAG_PASSED_THRESHOLD: u32 = 1 << 0;
/// Candidate flag: candidate survived conflict arbitration.
pub const ADS_CANDIDATE_FLAG_SURVIVED_ARBITRATION: u32 = 1 << 1;
/// Sentinel `field_index` for plain text scans.
pub const ADS_FIELD_INDEX_NONE: u32 = u32::MAX;

/// Scan sensitivity profile: standard balanced thresholds.
pub const ADS_PROFILE_BALANCED: u32 = 0;
/// Scan sensitivity profile: higher recall thresholds.
pub const ADS_PROFILE_HIGH_RECALL: u32 = 1;

/// Pack source kind: built-in pack (`PackSourceKind::Builtin`).
pub const ADS_PACK_SOURCE_BUILTIN: u32 = 0;
/// Pack source kind: external pack (`PackSourceKind::External`).
pub const ADS_PACK_SOURCE_EXTERNAL: u32 = 1;

/// User signature boundary mode: match anywhere as a substring.
pub const ADS_USER_SIG_BOUNDARY_SUBSTRING: u32 = 0;
/// User signature boundary mode: require left `WordUnicode` boundary.
pub const ADS_USER_SIG_BOUNDARY_WORD_PREFIX: u32 = 1;
/// User signature boundary mode: require both left and right `WordUnicode` boundaries.
pub const ADS_USER_SIG_BOUNDARY_WHOLE_WORD: u32 = 2;

/// User signature flag: ASCII + Cyrillic case-insensitive literal matching.
pub const ADS_USER_SIG_CASE_INSENSITIVE: u32 = 1 << 0;
/// Detector metadata flag: bare L0 pattern alone requires external context/syntax.
pub const ADS_META_REQUIRES_CONTEXT: u32 = 1 << 0;

/// Masking strategy: replace non-empty values with `[REDACTED]` or `[<UPPER_SNAKE_KEY>]`.
pub const ADS_MASK_REDACT_LABEL: u32 = 5;

/// Borrowed byte slice (`ads_slice_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_slice_t {
    pub ptr: *const u8,
    pub len: usize,
}

/// 32-byte Ed25519 public verifying key (`ads_pubkey_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_pubkey_t {
    pub bytes: [u8; 32],
}

/// Masking parameters (`ads_mask_config_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_mask_config_t {
    pub strategy: u32,
    pub keep_first: u32,
    pub keep_last: u32,
    pub mask_char: u32,
}

/// Validation verdict and strength (`ads_verdict_result_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_verdict_result_t {
    pub verdict: u32,
    pub strength: u32,
}

/// Exported pattern boundary and size metadata (`ads_exported_meta_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_exported_meta_t {
    pub left_boundary_kind: u32,
    pub right_boundary_kind: u32,
    pub max_match_bytes: u32,
}

/// Single scan finding view (`ads_finding_view_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types, clippy::pub_underscore_fields)]
pub struct ads_finding_view_t {
    pub detector_id: u16,
    pub severity: u16,
    pub field_index: u32,
    pub flags: u32,
    pub validator_strength: u32,
    pub start: usize,
    pub end: usize,
    pub confidence_bp: u16,
    pub _reserved: u16,
}

/// Single diagnostic calibration candidate view (`ads_candidate_view_t`, 48 B POD on 64-bit).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types, clippy::pub_underscore_fields)]
pub struct ads_candidate_view_t {
    pub detector_id: u16,
    pub severity: u16,
    pub confidence_bp: u16,
    pub _reserved0: u16,
    pub field_index: u32,
    pub flags: u32,
    pub validator_strength: u32,
    pub candidate_flags: u32,
    pub start: usize,
    pub end: usize,
    pub raw_logit: f64,
}

/// Named field slice (`ads_field_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_field_t {
    pub name: *const u8,
    pub name_len: usize,
    pub value: *const u8,
    pub value_len: usize,
}

/// Detector metadata view populated by `ads_pack_detector_meta`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types, clippy::pub_underscore_fields)]
pub struct ads_detector_meta_t {
    pub struct_size: usize,
    pub severity: u16,
    pub _reserved: u16,
    pub flags: u32,
    pub category_utf8: ads_slice_t,
    pub jurisdiction_utf8: ads_slice_t,
}

/// Dynamic user signature entry passed inside `ads_plan_options_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_user_signature_t {
    pub struct_size: usize,
    pub key_utf8: ads_slice_t,
    pub literal_utf8: ads_slice_t,
    pub severity: u16,
    pub boundary_mode: u16,
    pub flags: u32,
    pub mask_cfg: ads_mask_config_t,
}

/// Pack source entry passed to `ads_plan_new_multi`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types, clippy::pub_underscore_fields)]
pub struct ads_pack_entry_t {
    pub pack: *const ads_pack_t,
    pub source_kind: u32,
    pub _reserved: u32,
}

/// Filtering and dynamic signature options passed to `ads_plan_new_multi`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_plan_options_t {
    pub struct_size: usize,
    pub include_keys: *const ads_slice_t,
    pub num_include_keys: usize,
    pub exclude_keys: *const ads_slice_t,
    pub num_exclude_keys: usize,
    pub include_categories: *const ads_slice_t,
    pub num_include_categories: usize,
    pub include_jurisdictions: *const ads_slice_t,
    pub num_include_jurisdictions: usize,
    pub user_signatures: *const ads_user_signature_t,
    pub num_user_signatures: usize,
}

/// Per-scan runtime options passed to `ads_scan_text_ex` and `ads_scan_record_ex`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct ads_scan_options_t {
    pub struct_size: usize,
    pub profile: u32,
    pub flags: u32,
}

/// Opaque verified pack handle (`ads_pack_t`).
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct ads_pack_t {
    inner: Arc<Pack>,
}

impl ads_pack_t {
    /// Returns a reference to the underlying shared [`Arc<Pack>`].
    #[must_use]
    pub const fn inner(&self) -> &Arc<Pack> {
        &self.inner
    }
}

/// Internal FFI error carrying an `ads_status_t` and diagnostic message for TLS.
#[derive(Debug)]
pub struct FfiError {
    pub status: ads_status_t,
    pub message: String,
}

impl FfiError {
    /// Creates an [`FfiError`] with the given C-ABI status code and message.
    #[must_use]
    pub fn new(status: ads_status_t, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    /// Creates an `ADS_ERR_INVALID_ARGUMENT` error.
    #[must_use]
    pub fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_INVALID_ARGUMENT, message)
    }
}

thread_local! {
    static LAST_ERROR_TLS: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

fn sanitize_c_utf8(msg: &str) -> Vec<u8> {
    msg.as_bytes()
        .iter()
        .map(|&b| if b == 0 { b' ' } else { b })
        .collect()
}

/// Records an error diagnostic in the current thread's TLS slot.
pub fn set_last_error(msg: &str) {
    let bytes = sanitize_c_utf8(msg);
    let _ = LAST_ERROR_TLS.try_with(|slot| {
        *slot.borrow_mut() = Some(bytes);
    });
}

/// Clears the current thread's TLS error slot.
pub fn clear_last_error() {
    let _ = LAST_ERROR_TLS.try_with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("internal panic: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("internal panic: {s}")
    } else {
        String::from("internal panic")
    }
}

/// Executes an FFI operation inside `catch_unwind`, updating TLS on `Ok`/`Err`/panic.
#[allow(unsafe_code)]
pub fn ffi_guard<F>(f: F) -> ads_status_t
where
    F: FnOnce() -> Result<(), FfiError>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            clear_last_error();
            ADS_OK
        }
        Ok(Err(err)) => {
            set_last_error(&err.message);
            err.status
        }
        Err(payload) => {
            let msg = panic_payload_message(payload.as_ref());
            set_last_error(&msg);
            ADS_ERR_INTERNAL_PANIC
        }
    }
}

/// Frees a heap-allocated handle inside `catch_unwind` without touching TLS.
///
/// # Safety
/// `ptr` must either be null or have been created via `Box::into_raw`.
#[allow(unsafe_code)]
pub unsafe fn ffi_free_box<T>(ptr: *mut T) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees `ptr` is non-null and came from `Box::into_raw`.
        drop(unsafe { Box::from_raw(ptr) });
    }));
}

/// Maps a [`PackError`] to an [`FfiError`] with the exact `ads_status_t` contract.
#[must_use]
pub fn map_pack_error(err: &PackError) -> FfiError {
    let status = match err {
        PackError::MalformedHeader(_)
        | PackError::UnsupportedFlags(_)
        | PackError::Truncated
        | PackError::TrailingBytes
        | PackError::LengthMismatch { .. }
        | PackError::CorruptCbor(_)
        | PackError::DuplicateDetectorKey(_)
        | PackError::TooManyDetectors { .. } => ADS_ERR_PACK_FORMAT,
        PackError::PackTooLarge { .. } => ADS_ERR_PACK_TOO_LARGE,
        PackError::UnsupportedEngineAbi { .. } => ADS_ERR_ABI_VERSION,
        PackError::InvalidSignature => ADS_ERR_INVALID_SIGNATURE,
        PackError::UnknownSigningKey(_) => ADS_ERR_UNKNOWN_SIGNING_KEY,
        PackError::Io(_) => ADS_ERR_IO,
    };
    FfiError::new(status, err.to_string())
}

fn map_pattern_error(err: &PatternError) -> FfiError {
    let status = match err {
        PatternError::RequiresPcre2Capability { .. }
        | PatternError::UnsupportedInDialect { .. } => ADS_ERR_UNSUPPORTED_DIALECT,
        PatternError::SyntaxError { .. }
        | PatternError::MissingMaxMatchBytes
        | PatternError::MaxMatchBytesExceeded { .. } => ADS_ERR_PACK_FORMAT,
    };
    FfiError::new(status, err.to_string())
}

/// Reads an optional client byte slice where `(NULL, 0)` maps to `&[]` and `(NULL, >0)` is rejected,
/// evaluating `label` lazily only when constructing an error diagnostic.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for reads of `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn read_input_bytes_with<'a, D, F>(
    ptr: *const u8,
    len: usize,
    label: F,
) -> Result<&'a [u8], FfiError>
where
    D: std::fmt::Display,
    F: FnOnce() -> D,
{
    if ptr.is_null() {
        if len == 0 {
            return Ok(&[]);
        }
        let name = label();
        return Err(FfiError::invalid_arg(format!(
            "{name} pointer is null with non-zero length {len}"
        )));
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Reads an optional client byte slice where `(NULL, 0)` maps to `&[]` and `(NULL, >0)` is rejected.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for reads of `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn read_input_bytes<'a>(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> Result<&'a [u8], FfiError> {
    // SAFETY: Forwarded from caller precondition.
    unsafe { read_input_bytes_with(ptr, len, || name) }
}

/// Reads an optional client UTF-8 slice where `(NULL, 0)` maps to `""`,
/// evaluating `label` lazily only when constructing an error diagnostic.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for reads of `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn read_input_utf8_with<'a, D, F>(
    ptr: *const u8,
    len: usize,
    label: F,
) -> Result<&'a str, FfiError>
where
    D: std::fmt::Display,
    F: FnOnce() -> D,
{
    if ptr.is_null() {
        if len == 0 {
            return Ok("");
        }
        let name = label();
        return Err(FfiError::invalid_arg(format!(
            "{name} pointer is null with non-zero length {len}"
        )));
    }
    if len == 0 {
        return Ok("");
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).map_err(|_| {
        let name = label();
        FfiError::invalid_arg(format!("{name} contains invalid UTF-8"))
    })
}

/// Reads an optional client UTF-8 slice where `(NULL, 0)` maps to `""`.
///
/// # Safety
/// If `ptr` is non-null and `len > 0`, `ptr` must be valid for reads of `len` bytes.
#[inline]
#[allow(unsafe_code)]
pub unsafe fn read_input_utf8<'a>(
    ptr: *const u8,
    len: usize,
    name: &str,
) -> Result<&'a str, FfiError> {
    // SAFETY: Forwarded from caller precondition.
    unsafe { read_input_utf8_with(ptr, len, || name) }
}

/// Writes `bytes` into an output buffer following the two-step `*out_len` protocol.
///
/// # Safety
/// `out_len` must be non-null and writable; if `out_buf` is non-null, it must be writable for
/// `out_cap` bytes.
#[allow(unsafe_code)]
pub unsafe fn write_bytes_out(
    bytes: &[u8],
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<(), FfiError> {
    if out_len.is_null() {
        return Err(FfiError::invalid_arg("out_len pointer is null"));
    }
    if out_buf.is_null() && out_cap > 0 {
        return Err(FfiError::invalid_arg(
            "out_buf is null while out_cap is non-zero",
        ));
    }

    let required = bytes.len();
    // SAFETY: `out_len` was checked non-null.
    unsafe {
        *out_len = required;
    }

    if required == 0 {
        return Ok(());
    }
    if out_cap < required {
        return Err(FfiError::new(
            ADS_ERR_BUFFER_TOO_SMALL,
            format!("output buffer too small: need {required} bytes, got {out_cap}"),
        ));
    }

    // SAFETY: `required > 0`, `out_cap >= required`, and `out_buf.is_null() && out_cap > 0` was rejected.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, required);
    }
    Ok(())
}

/// Strictly read-only read of the current thread's TLS error slot.
///
/// # Safety
/// Same pointer requirements as `ads_last_error_message`.
#[allow(unsafe_code)]
pub unsafe fn last_error_message_impl(
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> ads_status_t {
    match catch_unwind(AssertUnwindSafe(|| -> ads_status_t {
        if out_len.is_null() || (out_buf.is_null() && out_cap > 0) {
            return ADS_ERR_INVALID_ARGUMENT;
        }

        let write_msg = |msg: &[u8]| -> ads_status_t {
            let required = msg.len().saturating_add(1);

            // SAFETY: `out_len` was checked non-null.
            unsafe {
                *out_len = required;
            }

            if out_cap < required {
                return ADS_ERR_BUFFER_TOO_SMALL;
            }

            // SAFETY: `required >= 1`, `out_cap >= required`, and `out_buf` is non-null.
            unsafe {
                if !msg.is_empty() {
                    ptr::copy_nonoverlapping(msg.as_ptr(), out_buf, msg.len());
                }
                *out_buf.add(msg.len()) = 0;
            }
            ADS_OK
        };

        LAST_ERROR_TLS
            .try_with(|slot| {
                let borrowed = slot.borrow();
                let msg = borrowed.as_deref().unwrap_or(&[]);
                write_msg(msg)
            })
            .unwrap_or_else(|_| write_msg(&[]))
    })) {
        Ok(status) => status,
        Err(_) => ADS_ERR_INTERNAL_PANIC,
    }
}

#[allow(unsafe_code)]
unsafe fn build_trust_store(
    trusted_pubkeys: *const ads_pubkey_t,
    num_trusted_keys: usize,
    trust_flags: u32,
) -> Result<TrustStore, FfiError> {
    let include_builtin = match trust_flags {
        ADS_TRUST_REPLACE_BUILTIN => false,
        ADS_TRUST_INCLUDE_BUILTIN => true,
        _ => {
            return Err(FfiError::invalid_arg(format!(
                "invalid trust_flags {trust_flags}"
            )));
        }
    };

    let keys_slice: &[ads_pubkey_t] = if trusted_pubkeys.is_null() {
        if num_trusted_keys == 0 {
            &[]
        } else {
            return Err(FfiError::invalid_arg(
                "trusted_pubkeys pointer is null with non-zero num_trusted_keys",
            ));
        }
    } else {
        if num_trusted_keys == 0 {
            return Err(FfiError::invalid_arg(
                "trusted_pubkeys pointer is non-null with num_trusted_keys == 0",
            ));
        }
        // SAFETY: Caller guarantees `trusted_pubkeys` is valid for `num_trusted_keys` entries.
        unsafe { std::slice::from_raw_parts(trusted_pubkeys, num_trusted_keys) }
    };

    let raw_keys: Vec<[u8; 32]> = keys_slice.iter().map(|pk| pk.bytes).collect();
    TrustStore::new(include_builtin, &raw_keys)
        .map_err(|e| FfiError::invalid_arg(format!("invalid Ed25519 public key: {e}")))
}

#[allow(unsafe_code)]
unsafe fn write_out_pack(out_pack: *mut *mut ads_pack_t, pack: Pack) {
    let boxed = Box::new(ads_pack_t {
        inner: Arc::new(pack),
    });
    // SAFETY: Caller validated `out_pack` is non-null and writable.
    unsafe {
        *out_pack = Box::into_raw(boxed);
    }
}

/// Loads the compile-time embedded pack if `ADS_BAKED_PACK_PATH` was configured.
///
/// # Safety
/// `out_pack` must be non-null and writable.
#[allow(unsafe_code)]
pub unsafe fn pack_builtin_impl(out_pack: *mut *mut ads_pack_t) -> Result<(), FfiError> {
    if out_pack.is_null() {
        return Err(FfiError::invalid_arg("out_pack pointer is null"));
    }

    #[cfg(has_baked_pack)]
    {
        static BAKED_PACK_BYTES: &[u8] = include_bytes!(env!("ADS_BAKED_PACK_RESOLVED"));
        let pack = Pack::from_bytes(
            BAKED_PACK_BYTES,
            &TrustStore::builtin(),
            &PackLoadLimits::default(),
        )
        .map_err(|e| map_pack_error(&e))?;
        // SAFETY: `out_pack` was checked non-null.
        unsafe { write_out_pack(out_pack, pack) };
        Ok(())
    }

    #[cfg(not(has_baked_pack))]
    {
        Err(FfiError::new(
            ADS_ERR_NO_BUILTIN_PACK,
            "no built-in detector pack was embedded at compile time",
        ))
    }
}

/// Loads and verifies an `.adspack` container from in-memory bytes.
///
/// # Safety
/// Pointers must satisfy C-ABI slice and output pointer contracts.
#[allow(unsafe_code)]
pub unsafe fn pack_load_bytes_impl(
    data: *const u8,
    len: usize,
    trusted_pubkeys: *const ads_pubkey_t,
    num_trusted_keys: usize,
    trust_flags: u32,
    out_pack: *mut *mut ads_pack_t,
) -> Result<(), FfiError> {
    if out_pack.is_null() {
        return Err(FfiError::invalid_arg("out_pack pointer is null"));
    }
    // SAFETY: Caller guarantees `data` validity for `len` bytes when non-null.
    let bytes = unsafe { read_input_bytes(data, len, "data")? };
    // SAFETY: Caller guarantees `trusted_pubkeys` validity when non-null.
    let trust = unsafe { build_trust_store(trusted_pubkeys, num_trusted_keys, trust_flags)? };
    let pack = Pack::from_bytes(bytes, &trust, &PackLoadLimits::default())
        .map_err(|e| map_pack_error(&e))?;
    // SAFETY: `out_pack` was checked non-null.
    unsafe { write_out_pack(out_pack, pack) };
    Ok(())
}

/// Loads and verifies an `.adspack` container from a NUL-terminated UTF-8 path.
///
/// # Safety
/// Pointers must satisfy C-ABI string, slice, and output pointer contracts.
#[allow(unsafe_code)]
pub unsafe fn pack_load_file_impl(
    path_utf8: *const c_char,
    trusted_pubkeys: *const ads_pubkey_t,
    num_trusted_keys: usize,
    trust_flags: u32,
    out_pack: *mut *mut ads_pack_t,
) -> Result<(), FfiError> {
    if out_pack.is_null() {
        return Err(FfiError::invalid_arg("out_pack pointer is null"));
    }
    if path_utf8.is_null() {
        return Err(FfiError::invalid_arg("path_utf8 pointer is null"));
    }
    // SAFETY: `path_utf8` was checked non-null and is required to be NUL-terminated.
    let path_str = unsafe { CStr::from_ptr(path_utf8) }
        .to_str()
        .map_err(|_| FfiError::invalid_arg("path_utf8 is not valid UTF-8"))?;
    // SAFETY: Caller guarantees `trusted_pubkeys` validity when non-null.
    let trust = unsafe { build_trust_store(trusted_pubkeys, num_trusted_keys, trust_flags)? };
    let pack = Pack::load_file(path_str, &trust, &PackLoadLimits::default())
        .map_err(|e| map_pack_error(&e))?;
    // SAFETY: `out_pack` was checked non-null.
    unsafe { write_out_pack(out_pack, pack) };
    Ok(())
}

/// Returns the detector count inside `pack`.
///
/// # Safety
/// `pack` and `out_count` must be valid pointers if non-null.
#[allow(unsafe_code)]
pub unsafe fn pack_detector_count_impl(
    pack: *const ads_pack_t,
    out_count: *mut usize,
) -> Result<(), FfiError> {
    if pack.is_null() || out_count.is_null() {
        return Err(FfiError::invalid_arg("pack or out_count pointer is null"));
    }
    // SAFETY: Both pointers checked non-null.
    let pack_ref = unsafe { &*pack };
    // SAFETY: `out_count` checked non-null.
    unsafe {
        *out_count = pack_ref.inner.detector_count();
    }
    Ok(())
}

/// Finds `detector_id` by canonical UTF-8 key inside `pack`.
///
/// # Safety
/// Pointers must satisfy C-ABI slice and output pointer contracts.
#[allow(unsafe_code)]
pub unsafe fn pack_find_detector_impl(
    pack: *const ads_pack_t,
    key_utf8: *const u8,
    key_len: usize,
    out_detector_id: *mut u16,
) -> Result<(), FfiError> {
    if pack.is_null() || out_detector_id.is_null() {
        return Err(FfiError::invalid_arg(
            "pack or out_detector_id pointer is null",
        ));
    }
    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    // SAFETY: Caller guarantees `key_utf8` validity for `key_len` bytes.
    let key = unsafe { read_input_utf8(key_utf8, key_len, "key_utf8")? };
    let id = pack_ref.inner.find_detector(key).ok_or_else(|| {
        FfiError::new(
            ADS_ERR_DETECTOR_NOT_FOUND,
            format!("detector '{key}' not found in pack"),
        )
    })?;
    // SAFETY: `out_detector_id` checked non-null.
    unsafe {
        *out_detector_id = id.as_u16();
    }
    Ok(())
}

/// Writes the canonical UTF-8 key of `detector_id` in `pack`.
///
/// # Safety
/// Pointers must satisfy C-ABI output buffer contracts.
#[allow(unsafe_code)]
pub unsafe fn pack_detector_key_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<(), FfiError> {
    if pack.is_null() || out_len.is_null() || (out_buf.is_null() && out_cap > 0) {
        return Err(FfiError::invalid_arg("invalid output buffer or null pack"));
    }
    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let id = DetectorId::new(detector_id).ok_or_else(|| {
        FfiError::new(
            ADS_ERR_DETECTOR_NOT_FOUND,
            format!("detector_id {detector_id} out of range"),
        )
    })?;
    let det = pack_ref.inner.detector(id).ok_or_else(|| {
        FfiError::new(
            ADS_ERR_DETECTOR_NOT_FOUND,
            format!("detector_id {detector_id} not found in pack"),
        )
    })?;
    // SAFETY: Output buffer arguments validated above.
    unsafe { write_bytes_out(det.key.as_bytes(), out_buf, out_cap, out_len) }
}

/// Writes the canonical UTF-8 `pack_id` into `out_buf` (or `0` bytes for legacy M0 packs).
///
/// # Safety
/// Pointers must satisfy C-ABI output buffer contracts.
#[allow(unsafe_code)]
pub unsafe fn pack_id_impl(
    pack: *const ads_pack_t,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<(), FfiError> {
    if pack.is_null() || out_len.is_null() || (out_buf.is_null() && out_cap > 0) {
        return Err(FfiError::invalid_arg("invalid output buffer or null pack"));
    }
    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    // SAFETY: Output buffer arguments validated above.
    unsafe {
        write_bytes_out(
            pack_ref.inner.pack_id().as_bytes(),
            out_buf,
            out_cap,
            out_len,
        )
    }
}

/// Populates `out_meta` with detector metadata and borrowed slices valid until `ads_pack_free`.
///
/// # Safety
/// `pack` and `out_meta` must be valid pointers if non-null, and `out_meta.struct_size` must be initialized.
#[allow(unsafe_code)]
pub unsafe fn pack_detector_meta_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    out_meta: *mut ads_detector_meta_t,
) -> Result<(), FfiError> {
    if pack.is_null() || out_meta.is_null() {
        return Err(FfiError::invalid_arg("pack or out_meta pointer is null"));
    }
    // SAFETY: `out_meta` is non-null and caller must initialize `struct_size`.
    let caller_size = unsafe { ptr::addr_of!((*out_meta).struct_size).read() };
    let expected_size = std::mem::size_of::<ads_detector_meta_t>();
    if caller_size < expected_size {
        return Err(FfiError::new(
            ADS_ERR_INVALID_STRUCT_SIZE,
            format!(
                "ads_detector_meta_t.struct_size {caller_size} is smaller than required {expected_size}"
            ),
        ));
    }

    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let det = lookup_pack_detector(pack_ref, detector_id)?;
    let flags = if det.requires_context() {
        ADS_META_REQUIRES_CONTEXT
    } else {
        0
    };

    let meta = ads_detector_meta_t {
        struct_size: expected_size,
        severity: det.severity.as_u16(),
        _reserved: 0,
        flags,
        category_utf8: ads_slice_t {
            ptr: det.category.as_ptr(),
            len: det.category.len(),
        },
        jurisdiction_utf8: ads_slice_t {
            ptr: det.jurisdiction.as_ptr(),
            len: det.jurisdiction.len(),
        },
    };
    // SAFETY: `out_meta` is non-null and `caller_size >= expected_size`.
    unsafe {
        ptr::write(out_meta, meta);
    }
    Ok(())
}

fn lookup_pack_detector(
    pack: &ads_pack_t,
    detector_id: u16,
) -> Result<&ads_pack::Detector, FfiError> {
    let id = DetectorId::new(detector_id).ok_or_else(|| {
        FfiError::new(
            ADS_ERR_DETECTOR_NOT_FOUND,
            format!("detector_id {detector_id} out of range"),
        )
    })?;
    pack.inner.detector(id).ok_or_else(|| {
        FfiError::new(
            ADS_ERR_DETECTOR_NOT_FOUND,
            format!("detector_id {detector_id} not found in pack"),
        )
    })
}

/// Exports a detector's core pattern and boundary metadata for `dialect`.
///
/// # Safety
/// Pointers must satisfy C-ABI output buffer contracts.
#[allow(unsafe_code)]
pub unsafe fn export_pattern_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    dialect: u32,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    out_meta: *mut ads_exported_meta_t,
) -> Result<(), FfiError> {
    if pack.is_null()
        || out_len.is_null()
        || out_meta.is_null()
        || (out_buf.is_null() && out_cap > 0)
    {
        return Err(FfiError::invalid_arg(
            "invalid null pointer or output buffer argument",
        ));
    }
    let dialect_enum = Dialect::from_u32(dialect)
        .ok_or_else(|| FfiError::invalid_arg(format!("unknown dialect code {dialect}")))?;
    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let det = lookup_pack_detector(pack_ref, detector_id)?;
    let exported = det
        .pattern
        .export(dialect_enum, det.boundary.clone())
        .map_err(|e| map_pattern_error(&e))?;

    // SAFETY: Output buffer arguments validated above.
    unsafe { write_bytes_out(exported.core_pattern.as_bytes(), out_buf, out_cap, out_len)? };

    let meta = ads_exported_meta_t {
        left_boundary_kind: exported.boundary.left.kind_code(),
        right_boundary_kind: exported.boundary.right.kind_code(),
        max_match_bytes: u32::try_from(exported.max_match_bytes).unwrap_or(u32::MAX),
    };
    // SAFETY: `out_meta` checked non-null.
    unsafe {
        *out_meta = meta;
    }
    Ok(())
}

/// Verifies boundaries and optionally trims a single leading/trailing wrapper character.
///
/// # Safety
/// Pointers must satisfy C-ABI input slice and output pointer contracts.
#[allow(unsafe_code, clippy::too_many_arguments)]
pub unsafe fn refine_span_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    buf_ptr: *const u8,
    buf_len: usize,
    raw_start: usize,
    raw_end: usize,
    flags: u32,
    out_val_start: *mut usize,
    out_val_end: *mut usize,
) -> Result<(), FfiError> {
    if pack.is_null() || out_val_start.is_null() || out_val_end.is_null() {
        return Err(FfiError::invalid_arg(
            "pack, out_val_start, or out_val_end pointer is null",
        ));
    }
    if (flags & !ADS_REFINE_TRIM_WRAPPER) != 0 {
        return Err(FfiError::invalid_arg(format!(
            "unknown refine flags {flags:#x}"
        )));
    }
    // SAFETY: Caller guarantees `buf_ptr` validity for `buf_len` bytes.
    let text = unsafe { read_input_utf8(buf_ptr, buf_len, "buf_ptr")? };
    if raw_start > raw_end || raw_end > text.len() {
        return Err(FfiError::invalid_arg(format!(
            "invalid span [{raw_start}, {raw_end}) for buffer of length {}",
            text.len()
        )));
    }
    if !text.is_char_boundary(raw_start) || !text.is_char_boundary(raw_end) {
        return Err(FfiError::invalid_arg(
            "raw_start or raw_end does not lie on a UTF-8 character boundary",
        ));
    }

    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let det = lookup_pack_detector(pack_ref, detector_id)?;

    let (val_start, val_end) = if flags == 0 {
        if let Some(linear) = det.pattern.as_linear()
            && !linear.is_anchored_match(&text[raw_start..raw_end])
        {
            return Err(FfiError::new(
                ADS_ERR_BOUNDARY_MISMATCH,
                format!(
                    "span [{raw_start}, {raw_end}) did not match detector '{}'",
                    det.key
                ),
            ));
        }
        (raw_start, raw_end)
    } else {
        let Some(linear) = det.pattern.as_linear() else {
            return Err(FfiError::new(
                ADS_ERR_UNSUPPORTED_DIALECT,
                format!(
                    "detector '{}' requires pcre2 and has no linear L0 matcher for ADS_REFINE_TRIM_WRAPPER",
                    det.key
                ),
            ));
        };

        let raw_slice = &text[raw_start..raw_end];
        let mut candidates = [(0usize, 0usize); 4];
        let mut num_candidates = 1usize;
        candidates[0] = (raw_start, raw_end);

        if raw_start < raw_end {
            let first_len = raw_slice.chars().next().map_or(0, char::len_utf8);
            let last_len = raw_slice.chars().next_back().map_or(0, char::len_utf8);
            let left_trimmed = raw_start + first_len;
            let right_trimmed = raw_end - last_len;

            candidates[num_candidates] = (left_trimmed, raw_end);
            num_candidates += 1;

            candidates[num_candidates] = (raw_start, right_trimmed);
            num_candidates += 1;

            if left_trimmed <= right_trimmed {
                candidates[num_candidates] = (left_trimmed, right_trimmed);
                num_candidates += 1;
            }
        }

        let matched = candidates[..num_candidates]
            .iter()
            .copied()
            .find(|&(cs, ce)| linear.is_anchored_match(&text[cs..ce]));

        let Some((cs, ce)) = matched else {
            return Err(FfiError::new(
                ADS_ERR_BOUNDARY_MISMATCH,
                format!(
                    "span [{raw_start}, {raw_end}) did not match detector '{}' after wrapper trim",
                    det.key
                ),
            ));
        };
        (cs, ce)
    };

    if !det
        .boundary
        .check_boundaries(text, val_start, val_end, true, true)
    {
        return Err(FfiError::new(
            ADS_ERR_BOUNDARY_MISMATCH,
            format!(
                "span [{val_start}, {val_end}) violated boundary rule for detector '{}'",
                det.key
            ),
        ));
    }

    // SAFETY: `out_val_start` and `out_val_end` checked non-null.
    unsafe {
        *out_val_start = val_start;
        *out_val_end = val_end;
    }
    Ok(())
}

const STACK_NORM_BYTES_CAP: usize = 128;

#[inline]
fn eval_normalized_verdict(
    pack: &ads_pack_t,
    det: &ads_pack::Detector,
    normalized: &[u8],
) -> ads_verdict_result_t {
    let result = validate_chain(
        &det.validators,
        &det.key,
        normalized,
        Some(pack.inner.dictionaries()),
        None,
    );
    ads_verdict_result_t {
        verdict: result.verdict.as_u32(),
        strength: result.strength.as_u32(),
    }
}

#[inline]
fn try_normalize_stack<'a>(
    normalizer: Normalizer,
    val: &'a str,
    stack_buf: &'a mut [u8; STACK_NORM_BYTES_CAP],
) -> Option<&'a [u8]> {
    match normalizer {
        Normalizer::Raw => Some(val.as_bytes()),
        Normalizer::TrimWhitespace => Some(val.trim().as_bytes()),
        Normalizer::DigitsOnly => {
            if val.as_bytes().iter().all(u8::is_ascii_digit) {
                Some(val.as_bytes())
            } else if val.len() <= STACK_NORM_BYTES_CAP {
                let mut n = 0usize;
                for &b in val.as_bytes() {
                    if b.is_ascii_digit() {
                        stack_buf[n] = b;
                        n += 1;
                    }
                }
                Some(&stack_buf[..n])
            } else {
                None
            }
        }
        Normalizer::AsciiLower => {
            if !val.as_bytes().iter().any(u8::is_ascii_uppercase) {
                Some(val.as_bytes())
            } else if val.len() <= STACK_NORM_BYTES_CAP {
                let len = val.len();
                stack_buf[..len].copy_from_slice(val.as_bytes());
                stack_buf[..len].make_ascii_lowercase();
                Some(&stack_buf[..len])
            } else {
                None
            }
        }
        _ => None,
    }
}

fn verify_one_str(pack: &ads_pack_t, det: &ads_pack::Detector, val: &str) -> ads_verdict_result_t {
    let mut stack_buf = [0u8; STACK_NORM_BYTES_CAP];
    if let Some(bytes) = try_normalize_stack(det.normalizer, val, &mut stack_buf) {
        eval_normalized_verdict(pack, det, bytes)
    } else {
        let normalized = det.normalizer.normalize_cow(val);
        eval_normalized_verdict(pack, det, normalized.as_bytes())
    }
}

fn verify_one_with_buf(
    pack: &ads_pack_t,
    det: &ads_pack::Detector,
    val: &str,
    stack_buf: &mut [u8; STACK_NORM_BYTES_CAP],
    norm_buf: &mut String,
) -> ads_verdict_result_t {
    if let Some(bytes) = try_normalize_stack(det.normalizer, val, stack_buf) {
        eval_normalized_verdict(pack, det, bytes)
    } else {
        det.normalizer.normalize_into(val, norm_buf);
        eval_normalized_verdict(pack, det, norm_buf.as_bytes())
    }
}

/// Normalizes and runs a detector's validator chain on a single candidate value.
///
/// # Safety
/// Pointers must satisfy C-ABI input slice and output pointer contracts.
#[allow(unsafe_code)]
pub unsafe fn verify_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    val_ptr: *const u8,
    val_len: usize,
    out_verdict: *mut ads_verdict_result_t,
) -> Result<(), FfiError> {
    if pack.is_null() || out_verdict.is_null() {
        return Err(FfiError::invalid_arg("pack or out_verdict pointer is null"));
    }
    // SAFETY: Caller guarantees `val_ptr` validity for `val_len` bytes.
    let val = unsafe { read_input_utf8(val_ptr, val_len, "val_ptr")? };
    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let det = lookup_pack_detector(pack_ref, detector_id)?;
    let res = verify_one_str(pack_ref, det, val);
    // SAFETY: `out_verdict` checked non-null.
    unsafe {
        *out_verdict = res;
    }
    Ok(())
}

/// Normalizes and runs a detector's validator chain on a batch of candidate slices.
///
/// # Safety
/// Pointers must satisfy C-ABI slice array and output array contracts.
#[allow(unsafe_code)]
pub unsafe fn verify_batch_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    items: *const ads_slice_t,
    count: usize,
    out_verdicts: *mut ads_verdict_result_t,
) -> Result<(), FfiError> {
    if pack.is_null() || out_verdicts.is_null() {
        return Err(FfiError::invalid_arg(
            "pack or out_verdicts pointer is null",
        ));
    }
    let slice_items: &[ads_slice_t] = if items.is_null() {
        if count == 0 {
            &[]
        } else {
            return Err(FfiError::invalid_arg(
                "items pointer is null with non-zero count",
            ));
        }
    } else if count == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `items` is valid for `count` elements.
        unsafe { std::slice::from_raw_parts(items, count) }
    };

    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let det = lookup_pack_detector(pack_ref, detector_id)?;

    // Pass 1: validate all input pointers and UTF-8 atomically before mutating `out_verdicts`.
    for (idx, item) in slice_items.iter().enumerate() {
        // SAFETY: Caller guarantees each `ads_slice_t` element points to valid memory.
        let _ = unsafe { read_input_utf8_with(item.ptr, item.len, || format!("items[{idx}]"))? };
    }

    // Pass 2: re-slice validated UTF-8 and reuse stack/heap normalization buffers across the batch.
    let mut stack_buf = [0u8; STACK_NORM_BYTES_CAP];
    let mut norm_buf = String::new();
    for (idx, item) in slice_items.iter().enumerate() {
        // SAFETY: Validated in pass 1; caller holds input slices immutable during the call.
        let val = unsafe { read_input_utf8_with(item.ptr, item.len, || format!("items[{idx}]"))? };
        let res = verify_one_with_buf(pack_ref, det, val, &mut stack_buf, &mut norm_buf);
        // SAFETY: `out_verdicts` was checked non-null and caller guarantees `count` slots.
        unsafe {
            *out_verdicts.add(idx) = res;
        }
    }
    Ok(())
}

/// Masks `val_ptr[0..val_len]` using an explicit `ads_mask_config_t`.
///
/// # Safety
/// Pointers must satisfy C-ABI input/output buffer contracts.
#[allow(unsafe_code)]
pub unsafe fn mask_impl(
    cfg: *const ads_mask_config_t,
    val_ptr: *const u8,
    val_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<(), FfiError> {
    if cfg.is_null() || out_len.is_null() || (out_buf.is_null() && out_cap > 0) {
        return Err(FfiError::invalid_arg(
            "null cfg/out_len or invalid output buffer",
        ));
    }
    // SAFETY: `cfg` checked non-null.
    let raw_cfg = unsafe { *cfg };
    let mask_cfg = MaskConfig::from_raw(
        raw_cfg.strategy,
        raw_cfg.keep_first,
        raw_cfg.keep_last,
        raw_cfg.mask_char,
    )
    .map_err(|e| FfiError::invalid_arg(e.to_string()))?;

    // SAFETY: Caller guarantees `val_ptr` validity for `val_len` bytes.
    let val = unsafe { read_input_utf8(val_ptr, val_len, "val_ptr")? };
    let masked = mask_str(val, &mask_cfg);
    // SAFETY: Output buffer arguments validated above.
    unsafe { write_bytes_out(masked.as_bytes(), out_buf, out_cap, out_len) }
}

/// Masks `val_ptr[0..val_len]` using the `mask_default` of `detector_id` in `pack`.
///
/// # Safety
/// Pointers must satisfy C-ABI input/output buffer contracts.
#[allow(unsafe_code)]
pub unsafe fn mask_detector_impl(
    pack: *const ads_pack_t,
    detector_id: u16,
    val_ptr: *const u8,
    val_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> Result<(), FfiError> {
    if pack.is_null() || out_len.is_null() || (out_buf.is_null() && out_cap > 0) {
        return Err(FfiError::invalid_arg(
            "null pack/out_len or invalid output buffer",
        ));
    }
    // SAFETY: Caller guarantees `val_ptr` validity for `val_len` bytes.
    let val = unsafe { read_input_utf8(val_ptr, val_len, "val_ptr")? };
    // SAFETY: `pack` checked non-null.
    let pack_ref = unsafe { &*pack };
    let det = lookup_pack_detector(pack_ref, detector_id)?;
    let masked = mask_str_with_label(val, &det.mask_default, &det.key);
    // SAFETY: Output buffer arguments validated above.
    unsafe { write_bytes_out(masked.as_bytes(), out_buf, out_cap, out_len) }
}

/// Triggers an intentional panic inside `ffi_guard` to verify `catch_unwind` containment.
#[cfg(feature = "ffi-test-hooks")]
#[must_use]
pub fn test_trigger_panic_impl() -> ads_status_t {
    ffi_guard(|| -> Result<(), FfiError> {
        panic!("intentional FFI test panic triggered via ads_test_trigger_panic");
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct TlsTeardownProbe {
        saw_destroyed_tls: Arc<AtomicBool>,
    }

    impl Drop for TlsTeardownProbe {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let destroyed = LAST_ERROR_TLS.try_with(|_| ()).is_err();
            if destroyed {
                self.saw_destroyed_tls.store(true, Ordering::SeqCst);
            }

            set_last_error("teardown error");
            clear_last_error();

            let err_rc = ffi_guard(|| Err(FfiError::invalid_arg("teardown ffi err")));
            assert_eq!(err_rc, ADS_ERR_INVALID_ARGUMENT);

            let panic_rc = ffi_guard(|| -> Result<(), FfiError> {
                panic!("teardown panic");
            });
            assert_eq!(panic_rc, ADS_ERR_INTERNAL_PANIC);

            let ok_rc = ffi_guard(|| Ok(()));
            assert_eq!(ok_rc, ADS_OK);

            let mut out_len = 0usize;
            // SAFETY: Valid pointer to `out_len` with zero-capacity output buffer.
            let small_rc = unsafe { last_error_message_impl(ptr::null_mut(), 0, &raw mut out_len) };
            assert_eq!(small_rc, ADS_ERR_BUFFER_TOO_SMALL);
            assert_eq!(out_len, 1);

            let mut buf = [0xAAu8; 8];
            let mut written = 0usize;
            // SAFETY: Valid pointers for `buf` and `written`.
            let msg_rc =
                unsafe { last_error_message_impl(buf.as_mut_ptr(), buf.len(), &raw mut written) };
            assert_eq!(msg_rc, ADS_OK);
            assert_eq!(written, 1);
            assert_eq!(buf[0], 0);

            if destroyed {
                set_last_error("after destroyed");
                // SAFETY: Valid pointer to `out_len` with zero-capacity output buffer.
                let after_small_rc =
                    unsafe { last_error_message_impl(ptr::null_mut(), 0, &raw mut out_len) };
                assert_eq!(after_small_rc, ADS_ERR_BUFFER_TOO_SMALL);
                assert_eq!(out_len, 1);

                buf = [0xBBu8; 8];
                // SAFETY: Valid pointers for `buf` and `written`.
                let after_msg_rc = unsafe {
                    last_error_message_impl(buf.as_mut_ptr(), buf.len(), &raw mut written)
                };
                assert_eq!(after_msg_rc, ADS_OK);
                assert_eq!(written, 1);
                assert_eq!(buf[0], 0);
            }
        }
    }

    #[test]
    fn tls_teardown_is_safe_without_panic_or_abort() {
        let saw_destroyed = Arc::new(AtomicBool::new(false));
        let saw_destroyed_thread = Arc::clone(&saw_destroyed);

        std::thread::spawn(move || {
            thread_local! {
                static PROBE_BEFORE: RefCell<Option<TlsTeardownProbe>> = const { RefCell::new(None) };
                static PROBE_AFTER: RefCell<Option<TlsTeardownProbe>> = const { RefCell::new(None) };
            }

            PROBE_BEFORE.with(|slot| {
                *slot.borrow_mut() = Some(TlsTeardownProbe {
                    saw_destroyed_tls: Arc::clone(&saw_destroyed_thread),
                });
            });
            set_last_error("seed LAST_ERROR_TLS");
            PROBE_AFTER.with(|slot| {
                *slot.borrow_mut() = Some(TlsTeardownProbe {
                    saw_destroyed_tls: saw_destroyed_thread,
                });
            });
        })
        .join()
        .expect("worker thread must finish cleanly without panic");

        assert!(
            saw_destroyed.load(Ordering::SeqCst),
            "at least one TLS destructor must run after LAST_ERROR_TLS is destroyed"
        );
    }

    #[test]
    #[allow(unsafe_code)]
    fn read_input_utf8_with_and_bytes_with_are_lazy_and_preserve_exact_errors() {
        let mut called = false;
        let ok_str = unsafe {
            read_input_utf8_with(b"hello".as_ptr(), 5, || {
                called = true;
                "unused[0]"
            })
        }
        .expect("valid UTF-8");
        assert_eq!(ok_str, "hello");
        assert!(!called, "label closure must not run on valid UTF-8");

        let empty_null = unsafe {
            read_input_utf8_with(ptr::null(), 0, || {
                called = true;
                "unused[1]"
            })
        }
        .expect("(NULL, 0) maps to empty str");
        assert_eq!(empty_null, "");
        assert!(!called, "label closure must not run on (NULL, 0)");

        let ok_bytes = unsafe {
            read_input_bytes_with(b"xyz".as_ptr(), 3, || {
                called = true;
                "unused[2]"
            })
        }
        .expect("valid byte slice");
        assert_eq!(ok_bytes, b"xyz");
        assert!(!called, "label closure must not run on valid byte slice");

        let item_idx = 3usize;
        let null_err = unsafe {
            read_input_utf8_with(ptr::null(), 4, || {
                called = true;
                format!("items[{item_idx}]")
            })
        }
        .expect_err("(NULL, >0) must fail");
        assert!(called, "label closure must run on null error");
        assert_eq!(null_err.status, ADS_ERR_INVALID_ARGUMENT);
        assert_eq!(
            null_err.message,
            "items[3] pointer is null with non-zero length 4"
        );

        called = false;
        let field_idx = 2usize;
        let utf8_err = unsafe {
            read_input_utf8_with(b"ab\xFFcd".as_ptr(), 5, || {
                called = true;
                format!("fields[{field_idx}].value")
            })
        }
        .expect_err("invalid UTF-8 must fail");
        assert!(called, "label closure must run on invalid UTF-8");
        assert_eq!(utf8_err.status, ADS_ERR_INVALID_ARGUMENT);
        assert_eq!(utf8_err.message, "fields[2].value contains invalid UTF-8");
    }
}

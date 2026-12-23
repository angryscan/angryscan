//! Status codes and error types aligned with `spec/c/ads_plugin.h`.

use std::fmt;

/// `ADS_OK = 0`
pub const ADS_OK: i32 = 0;
/// `ADS_ERR_INVALID_ARGUMENT = 1`
pub const ADS_ERR_INVALID_ARGUMENT: i32 = 1;
/// `ADS_ERR_BUFFER_TOO_SMALL = 2`
pub const ADS_ERR_BUFFER_TOO_SMALL: i32 = 2;
/// `ADS_ERR_INVALID_SIGNATURE = 3`
pub const ADS_ERR_INVALID_SIGNATURE: i32 = 3;
/// `ADS_ERR_UNKNOWN_SIGNING_KEY = 4`
pub const ADS_ERR_UNKNOWN_SIGNING_KEY: i32 = 4;
/// `ADS_ERR_PACK_FORMAT = 5`
pub const ADS_ERR_PACK_FORMAT: i32 = 5;
/// `ADS_ERR_PACK_TOO_LARGE = 6`
pub const ADS_ERR_PACK_TOO_LARGE: i32 = 6;
/// `ADS_ERR_NO_BUILTIN_PACK = 7`
pub const ADS_ERR_NO_BUILTIN_PACK: i32 = 7;
/// `ADS_ERR_DETECTOR_NOT_FOUND = 8`
pub const ADS_ERR_DETECTOR_NOT_FOUND: i32 = 8;
/// `ADS_ERR_BOUNDARY_MISMATCH = 9`
pub const ADS_ERR_BOUNDARY_MISMATCH: i32 = 9;
/// `ADS_ERR_UNSUPPORTED_DIALECT = 10`
pub const ADS_ERR_UNSUPPORTED_DIALECT: i32 = 10;
/// `ADS_ERR_IO = 11`
pub const ADS_ERR_IO: i32 = 11;
/// `ADS_ERR_RESOURCE_LIMIT = 12`
pub const ADS_ERR_RESOURCE_LIMIT: i32 = 12;
/// `ADS_ERR_ABI_VERSION = 13`
pub const ADS_ERR_ABI_VERSION: i32 = 13;
/// `ADS_ERR_INVALID_STRUCT_SIZE = 14`
pub const ADS_ERR_INVALID_STRUCT_SIZE: i32 = 14;
/// `ADS_ERR_UNSUPPORTED = 15`
pub const ADS_ERR_UNSUPPORTED: i32 = 15;
/// `ADS_ERR_PRECONDITION_FAILED = 16`
pub const ADS_ERR_PRECONDITION_FAILED: i32 = 16;
/// `ADS_ERR_PERMISSION_DENIED = 17`
pub const ADS_ERR_PERMISSION_DENIED: i32 = 17;
/// `ADS_ERR_CANCELLED = 18`
pub const ADS_ERR_CANCELLED: i32 = 18;
/// `ADS_ERR_NOT_FOUND = 19`
pub const ADS_ERR_NOT_FOUND: i32 = 19;
/// `ADS_ERR_AUTH_FAILED = 20`
pub const ADS_ERR_AUTH_FAILED: i32 = 20;
/// `ADS_ERR_LOCKED = 21`
pub const ADS_ERR_LOCKED: i32 = 21;
/// `ADS_ERR_ALREADY_EXISTS = 22`
pub const ADS_ERR_ALREADY_EXISTS: i32 = 22;
/// `ADS_ERR_CURSOR_INVALID = 23`
pub const ADS_ERR_CURSOR_INVALID: i32 = 23;
/// `ADS_ERR_INTERNAL_PANIC = 255`
pub const ADS_ERR_INTERNAL_PANIC: i32 = 255;

/// Typed `ads_status_t` error kind supporting lossless bidirectional conversion with `i32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum SdkErrorKind {
    /// `ADS_ERR_INVALID_ARGUMENT = 1`
    InvalidArgument = ADS_ERR_INVALID_ARGUMENT,
    /// `ADS_ERR_BUFFER_TOO_SMALL = 2`
    BufferTooSmall = ADS_ERR_BUFFER_TOO_SMALL,
    /// `ADS_ERR_INVALID_SIGNATURE = 3`
    InvalidSignature = ADS_ERR_INVALID_SIGNATURE,
    /// `ADS_ERR_UNKNOWN_SIGNING_KEY = 4`
    UnknownSigningKey = ADS_ERR_UNKNOWN_SIGNING_KEY,
    /// `ADS_ERR_PACK_FORMAT = 5`
    PackFormat = ADS_ERR_PACK_FORMAT,
    /// `ADS_ERR_PACK_TOO_LARGE = 6`
    PackTooLarge = ADS_ERR_PACK_TOO_LARGE,
    /// `ADS_ERR_NO_BUILTIN_PACK = 7`
    NoBuiltinPack = ADS_ERR_NO_BUILTIN_PACK,
    /// `ADS_ERR_DETECTOR_NOT_FOUND = 8`
    DetectorNotFound = ADS_ERR_DETECTOR_NOT_FOUND,
    /// `ADS_ERR_BOUNDARY_MISMATCH = 9`
    BoundaryMismatch = ADS_ERR_BOUNDARY_MISMATCH,
    /// `ADS_ERR_UNSUPPORTED_DIALECT = 10`
    UnsupportedDialect = ADS_ERR_UNSUPPORTED_DIALECT,
    /// `ADS_ERR_IO = 11`
    Io = ADS_ERR_IO,
    /// `ADS_ERR_RESOURCE_LIMIT = 12`
    ResourceLimit = ADS_ERR_RESOURCE_LIMIT,
    /// `ADS_ERR_ABI_VERSION = 13`
    AbiVersion = ADS_ERR_ABI_VERSION,
    /// `ADS_ERR_INVALID_STRUCT_SIZE = 14`
    InvalidStructSize = ADS_ERR_INVALID_STRUCT_SIZE,
    /// `ADS_ERR_UNSUPPORTED = 15`
    Unsupported = ADS_ERR_UNSUPPORTED,
    /// `ADS_ERR_PRECONDITION_FAILED = 16`
    PreconditionFailed = ADS_ERR_PRECONDITION_FAILED,
    /// `ADS_ERR_PERMISSION_DENIED = 17`
    PermissionDenied = ADS_ERR_PERMISSION_DENIED,
    /// `ADS_ERR_CANCELLED = 18`
    Cancelled = ADS_ERR_CANCELLED,
    /// `ADS_ERR_NOT_FOUND = 19`
    NotFound = ADS_ERR_NOT_FOUND,
    /// `ADS_ERR_AUTH_FAILED = 20`
    AuthFailed = ADS_ERR_AUTH_FAILED,
    /// `ADS_ERR_LOCKED = 21`
    Locked = ADS_ERR_LOCKED,
    /// `ADS_ERR_ALREADY_EXISTS = 22`
    AlreadyExists = ADS_ERR_ALREADY_EXISTS,
    /// `ADS_ERR_CURSOR_INVALID = 23`
    CursorInvalid = ADS_ERR_CURSOR_INVALID,
    /// `ADS_ERR_INTERNAL_PANIC = 255`
    InternalPanic = ADS_ERR_INTERNAL_PANIC,
}

impl SdkErrorKind {
    /// Returns the numeric `ads_status_t` value for this error kind.
    #[must_use]
    pub const fn as_status(self) -> i32 {
        self as i32
    }

    /// Converts a non-zero `ads_status_t` status code into [`SdkErrorKind`].
    #[must_use]
    pub const fn from_status(status: i32) -> Option<Self> {
        match status {
            ADS_ERR_INVALID_ARGUMENT => Some(Self::InvalidArgument),
            ADS_ERR_BUFFER_TOO_SMALL => Some(Self::BufferTooSmall),
            ADS_ERR_INVALID_SIGNATURE => Some(Self::InvalidSignature),
            ADS_ERR_UNKNOWN_SIGNING_KEY => Some(Self::UnknownSigningKey),
            ADS_ERR_PACK_FORMAT => Some(Self::PackFormat),
            ADS_ERR_PACK_TOO_LARGE => Some(Self::PackTooLarge),
            ADS_ERR_NO_BUILTIN_PACK => Some(Self::NoBuiltinPack),
            ADS_ERR_DETECTOR_NOT_FOUND => Some(Self::DetectorNotFound),
            ADS_ERR_BOUNDARY_MISMATCH => Some(Self::BoundaryMismatch),
            ADS_ERR_UNSUPPORTED_DIALECT => Some(Self::UnsupportedDialect),
            ADS_ERR_IO => Some(Self::Io),
            ADS_ERR_RESOURCE_LIMIT => Some(Self::ResourceLimit),
            ADS_ERR_ABI_VERSION => Some(Self::AbiVersion),
            ADS_ERR_INVALID_STRUCT_SIZE => Some(Self::InvalidStructSize),
            ADS_ERR_UNSUPPORTED => Some(Self::Unsupported),
            ADS_ERR_PRECONDITION_FAILED => Some(Self::PreconditionFailed),
            ADS_ERR_PERMISSION_DENIED => Some(Self::PermissionDenied),
            ADS_ERR_CANCELLED => Some(Self::Cancelled),
            ADS_ERR_NOT_FOUND => Some(Self::NotFound),
            ADS_ERR_AUTH_FAILED => Some(Self::AuthFailed),
            ADS_ERR_LOCKED => Some(Self::Locked),
            ADS_ERR_ALREADY_EXISTS => Some(Self::AlreadyExists),
            ADS_ERR_CURSOR_INVALID => Some(Self::CursorInvalid),
            ADS_ERR_INTERNAL_PANIC => Some(Self::InternalPanic),
            _ => None,
        }
    }
}

impl From<SdkErrorKind> for i32 {
    fn from(kind: SdkErrorKind) -> Self {
        kind.as_status()
    }
}

impl TryFrom<i32> for SdkErrorKind {
    type Error = i32;

    fn try_from(status: i32) -> Result<Self, Self::Error> {
        Self::from_status(status).ok_or(status)
    }
}

/// Error returned by safe Rust plugin methods, mapped to `ads_status_t` across FFI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkError {
    status: i32,
    message: String,
}

impl SdkError {
    /// Creates an [`SdkError`] with a non-zero `ads_status_t` code (`ADS_OK` is coerced to
    /// `ADS_ERR_INVALID_ARGUMENT`).
    #[must_use]
    pub fn new(status: i32, message: impl Into<String>) -> Self {
        let non_zero_status = if status == ADS_OK {
            ADS_ERR_INVALID_ARGUMENT
        } else {
            status
        };
        Self {
            status: non_zero_status,
            message: message.into(),
        }
    }

    /// Creates an `ADS_ERR_INVALID_ARGUMENT` error.
    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_INVALID_ARGUMENT, message)
    }

    /// Creates an `ADS_ERR_BUFFER_TOO_SMALL` error.
    #[must_use]
    pub fn buffer_too_small(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_BUFFER_TOO_SMALL, message)
    }

    /// Creates an `ADS_ERR_DETECTOR_NOT_FOUND` error.
    #[must_use]
    pub fn detector_not_found(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_DETECTOR_NOT_FOUND, message)
    }

    /// Creates an `ADS_ERR_UNSUPPORTED_DIALECT` error.
    #[must_use]
    pub fn unsupported_dialect(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_UNSUPPORTED_DIALECT, message)
    }

    /// Creates an `ADS_ERR_IO` error.
    #[must_use]
    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_IO, message)
    }

    /// Creates an `ADS_ERR_RESOURCE_LIMIT` error.
    #[must_use]
    pub fn resource_limit(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_RESOURCE_LIMIT, message)
    }

    /// Creates an `ADS_ERR_ABI_VERSION` error.
    #[must_use]
    pub fn abi_version(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_ABI_VERSION, message)
    }

    /// Creates an `ADS_ERR_INVALID_STRUCT_SIZE` error.
    #[must_use]
    pub fn invalid_struct_size(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_INVALID_STRUCT_SIZE, message)
    }

    /// Creates an [`SdkError`] from a typed [`SdkErrorKind`].
    #[must_use]
    pub fn from_kind(kind: SdkErrorKind, message: impl Into<String>) -> Self {
        Self::new(kind.as_status(), message)
    }

    /// Creates an `ADS_ERR_UNSUPPORTED` error.
    #[must_use]
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_UNSUPPORTED, message)
    }

    /// Creates an `ADS_ERR_PRECONDITION_FAILED` error (`If-Match` / `mtime` mismatch).
    #[must_use]
    pub fn precondition_failed(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_PRECONDITION_FAILED, message)
    }

    /// Creates an `ADS_ERR_PERMISSION_DENIED` error (403/405/read-only share/SQL permission).
    #[must_use]
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_PERMISSION_DENIED, message)
    }

    /// Creates an `ADS_ERR_CANCELLED` error (cooperative cancellation).
    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_CANCELLED, message)
    }

    /// Creates an `ADS_ERR_NOT_FOUND` error.
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_NOT_FOUND, message)
    }

    /// Creates an `ADS_ERR_AUTH_FAILED` error.
    #[must_use]
    pub fn auth_failed(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_AUTH_FAILED, message)
    }

    /// Creates an `ADS_ERR_LOCKED` error (SMB sharing/lock violation).
    #[must_use]
    pub fn locked(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_LOCKED, message)
    }

    /// Creates an `ADS_ERR_ALREADY_EXISTS` error (`If-None-Match: *` / backup already exists).
    #[must_use]
    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_ALREADY_EXISTS, message)
    }

    /// Creates an `ADS_ERR_CURSOR_INVALID` error (invalidated `SourceCheckpoint` cursor).
    #[must_use]
    pub fn cursor_invalid(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_CURSOR_INVALID, message)
    }

    /// Creates an `ADS_ERR_INTERNAL_PANIC` error.
    #[must_use]
    pub fn internal_panic(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_INTERNAL_PANIC, message)
    }

    /// Returns the `ads_status_t` status code.
    #[must_use]
    pub const fn status(&self) -> i32 {
        self.status
    }

    /// Returns the typed [`SdkErrorKind`] if `status` matches a known `ADS_ERR_*` code.
    #[must_use]
    pub const fn kind(&self) -> Option<SdkErrorKind> {
        SdkErrorKind::from_status(self.status)
    }

    /// Returns the human-readable diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "plugin error (status {}): {}", self.status, self.message)
    }
}

impl std::error::Error for SdkError {}

/// Convenience result alias for plugin SDK operations.
pub type SdkResult<T> = Result<T, SdkError>;

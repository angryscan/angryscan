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
/// `ADS_ERR_INTERNAL_PANIC = 255`
pub const ADS_ERR_INTERNAL_PANIC: i32 = 255;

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

    /// Creates an `ADS_ERR_UNSUPPORTED` error.
    #[must_use]
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ADS_ERR_UNSUPPORTED, message)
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

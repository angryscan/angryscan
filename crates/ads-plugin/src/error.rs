//! Error types for plugin manifests, C-ABI loading, supervisor faults, SHM IPC, and bundle verification.

use std::fmt;
use std::io;

use ads_mem::PoolError;

use crate::manifest::{PluginAbi, PluginKind};

/// Errors produced during plugin manifest validation, configuration checking, ABI loading, or invocation.
#[derive(Debug)]
pub enum PluginError {
    /// `manifest.toml` failed parsing or JSON Schema validation against `module.schema.json`.
    InvalidManifest(String),
    /// Module `kind` (`engine`, `connector`, `exporter`) requires `native-c-abi`, but `wasm-wit` was declared.
    IncompatibleAbiForKind {
        /// Declared plugin kind.
        kind: PluginKind,
        /// Declared ABI.
        abi: PluginAbi,
    },
    /// Module `requires_core` `SemVer` range does not match the running host core version.
    IncompatibleCoreVersion {
        /// `SemVer` requirement declared in `manifest.toml`.
        required: String,
        /// Running host core version.
        host: String,
    },
    /// `config.schema.json` is invalid JSON or not a valid Draft 2020-12 configuration schema.
    InvalidConfigSchema(String),
    /// User-supplied plugin configuration failed validation against `config.schema.json`.
    ConfigValidationFailed(Vec<String>),
    /// `.ftl` Fluent localization resource could not be parsed or loaded.
    InvalidLocale {
        /// Locale identifier or filename stem.
        locale: String,
        /// Diagnostic details.
        details: String,
    },
    /// Native plugin reported an unsupported `ADS_ABI_V*` version.
    UnsupportedAbiVersion {
        /// ABI version reported by the plugin descriptor.
        found: u32,
        /// Expected host ABI version (`ADS_ABI_V1`).
        expected: u32,
    },
    /// Native plugin descriptor or ops table reported an invalid/too-small `struct_size` or missing required ops.
    InvalidStructSize {
        /// Descriptor or ops table component name.
        component: &'static str,
        /// Reported struct size (or `0` when a required pointer was `NULL`).
        found: u32,
        /// Minimum required struct size.
        min: u32,
    },
    /// Native engine plugin ops table is older than required ABI v1.3 (`ADS_ENGINE_OPS_V1_3_STRUCT_SIZE`).
    EngineAbiTooOld {
        /// Plugin identifier (from manifest or descriptor).
        plugin_id: String,
        /// Reported `ads_engine_ops_v1_t.struct_size`.
        found_struct_size: u32,
        /// Minimum required `struct_size` (`ADS_ENGINE_OPS_V1_3_STRUCT_SIZE`).
        required_struct_size: u32,
    },
    /// Native connector plugin ops table is older than required ABI v1.4 (`ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE`).
    ConnectorAbiTooOld {
        /// Plugin identifier (from manifest or descriptor).
        plugin_id: String,
        /// Reported `ads_connector_ops_v1_t.struct_size`.
        found_struct_size: u32,
        /// Minimum required `struct_size` (`ADS_CONNECTOR_OPS_V1_4_STRUCT_SIZE`).
        required_struct_size: u32,
    },
    /// Native plugin descriptor or operations vtable is missing required callbacks or is inconsistent
    /// with its declared capabilities.
    InvalidDescriptor(String),
    /// Native plugin descriptor `kind` does not match the manifest `kind`.
    PluginKindMismatch {
        /// Expected plugin kind from the manifest.
        expected: PluginKind,
        /// Raw `ADS_PLUGIN_KIND_*` value returned by the plugin descriptor.
        found: u32,
    },
    /// Native plugin kind is valid in the ABI schema but not yet implemented in M0.
    UnsupportedPluginKind(PluginKind),
    /// Native plugin `ads_plugin_entry_v1` or `init` callback returned a non-OK status or panicked.
    PluginInitFailed {
        /// Numeric `ads_status_t` returned by the plugin.
        status: i32,
        /// Diagnostic message.
        message: String,
    },
    /// Native plugin invocation (`validate_batch`) returned a non-OK status or panicked.
    PluginInvocationFailed {
        /// Numeric `ads_status_t` returned by the plugin.
        status: i32,
        /// Diagnostic message.
        message: String,
    },
    /// Native plugin wrote a verdict byte outside `0..=2`.
    InvalidVerdictByte(u8),
    /// Native plugin `isolation` override violates trust policy (e.g. `Untrusted` forced in-process).
    IsolationPolicyViolation(String),
    /// `MemoryGovernor` pool lease or quota check failed.
    QuotaExceeded(PoolError),
    /// Shared-memory IPC framing or timeout fault.
    Ipc(IpcFault),
    /// Signed `.adsbundle` verification or installation error.
    Bundle(BundleError),
    /// Filesystem I/O error.
    Io(io::Error),
}

impl fmt::Display for PluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(msg) => write!(f, "invalid plugin manifest: {msg}"),
            Self::IncompatibleAbiForKind { kind, abi } => write!(
                f,
                "plugin kind '{}' is incompatible with ABI '{}'",
                kind.as_str(),
                abi.as_str()
            ),
            Self::IncompatibleCoreVersion { required, host } => write!(
                f,
                "plugin requires core '{required}', which is incompatible with host '{host}'"
            ),
            Self::InvalidConfigSchema(msg) => write!(f, "invalid config schema: {msg}"),
            Self::ConfigValidationFailed(errs) => {
                write!(f, "config validation failed: {}", errs.join("; "))
            }
            Self::InvalidLocale { locale, details } => {
                write!(f, "invalid Fluent locale '{locale}': {details}")
            }
            Self::UnsupportedAbiVersion { found, expected } => {
                write!(
                    f,
                    "unsupported plugin ABI version {found} (expected {expected})"
                )
            }
            Self::InvalidStructSize {
                component,
                found,
                min,
            } => write!(
                f,
                "invalid struct size for {component}: got {found}, minimum {min}"
            ),
            Self::EngineAbiTooOld {
                plugin_id,
                found_struct_size,
                required_struct_size,
            } => write!(
                f,
                "engine plugin '{plugin_id}' ABI is too old: ops struct_size is {found_struct_size}, required at least {required_struct_size}"
            ),
            Self::ConnectorAbiTooOld {
                plugin_id,
                found_struct_size,
                required_struct_size,
            } => write!(
                f,
                "connector plugin '{plugin_id}' ABI is too old: ops struct_size is {found_struct_size}, required at least {required_struct_size}"
            ),
            Self::InvalidDescriptor(msg) => write!(f, "invalid plugin descriptor: {msg}"),
            Self::PluginKindMismatch { expected, found } => write!(
                f,
                "plugin kind mismatch: manifest expects '{}', descriptor reported {found}",
                expected.as_str()
            ),
            Self::UnsupportedPluginKind(kind) => {
                write!(
                    f,
                    "native plugin kind '{}' is unsupported in M0",
                    kind.as_str()
                )
            }
            Self::PluginInitFailed { status, message } => {
                write!(
                    f,
                    "plugin initialization failed (status {status}): {message}"
                )
            }
            Self::PluginInvocationFailed { status, message } => {
                write!(f, "plugin invocation failed (status {status}): {message}")
            }
            Self::InvalidVerdictByte(val) => write!(f, "invalid native verdict byte {val}"),
            Self::IsolationPolicyViolation(msg) => {
                write!(f, "plugin isolation policy violation: {msg}")
            }
            Self::QuotaExceeded(err) => write!(f, "plugin memory quota exceeded: {err}"),
            Self::Ipc(fault) => write!(f, "IPC fault: {fault}"),
            Self::Bundle(err) => write!(f, "plugin bundle error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for PluginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::QuotaExceeded(err) => Some(err),
            Self::Ipc(fault) => Some(fault),
            Self::Bundle(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<PoolError> for PluginError {
    fn from(err: PoolError) -> Self {
        Self::QuotaExceeded(err)
    }
}

impl From<IpcFault> for PluginError {
    fn from(fault: IpcFault) -> Self {
        Self::Ipc(fault)
    }
}

impl From<BundleError> for PluginError {
    fn from(err: BundleError) -> Self {
        Self::Bundle(err)
    }
}

impl From<io::Error> for PluginError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Faults detected by the 24-byte little-endian shared-memory ring frame codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcFault {
    /// Frame header magic did not match `0x4144_5346`.
    InvalidMagic {
        /// Observed 32-bit magic field.
        found: u32,
    },
    /// Frame `payload_len` exceeded `max_frame_payload_bytes`.
    OversizedFrame {
        /// Declared payload length in bytes.
        payload_len: u32,
        /// Configured maximum payload length in bytes.
        max_payload_bytes: u32,
    },
    /// Frame failed CRC32C integrity verification or had an unknown `status` code.
    CorruptFrame(String),
    /// Frame sequence number did not match the expected session sequence number.
    UnexpectedSeq {
        /// Expected sequence number.
        expected: u64,
        /// Observed sequence number in the frame header.
        found: u64,
    },
    /// Frame buffer was truncated or response exceeded the configured deadline.
    TruncatedOrTimedOutFrame(String),
}

impl fmt::Display for IpcFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(f, "invalid SHM frame magic 0x{found:08x}")
            }
            Self::OversizedFrame {
                payload_len,
                max_payload_bytes,
            } => write!(
                f,
                "SHM frame payload {payload_len} bytes exceeds limit of {max_payload_bytes} bytes"
            ),
            Self::CorruptFrame(msg) => write!(f, "corrupt SHM frame: {msg}"),
            Self::UnexpectedSeq { expected, found } => {
                write!(f, "unexpected SHM frame seq {found} (expected {expected})")
            }
            Self::TruncatedOrTimedOutFrame(msg) => {
                write!(f, "truncated or timed-out SHM frame: {msg}")
            }
        }
    }
}

impl std::error::Error for IpcFault {}

/// Errors returned by offline verification of signed `.adsbundle` POSIX `tar` archives.
#[derive(Debug)]
pub enum BundleError {
    /// Missing `index.sig`, malformed signature length, or Ed25519 verification failure against `RegistryTrustStore`.
    InvalidRegistrySignature,
    /// `index.json` is missing, invalid JSON, or violates `registry-index.schema.json`.
    InvalidRegistryIndex(String),
    /// Archive entry is non-regular (e.g. symlink, hardlink, directory) or has an unsafe path (`..`, leading `/`, etc.).
    UnsafeBundlePath(String),
    /// Archive contains more than one entry with the same normalized path.
    DuplicateBundleEntry(String),
    /// Archive contains a regular file not listed as `index.json`, `index.sig`, or `artifacts/<filename>`.
    UnexpectedBundleEntry(String),
    /// A module declared in `index.json` has no corresponding `artifacts/<filename>` entry in the archive.
    MissingBundleArtifact(String),
    /// `index.json` declares two or more modules with the same `filename`.
    DuplicateArtifactFilename(String),
    /// Artifact byte length or SHA-256 digest does not match `index.json`.
    ArtifactDigestMismatch {
        /// Artifact filename from `index.json`.
        filename: String,
        /// Expected SHA-256 hex (or size description).
        expected: String,
        /// Actual SHA-256 hex (or size description).
        actual: String,
    },
    /// Filesystem or archive stream I/O failure.
    Io(io::Error),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegistrySignature => {
                f.write_str("invalid or untrusted Ed25519 signature for registry index.json")
            }
            Self::InvalidRegistryIndex(msg) => write!(f, "invalid registry index.json: {msg}"),
            Self::UnsafeBundlePath(path) => write!(f, "unsafe bundle entry or path: {path}"),
            Self::DuplicateBundleEntry(path) => write!(f, "duplicate bundle entry: {path}"),
            Self::UnexpectedBundleEntry(path) => write!(f, "unexpected bundle entry: {path}"),
            Self::MissingBundleArtifact(name) => {
                write!(f, "missing bundle artifact 'artifacts/{name}'")
            }
            Self::DuplicateArtifactFilename(name) => {
                write!(f, "duplicate artifact filename '{name}' in index.json")
            }
            Self::ArtifactDigestMismatch {
                filename,
                expected,
                actual,
            } => write!(
                f,
                "digest/size mismatch for 'artifacts/{filename}': expected {expected}, got {actual}"
            ),
            Self::Io(err) => write!(f, "bundle I/O error: {err}"),
        }
    }
}

impl std::error::Error for BundleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for BundleError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

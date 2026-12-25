//! Out-of-process isolation policy (`ExecutionMode`) and 24-byte little-endian
//! shared-memory ring frame codec (`IpcFault`).

use std::time::Duration;

use crate::error::{IpcFault, PluginError};
use crate::manifest::{PluginAbi, PluginIsolation};

/// Fixed size of the SHM ring frame header in bytes.
pub const SHM_FRAME_HEADER_LEN: usize = 24;

/// Magic number (`"ADSF"`) stored little-endian in bytes `0..4` of each SHM frame header.
pub const SHM_FRAME_MAGIC: u32 = 0x4144_5346;

/// Default maximum payload length per SHM frame (`4 MiB`).
pub const DEFAULT_MAX_FRAME_PAYLOAD_BYTES: u32 = 4 * 1024 * 1024;

/// Default per-frame IPC response deadline (`5000 ms`).
pub const DEFAULT_FRAME_DEADLINE_MS: u64 = 5_000;

/// Isolation mode selected by policy for executing a plugin module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutionMode {
    /// Module runs inside a capability-restricted WASM Component sandbox.
    WasmSandbox,
    /// Native `ADS_ABI_V1` module verified with a trusted ADS release or admin signature.
    NativeInProcess,
    /// Third-party native module without a trusted in-process signature, isolated out-of-process via SHM IPC.
    NativeOutOfProcess,
}

/// Provenance of cryptographic signature verification for native modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeTrustOrigin {
    /// Signed by an official ADS release key in `RegistryTrustStore`.
    OfficialRelease,
    /// Signed by an explicit administrator trust key in `RegistryTrustStore`.
    AdminKey,
    /// Unsigned or not verified against a trusted in-process release/admin key.
    Untrusted,
}

/// Determines the mandatory [`ExecutionMode`] for a module given its ABI and trust provenance.
#[must_use]
pub const fn select_execution_mode(abi: PluginAbi, trust: NativeTrustOrigin) -> ExecutionMode {
    match abi {
        PluginAbi::WasmWit => ExecutionMode::WasmSandbox,
        PluginAbi::NativeCAbi => match trust {
            NativeTrustOrigin::OfficialRelease | NativeTrustOrigin::AdminKey => {
                ExecutionMode::NativeInProcess
            }
            NativeTrustOrigin::Untrusted => ExecutionMode::NativeOutOfProcess,
        },
    }
}

/// Isolation override policy configured by an administrator or runtime profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IsolationPolicy {
    /// Follow the module manifest's `isolation` field and trust origin.
    #[default]
    Auto,
    /// Force out-of-process execution for native modules.
    OutOfProcess,
    /// Request in-process execution (strictly forbidden for `Untrusted` modules).
    InProcess,
}

/// Combined manifest isolation preference and optional runtime override policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ExecutionPolicy {
    /// Isolation preference from `manifest.toml`.
    pub manifest_isolation: PluginIsolation,
    /// Optional runtime/admin override (`state.toml`).
    pub override_isolation: Option<IsolationPolicy>,
}

impl ExecutionPolicy {
    /// Default automatic execution policy.
    #[must_use]
    pub const fn auto() -> Self {
        Self {
            manifest_isolation: PluginIsolation::Auto,
            override_isolation: None,
        }
    }

    /// Creates an [`ExecutionPolicy`] from a manifest's [`PluginIsolation`] without overrides.
    #[must_use]
    pub const fn from_manifest(manifest_isolation: PluginIsolation) -> Self {
        Self {
            manifest_isolation,
            override_isolation: None,
        }
    }

    /// Creates an [`ExecutionPolicy`] combining manifest isolation with an override.
    #[must_use]
    pub const fn with_override(
        manifest_isolation: PluginIsolation,
        override_isolation: Option<IsolationPolicy>,
    ) -> Self {
        Self {
            manifest_isolation,
            override_isolation,
        }
    }
}

/// Determines the [`ExecutionMode`] for a module given its ABI, trust origin, and [`ExecutionPolicy`].
///
/// `Untrusted` native modules ALWAYS run in [`ExecutionMode::NativeOutOfProcess`]; attempting to
/// downgrade an `Untrusted` module via [`IsolationPolicy::InProcess`] returns
/// [`PluginError::IsolationPolicyViolation`].
pub fn select_execution_mode_with_policy(
    abi: PluginAbi,
    trust: NativeTrustOrigin,
    policy: ExecutionPolicy,
) -> Result<ExecutionMode, PluginError> {
    match abi {
        PluginAbi::WasmWit => Ok(ExecutionMode::WasmSandbox),
        PluginAbi::NativeCAbi => match trust {
            NativeTrustOrigin::Untrusted => {
                if policy.override_isolation == Some(IsolationPolicy::InProcess) {
                    return Err(PluginError::IsolationPolicyViolation(String::from(
                        "untrusted native plugin cannot be downgraded to in-process execution",
                    )));
                }
                Ok(ExecutionMode::NativeOutOfProcess)
            }
            NativeTrustOrigin::OfficialRelease | NativeTrustOrigin::AdminKey => {
                match policy.override_isolation {
                    Some(IsolationPolicy::OutOfProcess) => Ok(ExecutionMode::NativeOutOfProcess),
                    Some(IsolationPolicy::InProcess) => Ok(ExecutionMode::NativeInProcess),
                    Some(IsolationPolicy::Auto) | None => match policy.manifest_isolation {
                        PluginIsolation::OutOfProcess => Ok(ExecutionMode::NativeOutOfProcess),
                        PluginIsolation::Auto => Ok(ExecutionMode::NativeInProcess),
                    },
                }
            }
        },
    }
}

/// Wire status field (`bytes 20..24` LE) inside a 24-byte SHM frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FrameStatus {
    /// Successful frame payload (`0`).
    Ok = 0,
    /// Plugin-side execution error (`1`).
    ErrPlugin = 1,
    /// Plugin-side quota exhaustion (`2`).
    ErrQuota = 2,
}

impl FrameStatus {
    /// Parses a raw little-endian status code (`0..=2`).
    #[must_use]
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::ErrPlugin),
            2 => Some(Self::ErrQuota),
            _ => None,
        }
    }
}

/// Validated, decoded SHM ring frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedFrame {
    /// Request/response correlation sequence number (`>= 1`).
    pub seq: u64,
    /// Frame status code.
    pub status: FrameStatus,
    /// Validated payload bytes.
    pub payload: Vec<u8>,
}

/// Validated, zero-copy borrowed SHM ring frame view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedFrameRef<'a> {
    /// Request/response correlation sequence number (`>= 1`).
    pub seq: u64,
    /// Frame status code.
    pub status: FrameStatus,
    /// Validated payload slice borrowed from the caller's frame buffer.
    pub payload: &'a [u8],
}

/// Stateless encoder/decoder for 24-byte little-endian CRC32C-protected SHM frames.
///
/// Header layout (all fields little-endian):
/// - `0..4`: `magic: u32` (`0x4144_5346`)
/// - `4..12`: `seq: u64`
/// - `12..16`: `payload_len: u32` (`<= max_payload_bytes`)
/// - `16..20`: `crc32c: u32` over `magic_le || seq_le || payload_len_le || status_le || payload`
/// - `20..24`: `status: u32` (`0 = Ok`, `1 = ErrPlugin`, `2 = ErrQuota`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmFrameCodec {
    max_payload_bytes: u32,
    deadline: Duration,
}

impl Default for ShmFrameCodec {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_FRAME_PAYLOAD_BYTES,
            Duration::from_millis(DEFAULT_FRAME_DEADLINE_MS),
        )
    }
}

impl ShmFrameCodec {
    /// Creates a new [`ShmFrameCodec`] with explicit payload cap and frame deadline.
    #[must_use]
    pub const fn new(max_payload_bytes: u32, deadline: Duration) -> Self {
        Self {
            max_payload_bytes,
            deadline,
        }
    }

    /// Returns the maximum permitted payload size in bytes.
    #[must_use]
    pub const fn max_payload_bytes(&self) -> u32 {
        self.max_payload_bytes
    }

    /// Returns the configured response deadline.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Encodes a 24-byte LE header + payload with CRC32C integrity tag into a new `Vec<u8>`.
    pub fn encode_frame(
        &self,
        seq: u64,
        status: FrameStatus,
        payload: &[u8],
    ) -> Result<Vec<u8>, IpcFault> {
        let mut frame = Vec::new();
        self.encode_frame_into(&mut frame, seq, status, payload)?;
        Ok(frame)
    }

    /// Encodes a 24-byte LE header + payload with CRC32C integrity tag into `out`,
    /// clearing any existing bytes in `out` while reusing its heap allocation.
    pub fn encode_frame_into(
        &self,
        out: &mut Vec<u8>,
        seq: u64,
        status: FrameStatus,
        payload: &[u8],
    ) -> Result<(), IpcFault> {
        let payload_len = u32::try_from(payload.len()).map_err(|_| IpcFault::OversizedFrame {
            payload_len: u32::MAX,
            max_payload_bytes: self.max_payload_bytes,
        })?;
        if payload_len > self.max_payload_bytes {
            return Err(IpcFault::OversizedFrame {
                payload_len,
                max_payload_bytes: self.max_payload_bytes,
            });
        }

        out.clear();
        out.reserve(SHM_FRAME_HEADER_LEN + payload.len());
        out.extend_from_slice(&SHM_FRAME_MAGIC.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]); // placeholder for crc32c
        out.extend_from_slice(&(status as u32).to_le_bytes());
        out.extend_from_slice(payload);

        let crc = compute_frame_crc(&out[0..16], &out[20..24], payload);
        out[16..20].copy_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Decodes and verifies a 24-byte LE SHM frame against `expected_seq`, size limits,
    /// CRC32C, valid status, and optional `elapsed` time against `self.deadline`.
    pub fn decode_frame(
        &self,
        expected_seq: u64,
        frame_bytes: &[u8],
        elapsed: Option<Duration>,
    ) -> Result<DecodedFrame, IpcFault> {
        let borrowed = self.decode_frame_borrowed(expected_seq, frame_bytes, elapsed)?;
        Ok(DecodedFrame {
            seq: borrowed.seq,
            status: borrowed.status,
            payload: borrowed.payload.to_vec(),
        })
    }

    /// Decodes and verifies a 24-byte LE SHM frame without copying the payload slice.
    pub fn decode_frame_borrowed<'a>(
        &self,
        expected_seq: u64,
        frame_bytes: &'a [u8],
        elapsed: Option<Duration>,
    ) -> Result<DecodedFrameRef<'a>, IpcFault> {
        if let Some(dt) = elapsed
            && dt > self.deadline
        {
            return Err(IpcFault::TruncatedOrTimedOutFrame(format!(
                "frame wait elapsed {}ms exceeded deadline {}ms",
                dt.as_millis(),
                self.deadline.as_millis()
            )));
        }

        if frame_bytes.len() < SHM_FRAME_HEADER_LEN {
            return Err(IpcFault::TruncatedOrTimedOutFrame(format!(
                "buffer shorter than 24-byte SHM header ({} bytes)",
                frame_bytes.len()
            )));
        }

        let magic = u32::from_le_bytes([
            frame_bytes[0],
            frame_bytes[1],
            frame_bytes[2],
            frame_bytes[3],
        ]);
        if magic != SHM_FRAME_MAGIC {
            return Err(IpcFault::InvalidMagic { found: magic });
        }

        let seq = u64::from_le_bytes([
            frame_bytes[4],
            frame_bytes[5],
            frame_bytes[6],
            frame_bytes[7],
            frame_bytes[8],
            frame_bytes[9],
            frame_bytes[10],
            frame_bytes[11],
        ]);
        let payload_len = u32::from_le_bytes([
            frame_bytes[12],
            frame_bytes[13],
            frame_bytes[14],
            frame_bytes[15],
        ]);
        if payload_len > self.max_payload_bytes {
            return Err(IpcFault::OversizedFrame {
                payload_len,
                max_payload_bytes: self.max_payload_bytes,
            });
        }

        let expected_total = SHM_FRAME_HEADER_LEN
            .checked_add(payload_len as usize)
            .ok_or(IpcFault::OversizedFrame {
                payload_len,
                max_payload_bytes: self.max_payload_bytes,
            })?;
        if frame_bytes.len() < expected_total {
            return Err(IpcFault::TruncatedOrTimedOutFrame(format!(
                "truncated SHM frame: expected {expected_total} bytes, got {}",
                frame_bytes.len()
            )));
        }
        if frame_bytes.len() > expected_total {
            return Err(IpcFault::CorruptFrame(format!(
                "unexpected trailing bytes in SHM frame: expected {expected_total}, got {}",
                frame_bytes.len()
            )));
        }

        let header_crc = u32::from_le_bytes([
            frame_bytes[16],
            frame_bytes[17],
            frame_bytes[18],
            frame_bytes[19],
        ]);
        let raw_status = u32::from_le_bytes([
            frame_bytes[20],
            frame_bytes[21],
            frame_bytes[22],
            frame_bytes[23],
        ]);
        let payload = &frame_bytes[SHM_FRAME_HEADER_LEN..expected_total];

        let actual_crc = compute_frame_crc(&frame_bytes[0..16], &frame_bytes[20..24], payload);
        if actual_crc != header_crc {
            return Err(IpcFault::CorruptFrame(format!(
                "CRC32C mismatch: header 0x{header_crc:08x}, computed 0x{actual_crc:08x}"
            )));
        }

        let status = FrameStatus::from_u32(raw_status).ok_or_else(|| {
            IpcFault::CorruptFrame(format!("unknown SHM frame status {raw_status}"))
        })?;

        if seq != expected_seq {
            return Err(IpcFault::UnexpectedSeq {
                expected: expected_seq,
                found: seq,
            });
        }

        Ok(DecodedFrameRef {
            seq,
            status,
            payload,
        })
    }
}

fn compute_frame_crc(prefix_16: &[u8], status_4: &[u8], payload: &[u8]) -> u32 {
    let crc = crc32c::crc32c(prefix_16);
    let crc = crc32c::crc32c_append(crc, status_4);
    crc32c::crc32c_append(crc, payload)
}

/// Stateful per-session SHM frame sequence tracker (`seq` starts at `1`).
#[derive(Debug, Clone)]
pub struct ShmFrameSession {
    codec: ShmFrameCodec,
    next_seq: u64,
}

impl Default for ShmFrameSession {
    fn default() -> Self {
        Self::new(ShmFrameCodec::default())
    }
}

impl ShmFrameSession {
    /// Creates a new session starting at `seq = 1`.
    #[must_use]
    pub const fn new(codec: ShmFrameCodec) -> Self {
        Self { codec, next_seq: 1 }
    }

    /// Returns the underlying [`ShmFrameCodec`].
    #[must_use]
    pub const fn codec(&self) -> &ShmFrameCodec {
        &self.codec
    }

    /// Returns the next request sequence number to be assigned.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Encodes a request frame with the current `seq` and advances `seq` by 1.
    pub fn encode_request(&mut self, payload: &[u8]) -> Result<(u64, Vec<u8>), IpcFault> {
        let seq = self.next_seq;
        let frame = self.codec.encode_frame(seq, FrameStatus::Ok, payload)?;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| IpcFault::CorruptFrame(String::from("SHM sequence number overflow")))?;
        Ok((seq, frame))
    }

    /// Decodes and validates a response frame expected to carry `request_seq`.
    pub fn decode_response(
        &self,
        request_seq: u64,
        frame_bytes: &[u8],
        elapsed: Option<Duration>,
    ) -> Result<DecodedFrame, IpcFault> {
        self.codec.decode_frame(request_seq, frame_bytes, elapsed)
    }

    /// Encodes a request frame into `out` with the current `seq` and advances `seq` by 1.
    pub fn encode_request_into(
        &mut self,
        out: &mut Vec<u8>,
        payload: &[u8],
    ) -> Result<u64, IpcFault> {
        let seq = self.next_seq;
        self.codec
            .encode_frame_into(out, seq, FrameStatus::Ok, payload)?;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| IpcFault::CorruptFrame(String::from("SHM sequence number overflow")))?;
        Ok(seq)
    }

    /// Decodes and validates a response frame without copying the payload slice.
    pub fn decode_response_borrowed<'a>(
        &self,
        request_seq: u64,
        frame_bytes: &'a [u8],
        elapsed: Option<Duration>,
    ) -> Result<DecodedFrameRef<'a>, IpcFault> {
        self.codec
            .decode_frame_borrowed(request_seq, frame_bytes, elapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_frame_into_and_decode_frame_borrowed_reuse_buffer_without_copy() {
        let codec = ShmFrameCodec::new(1024, Duration::from_millis(500));
        let mut scratch = Vec::with_capacity(256);
        let initial_ptr = scratch.as_ptr();

        codec
            .encode_frame_into(&mut scratch, 7, FrameStatus::Ok, b"borrowed-payload")
            .expect("encode_frame_into");
        assert_eq!(scratch.as_ptr(), initial_ptr);

        let decoded = codec
            .decode_frame_borrowed(7, &scratch, Some(Duration::from_millis(10)))
            .expect("decode_frame_borrowed");
        assert_eq!(decoded.seq, 7);
        assert_eq!(decoded.status, FrameStatus::Ok);
        assert_eq!(decoded.payload, b"borrowed-payload");
        assert_eq!(
            decoded.payload.as_ptr(),
            scratch[SHM_FRAME_HEADER_LEN..].as_ptr()
        );

        // Reuse the same buffer for a shorter frame and verify old trailing bytes are cleared.
        codec
            .encode_frame_into(&mut scratch, 8, FrameStatus::ErrQuota, b"ok")
            .expect("encode_frame_into second");
        assert_eq!(scratch.as_ptr(), initial_ptr);
        let decoded2 = codec
            .decode_frame_borrowed(8, &scratch, None)
            .expect("decode_frame_borrowed second");
        assert_eq!(decoded2.seq, 8);
        assert_eq!(decoded2.status, FrameStatus::ErrQuota);
        assert_eq!(decoded2.payload, b"ok");
    }
}

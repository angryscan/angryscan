//! Binary container framing constants and pre/post-decompression limits for `.adspack`.

/// Magic prefix identifying `.adspack` format v1 (`ADSPK\x00\x01\x00`).
pub const ADSPACK_MAGIC: &[u8; 8] = b"ADSPK\x00\x01\x00";

/// Minimum (fixed) `.adspack` header length in bytes.
pub const ADSPACK_FIXED_HEADER_LEN: usize = 64;

/// Length of the detached Ed25519 signature immediately following the header.
pub const ADSPACK_SIGNATURE_LEN: usize = 64;

/// Domain separation prefix for `key_id = SHA-256(b"ads.v1.pack_key_id" || ed25519_pubkey_32)`.
pub const PACK_KEY_ID_DOMAIN_V1: &[u8] = b"ads.v1.pack_key_id";

/// Default maximum `.adspack` header size (`64 KiB`).
pub const DEFAULT_MAX_HEADER_LEN: usize = 64 * 1024;

/// Default maximum compressed `.adspack` payload size (`16 MiB`).
pub const DEFAULT_MAX_COMPRESSED_PACK_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum decompressed `.adspack` payload size (`64 MiB`).
pub const DEFAULT_MAX_DECOMPRESSED_PACK_BYTES: usize = 64 * 1024 * 1024;

/// Resource bounds enforced while parsing and decompressing `.adspack` containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackLoadLimits {
    /// Maximum allowed `header_len` (`>= 64`).
    pub max_header_len: usize,
    /// Maximum allowed `compressed_len` checked before signature verification and decompression.
    pub max_compressed_pack_bytes: usize,
    /// Maximum allowed decompressed CBOR payload bytes enforced during streaming `ruzstd` read.
    pub max_decompressed_pack_bytes: usize,
}

impl Default for PackLoadLimits {
    fn default() -> Self {
        Self {
            max_header_len: DEFAULT_MAX_HEADER_LEN,
            max_compressed_pack_bytes: DEFAULT_MAX_COMPRESSED_PACK_BYTES,
            max_decompressed_pack_bytes: DEFAULT_MAX_DECOMPRESSED_PACK_BYTES,
        }
    }
}

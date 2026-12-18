//! `std` crate with an unconditional pure-Rust `.adspack` loader (`CBOR + ruzstd + Ed25519 + Fluent`) and an optional `compiler` feature (YAML, JSON Schema, `zstd` encoder).

#![forbid(unsafe_code)]

pub mod error;
pub mod format;
pub mod model;
pub mod overlay;
pub mod pack;
pub mod trust;

#[cfg(feature = "compiler")]
pub mod compiler;

#[cfg(feature = "compiler")]
pub use compiler::{
    PackCompileOptions, compile_pack_to_bytes_with_options, load_pack_source_with_options,
    validate_pack_dir_with_options,
};

pub use ads_mask::{MaskConfig, MaskStrategy, mask_preview};

pub use error::{KeyError, PackError};
pub use format::{
    ADSPACK_FIXED_HEADER_LEN, ADSPACK_MAGIC, ADSPACK_SIGNATURE_LEN,
    DEFAULT_MAX_COMPRESSED_PACK_BYTES, DEFAULT_MAX_DECOMPRESSED_PACK_BYTES, DEFAULT_MAX_HEADER_LEN,
    PACK_KEY_ID_DOMAIN_V1, PackLoadLimits,
};
pub use model::{
    AnchorGroup, CURRENT_ENGINE_ABI, Detector, ExternalPolicy, RecognizerSpec, ScoringConfig,
    TokenAlphabet, TokenRule, TokenSequenceTemplate,
};
pub use overlay::{
    OverlayDiagnostic, OverlayResolver, PackSourceKind, ResolvedCatalog, ResolvedDetector,
};
pub use pack::{Pack, detector_ftl_slug};
pub use trust::{
    TrustStore, builtin_pubkey, builtin_pubkeys, compute_pack_key_id, parse_pubkey_hex,
    parse_pubkeys_text, parse_seed_hex,
};

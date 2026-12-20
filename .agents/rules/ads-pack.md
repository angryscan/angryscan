---
trigger: glob
description: Signature-before-decompression and zip-bomb bounds for ads-pack.
globs: "**/crates/ads-pack/**"
---

# `.adspack` Security Guardrails (`ads-pack`)

- **Verify before decompressing**: Verify the detached Ed25519 signature over `header || compressed_payload` strictly before passing bytes to `zstd` (`ruzstd`) decompression or CBOR decoding; compressed inputs are untrusted until authenticated.
- **Bound decompressed size**: Enforce `PackLoadLimits::max_decompressed_pack_bytes` during streaming decompression (before materializing the CBOR payload) to defend against zip-bombs, and check the actual decompressed length against the signed header.
- **Feature isolation**: Keep default (`--no-default-features`) runtime decoding pure-Rust and minimal; keep compiler-only dependencies behind `features = ["compiler"]` (enforced by `cargo tree` in `.github/workflows/ci.yml`).
- **Verification**: Run clippy and tests with the compiler feature enabled as well as default:
  ```bash
  cargo clippy -p ads-pack --all-targets --features compiler -- -D warnings
  cargo test -p ads-pack --features compiler
  ```

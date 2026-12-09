# Angry Data Scanner (ADS)

Pure-Rust modular data discovery, PII/secret detection, masking, and embeddable C-ABI platform.

## Architecture Layers

- **L0 (`ads-types`, `ads-pattern`, `ads-validate`, `ads-mask`; `std` `ads-pack`)**: `#![no_std] + alloc` detection/validation/masking primitives, and `std` crate `ads-pack` with an unconditional pure-Rust `.adspack` loader (`CBOR + ruzstd + Ed25519 + Fluent`) and opt-in `compiler` feature (YAML, JSON Schema, `zstd` encoder, `ads-pack-dev`).
- **L1 (`ads-detect`)**: Synchronous, zero-runtime (`0 tokio`, `0 rayon`, `0 JIT`) embeddable detection core, calibrated LLR scorer, and deterministic span conflict resolver.
- **L2 (`ads-mem`, `ads-sink`, `ads-plugin`, `ads-reveal`, `ads-store`, extractors)**: 4-pool `MemoryGovernor`, lock-free `ResultSink` / `ads-store` (zero internal SQLite), Plugin ABI v1 host (`WIT` + `ADS_ABI_V1`), and `Locator`-driven `On-Demand Reveal` & `Transactional Masker`.
- **L3 (`ads-capi-detect`, `ads-capi`)**: Universal C11-ABI (`spec/c/angryscan.h` -> `libangryscan_detect` and `libangryscan`) with `catch_unwind` FFI guards and strict `ads_*` symbol hygiene (audited via `nm -D --defined-only`).
- **L4 (`angryscan` CLI)**: Standalone pure-Rust command-line scanner and streaming exporters.

## Verification

```bash
cargo deny check licenses bans
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
wasm-tools component wit spec/wit
cc -std=c11 -Wall -Wextra -Werror -I spec/c -c spec/c/smoke_check.c -o /tmp/ads_smoke_check.o
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

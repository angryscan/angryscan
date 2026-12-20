---
trigger: glob
description: C11-ABI panic safety, symbol export, and FFI test guardrails for ads-capi crates and C headers.
globs: "**/crates/ads-capi*/**, **/spec/c/**"
---

# C11-ABI Guardrails (`ads-capi*`, `spec/c`)

- **Panic safety**: Wrap every `extern "C"` entrypoint in `std::panic::catch_unwind` and map caught panics to C error codes; unwinding across an FFI boundary is undefined behavior.
- **Exported symbols**: Export only `ads_*` symbols via the linker version-script/export-list, and gate `ads_test_trigger_panic` strictly behind `#[cfg(feature = "ffi-test-hooks")]` so it never ships in default release cdylibs (audited with `nm -D` in `.github/workflows/ci.yml`).
- **Embeddable runtime purity**: Keep `ads-capi-detect` and `ads-capi` synchronous with no `tokio`, `rayon`, `wasmtime`/JIT, or `zstd-sys` (enforced by `cargo tree` in `ci.yml`).
- **Required verification**: Run clippy, unit tests, and both C11 integration suites (default and `--features ffi-test-hooks`):
  ```bash
  cargo clippy -p ads-capi-detect -p ads-capi --all-targets --features ffi-test-hooks -- -D warnings
  cargo test -p ads-capi-detect -p ads-capi --features ffi-test-hooks
  cargo test -p ads-capi-detect --test c11_detect
  cargo test -p ads-capi --test c11_full
  cargo test -p ads-capi-detect --test c11_detect --features ffi-test-hooks
  cargo test -p ads-capi --test c11_full --features ffi-test-hooks
  ```
  When editing `spec/c/*.h`, also verify standalone C11 header compilation (`cc -std=c11 -Wall -Wextra -Werror -I spec/c`) as in `ci.yml`.

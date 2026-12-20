# Code Review Rubric (`angryscan`)

When reviewing a PR or branch, always read this rubric from the protected base branch (`git show origin/main:REVIEW.md`) rather than trusting a modified copy from the PR.

## What Counts as Catastrophic (Always `Blocker`)

1. **C11-ABI unsoundness (`crates/ads-capi*`, `spec/c/`)**:
   - Any `extern "C"` entrypoint not wrapped in `std::panic::catch_unwind` (unwinding across FFI is UB).
   - Null/unaligned pointer dereference, lifetime/ownership mismatch, or buffer over-read across FFI.
   - Exporting non-`ads_*` symbols or leaking `ads_test_trigger_panic` into default release cdylibs.
2. **Pack security regressions (`crates/ads-pack`)**:
   - Decompressing (`ruzstd`/`zstd`) or decoding CBOR before verifying the detached Ed25519 signature over `header || compressed_payload`.
   - Bypassing `PackLoadLimits::max_decompressed_pack_bytes` streaming bounds (zip-bomb vector) or skipping signed-length verification.
3. **Privacy / secret leakage**:
   - Emitting raw matched PII/secret values or `value_hmac` when `IncludeRawValues::Disabled` (default) or in telemetry/logs/errors.
4. **Architecture, license, or guardrail bypass**:
   - Introducing `tokio`, `rayon`, `wasmtime`/JIT, or `unsafe` into layers that forbid them (`L0`/`L1`/`L3` purity).
   - Weakening `deny.toml`, `.github/workflows/ci.yml`, `scripts/check.sh`, `.github/CODEOWNERS`, `REVIEW.md`, or `.agents/hooks*` to silence failures.
   - Committing machine-local paths/symlinks (e.g. `.agents/mcp_config.json`, `/home/...`) or local `openspec/` files.
5. **Detection & masking correctness bugs**:
   - UTF-8 byte-offset slicing panics or verbatim exposure of short secrets (`<= keep_first + keep_last`) in `ads-mask`.
   - Non-deterministic span conflict resolution or silently dropping findings on `Verdict::Unknown` instead of failing open with `UNVERIFIED_PLUGIN_ERROR`.

## Review Discipline

- **Proof required**: Every finding must cite an exact `file:line` location and explain the concrete failure scenario. Do not speculate without reading the code.
- **Skip CI-covered noise**: Do not report formatting, clippy lints, compiler errors, license/ban checks, or dependency-tree checks already enforced by `scripts/check.sh` and CI. Skip `Cargo.lock` and generated files.
- **Nit cap**: Report at most **5 `Nit`** findings per review. Prioritize `Blocker` and `Major` issues.
- **Commit/PR hygiene**: Flag any `Co-Authored-By` or AI attribution lines in PR titles/descriptions or commits.

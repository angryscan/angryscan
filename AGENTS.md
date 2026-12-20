# `angryscan` Agent Instructions

## Verification Commands

- **Primary gate (fast, Linux)**: `bash scripts/check.sh`
  - Runs WIT/C11/JSON-Schema contract checks, `cargo deny check licenses bans`, `cargo fmt --all -- --check`, dependency-tree invariants, `clippy` (workspace + `ads-pack --features compiler` + `ads-capi* --features ffi-test-hooks`), and all unit/integration/C11 test suites.
- **Release C-ABI audit** (required when editing `crates/ads-capi*` or `spec/c/`): `bash scripts/check.sh --release-abi`
- **Targeted tests during iteration**: `cargo nextest run -p <crate>` (or `cargo test -p <crate>` if `cargo-nextest` is unavailable).
- **End-to-end CLI smoke check**: follow `.agents/skills/verify/SKILL.md`.

## Non-Obvious Invariants

- **Strict layer purity (`L0 -> L1 -> L2 -> L3 -> L4`)**:
  - `L0` (`ads-types`, `ads-pattern`, `ads-validate`, `ads-mask`): `#![no_std] + alloc`, `#![forbid(unsafe_code)]`, no I/O or threads.
  - `L1` (`ads-engine-rust`, `ads-detect`) and `L3` (`ads-capi-detect`, `ads-capi`): synchronous only — zero `tokio`, `rayon`, `wasmtime`/JIT, `rusqlite`, or `zstd-sys` (enforced by `scripts/check.sh`).
  - `ads-pack --no-default-features`: pure-Rust runtime decoding only; compiler deps stay behind `features = ["compiler"]`.
  - `ads-reveal`: zero `libdbus-sys`, `openssl-sys`, or `tokio`.
- **Scoped rules**: Read `.agents/rules/c-abi.md` before editing `crates/ads-capi*` or `spec/c/`, and `.agents/rules/ads-pack.md` before editing `crates/ads-pack/`.
- **Privacy defaults**: Default external outputs to `IncludeRawValues::Disabled`; do not serialize raw matched values or `value_hmac` unless explicitly enabled.
- **Custom validator errors fail open**: When an external `CustomValidator` returns `Verdict::Unknown`, emit `FindingFlags::UNVERIFIED_PLUGIN_ERROR` when `confidence >= report_threshold` rather than silently dropping detections.
- **External OpenSpec store**: Never create or edit a local `openspec/` directory inside this repository; OpenSpec artifacts live in the external `ads-plans` store (`--store ads-plans`).
- **Commit & PR hygiene**: Author commits as `StellaLupus <soulofpain.k@gmail.com>`. Never include `Co-Authored-By` or AI attribution trailers/banners in commit messages or PR descriptions. Keep machine-local files (`.agents/mcp_config.json`, local `ads-plans` symlinks, `.llm-loop*`, caches) untracked.
- **Protected guardrails**: Do not modify `scripts/check.sh`, `.github/workflows/`, `.github/CODEOWNERS`, `.agents/hooks*`, `REVIEW.md`, or `deny.toml` unless the maintainer explicitly asks for guardrail changes.

## Orchestration Conventions

- **Single interactive session**: Targeted bug fixes, design discussions, and exploratory debugging.
- **`/goal`**: Multi-step single-repo implementation with deterministic completion checks (set `AGY_STOP_CHECK=1` when running trusted code locally so the `Stop` hook enforces `scripts/check.sh`).
- **`/swarm`**: Parallel changes across independent crates/layers (e.g., L0 primitives + L2 extractors + CLI) using isolated `share` workspaces.
- **`llm-loop`**: Cross-model implementation + independent review loop for planned tasks.
- **Hosted Remote Agents (GitHub)**: Self-contained issues/PRs on feature branches using `.agents/environment.json`. Remote Agents default to `Turbo`, so GitHub Actions CI + `.github/CODEOWNERS` + branch protection on `main` are the hard merge gate.

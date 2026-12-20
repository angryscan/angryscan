#!/usr/bin/env bash
# Deterministic verification entrypoint for angryscan.
# Runs cleanly from a fresh Linux clone; used locally, by llm-loop, by the
# Antigravity Stop hook, and by GitHub Actions CI.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_SPECS=1
RUN_DENY=1
RUN_RELEASE_ABI=0

for arg in "$@"; do
  case "$arg" in
    --release-abi) RUN_RELEASE_ABI=1 ;;
    --skip-specs) RUN_SPECS=0 ;;
    --skip-deny) RUN_DENY=0 ;;
    -h|--help)
      echo "Usage: bash scripts/check.sh [--release-abi] [--skip-specs] [--skip-deny]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}"

CHECK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/ads-check.XXXXXX")"
CURRENT_STAGE="init"

cleanup() {
  rm -rf "$CHECK_TMP"
}

on_err() {
  local rc=$?
  echo "" >&2
  echo "=== CHECK FAILED (exit $rc) at stage: $CURRENT_STAGE ===" >&2
  exit "$rc"
}

trap cleanup EXIT
trap on_err ERR

stage() {
  CURRENT_STAGE="$1"
  echo "==> [$CURRENT_STAGE]"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required tool '$1' not found in PATH" >&2
    exit 1
  fi
}

require_cmd cargo
require_cmd rustc

if [ "$RUN_SPECS" -eq 1 ]; then
  stage "Normative contracts (WIT, C11 headers, JSON schemas)"
  require_cmd wasm-tools
  require_cmd cc
  require_cmd python3

  wasm-tools component wit spec/wit >/dev/null
  wasm-tools component wit spec/wit-v1_2 >/dev/null

  cc -std=c11 -Wall -Wextra -Werror -I spec/c -c spec/c/smoke_check.c -o "$CHECK_TMP/ads_smoke_check.o"
  cc -std=c11 -Wall -Wextra -Werror -DADS_SMOKE_REVERSE_ORDER -I spec/c -c spec/c/smoke_check.c -o "$CHECK_TMP/ads_smoke_check_reverse.o"
  cc -std=c11 -Wall -Wextra -Werror -x c -I spec/c -c - -o "$CHECK_TMP/ads_plugin_only.o" <<< '#include "ads_plugin.h"'
  cc -std=c11 -Wall -Wextra -Werror -x c -I spec/c -c - -o "$CHECK_TMP/ads_angryscan_only.o" <<< '#include "angryscan.h"'

  python3 -m json.tool spec/schema/detector.schema.json >/dev/null
  python3 -m json.tool spec/schema/module.schema.json >/dev/null
  python3 -m json.tool spec/schema/registry-index.schema.json >/dev/null
fi

if [ "$RUN_DENY" -eq 1 ]; then
  stage "License & dependency gate (cargo-deny)"
  require_cmd cargo-deny
  cargo deny check --hide-inclusion-graph licenses bans
fi

stage "Formatting (rustfmt)"
cargo fmt --all -- --check

stage "Dependency tree invariants (L0/L1/C-ABI/ads-pack/ads-reveal)"
if cargo tree -e normal,build -p ads-engine-rust -p ads-detect -p ads-capi -p ads-capi-detect \
  | grep -E '(^|[^a-zA-Z0-9_-])(tokio|rayon|wasmtime|rusqlite|zstd-sys) v'; then
  echo "ERROR: forbidden runtime/C dependency found in ads-engine-rust/ads-detect/ads-capi/ads-capi-detect" >&2
  exit 1
fi

if cargo tree -e normal,build -p ads-pack --no-default-features \
  | grep -E '(^|[^a-zA-Z0-9_-])(tokio|rayon|wasmtime|rusqlite|zstd-sys|reqwest|hyper|http|clap) v'; then
  echo "ERROR: forbidden dependency found in ads-pack --no-default-features" >&2
  exit 1
fi

if cargo tree -e normal,build -p ads-reveal \
  | grep -E '(^|[^a-zA-Z0-9_-])(libdbus-sys|openssl-sys|tokio) v'; then
  echo "ERROR: forbidden dependency found in ads-reveal" >&2
  exit 1
fi

stage "Clippy (workspace, ads-pack compiler, C-ABI ffi-test-hooks)"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p ads-pack --all-targets --features compiler -- -D warnings
cargo clippy -p ads-capi-detect -p ads-capi --all-targets --features ffi-test-hooks -- -D warnings

stage "Tests (workspace, ads-pack compiler, C-ABI & C11 suites)"
if command -v cargo-nextest >/dev/null 2>&1; then
  NEXTEST_ARGS=(--hide-progress-bar --status-level=fail --final-status-level=fail --failure-output=final)
  cargo nextest run "${NEXTEST_ARGS[@]}" --workspace
  cargo nextest run "${NEXTEST_ARGS[@]}" -p ads-pack --features compiler
  cargo nextest run "${NEXTEST_ARGS[@]}" -p ads-capi-detect -p ads-capi --features ffi-test-hooks
  cargo nextest run "${NEXTEST_ARGS[@]}" -p ads-capi-detect --test c11_detect
  cargo nextest run "${NEXTEST_ARGS[@]}" -p ads-capi --test c11_full
  cargo nextest run "${NEXTEST_ARGS[@]}" -p ads-capi-detect --test c11_detect --features ffi-test-hooks
  cargo nextest run "${NEXTEST_ARGS[@]}" -p ads-capi --test c11_full --features ffi-test-hooks
else
  cargo test --workspace
  cargo test -p ads-pack --features compiler
  cargo test -p ads-capi-detect -p ads-capi --features ffi-test-hooks
  cargo test -p ads-capi-detect --test c11_detect
  cargo test -p ads-capi --test c11_full
  cargo test -p ads-capi-detect --test c11_detect --features ffi-test-hooks
  cargo test -p ads-capi --test c11_full --features ffi-test-hooks
fi

if [ "$RUN_RELEASE_ABI" -eq 1 ]; then
  stage "Release cdylib build & exported symbol audit (nm -D)"
  require_cmd nm
  cargo build --release -p ads-capi-detect -p ads-capi
  for lib in target/release/libangryscan.so target/release/libangryscan_detect.so; do
    syms="$(nm -D --defined-only "$lib" | awk '{print $NF}')"
    if printf '%s\n' "$syms" | grep -qx "ads_test_trigger_panic"; then
      echo "ERROR: ads_test_trigger_panic must not exist in release $lib" >&2
      exit 1
    fi
    bad="$(printf '%s\n' "$syms" | grep -Ev '^(ads_|_init$|_fini$|__bss_start$|_edata$|_end$)' || true)"
    if [ -n "$bad" ]; then
      echo "ERROR: unexpected exported symbols in $lib:" >&2
      echo "$bad" >&2
      exit 1
    fi
    for sym in ads_abi_version ads_pack_id ads_pack_detector_meta; do
      if ! printf '%s\n' "$syms" | grep -qx "$sym"; then
        echo "ERROR: missing $sym in $lib" >&2
        exit 1
      fi
    done
    if [ "$lib" = "target/release/libangryscan.so" ]; then
      for sym in ads_plan_new_multi ads_scan_text_ex ads_scan_record_ex; do
        if ! printf '%s\n' "$syms" | grep -qx "$sym"; then
          echo "ERROR: missing $sym in $lib" >&2
          exit 1
        fi
      done
    fi
  done
fi

echo "==> ALL CHECKS PASSED"

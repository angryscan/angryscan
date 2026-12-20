---
name: verify
description: >-
  End-to-end verification of angryscan from a fresh checkout: runs scripts/check.sh,
  exercises the real angryscan CLI (workspace init, Ed25519 keygen, signed .adspack
  build/inspect/scan), and proves an intentional signature-mismatch error case fails
  as expected.
---

# Verify `angryscan` End-to-End

Run this procedure before opening a PR or declaring a non-trivial task complete. Every step works from a fresh clone with zero external fixtures or secrets.

## 1. Deterministic Check Gate

Run the repository check script (contracts, licenses, fmt, dependency invariants, clippy, unit/integration/C11 tests):

```bash
bash scripts/check.sh
```

When touching `crates/ads-capi*` or `spec/c/`, also run the release cdylib exported-symbol audit:

```bash
bash scripts/check.sh --release-abi
```

## 2. Real CLI End-to-End Smoke Test (Happy Path + Intentional Error)

Build and exercise the `angryscan` binary inside an isolated temporary directory:

```bash
set -euo pipefail
cargo build -p ads-cli
BIN="./target/debug/angryscan"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ads-verify.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# 2a. Initialize and validate a fresh workspace
"$BIN" --workspace "$TMP/ws" config init
"$BIN" --workspace "$TMP/ws" config validate

# 2b. Create a minimal self-contained synthetic detector pack and sign it
mkdir -p "$TMP/pack-src/detectors" "$TMP/pack-src/locales"
cat > "$TMP/pack-src/pack.toml" <<'EOF'
pack_id = "smoke"
pack_version = "0.1.0"
EOF
cat > "$TMP/pack-src/locales/en.ftl" <<'EOF'
detector-sec-api-token-name = Synthetic API Token
detector-sec-api-token-description = Synthetic token detector for CLI verification
EOF
cat > "$TMP/pack-src/locales/ru.ftl" <<'EOF'
detector-sec-api-token-name = Синтетический API-токен
detector-sec-api-token-description = Синтетический детектор токенов для проверки CLI
EOF
cat > "$TMP/pack-src/detectors/sec_api_token.yaml" <<'EOF'
key: "sec.api_token"
version: "1.0.0"
severity: "high"
category: "secret"
pattern: 'TOK-[A-Z0-9]{8}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators:
  - ShannonEntropy:
      min_bits_per_char: 2.5
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "PreserveFormat"
  keep_first: 4
  keep_last: 2
  mask_char: "*"
tests:
  tp:
    - text: "TOK-A1B2C3D4"
  fp:
    - text: "TOK-11111111"
EOF

"$BIN" pack keygen --signing-key-out "$TMP/dev.key" --pubkey-out "$TMP/dev.pub"
"$BIN" pack keygen --signing-key-out "$TMP/wrong.key" --pubkey-out "$TMP/wrong.pub"
"$BIN" pack build \
  --dir "$TMP/pack-src" \
  --out "$TMP/smoke.adspack" \
  --signing-key "$TMP/dev.key"

# 2c. Verify and inspect the signed pack with the matching public key
"$BIN" pack inspect "$TMP/smoke.adspack" --pubkey "$TMP/dev.pub" --format json >/dev/null

# 2d. Run a real scan over a synthetic file (never real PII) and confirm detection
printf 'synthetic token TOK-A1B2C3D4 for smoke test\n' > "$TMP/sample.txt"
"$BIN" --workspace "$TMP/ws" scan "$TMP/sample.txt" \
  --packs "$TMP/smoke.adspack" \
  --pubkey "$TMP/dev.pub" \
  --json > "$TMP/scan.json"
python3 - "$TMP/scan.json" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data.get("status") == "Completed", f"Unexpected scan status: {data}"
assert data.get("total_occurrences", 0) >= 1, f"Expected finding in scan output: {data}"
assert data.get("affected_objects", 0) == 1, f"Expected 1 affected object: {data}"
PYEOF

# 2e. Intentional error case: signature verification MUST reject wrong public key
if "$BIN" pack inspect "$TMP/smoke.adspack" --pubkey "$TMP/wrong.pub" >/dev/null 2>&1; then
  echo "ERROR: pack inspect unexpectedly succeeded with wrong public key" >&2
  exit 1
fi

echo "E2E CLI verify passed (happy path + intentional wrong-pubkey rejection)."
```

## 3. Cleanliness Check

Confirm no temporary artifacts or untracked junk remain in the working tree:

```bash
git status -sb
```

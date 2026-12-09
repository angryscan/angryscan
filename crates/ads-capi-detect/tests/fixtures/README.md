# C-ABI Test Fixture Pack

Committed `.adspack` fixture (`fixture.adspack`) and Ed25519 public key (`fixture.pub`) used by the `ads-capi-detect` and `ads-capi` C11 integration tests without requiring `ads-pack[compiler]` in `dev-dependencies`.

## Detectors Included

1. `card.pan` (`DetectorId(0)` in both `Pack` and `Plan`): PAN with `BinTableLookup` + `Luhn`, `Digit` boundary, `PreserveFormat(4, 4, '*')`.
2. `custom.corp_id` (`DetectorId(1)` in both `Pack` and `Plan`): `NotDegenerate` + `CustomValidator` (`ADS_VERDICT_UNKNOWN` / `ADS_FLAG_UNVERIFIED_PLUGIN_ERROR` when no plugin host is attached).
3. `ru.inn.12` (`DetectorId(2)` in both `Pack` and `Plan`): 12-digit Russian INN with dual `WeightedMod`, `prior = -3.0`, `pattern_llr = -0.5`, `report_threshold = 0.70`, `field_weights = { inn: 4.5 }`.
4. `ru.passport.pcre2` (`DetectorId(3)` in `Pack`, skipped in `Plan`): requires `["pcre2"]` capability (`max_match_bytes = 32`), verifying `Plan` capability filtering and `ADS_ERR_UNSUPPORTED_DIALECT` in `ads_export_pattern` / `ads_refine_span`.
5. `sec.api_token` (`DetectorId(4)` in `Pack`, `DetectorId(3)` in `Plan`): verifies `detector_id` renumbering between `Pack` and `Plan` when `ru.passport.pcre2` is skipped.

## Rebuilding the Fixture

```bash
cargo run --offline -p ads-pack --features compiler --bin ads-pack-dev -- build \
  --dir crates/ads-capi-detect/tests/fixtures/src \
  --ephemeral-dev-key \
  --pubkey-out crates/ads-capi-detect/tests/fixtures/fixture.pub \
  --out crates/ads-capi-detect/tests/fixtures/fixture.adspack
```

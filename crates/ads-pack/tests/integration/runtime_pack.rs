use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{
    ADSPACK_MAGIC, AnchorGroup, CURRENT_ENGINE_ABI, KeyError, OverlayDiagnostic, OverlayResolver,
    Pack, PackError, PackLoadLimits, PackSourceKind, RecognizerSpec, ScoringConfig, TokenAlphabet,
    TokenRule, TrustStore, builtin_pubkey, builtin_pubkeys, compute_pack_key_id, detector_ftl_slug,
    parse_pubkey_hex, parse_pubkeys_text,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_types::{DetectorId, MAX_DETECTORS, Normalizer, Severity};
use ads_validate::{BinTable, DictionaryProvider, InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use semver::Version;

fn signing_key_from_byte(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn pack_cbor_detector(
    key: &str,
    version: &str,
    pattern: &str,
    capabilities_required: &[&str],
    max_match_bytes: Option<u64>,
    normalizer_version: u64,
    validators: &[ValidatorSpec],
) -> ciborium::Value {
    let caps: Vec<ciborium::Value> = capabilities_required
        .iter()
        .map(|s| ciborium::Value::Text((*s).to_owned()))
        .collect();
    let validators_val = ciborium::Value::serialized(&validators.to_vec()).unwrap();
    let boundary_val =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap();
    let mask_val = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::PreserveFormat,
        keep_first: 4,
        keep_last: 4,
        mask_char: '*',
    })
    .unwrap();
    let max_mb_val = match max_match_bytes {
        Some(n) => ciborium::Value::Integer(n.into()),
        None => ciborium::Value::Null,
    };

    cbor!({
        "key" => key,
        "version" => version,
        "severity" => "high",
        "category" => "pii",
        "pattern" => pattern,
        "capabilities_required" => caps,
        "max_match_bytes" => max_mb_val,
        "boundary" => boundary_val,
        "normalizer" => "DigitsOnly",
        "normalizer_version" => normalizer_version,
        "validators" => validators_val,
        "scoring" => {
            "prior" => -2.0,
            "report_threshold" => 0.7,
            "pattern_llr" => 1.5,
            "field_weights" => { "pan" => 3.0 },
            "context_weights" => { "card" => 1.5 },
            "left_ctx" => 64,
            "right_ctx" => 64
        },
        "mask_default" => mask_val
    })
    .unwrap()
}

fn build_cbor_payload(
    pack_version: &str,
    detectors: &[ciborium::Value],
    dictionaries: &InMemoryDictionaryProvider,
    locales: &BTreeMap<&str, &str>,
) -> Vec<u8> {
    let dict_val = ciborium::Value::serialized(dictionaries).unwrap();
    let locales_val = ciborium::Value::serialized(locales).unwrap();
    let payload = cbor!({
        "pack_version" => pack_version,
        "detectors" => detectors,
        "dictionaries" => dict_val,
        "locales" => locales_val
    })
    .unwrap();
    let mut out = Vec::new();
    ciborium::into_writer(&payload, &mut out).unwrap();
    out
}

fn sign_adspack_container(
    sk: &SigningKey,
    header_ext: &[u8],
    flags: u32,
    uncompressed_len_override: Option<u64>,
    compressed_len_override: Option<u64>,
    compressed_payload: &[u8],
    uncompressed_len_actual: u64,
) -> Vec<u8> {
    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let header_len = u32::try_from(64 + header_ext.len()).unwrap();
    let uncompressed_len = uncompressed_len_override.unwrap_or(uncompressed_len_actual);
    let compressed_len = compressed_len_override.unwrap_or(compressed_payload.len() as u64);

    let mut header = Vec::with_capacity(64 + header_ext.len());
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&header_len.to_le_bytes());
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&uncompressed_len.to_le_bytes());
    header.extend_from_slice(&compressed_len.to_le_bytes());
    header.extend_from_slice(header_ext);

    let mut signed_msg = Vec::with_capacity(header.len() + compressed_payload.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(compressed_payload);
    let sig = sk.sign(&signed_msg);

    let mut out = Vec::with_capacity(header.len() + 64 + compressed_payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(compressed_payload);
    out
}

fn build_signed_pack_bytes(
    sk: &SigningKey,
    pack_version: &str,
    detectors: &[ciborium::Value],
    dictionaries: &InMemoryDictionaryProvider,
    locales: &BTreeMap<&str, &str>,
) -> Vec<u8> {
    let cbor = build_cbor_payload(pack_version, detectors, dictionaries, locales);
    let compressed = compress_to_vec(cbor.as_slice(), CompressionLevel::Fastest);
    sign_adspack_container(sk, &[], 0, None, None, &compressed, cbor.len() as u64)
}

#[test]
fn valid_pack_roundtrip_deterministic_ids_and_fluent_localization() {
    let sk = signing_key_from_byte(7);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_bin_table("card_bins", BinTable::from_entries(["427638", "546938"]));

    let mut locales = BTreeMap::new();
    locales.insert(
        "en",
        "card-title = Bank Card\ngreeting = Hello, { $name }!\n",
    );
    locales.insert("ru", "card-title = Банковская карта\n");

    // Deliberately unsorted input order: zeta first, alpha second.
    let d_zeta = pack_cbor_detector("zeta.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let d_alpha = pack_cbor_detector(
        "alpha.card",
        "1.2.3",
        r"\d{16}",
        &[],
        None,
        1,
        &[
            ValidatorSpec::BinTableLookup {
                dict_ref: "card_bins".to_owned(),
                prefix_lens: None,
            },
            ValidatorSpec::Luhn,
        ],
    );

    let bytes = build_signed_pack_bytes(&sk, "2.0.0", &[d_zeta, d_alpha], &dicts, &locales);
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    assert_eq!(pack.pack_version(), &Version::new(2, 0, 0));
    assert_eq!(pack.detector_count(), 2);
    assert_eq!(pack.find_detector("alpha.card"), Some(DetectorId(0)));
    assert_eq!(pack.find_detector("zeta.inn"), Some(DetectorId(1)));
    assert_eq!(pack.find_detector("missing"), None);

    let alpha = pack.detector(DetectorId(0)).unwrap();
    assert_eq!(alpha.key, "alpha.card");
    assert_eq!(alpha.normalizer, Normalizer::DigitsOnly);
    assert_eq!(alpha.severity, Severity::High);
    assert!(
        pack.dictionaries()
            .bin_table("card_bins")
            .unwrap()
            .contains(b"427638")
    );

    assert_eq!(
        pack.localize("ru", "card-title").as_deref(),
        Some("Банковская карта")
    );
    assert_eq!(
        pack.localize("en", "card-title").as_deref(),
        Some("Bank Card")
    );
    // Fallback from "ru" (missing "greeting") or unknown locale "de" to "en"
    assert_eq!(
        pack.localize("de", "card-title").as_deref(),
        Some("Bank Card")
    );
    assert!(pack.localize("ru", "greeting").unwrap().contains("Hello"));
    assert_eq!(pack.localize("en", "nonexistent"), None);
}

#[test]
fn load_file_works_and_returns_io_error_on_missing() {
    let sk = signing_key_from_byte(11);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.adspack");
    std::fs::write(&path, &bytes).unwrap();

    let pack = Pack::load_file(&path, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(pack.detector_count(), 1);

    let err = Pack::load_file(
        dir.path().join("missing.adspack"),
        &trust,
        &PackLoadLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, PackError::Io(_)));

    // Oversized file relative to PackLoadLimits must fail via load_file without unbounded read
    let small_limits = PackLoadLimits {
        max_compressed_pack_bytes: 16,
        ..PackLoadLimits::default()
    };
    let too_big_err = Pack::load_file(&path, &trust, &small_limits).unwrap_err();
    assert!(matches!(too_big_err, PackError::PackTooLarge { .. }));

    // Trailing bytes on disk must return TrailingBytes even when exceeding container length
    let trailing_path = dir.path().join("trailing.adspack");
    let mut with_trailing = bytes;
    with_trailing.extend_from_slice(&[0xAA; 128]);
    std::fs::write(&trailing_path, &with_trailing).unwrap();
    let trailing_err =
        Pack::load_file(&trailing_path, &trust, &PackLoadLimits::default()).unwrap_err();
    assert!(matches!(trailing_err, PackError::TrailingBytes));
}

#[test]
fn canonicalizes_locale_tags_and_rejects_duplicate_canonical_locales() {
    let sk = signing_key_from_byte(15);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);

    // Non-canonical "EN" in payload should canonicalize to "en" and resolve "en" / "EN" / "fr" fallback
    let mut locales = BTreeMap::new();
    locales.insert("EN", "msg = Hello\n");
    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        std::slice::from_ref(&det),
        &InMemoryDictionaryProvider::default(),
        &locales,
    );
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(pack.locales(), vec!["en"]);
    assert_eq!(pack.localize("EN", "msg").as_deref(), Some("Hello"));
    assert_eq!(pack.localize("en", "msg").as_deref(), Some("Hello"));
    assert_eq!(pack.localize("fr", "msg").as_deref(), Some("Hello"));

    // Duplicate canonical locales ("en" and "EN") must fail with CorruptCbor
    let mut dup_locales = BTreeMap::new();
    dup_locales.insert("en", "msg = One\n");
    dup_locales.insert("EN", "msg = Two\n");
    let dup_bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &dup_locales,
    );
    let err = Pack::from_bytes(&dup_bytes, &trust, &PackLoadLimits::default()).unwrap_err();
    assert!(matches!(err, PackError::CorruptCbor(_)));
}

#[test]
fn pre_decompression_header_and_limit_errors() {
    let sk = signing_key_from_byte(3);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let valid = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );

    // 1. Truncated (< 64 bytes)
    let err = Pack::from_bytes(&valid[..63], &trust, &PackLoadLimits::default()).unwrap_err();
    assert!(matches!(err, PackError::Truncated));

    // 2. Wrong magic -> MalformedHeader
    let mut bad_magic = valid.clone();
    bad_magic[0..5].copy_from_slice(b"NOPE!");
    assert!(matches!(
        Pack::from_bytes(&bad_magic, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::MalformedHeader(_)
    ));

    // 3. header_len < 64 -> MalformedHeader
    let mut small_hdr = valid.clone();
    small_hdr[8..12].copy_from_slice(&63u32.to_le_bytes());
    assert!(matches!(
        Pack::from_bytes(&small_hdr, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::MalformedHeader(_)
    ));

    // 4. header_len > max_header_len -> MalformedHeader
    let mut big_hdr = valid.clone();
    big_hdr[8..12].copy_from_slice(&(65 * 1024u32).to_le_bytes());
    assert!(matches!(
        Pack::from_bytes(&big_hdr, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::MalformedHeader(_)
    ));

    // 5. flags != 0 -> UnsupportedFlags
    let mut bad_flags = valid.clone();
    bad_flags[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        Pack::from_bytes(&bad_flags, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnsupportedFlags(1)
    ));

    // 6. compressed_len > max_compressed_pack_bytes BEFORE signature / ruzstd
    // Even with unknown key_id and invalid signature, PackTooLarge must trigger first!
    let mut too_large_hdr = valid.clone();
    too_large_hdr[16..48].fill(0xAA); // unknown key_id
    too_large_hdr[56..64].copy_from_slice(&(100u64).to_le_bytes());
    let small_limits = PackLoadLimits {
        max_compressed_pack_bytes: 50,
        ..PackLoadLimits::default()
    };
    assert!(matches!(
        Pack::from_bytes(&too_large_hdr, &trust, &small_limits).unwrap_err(),
        PackError::PackTooLarge { .. }
    ));

    // 7. Truncated payload (< expected_total)
    assert!(matches!(
        Pack::from_bytes(
            &valid[..valid.len() - 1],
            &trust,
            &PackLoadLimits::default()
        )
        .unwrap_err(),
        PackError::Truncated
    ));

    // 8. Trailing bytes (> expected_total)
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert!(matches!(
        Pack::from_bytes(&trailing, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::TrailingBytes
    ));
}

#[test]
fn unknown_key_and_invalid_signature_checked_before_ruzstd() {
    let sk = signing_key_from_byte(5);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    // Non-zstd garbage payload! If ruzstd were ever called, it would fail with CorruptCbor,
    // NOT UnknownSigningKey / InvalidSignature.
    let garbage_payload = b"NOT_A_ZSTD_STREAM_AT_ALL_1234567890";

    // Unknown signing key (valid signature by untrusted key, garbage zstd)
    let untrusted_sk = signing_key_from_byte(99);
    let untrusted_blob =
        sign_adspack_container(&untrusted_sk, &[], 0, None, None, garbage_payload, 10);
    assert!(matches!(
        Pack::from_bytes(&untrusted_blob, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnknownSigningKey(_)
    ));

    // Known key, valid container over garbage payload, flip 1 byte in payload -> InvalidSignature before ruzstd!
    let mut signed_garbage = sign_adspack_container(&sk, &[], 0, None, None, garbage_payload, 10);
    let last = signed_garbage.len() - 1;
    signed_garbage[last] ^= 0xFF;
    assert!(matches!(
        Pack::from_bytes(&signed_garbage, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::InvalidSignature
    ));
}

#[test]
fn decompression_limits_length_mismatch_and_cbor_validation_errors() {
    let sk = signing_key_from_byte(12);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    // Decompressed limit exceeded during streaming ruzstd
    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let cbor = build_cbor_payload(
        "1.0.0",
        std::slice::from_ref(&det),
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let compressed = compress_to_vec(cbor.as_slice(), CompressionLevel::Fastest);
    // Even if header lies about uncompressed_len = 10, streaming limit catches it!
    let signed_bomb = sign_adspack_container(&sk, &[], 0, Some(10), None, &compressed, 10);
    let tiny_decomp_limit = PackLoadLimits {
        max_decompressed_pack_bytes: 32,
        ..PackLoadLimits::default()
    };
    assert!(matches!(
        Pack::from_bytes(&signed_bomb, &trust, &tiny_decomp_limit).unwrap_err(),
        PackError::PackTooLarge { .. }
    ));

    // LengthMismatch when uncompressed_len != actual decompressed length
    let wrong_len = sign_adspack_container(
        &sk,
        &[],
        0,
        Some(cbor.len() as u64 + 1),
        None,
        &compressed,
        0,
    );
    assert!(matches!(
        Pack::from_bytes(&wrong_len, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::LengthMismatch { .. }
    ));

    // DuplicateDetectorKey
    let dup = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det.clone(), det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    assert!(matches!(
        Pack::from_bytes(&dup, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::DuplicateDetectorKey(ref k) if k == "ru.inn"
    ));

    // normalizer_version != 1 -> CorruptCbor
    let bad_norm = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 2, &[]);
    let bad_norm_bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[bad_norm],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    assert!(matches!(
        Pack::from_bytes(&bad_norm_bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(_)
    ));

    // Corrupt CBOR bytes
    let garbage_cbor = b"\xff\xff\xffnot_cbor";
    let compressed_bad = compress_to_vec(garbage_cbor.as_slice(), CompressionLevel::Fastest);
    let bad_cbor_pack = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &compressed_bad,
        garbage_cbor.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&bad_cbor_pack, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(_)
    ));
}

#[test]
fn too_many_detectors_rejected() {
    let sk = signing_key_from_byte(21);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    // Build 65_536 minimal detectors (> MAX_DETECTORS = 65_535)
    let mut detectors = Vec::with_capacity(MAX_DETECTORS + 1);
    for i in 0..=MAX_DETECTORS {
        detectors.push(pack_cbor_detector(
            &format!("d.{i:05}"),
            "1.0.0",
            "a",
            &[],
            None,
            1,
            &[],
        ));
    }
    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &detectors,
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let err = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap_err();
    assert!(matches!(
        err,
        PackError::TooManyDetectors { count, max } if count == MAX_DETECTORS + 1 && max == MAX_DETECTORS
    ));
}

fn build_overlay_fixture_packs(sk: &SigningKey, trust: &TrustStore) -> (Arc<Pack>, Arc<Pack>) {
    let mut builtin_dicts = InMemoryDictionaryProvider::new();
    builtin_dicts.insert_bin_table("bins", BinTable::from_entries(["111111"]));
    let builtin_bytes = build_signed_pack_bytes(
        sk,
        "1.0.0",
        &[
            pack_cbor_detector("ru.passport", "1.0.0", r"\d{10}", &[], None, 1, &[]),
            pack_cbor_detector(
                "card.pan",
                "1.0.0",
                r"\d{16}",
                &[],
                None,
                1,
                &[ValidatorSpec::BinTableLookup {
                    dict_ref: "bins".to_owned(),
                    prefix_lens: None,
                }],
            ),
        ],
        &builtin_dicts,
        &BTreeMap::new(),
    );
    let builtin_pack =
        Arc::new(Pack::from_bytes(&builtin_bytes, trust, &PackLoadLimits::default()).unwrap());

    let mut ext_dicts = InMemoryDictionaryProvider::new();
    ext_dicts.insert_bin_table("bins", BinTable::from_entries(["427638"]));
    let ext_bytes = build_signed_pack_bytes(
        sk,
        "1.1.0",
        &[
            pack_cbor_detector(
                "ru.passport",
                "1.1.0",
                r"(?<=паспорт\s)\d{10}",
                &["pcre2"],
                Some(64),
                1,
                &[],
            ),
            pack_cbor_detector(
                "card.pan",
                "1.0.0",
                r"\d{16}",
                &[],
                None,
                1,
                &[ValidatorSpec::BinTableLookup {
                    dict_ref: "bins".to_owned(),
                    prefix_lens: None,
                }],
            ),
        ],
        &ext_dicts,
        &BTreeMap::new(),
    );
    let ext_pack =
        Arc::new(Pack::from_bytes(&ext_bytes, trust, &PackLoadLimits::default()).unwrap());

    (builtin_pack, ext_pack)
}

#[test]
fn capability_aware_semver_overlay_resolution() {
    let sk = signing_key_from_byte(33);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();
    let (builtin_pack, ext_pack) = build_overlay_fixture_packs(&sk, &trust);

    // Host WITHOUT pcre2 capability
    let catalog = OverlayResolver::resolve(
        [
            (PackSourceKind::Builtin, Arc::clone(&builtin_pack)),
            (PackSourceKind::External, Arc::clone(&ext_pack)),
        ],
        &BTreeSet::new(),
    )
    .unwrap();

    assert_eq!(catalog.detector_count(), 2);
    // Sorted by key: card.pan -> 0, ru.passport -> 1
    let card_id = catalog.find_detector("card.pan").unwrap();
    let pass_id = catalog.find_detector("ru.passport").unwrap();
    assert_eq!(card_id, DetectorId(0));
    assert_eq!(pass_id, DetectorId(1));

    let card = catalog.detector(card_id).unwrap();
    assert_eq!(card.source, PackSourceKind::External);
    assert_eq!(card.detector.id, DetectorId(0));
    // Dictionary bound to winning External pack!
    assert!(
        card.dictionaries()
            .bin_table("bins")
            .unwrap()
            .contains(b"427638")
    );
    assert!(
        !card
            .dictionaries()
            .bin_table("bins")
            .unwrap()
            .contains(b"111111")
    );

    let passport = catalog.detector(pass_id).unwrap();
    assert_eq!(passport.source, PackSourceKind::Builtin);
    assert_eq!(passport.detector.version, Version::new(1, 0, 0));

    assert_eq!(
        catalog.diagnostics(),
        &[OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities {
            detector_key: "ru.passport".to_owned(),
            version: Version::new(1, 1, 0),
            missing_capabilities: vec!["pcre2".to_owned()],
            source: PackSourceKind::External,
        }]
    );

    // Host WITH pcre2 capability -> upgrades ru.passport to 1.1.0 with zero diagnostics
    let mut caps = BTreeSet::new();
    caps.insert("pcre2".to_owned());
    let catalog_pcre2 = OverlayResolver::resolve(
        [
            (PackSourceKind::Builtin, builtin_pack),
            (PackSourceKind::External, ext_pack),
        ],
        &caps,
    )
    .unwrap();
    let pass_pcre2 = catalog_pcre2.detector(pass_id).unwrap();
    assert_eq!(pass_pcre2.detector.version, Version::new(1, 1, 0));
    assert_eq!(pass_pcre2.source, PackSourceKind::External);
    assert_eq!(catalog_pcre2.diagnostics(), []);
}

#[test]
fn parse_pubkey_hex_accepts_optional_crlf_and_rejects_invalid() {
    let raw = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(parse_pubkey_hex(raw).is_ok());
    assert!(parse_pubkey_hex(&format!("{raw}\n")).is_ok());
    assert!(parse_pubkey_hex(&format!("{raw}\r\n")).is_ok());
    assert!(parse_pubkey_hex(&format!("{raw}\n\n")).is_err());
    assert!(parse_pubkey_hex("abcd").is_err());
}

#[test]
fn parse_pubkeys_text_supports_multi_key_delimiters_comments_dedup_and_rejects_empty_or_invalid() {
    let sk1 = signing_key_from_byte(61);
    let sk2 = signing_key_from_byte(62);
    let sk3 = signing_key_from_byte(63);
    let pk1 = *sk1.verifying_key().as_bytes();
    let pk2 = *sk2.verifying_key().as_bytes();
    let pk3 = *sk3.verifying_key().as_bytes();
    let hex1 = hex::encode(pk1);
    let hex2 = hex::encode(pk2);
    let hex3 = hex::encode(pk3);

    // Single key with trailing newline
    assert_eq!(parse_pubkeys_text(&format!("{hex1}\n")).unwrap(), vec![pk1]);

    // Multiple keys separated by \n, \r\n, comma, semicolon, spaces, tabs, with # comments and duplicates
    let multi = format!(
        "# trusted keys\r\n   # indented comment\n{hex1} # primary key\n{hex2}, {hex3}; {hex1}\t{hex2}\r\n\n"
    );
    assert_eq!(parse_pubkeys_text(&multi).unwrap(), vec![pk1, pk2, pk3]);

    // Empty or comments/whitespace-only input must fail explicitly
    assert!(matches!(
        parse_pubkeys_text(""),
        Err(KeyError::EmptyKeyList)
    ));
    assert!(matches!(
        parse_pubkeys_text("   \n\t\r\n"),
        Err(KeyError::EmptyKeyList)
    ));
    assert!(matches!(
        parse_pubkeys_text("# just a comment\n   # another comment\n"),
        Err(KeyError::EmptyKeyList)
    ));

    // Invalid token length, invalid hex, and invalid Ed25519 point must fail
    assert!(matches!(
        parse_pubkeys_text(&format!("{hex1}\nabcd\n")),
        Err(KeyError::InvalidLength(4))
    ));
    assert!(matches!(
        parse_pubkeys_text(&format!("{hex1}, {}", "z".repeat(64))),
        Err(KeyError::InvalidHex)
    ));
    let invalid_point = (0u8..=255)
        .map(|b| [b; 32])
        .find(|cand| ed25519_dalek::VerifyingKey::from_bytes(cand).is_err())
        .expect("expected at least one non-curve 32-byte pattern");
    assert!(matches!(
        parse_pubkeys_text(&hex::encode(invalid_point)),
        Err(KeyError::InvalidEd25519Key)
    ));
}

#[test]
fn trust_store_multi_key_verifies_different_signers_and_rejects_unknown_key() {
    let sk1 = signing_key_from_byte(71);
    let sk2 = signing_key_from_byte(72);
    let sk3_unknown = signing_key_from_byte(73);

    let pk1 = *sk1.verifying_key().as_bytes();
    let pk2 = *sk2.verifying_key().as_bytes();
    let trust = TrustStore::new(false, &[pk1, pk2]).unwrap();
    assert_eq!(trust.len(), 2);

    let det1 = pack_cbor_detector("pack.one", "1.0.0", r"\d{6}", &[], None, 1, &[]);
    let det2 = pack_cbor_detector("pack.two", "1.0.0", r"\d{8}", &[], None, 1, &[]);
    let det3 = pack_cbor_detector("pack.three", "1.0.0", r"\d{10}", &[], None, 1, &[]);

    let pack1_bytes = build_signed_pack_bytes(
        &sk1,
        "1.0.0",
        &[det1],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let pack2_bytes = build_signed_pack_bytes(
        &sk2,
        "1.0.0",
        &[det2],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let pack3_bytes = build_signed_pack_bytes(
        &sk3_unknown,
        "1.0.0",
        &[det3],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );

    let loaded1 = Pack::from_bytes(&pack1_bytes, &trust, &PackLoadLimits::default()).unwrap();
    let loaded2 = Pack::from_bytes(&pack2_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(loaded1.detector_count(), 1);
    assert_eq!(loaded2.detector_count(), 1);

    let err = Pack::from_bytes(&pack3_bytes, &trust, &PackLoadLimits::default()).unwrap_err();
    assert!(matches!(err, PackError::UnknownSigningKey(_)));

    // Compatibility check: builtin_pubkey() matches first entry of builtin_pubkeys()
    assert_eq!(builtin_pubkey(), builtin_pubkeys().into_iter().next());
    assert_eq!(TrustStore::builtin().len(), builtin_pubkeys().len());
}

#[test]
fn overlay_rejects_over_max_detectors() {
    let sk = signing_key_from_byte(44);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    // Two valid packs with 40_000 disjoint detectors each -> 80_000 > 65_535
    let mut dets_a = Vec::with_capacity(40_000);
    let mut dets_b = Vec::with_capacity(40_000);
    for i in 0..40_000 {
        dets_a.push(pack_cbor_detector(
            &format!("a.{i:05}"),
            "1.0.0",
            "a",
            &[],
            None,
            1,
            &[],
        ));
        dets_b.push(pack_cbor_detector(
            &format!("b.{i:05}"),
            "1.0.0",
            "b",
            &[],
            None,
            1,
            &[],
        ));
    }
    let pack_a = Arc::new(
        Pack::from_bytes(
            &build_signed_pack_bytes(
                &sk,
                "1.0.0",
                &dets_a,
                &InMemoryDictionaryProvider::default(),
                &BTreeMap::new(),
            ),
            &trust,
            &PackLoadLimits::default(),
        )
        .unwrap(),
    );
    let pack_b = Arc::new(
        Pack::from_bytes(
            &build_signed_pack_bytes(
                &sk,
                "1.0.0",
                &dets_b,
                &InMemoryDictionaryProvider::default(),
                &BTreeMap::new(),
            ),
            &trust,
            &PackLoadLimits::default(),
        )
        .unwrap(),
    );

    let err = OverlayResolver::resolve(
        [
            (PackSourceKind::Builtin, pack_a),
            (PackSourceKind::External, pack_b),
        ],
        &BTreeSet::new(),
    )
    .unwrap_err();
    assert!(matches!(err, PackError::TooManyDetectors { .. }));
}

#[test]
fn overlay_prefers_later_in_load_order_for_equal_source_and_semver() {
    let sk = signing_key_from_byte(45);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let mut d1 = InMemoryDictionaryProvider::new();
    d1.insert_bin_table("k", BinTable::from_entries(["111111"]));
    let p1 = Arc::new(
        Pack::from_bytes(
            &build_signed_pack_bytes(
                &sk,
                "1.0.0",
                &[pack_cbor_detector(
                    "same.key",
                    "1.0.0",
                    "a",
                    &[],
                    None,
                    1,
                    &[],
                )],
                &d1,
                &BTreeMap::new(),
            ),
            &trust,
            &PackLoadLimits::default(),
        )
        .unwrap(),
    );
    let mut d2 = InMemoryDictionaryProvider::new();
    d2.insert_bin_table("k", BinTable::from_entries(["222222"]));
    let p2 = Arc::new(
        Pack::from_bytes(
            &build_signed_pack_bytes(
                &sk,
                "1.0.0",
                &[pack_cbor_detector(
                    "same.key",
                    "1.0.0",
                    "b",
                    &[],
                    None,
                    1,
                    &[],
                )],
                &d2,
                &BTreeMap::new(),
            ),
            &trust,
            &PackLoadLimits::default(),
        )
        .unwrap(),
    );

    let cat = OverlayResolver::resolve(
        [
            (PackSourceKind::External, p1),
            (PackSourceKind::External, p2),
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    let winner = cat.detector(DetectorId(0)).unwrap();
    assert!(
        winner
            .dictionaries()
            .bin_table("k")
            .unwrap()
            .contains(b"222222")
    );
    assert!(
        !winner
            .dictionaries()
            .bin_table("k")
            .unwrap()
            .contains(b"111111")
    );
}

#[test]
fn overlay_ignores_semver_build_metadata_so_external_beats_builtin() {
    let sk = signing_key_from_byte(46);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let mut builtin_dicts = InMemoryDictionaryProvider::new();
    builtin_dicts.insert_bin_table("origin", BinTable::from_entries(["111111"]));
    let builtin_pack = Arc::new(
        Pack::from_bytes(
            &build_signed_pack_bytes(
                &sk,
                "1.0.0",
                &[pack_cbor_detector(
                    "same.key",
                    "1.0.0+z",
                    "a",
                    &[],
                    None,
                    1,
                    &[],
                )],
                &builtin_dicts,
                &BTreeMap::new(),
            ),
            &trust,
            &PackLoadLimits::default(),
        )
        .unwrap(),
    );

    let mut ext_dicts = InMemoryDictionaryProvider::new();
    ext_dicts.insert_bin_table("origin", BinTable::from_entries(["222222"]));
    let ext_pack = Arc::new(
        Pack::from_bytes(
            &build_signed_pack_bytes(
                &sk,
                "1.0.0",
                &[pack_cbor_detector(
                    "same.key",
                    "1.0.0+a",
                    "b",
                    &[],
                    None,
                    1,
                    &[],
                )],
                &ext_dicts,
                &BTreeMap::new(),
            ),
            &trust,
            &PackLoadLimits::default(),
        )
        .unwrap(),
    );

    let cat = OverlayResolver::resolve(
        [
            (PackSourceKind::Builtin, builtin_pack),
            (PackSourceKind::External, ext_pack),
        ],
        &BTreeSet::new(),
    )
    .unwrap();
    let winner = cat.detector(DetectorId(0)).unwrap();
    assert_eq!(winner.source, PackSourceKind::External);
    assert_eq!(winner.detector.version, Version::parse("1.0.0+a").unwrap());
    assert!(
        winner
            .dictionaries()
            .bin_table("origin")
            .unwrap()
            .contains(b"222222")
    );
}

#[test]
fn signed_header_uncompressed_len_exceeding_limit_returns_pack_too_large_before_decompression() {
    let sk = signing_key_from_byte(47);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let cbor = build_cbor_payload(
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let compressed = compress_to_vec(cbor.as_slice(), CompressionLevel::Fastest);

    // Declared uncompressed_len exceeds max_decompressed_pack_bytes even though the compressed stream is small.
    let limits = PackLoadLimits {
        max_decompressed_pack_bytes: 1024,
        ..PackLoadLimits::default()
    };
    let declared_too_large = 2048u64;
    let signed_pack = sign_adspack_container(
        &sk,
        &[],
        0,
        Some(declared_too_large),
        None,
        &compressed,
        cbor.len() as u64,
    );

    let err = Pack::from_bytes(&signed_pack, &trust, &limits).unwrap_err();
    assert!(matches!(
        err,
        PackError::PackTooLarge { actual, limit } if actual == declared_too_large && limit == 1024
    ));
}

#[test]
fn loads_m0_fixture_adspack_with_default_m1_metadata() {
    let fixture_bytes = include_bytes!("../../../ads-capi-detect/tests/fixtures/fixture.adspack");
    let fixture_pub = include_str!("../../../ads-capi-detect/tests/fixtures/fixture.pub");
    let pubkey = parse_pubkey_hex(fixture_pub).unwrap();
    let mut trust = TrustStore::empty();
    trust.add_pubkey(&pubkey).unwrap();

    let pack = Pack::from_bytes(fixture_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(pack.pack_id(), "");
    assert_eq!(pack.min_engine_abi(), 1);
    assert_eq!(pack.detector_count(), 5);

    let card = pack
        .detector(pack.find_detector("card.pan").unwrap())
        .unwrap();
    assert_eq!(card.jurisdiction, "global");
    assert_eq!(card.tags, Vec::<String>::new());
    assert_eq!(card.recognizer, RecognizerSpec::Regex);
    assert_eq!(card.scoring.full_cell_llr, 0.0);
    assert!(card.scoring.field_token_weights.is_empty());
    assert!(card.scoring.peer_detector_weights.is_empty());
    assert_eq!(card.scoring.high_recall_threshold, None);
    // card.pan: prior=-1.0, pattern_llr=2.0 -> sigmoid(1.0) = 0.731 > 0.7 -> requires_context == false
    assert!(!card.requires_context());

    let inn = pack
        .detector(pack.find_detector("ru.inn.12").unwrap())
        .unwrap();
    // ru.inn.12: prior=-3.0, pattern_llr=-0.5 -> sigmoid(-3.5) < 0.7 -> requires_context == true
    assert!(inn.requires_context());
}

#[test]
#[allow(clippy::too_many_lines)]
fn pack_id_and_engine_abi_version_checks() {
    assert_eq!(CURRENT_ENGINE_ABI, 2);
    let sk = signing_key_from_byte(51);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let dicts = ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap();
    let locales = ciborium::Value::serialized(&BTreeMap::<&str, &str>::new()).unwrap();

    // Legacy M0/M1 payload WITHOUT `min_engine_abi` field must decode with `min_engine_abi() == 1`.
    let legacy_payload = cbor!({
        "pack_id" => "ads.legacy.m0",
        "pack_version" => "1.0.0",
        "detectors" => [det.clone()],
        "dictionaries" => dicts.clone(),
        "locales" => locales.clone()
    })
    .unwrap();
    let mut legacy_cbor = Vec::new();
    ciborium::into_writer(&legacy_payload, &mut legacy_cbor).unwrap();
    let legacy_compressed = compress_to_vec(legacy_cbor.as_slice(), CompressionLevel::Fastest);
    let legacy_bytes = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &legacy_compressed,
        legacy_cbor.len() as u64,
    );
    let legacy_pack = Pack::from_bytes(&legacy_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(legacy_pack.min_engine_abi(), 1);

    let build_with_meta = |pack_id: &str, min_abi: u16| -> Vec<u8> {
        let payload = cbor!({
            "pack_id" => pack_id,
            "pack_version" => "1.0.0",
            "min_engine_abi" => min_abi,
            "detectors" => [det.clone()],
            "dictionaries" => dicts.clone(),
            "locales" => locales.clone()
        })
        .unwrap();
        let mut cbor = Vec::new();
        ciborium::into_writer(&payload, &mut cbor).unwrap();
        let compressed = compress_to_vec(cbor.as_slice(), CompressionLevel::Fastest);
        sign_adspack_container(&sk, &[], 0, None, None, &compressed, cbor.len() as u64)
    };

    let ok_bytes = build_with_meta("ads.pii.ru", 1);
    let pack = Pack::from_bytes(&ok_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(pack.pack_id(), "ads.pii.ru");
    assert_eq!(pack.min_engine_abi(), 1);

    let ok_v2_bytes = build_with_meta("ads.pii.ru", 2);
    let pack_v2 = Pack::from_bytes(&ok_v2_bytes, &trust, &PackLoadLimits::default()).unwrap();
    assert_eq!(pack_v2.min_engine_abi(), 2);

    let zero_abi_bytes = build_with_meta("ads.pii.ru", 0);
    assert!(matches!(
        Pack::from_bytes(&zero_abi_bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(_)
    ));

    let future_abi_bytes = build_with_meta("ads.pii.ru", 3);
    assert!(matches!(
        Pack::from_bytes(&future_abi_bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnsupportedEngineAbi {
            required: 3,
            supported: 2
        }
    ));

    // ABI v3 pack containing unknown payload fields and unknown recognizer/validator variants
    // must still return UnsupportedEngineAbi via early PackAbiProbe instead of CorruptCbor.
    let mut future_det = pack_cbor_detector("future.det", "3.0.0", r"\d{6}", &[], None, 1, &[]);
    future_det.as_map_mut().unwrap().push((
        ciborium::Value::Text("recognizer".to_owned()),
        cbor!({ "kind" => "future_ml_ner", "model" => "v3" }).unwrap(),
    ));
    let future_v3_payload = cbor!({
        "pack_id" => "ads.future",
        "pack_version" => "3.0.0",
        "min_engine_abi" => 3,
        "future_v3_header" => { "flag" => true },
        "detectors" => [future_det],
        "dictionaries" => dicts,
        "locales" => locales
    })
    .unwrap();
    let mut future_cbor = Vec::new();
    ciborium::into_writer(&future_v3_payload, &mut future_cbor).unwrap();
    let future_compressed = compress_to_vec(future_cbor.as_slice(), CompressionLevel::Fastest);
    let future_signed = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &future_compressed,
        future_cbor.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&future_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnsupportedEngineAbi {
            required: 3,
            supported: 2
        }
    ));

    // ABI v4 pack where even `pack_version` / `dictionaries` wire types differ from ABI v2
    // must still map to UnsupportedEngineAbi via fallback PackAbiProbe.
    let future_v4_incompatible_wire = cbor!({
        "pack_id" => "ads.future.v4",
        "pack_version" => 4,
        "min_engine_abi" => 4,
        "dictionaries" => "opaque_v4_blob"
    })
    .unwrap();
    let mut future_v4_cbor = Vec::new();
    ciborium::into_writer(&future_v4_incompatible_wire, &mut future_v4_cbor).unwrap();
    let future_v4_compressed =
        compress_to_vec(future_v4_cbor.as_slice(), CompressionLevel::Fastest);
    let future_v4_signed = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &future_v4_compressed,
        future_v4_cbor.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&future_v4_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnsupportedEngineAbi {
            required: 4,
            supported: 2
        }
    ));

    // Invalid min_engine_abi = 0 combined with unknown fields must still report the exact
    // min_engine_abi >= 1 CorruptCbor error.
    let zero_abi_unknown_field = cbor!({
        "pack_id" => "ads.bad.zero",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 0,
        "unexpected_field" => true
    })
    .unwrap();
    let mut zero_unknown_cbor = Vec::new();
    ciborium::into_writer(&zero_abi_unknown_field, &mut zero_unknown_cbor).unwrap();
    let zero_unknown_compressed =
        compress_to_vec(zero_unknown_cbor.as_slice(), CompressionLevel::Fastest);
    let zero_unknown_signed = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &zero_unknown_compressed,
        zero_unknown_cbor.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&zero_unknown_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(ref msg) if msg == "min_engine_abi must be >= 1"
    ));

    // Supported min_engine_abi (<= CURRENT_ENGINE_ABI) with unknown top-level field must fail
    // with CorruptCbor ("CBOR decode error: ..."), not UnsupportedEngineAbi.
    let abi2_unknown_field = cbor!({
        "pack_id" => "ads.bad.v2",
        "pack_version" => "2.0.0",
        "min_engine_abi" => 2,
        "unknown_top_level" => 123,
        "detectors" => [],
        "dictionaries" => ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap(),
        "locales" => ciborium::Value::serialized(&BTreeMap::<&str, &str>::new()).unwrap()
    })
    .unwrap();
    let mut abi2_unknown_cbor = Vec::new();
    ciborium::into_writer(&abi2_unknown_field, &mut abi2_unknown_cbor).unwrap();
    let abi2_unknown_compressed =
        compress_to_vec(abi2_unknown_cbor.as_slice(), CompressionLevel::Fastest);
    let abi2_unknown_signed = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &abi2_unknown_compressed,
        abi2_unknown_cbor.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&abi2_unknown_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(ref msg) if msg.starts_with("CBOR decode error:")
    ));

    // Trailing bytes after CBOR payload (even when min_engine_abi > CURRENT_ENGINE_ABI)
    // and truncated CBOR map claiming min_engine_abi = 3 must return CorruptCbor.
    let mut future_with_trailing = future_cbor.clone();
    future_with_trailing.push(0x00);
    let future_trailing_compressed =
        compress_to_vec(future_with_trailing.as_slice(), CompressionLevel::Fastest);
    let future_trailing_signed = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &future_trailing_compressed,
        future_with_trailing.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&future_trailing_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(_)
    ));

    let truncated_future_cbor = &future_cbor[..future_cbor.len() / 2];
    let truncated_future_compressed =
        compress_to_vec(truncated_future_cbor, CompressionLevel::Fastest);
    let truncated_future_signed = sign_adspack_container(
        &sk,
        &[],
        0,
        None,
        None,
        &truncated_future_compressed,
        truncated_future_cbor.len() as u64,
    );
    assert!(matches!(
        Pack::from_bytes(&truncated_future_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(ref msg) if msg.starts_with("CBOR decode error:")
    ));

    // Non-finite standalone_prior / standalone_llr_weight and negative standalone_llr_weight
    // in CBOR are rejected as CorruptCbor.
    for (field, bad_val) in [
        ("standalone_prior", f64::NAN),
        ("standalone_llr_weight", f64::INFINITY),
        ("standalone_llr_weight", -0.5),
    ] {
        let mut bad_det = pack_cbor_detector("bad.ext", "2.0.0", r"\d{6}", &[], None, 1, &[]);
        bad_det.as_map_mut().unwrap().push((
            ciborium::Value::Text("external".to_owned()),
            cbor!({
                "allow_standalone" => true,
                field => bad_val
            })
            .unwrap(),
        ));
        let bad_payload = cbor!({
            "pack_id" => "ads.bad.ext",
            "pack_version" => "2.0.0",
            "min_engine_abi" => 2,
            "detectors" => [bad_det],
            "dictionaries" => ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<&str, &str>::new()).unwrap()
        })
        .unwrap();
        let mut bad_cbor = Vec::new();
        ciborium::into_writer(&bad_payload, &mut bad_cbor).unwrap();
        let bad_compressed = compress_to_vec(bad_cbor.as_slice(), CompressionLevel::Fastest);
        let bad_signed = sign_adspack_container(
            &sk,
            &[],
            0,
            None,
            None,
            &bad_compressed,
            bad_cbor.len() as u64,
        );
        assert!(
            matches!(
                Pack::from_bytes(&bad_signed, &trust, &PackLoadLimits::default()).unwrap_err(),
                PackError::CorruptCbor(_)
            ),
            "{field}={bad_val} must be rejected as CorruptCbor"
        );
    }
}

#[test]
fn recognizer_spec_lookback_lookahead_and_requires_external_context() {
    let kv = RecognizerSpec::KeyValueAssign {
        keys: vec!["password".to_owned(), "api_key".to_owned()],
        operators: vec![":".to_owned(), "=>".to_owned()],
        allow_quoted: true,
        max_gap_bytes: 16,
        also_cell_only: false,
    };
    assert_eq!(kv.max_left_lookback_bytes(), 113);
    assert_eq!(kv.max_right_lookahead_bytes(), 5);
    assert!(kv.requires_external_context());

    let pair = RecognizerSpec::DelimitedPair {
        left_pattern: r"[a-z]{3,10}".to_owned(),
        left_boundary: BoundarySpec::WordAscii,
        delimiters: vec![":".to_owned(), "::".to_owned()],
        max_gap_bytes: 4,
    };
    assert_eq!(pair.max_left_lookback_bytes(), 40);
    assert_eq!(pair.max_right_lookahead_bytes(), 4);
    assert!(pair.requires_external_context());

    let win = RecognizerSpec::AnchoredWindow {
        anchor_groups: vec![AnchorGroup {
            literals: vec!["ул.".to_owned()],
            case_insensitive: true,
        }],
        min_distinct_groups: 1,
        max_left_bytes: 120,
        max_right_bytes: 80,
    };
    assert_eq!(win.max_left_lookback_bytes(), 120);
    assert_eq!(win.max_right_lookahead_bytes(), 80);
    assert!(win.requires_external_context());

    let cell = RecognizerSpec::CellValueOnly;
    assert_eq!(cell.max_left_lookback_bytes(), 0);
    assert_eq!(cell.max_right_lookahead_bytes(), 0);
    assert!(cell.requires_external_context());

    for non_ctx in [
        RecognizerSpec::Regex,
        RecognizerSpec::PrefixAnchored {
            prefixes: vec!["AKIA".to_owned()],
            case_insensitive: false,
        },
        RecognizerSpec::LiteralSet {
            dict_ref: "ranks".to_owned(),
            case_insensitive: true,
            word_stem_ru: true,
        },
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::CyrillicTitle,
            word_counts: vec![2, 3],
            min_word_len: 2,
            max_word_len: 32,
            token_rules: vec![
                TokenRule::Dict {
                    dict_ref: "surnames".to_owned(),
                },
                TokenRule::SuffixAny {
                    suffixes: vec!["ович".to_owned()],
                },
                TokenRule::AnyWord,
            ],
            stop_dict_ref: Some("stop".to_owned()),
            allow_all_caps: true,
            allow_initials: true,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    ] {
        assert_eq!(non_ctx.max_left_lookback_bytes(), 0);
        assert_eq!(non_ctx.max_right_lookahead_bytes(), 0);
        assert!(!non_ctx.requires_external_context());
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn recognizer_spec_cbor_roundtrip_all_variants() {
    let sk = signing_key_from_byte(52);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let all_recognizers = [
        ("d.0.regex", RecognizerSpec::Regex),
        (
            "d.1.prefix",
            RecognizerSpec::PrefixAnchored {
                prefixes: vec!["AKIA".to_owned()],
                case_insensitive: false,
            },
        ),
        (
            "d.2.lit",
            RecognizerSpec::LiteralSet {
                dict_ref: "ranks".to_owned(),
                case_insensitive: true,
                word_stem_ru: true,
            },
        ),
        (
            "d.3.tok",
            RecognizerSpec::TokenSequence {
                alphabet: TokenAlphabet::AsciiLower,
                word_counts: vec![12],
                min_word_len: 3,
                max_word_len: 8,
                token_rules: vec![TokenRule::Dict {
                    dict_ref: "bip39_en".to_owned(),
                }],
                stop_dict_ref: None,
                allow_all_caps: false,
                allow_initials: false,
                allow_hyphenated: false,
                max_hyphen_parts: 3,
                sequences: Vec::new(),
            },
        ),
        (
            "d.4.kv",
            RecognizerSpec::KeyValueAssign {
                keys: vec!["password".to_owned()],
                operators: vec![":".to_owned()],
                allow_quoted: true,
                max_gap_bytes: 16,
                also_cell_only: false,
            },
        ),
        (
            "d.5.pair",
            RecognizerSpec::DelimitedPair {
                left_pattern: r"[a-z]{3,10}".to_owned(),
                left_boundary: BoundarySpec::WordAscii,
                delimiters: vec![":".to_owned()],
                max_gap_bytes: 4,
            },
        ),
        ("d.6.cell", RecognizerSpec::CellValueOnly),
        (
            "d.7.win",
            RecognizerSpec::AnchoredWindow {
                anchor_groups: vec![AnchorGroup {
                    literals: vec!["ул.".to_owned()],
                    case_insensitive: true,
                }],
                min_distinct_groups: 1,
                max_left_bytes: 120,
                max_right_bytes: 80,
            },
        ),
    ];

    let detectors: Vec<ciborium::Value> = all_recognizers
        .iter()
        .map(|(key, rec)| {
            let mut v = pack_cbor_detector(key, "1.0.0", r"\w{4,16}", &[], None, 1, &[]);
            let map = v.as_map_mut().unwrap();
            map.push((
                ciborium::Value::Text("jurisdiction".to_owned()),
                ciborium::Value::Text("ru".to_owned()),
            ));
            map.push((
                ciborium::Value::Text("tags".to_owned()),
                ciborium::Value::Array(vec![ciborium::Value::Text("m1".to_owned())]),
            ));
            map.push((
                ciborium::Value::Text("recognizer".to_owned()),
                ciborium::Value::serialized(rec).unwrap(),
            ));
            v
        })
        .collect();

    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &detectors,
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    for (key, expected_rec) in &all_recognizers {
        let det = pack.detector(pack.find_detector(key).unwrap()).unwrap();
        assert_eq!(det.jurisdiction, "ru");
        assert_eq!(det.tags, vec!["m1"]);
        assert_eq!(&det.recognizer, expected_rec);
    }
}

#[test]
fn runtime_loader_rejects_excessive_any_of_depth_and_invalid_scoring() {
    let sk = signing_key_from_byte(53);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let d4 = ValidatorSpec::AnyOf {
        validators: vec![ValidatorSpec::AnyOf {
            validators: vec![ValidatorSpec::AnyOf {
                validators: vec![ValidatorSpec::AnyOf {
                    validators: vec![ValidatorSpec::NotDegenerate],
                }],
            }],
        }],
    };
    let d5 = ValidatorSpec::AnyOf {
        validators: vec![d4.clone()],
    };
    let ok_det = pack_cbor_detector("ok.d4", "1.0.0", r"\d{6}", &[], None, 1, &[d4]);
    let ok_bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[ok_det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    assert!(Pack::from_bytes(&ok_bytes, &trust, &PackLoadLimits::default()).is_ok());

    let bad_det = pack_cbor_detector("bad.d5", "1.0.0", r"\d{6}", &[], None, 1, &[d5]);
    let bad_bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[bad_det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    assert!(matches!(
        Pack::from_bytes(&bad_bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(_)
    ));

    let mut bad_scoring_det = pack_cbor_detector("bad.score", "1.0.0", r"\d{6}", &[], None, 1, &[]);
    let bad_scoring = ScoringConfig {
        prior: -2.0,
        report_threshold: 0.7,
        pattern_llr: 1.5,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 16,
        right_ctx: 16,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: Some(1.2),
        external_llr_weight: 1.0,
    };
    let map = bad_scoring_det.as_map_mut().unwrap();
    let idx = map
        .iter()
        .position(|(k, _)| k.as_text() == Some("scoring"))
        .unwrap();
    map[idx].1 = ciborium::Value::serialized(&bad_scoring).unwrap();
    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[bad_scoring_det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    assert!(matches!(
        Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::CorruptCbor(_)
    ));
}

#[test]
fn runtime_loader_rejects_invalid_recognizers() {
    let sk = signing_key_from_byte(54);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let invalid_recognizers = [
        RecognizerSpec::PrefixAnchored {
            prefixes: vec![],
            case_insensitive: false,
        },
        RecognizerSpec::KeyValueAssign {
            keys: vec!["k".to_owned()],
            operators: vec!["=".to_owned()],
            allow_quoted: true,
            max_gap_bytes: 129,
            also_cell_only: false,
        },
        RecognizerSpec::DelimitedPair {
            left_pattern: r"\w{1,300}".to_owned(),
            left_boundary: BoundarySpec::None,
            delimiters: vec![":".to_owned()],
            max_gap_bytes: 0,
        },
        RecognizerSpec::AnchoredWindow {
            anchor_groups: vec![AnchorGroup {
                literals: vec!["a".to_owned()],
                case_insensitive: false,
            }],
            min_distinct_groups: 2,
            max_left_bytes: 10,
            max_right_bytes: 10,
        },
        RecognizerSpec::TokenSequence {
            alphabet: TokenAlphabet::AsciiLower,
            word_counts: vec![25],
            min_word_len: 1,
            max_word_len: 5,
            token_rules: vec![TokenRule::AnyWord],
            stop_dict_ref: None,
            allow_all_caps: false,
            allow_initials: false,
            allow_hyphenated: false,
            max_hyphen_parts: 3,
            sequences: Vec::new(),
        },
    ];
    for bad_rec in invalid_recognizers {
        let mut v = pack_cbor_detector("bad.rec", "1.0.0", r"\d{6}", &[], None, 1, &[]);
        v.as_map_mut().unwrap().push((
            ciborium::Value::Text("recognizer".to_owned()),
            ciborium::Value::serialized(&bad_rec).unwrap(),
        ));
        let bytes = build_signed_pack_bytes(
            &sk,
            "1.0.0",
            &[v],
            &InMemoryDictionaryProvider::default(),
            &BTreeMap::new(),
        );
        assert!(
            matches!(
                Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
                PackError::CorruptCbor(_)
            ),
            "expected CorruptCbor for invalid recognizer {bad_rec:?}"
        );
    }
}

#[test]
fn fst_set_member_cbor_backwards_compat_and_after_last_roundtrip() {
    use ads_validate::{FstSet, SpanSelector};

    let sk = signing_key_from_byte(0x5a);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let mut dicts = InMemoryDictionaryProvider::new();
    dicts.insert_fst_set("tlds", FstSet::from_entries(["com", "org"]));

    // Legacy CBOR encoding of FstSetMember without selector field
    let mut legacy_det = pack_cbor_detector(
        "legacy.fst",
        "1.0.0",
        r"[a-z]{1,16}\.[a-z]{1,16}",
        &[],
        None,
        1,
        &[],
    );
    let legacy_validators = cbor!([{
        "FstSetMember" => {
            "dict_ref" => "tlds"
        }
    }])
    .unwrap();
    let map = legacy_det.as_map_mut().unwrap();
    let idx = map
        .iter()
        .position(|(k, _)| k.as_text() == Some("validators"))
        .unwrap();
    map[idx].1 = legacy_validators;

    let new_det = pack_cbor_detector(
        "after.last.fst",
        "1.0.0",
        r"[a-z]{1,16}\.[a-z]{1,16}",
        &[],
        None,
        1,
        &[ValidatorSpec::FstSetMember {
            dict_ref: "tlds".to_owned(),
            selector: Some(SpanSelector::AfterLast {
                sep: ".".to_owned(),
            }),
            negate: false,
        }],
    );

    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[legacy_det, new_det],
        &dicts,
        &BTreeMap::new(),
    );
    let loaded = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    let legacy_id = loaded.find_detector("legacy.fst").unwrap();
    assert_eq!(
        loaded.detector(legacy_id).unwrap().validators,
        vec![ValidatorSpec::FstSetMember {
            dict_ref: "tlds".to_owned(),
            selector: None,
            negate: false,
        }]
    );

    let new_id = loaded.find_detector("after.last.fst").unwrap();
    assert_eq!(
        loaded.detector(new_id).unwrap().validators,
        vec![ValidatorSpec::FstSetMember {
            dict_ref: "tlds".to_owned(),
            selector: Some(SpanSelector::AfterLast {
                sep: ".".to_owned(),
            }),
            negate: false,
        }]
    );
}

#[test]
fn allow_untrusted_loads_unknown_key_and_marks_untrusted_while_strict_rejects() {
    let sk1 = signing_key_from_byte(81);
    let sk2_unknown = signing_key_from_byte(82);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk1.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn_12", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let mut locales = BTreeMap::new();
    locales.insert(
        "ru",
        "detector-ru-inn-12-name = ИНН (12 цифр)\ndetector-ru-inn-12-description = Индивидуальный номер налогоплательщика\n",
    );
    locales.insert(
        "en",
        "detector-ru-inn-12-name = Russian INN (12 digits)\ndetector-ru-inn-12-description = Russian taxpayer identification number\n",
    );

    let unknown_bytes = build_signed_pack_bytes(
        &sk2_unknown,
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &locales,
    );

    let dir = tempfile::tempdir().unwrap();
    let unknown_path = dir.path().join("unknown.adspack");
    std::fs::write(&unknown_path, &unknown_bytes).unwrap();

    assert!(matches!(
        Pack::from_bytes(&unknown_bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnknownSigningKey(_)
    ));
    assert!(matches!(
        Pack::load_file(&unknown_path, &trust, &PackLoadLimits::default()).unwrap_err(),
        PackError::UnknownSigningKey(_)
    ));

    let pack_bytes =
        Pack::from_bytes_allow_untrusted(&unknown_bytes, &trust, &PackLoadLimits::default())
            .unwrap();
    assert!(pack_bytes.is_untrusted());
    assert_eq!(
        pack_bytes.detector_name("ru", "ru.inn_12").as_deref(),
        Some("ИНН (12 цифр)")
    );
    assert_eq!(
        pack_bytes
            .detector_description("en", "ru.inn_12")
            .as_deref(),
        Some("Russian taxpayer identification number")
    );

    let pack_file =
        Pack::load_file_allow_untrusted(&unknown_path, &trust, &PackLoadLimits::default()).unwrap();
    assert!(pack_file.is_untrusted());
    assert_eq!(
        pack_file.detector_name("en", "ru.inn_12").as_deref(),
        Some("Russian INN (12 digits)")
    );
}

#[test]
fn allow_untrusted_verifies_known_key_strictly_and_marks_trusted() {
    let sk1 = signing_key_from_byte(83);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk1.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.snils", "1.0.0", r"\d{11}", &[], None, 1, &[]);
    let valid_k1 = build_signed_pack_bytes(
        &sk1,
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );

    let dir = tempfile::tempdir().unwrap();
    let valid_path = dir.path().join("k1.adspack");
    std::fs::write(&valid_path, &valid_k1).unwrap();

    let strict_pack = Pack::from_bytes(&valid_k1, &trust, &PackLoadLimits::default()).unwrap();
    assert!(!strict_pack.is_untrusted());

    let allow_bytes_pack =
        Pack::from_bytes_allow_untrusted(&valid_k1, &trust, &PackLoadLimits::default()).unwrap();
    assert!(!allow_bytes_pack.is_untrusted());

    let allow_file_pack =
        Pack::load_file_allow_untrusted(&valid_path, &trust, &PackLoadLimits::default()).unwrap();
    assert!(!allow_file_pack.is_untrusted());

    // Tampered payload signed with known key K1 must still fail with InvalidSignature!
    let mut tampered = valid_k1;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let tampered_path = dir.path().join("k1_tampered.adspack");
    std::fs::write(&tampered_path, &tampered).unwrap();

    assert!(matches!(
        Pack::from_bytes_allow_untrusted(&tampered, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::InvalidSignature
    ));
    assert!(matches!(
        Pack::load_file_allow_untrusted(&tampered_path, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::InvalidSignature
    ));
}

#[test]
fn allow_untrusted_enforces_limits_and_abi_for_unknown_key() {
    let sk1 = signing_key_from_byte(84);
    let sk2_unknown = signing_key_from_byte(85);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk1.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let valid_k2 = build_signed_pack_bytes(
        &sk2_unknown,
        "1.0.0",
        std::slice::from_ref(&det),
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );

    let dir = tempfile::tempdir().unwrap();
    let valid_k2_path = dir.path().join("k2.adspack");
    std::fs::write(&valid_k2_path, &valid_k2).unwrap();

    // compressed_len > max_compressed_pack_bytes -> PackTooLarge
    let small_compressed_limits = PackLoadLimits {
        max_compressed_pack_bytes: 16,
        ..PackLoadLimits::default()
    };
    assert!(matches!(
        Pack::from_bytes_allow_untrusted(&valid_k2, &trust, &small_compressed_limits).unwrap_err(),
        PackError::PackTooLarge { .. }
    ));
    assert!(matches!(
        Pack::load_file_allow_untrusted(&valid_k2_path, &trust, &small_compressed_limits)
            .unwrap_err(),
        PackError::PackTooLarge { .. }
    ));

    // min_engine_abi = 3 -> UnsupportedEngineAbi
    let dicts = ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap();
    let locales = ciborium::Value::serialized(&BTreeMap::<&str, &str>::new()).unwrap();
    let future_payload = cbor!({
        "pack_id" => "untrusted.future",
        "pack_version" => "3.0.0",
        "min_engine_abi" => 3,
        "detectors" => [det],
        "dictionaries" => dicts,
        "locales" => locales
    })
    .unwrap();
    let mut future_cbor = Vec::new();
    ciborium::into_writer(&future_payload, &mut future_cbor).unwrap();
    let future_compressed = compress_to_vec(future_cbor.as_slice(), CompressionLevel::Fastest);
    let future_k2 = sign_adspack_container(
        &sk2_unknown,
        &[],
        0,
        None,
        None,
        &future_compressed,
        future_cbor.len() as u64,
    );
    let future_k2_path = dir.path().join("k2_abi3.adspack");
    std::fs::write(&future_k2_path, &future_k2).unwrap();

    assert!(matches!(
        Pack::from_bytes_allow_untrusted(&future_k2, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::UnsupportedEngineAbi {
            required: 3,
            supported: 2
        }
    ));
    assert!(matches!(
        Pack::load_file_allow_untrusted(&future_k2_path, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::UnsupportedEngineAbi {
            required: 3,
            supported: 2
        }
    ));
}

#[test]
fn allow_untrusted_enforces_framing_and_decompression_for_unknown_key() {
    let sk1 = signing_key_from_byte(84);
    let sk2_unknown = signing_key_from_byte(85);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk1.verifying_key().as_bytes()).unwrap();

    let det = pack_cbor_detector("ru.inn", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let cbor = build_cbor_payload(
        "1.0.0",
        &[det],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let compressed = compress_to_vec(cbor.as_slice(), CompressionLevel::Fastest);
    let valid_k2 = sign_adspack_container(
        &sk2_unknown,
        &[],
        0,
        None,
        None,
        &compressed,
        cbor.len() as u64,
    );
    let dir = tempfile::tempdir().unwrap();

    assert!(matches!(
        Pack::from_bytes_allow_untrusted(
            &valid_k2[..valid_k2.len() - 1],
            &trust,
            &PackLoadLimits::default()
        )
        .unwrap_err(),
        PackError::Truncated
    ));

    let mut trailing = valid_k2.clone();
    trailing.push(0x00);
    let trailing_path = dir.path().join("k2_trailing.adspack");
    std::fs::write(&trailing_path, &trailing).unwrap();
    assert!(matches!(
        Pack::from_bytes_allow_untrusted(&trailing, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::TrailingBytes
    ));
    assert!(matches!(
        Pack::load_file_allow_untrusted(&trailing_path, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::TrailingBytes
    ));

    let mut bad_flags = valid_k2;
    bad_flags[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        Pack::from_bytes_allow_untrusted(&bad_flags, &trust, &PackLoadLimits::default())
            .unwrap_err(),
        PackError::UnsupportedFlags(1)
    ));

    let wrong_uncompressed_len = sign_adspack_container(
        &sk2_unknown,
        &[],
        0,
        Some(cbor.len() as u64 + 1),
        None,
        &compressed,
        0,
    );
    assert!(matches!(
        Pack::from_bytes_allow_untrusted(
            &wrong_uncompressed_len,
            &trust,
            &PackLoadLimits::default()
        )
        .unwrap_err(),
        PackError::LengthMismatch { .. }
    ));

    let tiny_decomp_limits = PackLoadLimits {
        max_decompressed_pack_bytes: 16,
        ..PackLoadLimits::default()
    };
    let valid_k2_bomb =
        sign_adspack_container(&sk2_unknown, &[], 0, Some(10), None, &compressed, 10);
    assert!(matches!(
        Pack::from_bytes_allow_untrusted(&valid_k2_bomb, &trust, &tiny_decomp_limits).unwrap_err(),
        PackError::PackTooLarge { .. }
    ));
}

#[test]
fn detector_ftl_slug_and_runtime_detector_localization_without_compiler() {
    assert_eq!(detector_ftl_slug("ru.inn_12"), "ru-inn-12");
    assert_eq!(detector_ftl_slug("card.pan"), "card-pan");
    assert_eq!(detector_ftl_slug("simple"), "simple");

    let sk = signing_key_from_byte(86);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let det_inn = pack_cbor_detector("ru.inn_12", "1.0.0", r"\d{12}", &[], None, 1, &[]);
    let det_card = pack_cbor_detector("card.pan", "1.0.0", r"\d{16}", &[], None, 1, &[]);

    let mut locales = BTreeMap::new();
    locales.insert(
        "ru",
        "detector-ru-inn-12-name = ИНН (12)\ndetector-ru-inn-12-description = Описание ИНН\n",
    );
    locales.insert(
        "en",
        "detector-ru-inn-12-name = INN (12)\ndetector-ru-inn-12-description = INN description\ndetector-card-pan-name = Card PAN\ndetector-card-pan-description = Bank card number\n",
    );

    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det_inn, det_card],
        &InMemoryDictionaryProvider::default(),
        &locales,
    );
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    assert_eq!(
        pack.detector_name("ru", "ru.inn_12").as_deref(),
        Some("ИНН (12)")
    );
    assert_eq!(
        pack.detector_description("ru", "ru.inn_12").as_deref(),
        Some("Описание ИНН")
    );
    assert_eq!(
        pack.detector_name("en", "ru.inn_12").as_deref(),
        Some("INN (12)")
    );
    assert_eq!(
        pack.detector_description("en", "ru.inn_12").as_deref(),
        Some("INN description")
    );

    // BCP-47 fallback: ru-RU -> ru
    assert_eq!(
        pack.detector_name("ru-RU", "ru.inn_12").as_deref(),
        Some("ИНН (12)")
    );
    // Missing key in "ru" falls back to "en"
    assert_eq!(
        pack.detector_name("ru", "card.pan").as_deref(),
        Some("Card PAN")
    );
    // Unknown locale "de" falls back to "en"
    assert_eq!(
        pack.detector_description("de", "card.pan").as_deref(),
        Some("Bank card number")
    );
    // Missing detector key returns None
    assert_eq!(pack.detector_name("en", "nonexistent.key"), None);
    assert_eq!(pack.detector_description("ru", "nonexistent.key"), None);
}

#[test]
fn detector_localization_disables_fluent_bidi_isolating_characters() {
    let sk = signing_key_from_byte(87);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    let det_foo = pack_cbor_detector("foo.card", "1.0.0", r"\d{16}", &[], None, 1, &[]);

    let mut locales = BTreeMap::new();
    locales.insert(
        "en",
        concat!(
            "-brand = ADS\n",
            "detector-foo-card-name = { -brand } Card ({ 16 })\n",
            "detector-foo-card-description = { -brand } { \"card\" ->\n",
            "   *[card] detector\n",
            "} ({ detector-foo-card-name })\n",
        ),
    );
    locales.insert(
        "ru",
        concat!(
            "-brand = ADS\n",
            "detector-foo-card-name = Карта { -brand } ({ 16 })\n",
            "detector-foo-card-description = Детектор { detector-foo-card-name }\n",
        ),
    );

    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det_foo],
        &InMemoryDictionaryProvider::default(),
        &locales,
    );
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();

    let en_name = pack.detector_name("en", "foo.card").unwrap();
    assert_eq!(en_name, "ADS Card (16)");
    assert!(!en_name.contains('\u{2068}') && !en_name.contains('\u{2069}'));

    let en_desc = pack.detector_description("en", "foo.card").unwrap();
    assert_eq!(en_desc, "ADS detector (ADS Card (16))");
    assert!(!en_desc.contains('\u{2068}') && !en_desc.contains('\u{2069}'));

    let ru_name = pack.detector_name("ru", "foo.card").unwrap();
    assert_eq!(ru_name, "Карта ADS (16)");
    assert!(!ru_name.contains('\u{2068}') && !ru_name.contains('\u{2069}'));

    let ru_desc = pack.detector_description("ru", "foo.card").unwrap();
    assert_eq!(ru_desc, "Детектор Карта ADS (16)");
    assert!(!ru_desc.contains('\u{2068}') && !ru_desc.contains('\u{2069}'));
}

#[test]
fn scoring_config_external_llr_weight_defaults_skips_default_and_validates() {
    let cbor_without = cbor!({
        "prior" => -2.0,
        "report_threshold" => 0.7,
        "pattern_llr" => 1.5,
        "field_weights" => {},
        "context_weights" => {},
        "left_ctx" => 16,
        "right_ctx" => 16
    })
    .unwrap();
    let parsed_default: ScoringConfig = cbor_without.deserialized().unwrap();
    assert!((parsed_default.external_llr_weight - 1.0).abs() <= f64::EPSILON);

    let serialized_default = ciborium::Value::serialized(&parsed_default).unwrap();
    let default_map = serialized_default.as_map().unwrap();
    assert!(
        !default_map
            .iter()
            .any(|(k, _)| k.as_text() == Some("external_llr_weight")),
        "default external_llr_weight == 1.0 must be skipped during serialization"
    );

    let mut custom = parsed_default.clone();
    custom.external_llr_weight = 1.5;
    let serialized_custom = ciborium::Value::serialized(&custom).unwrap();
    let custom_map = serialized_custom.as_map().unwrap();
    assert_eq!(
        custom_map
            .iter()
            .find(|(k, _)| k.as_text() == Some("external_llr_weight"))
            .and_then(|(_, v)| v.as_float()),
        Some(1.5)
    );

    let sk = signing_key_from_byte(91);
    let mut trust = TrustStore::empty();
    trust.add_pubkey(sk.verifying_key().as_bytes()).unwrap();

    // Roundtrip pack with custom external_llr_weight = 1.5
    let mut det_custom = pack_cbor_detector("ner.custom", "1.0.0", r"\d{6}", &[], None, 1, &[]);
    {
        let map = det_custom.as_map_mut().unwrap();
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("scoring"))
            .unwrap();
        map[idx].1 = ciborium::Value::serialized(&custom).unwrap();
    }
    let bytes = build_signed_pack_bytes(
        &sk,
        "1.0.0",
        &[det_custom],
        &InMemoryDictionaryProvider::default(),
        &BTreeMap::new(),
    );
    let pack = Pack::from_bytes(&bytes, &trust, &PackLoadLimits::default()).unwrap();
    let det = pack.detector(DetectorId(0)).unwrap();
    assert!((det.scoring.external_llr_weight - 1.5).abs() <= f64::EPSILON);

    // Reject NaN, +inf, -inf, and negative external_llr_weight
    for bad_weight in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1] {
        let mut det_bad = pack_cbor_detector("ner.bad", "1.0.0", r"\d{6}", &[], None, 1, &[]);
        let bad_scoring = ScoringConfig {
            external_llr_weight: bad_weight,
            ..parsed_default.clone()
        };
        let map = det_bad.as_map_mut().unwrap();
        let idx = map
            .iter()
            .position(|(k, _)| k.as_text() == Some("scoring"))
            .unwrap();
        map[idx].1 = ciborium::Value::serialized(&bad_scoring).unwrap();
        let bad_bytes = build_signed_pack_bytes(
            &sk,
            "1.0.0",
            &[det_bad],
            &InMemoryDictionaryProvider::default(),
            &BTreeMap::new(),
        );
        assert!(
            matches!(
                Pack::from_bytes(&bad_bytes, &trust, &PackLoadLimits::default()).unwrap_err(),
                PackError::CorruptCbor(_)
            ),
            "expected CorruptCbor for external_llr_weight={bad_weight}"
        );
    }
}

#[test]
fn default_token_sequence_and_token_set_fields_serialize_bit_identically_to_legacy_cbor() {
    use ads_validate::{TokenMatchMode, ValidatorSpec};

    let legacy_rec = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text(String::from("kind")),
            ciborium::Value::Text(String::from("token_sequence")),
        ),
        (
            ciborium::Value::Text(String::from("alphabet")),
            ciborium::Value::Text(String::from("latin_title")),
        ),
        (
            ciborium::Value::Text(String::from("word_counts")),
            ciborium::Value::Array(vec![ciborium::Value::Integer(2.into())]),
        ),
        (
            ciborium::Value::Text(String::from("min_word_len")),
            ciborium::Value::Integer(2.into()),
        ),
        (
            ciborium::Value::Text(String::from("max_word_len")),
            ciborium::Value::Integer(24.into()),
        ),
        (
            ciborium::Value::Text(String::from("token_rules")),
            ciborium::Value::Array(vec![ciborium::Value::Map(vec![(
                ciborium::Value::Text(String::from("op")),
                ciborium::Value::Text(String::from("any_word")),
            )])]),
        ),
        (
            ciborium::Value::Text(String::from("stop_dict_ref")),
            ciborium::Value::Null,
        ),
        (
            ciborium::Value::Text(String::from("allow_all_caps")),
            ciborium::Value::Bool(false),
        ),
        (
            ciborium::Value::Text(String::from("allow_initials")),
            ciborium::Value::Bool(false),
        ),
    ]);
    let explicit_default_rec = RecognizerSpec::TokenSequence {
        alphabet: TokenAlphabet::LatinTitle,
        word_counts: vec![2],
        min_word_len: 2,
        max_word_len: 24,
        token_rules: vec![TokenRule::AnyWord],
        stop_dict_ref: None,
        allow_all_caps: false,
        allow_initials: false,
        allow_hyphenated: false,
        max_hyphen_parts: 3,
        sequences: Vec::new(),
    };
    let mut legacy_cbor = Vec::new();
    ciborium::into_writer(&legacy_rec, &mut legacy_cbor).unwrap();
    let mut default_cbor = Vec::new();
    ciborium::into_writer(&explicit_default_rec, &mut default_cbor).unwrap();
    assert_eq!(default_cbor, legacy_cbor);

    let legacy_tsc = ciborium::Value::Map(vec![(
        ciborium::Value::Text(String::from("TokenSetCheck")),
        ciborium::Value::Map(vec![
            (
                ciborium::Value::Text(String::from("dict_ref")),
                ciborium::Value::Text(String::from("names")),
            ),
            (
                ciborium::Value::Text(String::from("match_mode")),
                ciborium::Value::Text(String::from("all")),
            ),
        ]),
    )]);
    let explicit_default_tsc = ValidatorSpec::TokenSetCheck {
        dict_ref: String::from("names"),
        match_mode: TokenMatchMode::All,
        token_indices: Vec::new(),
        case_fold: false,
        strip_punctuation: false,
        split_hyphenated: false,
        require_comma_after: None,
    };
    let mut legacy_tsc_cbor = Vec::new();
    ciborium::into_writer(&legacy_tsc, &mut legacy_tsc_cbor).unwrap();
    let mut default_tsc_cbor = Vec::new();
    ciborium::into_writer(&explicit_default_tsc, &mut default_tsc_cbor).unwrap();
    assert_eq!(default_tsc_cbor, legacy_tsc_cbor);
}

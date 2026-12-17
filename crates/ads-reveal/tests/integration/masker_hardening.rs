use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{Detector, RecognizerSpec, ScoringConfig};
use ads_pattern::{BoundaryRule, BoundarySpec, PatternSpec};
use ads_reveal::{
    InMemoryDetectorCatalog, LedgerMasterKey, MaskItem, MaskOptions, MaskOutcome, MaskWarning,
    ObjectRevealOutcome, ObjectRevealRequest, OnDemandReveal, RevealOptions, RevealOutcome,
    RevealRequest, SpanVerifyStatus, TransactionalMasker, UserSigBoundary, UserSignatureSpec,
    WINDOWS_DACL_SECURITY_INFORMATION, WINDOWS_PERSIST_RETRY_DELAYS_MS,
    WINDOWS_PROTECTED_DACL_SECURITY_INFORMATION, WINDOWS_SE_DACL_PROTECTED,
    WINDOWS_UNPROTECTED_DACL_SECURITY_INFORMATION, has_windows_readonly_attribute,
    is_ignorable_dir_sync_error, is_windows_file_locked_os_error, persist_with_retry,
    select_dacl_security_info, windows_dacl_security_info,
};
use ads_types::{DetectorId, Locator, NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, Severity};
use ads_validate::ValidatorSpec;
use semver::Version;
use tempfile::tempdir;
use zeroize::Zeroizing;

fn default_scoring() -> ScoringConfig {
    ScoringConfig {
        prior: -2.0,
        report_threshold: 0.5,
        pattern_llr: 3.0,
        field_weights: BTreeMap::new(),
        context_weights: BTreeMap::new(),
        left_ctx: 32,
        right_ctx: 32,
        full_cell_llr: 0.0,
        field_token_weights: BTreeMap::new(),
        peer_detector_weights: BTreeMap::new(),
        high_recall_threshold: None,
        external_llr_weight: 1.0,
    }
}

fn card_detector() -> Detector {
    Detector {
        id: DetectorId(0),
        key: String::from("global.payment.card"),
        version: Version::new(1, 0, 0),
        severity: Severity::High,
        category: String::from("pci"),
        jurisdiction: String::from("global"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{4}", &[] as &[&str], None)
            .expect("valid card Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::Digit),
        normalizer: Normalizer::DigitsOnly,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: vec![ValidatorSpec::NotDegenerate, ValidatorSpec::Luhn],
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::preserve_format(4, 4, '*'),
        external: None,
    }
}

fn surname_detector() -> Detector {
    Detector {
        id: DetectorId(1),
        key: String::from("ru.person.surname"),
        version: Version::new(1, 0, 0),
        severity: Severity::Medium,
        category: String::from("pii"),
        jurisdiction: String::from("ru"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"\p{Cyrillic}{4,16}", &[] as &[&str], None)
            .expect("valid Cyrillic Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::keep_first(2, '*'),
        external: None,
    }
}

fn euro_name_detector() -> Detector {
    Detector {
        id: DetectorId(2),
        key: String::from("eu.person.name"),
        version: Version::new(1, 0, 0),
        severity: Severity::Medium,
        category: String::from("pii"),
        jurisdiction: String::from("eu"),
        tags: Vec::new(),
        pattern: PatternSpec::parse(r"Jos[é]|M[ü]ller", &[] as &[&str], None)
            .expect("valid Latin-1 Pattern IR"),
        capabilities_required: Vec::new(),
        boundary: BoundaryRule::symmetric(BoundarySpec::WordUnicode),
        normalizer: Normalizer::Raw,
        normalizer_version: NORMALIZER_VERSION_V1,
        validators: Vec::new(),
        recognizer: RecognizerSpec::Regex,
        scoring: default_scoring(),
        mask_default: MaskConfig::keep_first(2, '*'),
        external: None,
    }
}

fn build_catalog() -> InMemoryDetectorCatalog {
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert(card_detector());
    catalog.insert(surname_detector());
    catalog.insert(euro_name_detector());
    catalog.insert_user_signature(UserSignatureSpec {
        key: String::from("user.sig.secret_ci"),
        literal: String::from("СЕКРЕТ"),
        boundary_mode: UserSigBoundary::WholeWord,
        case_insensitive: true,
        mask_default: MaskConfig::redact('*'),
    });
    catalog
}

fn write_file_with_mode(path: &Path, content: &[u8], mode: u32) {
    let mut f = File::create(path).expect("create file");
    f.write_all(content).expect("write content");
    #[cfg(unix)]
    f.set_permissions(fs::Permissions::from_mode(mode))
        .expect("set permissions");
    #[cfg(not(unix))]
    let _ = mode;
    f.sync_all().expect("sync file");
}

fn encode_cp1251(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '\u{0000}'..='\u{007F}' => ch as u8,
            'Ё' => 0xA8,
            'ё' => 0xB8,
            'А'..='Я' => 0xC0 + u8::try_from(ch as u32 - 'А' as u32).unwrap(),
            'а'..='я' => 0xE0 + u8::try_from(ch as u32 - 'а' as u32).unwrap(),
            other => panic!("unsupported CP1251 test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn decode_cp1251(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = match b {
            0x00..=0x7F => b as char,
            0xA8 => 'Ё',
            0xB8 => 'ё',
            0xC0..=0xDF => char::from_u32('А' as u32 + u32::from(b - 0xC0)).unwrap(),
            0xE0..=0xFF => char::from_u32('а' as u32 + u32::from(b - 0xE0)).unwrap(),
            other => panic!("unexpected CP1251 byte: {other:#04x}"),
        };
        out.push(ch);
    }
    out
}

fn encode_koi8r(s: &str) -> Vec<u8> {
    const KOI8R_LOWER: [u8; 32] = [
        0xC1, 0xC2, 0xD7, 0xC7, 0xC4, 0xC5, 0xD6, 0xDA, // а б в г д е ж з
        0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF, 0xD0, // и й к л м н о п
        0xD2, 0xD3, 0xD4, 0xD5, 0xC6, 0xC8, 0xC3, 0xDE, // р с т у ф х ц ч
        0xDB, 0xDD, 0xDF, 0xD9, 0xD8, 0xDC, 0xC0, 0xD1, // ш щ ъ ы ь э ю я
    ];
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '\u{0000}'..='\u{007F}' => ch as u8,
            'ё' => 0xA3,
            'Ё' => 0xB3,
            'А'..='Я' => KOI8R_LOWER[(ch as u32 - 'А' as u32) as usize] + 0x20,
            'а'..='я' => KOI8R_LOWER[(ch as u32 - 'а' as u32) as usize],
            other => panic!("unsupported KOI8-R test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn decode_koi8r(bytes: &[u8]) -> String {
    const KOI8R_UPPER_ORDER: &str = "юабцдефгхийклмнопярстужвьызшэщчъ";
    let lower_chars: Vec<char> = KOI8R_UPPER_ORDER.chars().collect();
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = match b {
            0x00..=0x7F => b as char,
            0xA3 => 'ё',
            0xB3 => 'Ё',
            0xC0..=0xDF => lower_chars[usize::from(b - 0xC0)],
            0xE0..=0xFF => lower_chars[usize::from(b - 0xE0)]
                .to_uppercase()
                .next()
                .unwrap(),
            other => panic!("unexpected KOI8-R byte: {other:#04x}"),
        };
        out.push(ch);
    }
    out
}

fn encode_windows1252(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let b = match ch {
            '€' => 0x80,
            '\u{0000}'..='\u{007F}' | '\u{00A0}'..='\u{00FF}' => ch as u8,
            other => panic!("unsupported Windows-1252 test char: {other:?}"),
        };
        out.push(b);
    }
    out
}

fn decode_windows1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = match b {
            0x80 => '€',
            0x00..=0x7F | 0xA0..=0xFF => b as char,
            other => panic!("unexpected Windows-1252 byte: {other:#04x}"),
        };
        out.push(ch);
    }
    out
}

fn encode_utf16(s: &str, big_endian: bool, with_bom: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if with_bom {
        out.extend_from_slice(if big_endian {
            &[0xFE, 0xFF]
        } else {
            &[0xFF, 0xFE]
        });
    }
    for unit in s.encode_utf16() {
        out.extend_from_slice(&if big_endian {
            unit.to_be_bytes()
        } else {
            unit.to_le_bytes()
        });
    }
    out
}

fn decode_utf16_with_bom(bytes: &[u8], big_endian: bool) -> String {
    let expected_bom: &[u8] = if big_endian {
        &[0xFE, 0xFF]
    } else {
        &[0xFF, 0xFE]
    };
    assert!(bytes.starts_with(expected_bom), "BOM must be preserved");
    let body = &bytes[2..];
    assert_eq!(body.len() % 2, 0);
    let units: Vec<u16> = body
        .chunks_exact(2)
        .map(|pair| {
            if big_endian {
                u16::from_be_bytes([pair[0], pair[1]])
            } else {
                u16::from_le_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units).unwrap()
}

#[test]
fn cp1251_reveal_and_mask_preserve_encoding_and_crlf() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x11u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let name_det = surname_detector();

    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let ivanov_hmac = key.compute_value_hmac(
        &name_det.key,
        name_det.normalizer_version,
        "Иванов".as_bytes(),
    );

    let cp1251_text = "Клиент: Иванов\r\nКарта: 4276 3800 1234 5679\r\n";
    let cp1251_raw = encode_cp1251(cp1251_text);
    let cp1251_path = dir.path().join("cp1251.txt");
    write_file_with_mode(&cp1251_path, &cp1251_raw, 0o600);

    let name_start = encode_cp1251("Клиент: ").len() as u64;
    let name_end = name_start + encode_cp1251("Иванов").len() as u64;
    let card_start = encode_cp1251("Клиент: Иванов\r\nКарта: ").len() as u64;
    let card_end = card_start + "4276 3800 1234 5679".len() as u64;

    let name_loc = Locator::file_byte_range("file:///cp1251.txt", name_start, name_end);
    let card_loc = Locator::file_byte_range("file:///cp1251.txt", card_start, card_end);

    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &cp1251_path,
                source_uri: None,
                locator: &name_loc,
                detector_key: &name_det.key,
                key_id: *key.key_id(),
                expected_value_hmac: ivanov_hmac,
                encoding: Some(String::from("CP1251")),
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("Иванов")),
            status: SpanVerifyStatus::Verified,
        }
    );

    let cp1251_mask = TransactionalMasker::mask_batch(
        &cp1251_path,
        &[
            MaskItem::new(name_loc, &name_det.key, *key.key_id(), ivanov_hmac),
            MaskItem::new(card_loc, &card_det.key, *key.key_id(), card_hmac),
        ],
        &catalog,
        &key,
        &MaskOptions {
            encoding: Some(String::from("windows-1251")),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        cp1251_mask,
        MaskOutcome::Masked {
            replaced_count: 2,
            used_streaming_pass: false,
            ..
        }
    ));
    let cp1251_after = fs::read(&cp1251_path).expect("read cp1251 after");
    assert_eq!(
        decode_cp1251(&cp1251_after),
        "Клиент: Ив****\r\nКарта: 4276 **** **** 5679\r\n"
    );
}

#[test]
fn koi8r_reveal_and_mask_preserve_encoding_and_crlf() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x12u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let name_det = surname_detector();

    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let ivanov_hmac = key.compute_value_hmac(
        &name_det.key,
        name_det.normalizer_version,
        "Иванов".as_bytes(),
    );

    let koi8_text = "Сотрудник: Иванов\r\nКарта: 4276-3800-1234-5679\r\n";
    let koi8_raw = encode_koi8r(koi8_text);
    let koi8_path = dir.path().join("koi8r.txt");
    write_file_with_mode(&koi8_path, &koi8_raw, 0o600);

    let k_name_start = encode_koi8r("Сотрудник: ").len() as u64;
    let k_name_end = k_name_start + encode_koi8r("Иванов").len() as u64;
    let k_card_start = encode_koi8r("Сотрудник: Иванов\r\nКарта: ").len() as u64;
    let k_card_end = k_card_start + "4276-3800-1234-5679".len() as u64;

    let koi8_res = TransactionalMasker::mask_batch(
        &koi8_path,
        &[
            MaskItem::new(
                Locator::file_byte_range("file:///koi8r.txt", k_name_start, k_name_end),
                &name_det.key,
                *key.key_id(),
                ivanov_hmac,
            ),
            MaskItem::new(
                Locator::file_byte_range("file:///koi8r.txt", k_card_start, k_card_end),
                &card_det.key,
                *key.key_id(),
                card_hmac,
            ),
        ],
        &catalog,
        &key,
        &MaskOptions {
            encoding: Some(String::from("koi8-r")),
            streaming_mask_threshold_bytes: Some(8),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        koi8_res,
        MaskOutcome::Masked {
            replaced_count: 2,
            ..
        }
    ));
    assert_eq!(
        decode_koi8r(&fs::read(&koi8_path).expect("read koi8r")),
        "Сотрудник: Ив****\r\nКарта: 4276-****-****-5679\r\n"
    );
}

#[test]
fn win1252_reveal_and_mask_preserve_encoding_and_crlf() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x13u8; 32]);
    let catalog = build_catalog();
    let euro_det = euro_name_detector();

    let muller_hmac = key.compute_value_hmac(
        &euro_det.key,
        euro_det.normalizer_version,
        "Müller".as_bytes(),
    );

    let win1252_text = "Client: Müller, price €100\r\n";
    let win1252_raw = encode_windows1252(win1252_text);
    let win1252_path = dir.path().join("win1252.txt");
    write_file_with_mode(&win1252_path, &win1252_raw, 0o600);

    let m_start = encode_windows1252("Client: ").len() as u64;
    let m_end = m_start + encode_windows1252("Müller").len() as u64;
    let m_loc = Locator::file_byte_range("file:///win1252.txt", m_start, m_end);

    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &win1252_path,
                source_uri: None,
                locator: &m_loc,
                detector_key: &euro_det.key,
                key_id: *key.key_id(),
                expected_value_hmac: muller_hmac,
                encoding: Some(String::from("cp1252")),
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("Müller")),
            status: SpanVerifyStatus::Verified,
        }
    );

    let win1252_mask = TransactionalMasker::mask_single(
        &win1252_path,
        &MaskItem::new(m_loc, &euro_det.key, *key.key_id(), muller_hmac),
        &catalog,
        &key,
        &MaskOptions {
            encoding: Some(String::from("Windows-1252")),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        win1252_mask,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_eq!(
        decode_windows1252(&fs::read(&win1252_path).expect("read win1252")),
        "Client: Mü****, price €100\r\n"
    );
}

fn assert_utf16le_truncated_reveal(
    le_path: &Path,
    catalog: &InMemoryDetectorCatalog,
    key: &LedgerMasterKey,
    sig_hmac: ads_types::Hmac256,
) {
    let trunc_reveal = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: le_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: "user.sig.secret_ci",
            key_id: *key.key_id(),
            expected_value_hmac: sig_hmac,
            encoding: None,
        },
        catalog,
        key,
        &RevealOptions {
            streaming_chunk_bytes: Some(20),
            ..RevealOptions::default()
        },
    );
    match trunc_reveal {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 2);
            assert_eq!(occurrences[0].value.as_str(), "секрет");
            assert_eq!(occurrences[1].value.as_str(), "СЕКРЕТ");
        }
        other => panic!("expected Revealed(2) for UTF-16LE truncated, got {other:?}"),
    }
}

#[test]
fn utf16le_bom_autodetect_reveal_truncated_and_mask() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x22u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let name_det = surname_detector();

    let card_hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let ivanov_hmac = key.compute_value_hmac(
        &name_det.key,
        name_det.normalizer_version,
        "Иванов".as_bytes(),
    );
    let sig_hmac = key.compute_value_hmac(
        "user.sig.secret_ci",
        NORMALIZER_VERSION_V1,
        "секрет".as_bytes(),
    );

    let le_text = "Иванов: 4276 3800 1234 5679\r\nметка секрет и СЕКРЕТ\r\n";
    let le_raw = encode_utf16(le_text, false, true);
    let le_path = dir.path().join("utf16le.txt");
    write_file_with_mode(&le_path, &le_raw, 0o600);

    let name_char_len = "Иванов".chars().count() as u64;
    let le_name_start = 2u64;
    let le_name_end = le_name_start + name_char_len * 2;
    let le_name_loc = Locator::file_byte_range("file:///utf16le.txt", le_name_start, le_name_end);

    let card_char_start = le_text[..le_text.find("4276 3800 1234 5679").unwrap()]
        .chars()
        .count() as u64;
    let le_card_start = 2 + card_char_start * 2;
    let le_card_end = le_card_start + 19 * 2;
    let le_card_loc = Locator::file_byte_range("file:///utf16le.txt", le_card_start, le_card_end);

    assert_eq!(
        OnDemandReveal::reveal(
            &RevealRequest {
                file_path: &le_path,
                source_uri: None,
                locator: &le_name_loc,
                detector_key: &name_det.key,
                key_id: *key.key_id(),
                expected_value_hmac: ivanov_hmac,
                encoding: None,
            },
            &catalog,
            &key,
            None,
        ),
        RevealOutcome::Revealed {
            value: Zeroizing::new(String::from("Иванов")),
            status: SpanVerifyStatus::Verified,
        }
    );

    assert_utf16le_truncated_reveal(&le_path, &catalog, &key, sig_hmac);

    let le_mask = TransactionalMasker::mask_batch(
        &le_path,
        &[
            MaskItem::new(le_name_loc, &name_det.key, *key.key_id(), ivanov_hmac),
            MaskItem::new(le_card_loc, &card_det.key, *key.key_id(), card_hmac),
        ],
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert!(matches!(
        le_mask,
        MaskOutcome::Masked {
            replaced_count: 2,
            ..
        }
    ));
    assert_eq!(
        decode_utf16_with_bom(&fs::read(&le_path).expect("read utf16le"), false),
        "Ив****: 4276 **** **** 5679\r\nметка секрет и СЕКРЕТ\r\n"
    );
}

#[test]
fn utf16be_bom_explicit_encoding_truncated_mask() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x23u8; 32]);
    let catalog = build_catalog();
    let sig_hmac = key.compute_value_hmac(
        "user.sig.secret_ci",
        NORMALIZER_VERSION_V1,
        "секрет".as_bytes(),
    );

    let be_text = "Код секрет и ещё СЕКРЕТ!\r\n";
    let be_raw = encode_utf16(be_text, true, true);
    let be_path = dir.path().join("utf16be.txt");
    write_file_with_mode(&be_path, &be_raw, 0o600);

    let be_mask = TransactionalMasker::mask_batch(
        &be_path,
        &[MaskItem::new(
            Locator::file_byte_range("file:///utf16be.txt", 2, 4),
            "user.sig.secret_ci",
            *key.key_id(),
            sig_hmac,
        )],
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            encoding: Some(String::from("utf-16be")),
            streaming_chunk_bytes: Some(18),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        be_mask,
        MaskOutcome::Masked {
            replaced_count: 2,
            used_streaming_pass: true,
            ..
        }
    ));
    assert_eq!(
        decode_utf16_with_bom(&fs::read(&be_path).expect("read utf16be"), true),
        "Код ****** и ещё ******!\r\n"
    );
}

#[test]
fn unmappable_mask_char_in_cp1251_aborts_without_modifying_file() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x33u8; 32]);
    let catalog = build_catalog();
    let name_det = surname_detector();
    let ivanov_hmac = key.compute_value_hmac(
        &name_det.key,
        name_det.normalizer_version,
        "Иванов".as_bytes(),
    );

    let raw = encode_cp1251("Клиент: Иванов!");
    let file_path = dir.path().join("unmappable_cp1251.txt");
    write_file_with_mode(&file_path, &raw, 0o600);

    let start = encode_cp1251("Клиент: ").len() as u64;
    let end = start + encode_cp1251("Иванов").len() as u64;
    let item = MaskItem::new(
        Locator::file_byte_range("file:///unmappable_cp1251.txt", start, end),
        &name_det.key,
        *key.key_id(),
        ivanov_hmac,
    )
    .with_mask_config(MaskConfig {
        strategy: MaskStrategy::KeepFirst,
        keep_first: 2,
        keep_last: 0,
        mask_char: '●',
    });

    let outcome = TransactionalMasker::mask_single(
        &file_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            encoding: Some(String::from("CP1251")),
            ..MaskOptions::default()
        },
    );
    assert_eq!(
        outcome,
        MaskOutcome::AbortedEncodingUnmappable {
            encoding: String::from("windows-1251"),
            mask_char: '●',
        }
    );
    assert_eq!(fs::read(&file_path).expect("source unchanged"), raw);

    // Also in LOCATORS_TRUNCATED mode
    let trunc_outcome = TransactionalMasker::mask_batch(
        &file_path,
        &[item],
        &catalog,
        &key,
        &MaskOptions {
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            encoding: Some(String::from("CP1251")),
            ..MaskOptions::default()
        },
    );
    assert_eq!(
        trunc_outcome,
        MaskOutcome::AbortedEncodingUnmappable {
            encoding: String::from("windows-1251"),
            mask_char: '●',
        }
    );
    assert_eq!(
        fs::read(&file_path).expect("source unchanged after truncated"),
        raw
    );
}

#[test]
fn out_mode_allows_multiply_linked_source_and_enforces_noclobber() {
    let dir = tempdir().expect("tempdir");
    let src_dir = dir.path().join("src");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let src_a = src_dir.join("hard_a.txt");
    let src_b = src_dir.join("hard_b.txt");
    let content = b"card: 4276 3800 1234 5679";
    write_file_with_mode(&src_a, content, 0o600);
    fs::hard_link(&src_a, &src_b).expect("create hard link");

    let key = LedgerMasterKey::from_bytes([0x44u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let start = b"card: ".len() as u64;
    let end = content.len() as u64;
    let item = MaskItem::new(
        Locator::file_byte_range("file:///hard_a.txt", start, end),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    let out_file = out_dir.join("masked.txt");
    let res = TransactionalMasker::mask_single(
        &src_a,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(out_file.clone()),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        res,
        MaskOutcome::Masked {
            replaced_count: 1,
            ref warnings,
            ..
        } if warnings.is_empty()
    ));

    // Source and second hard link remain byte-for-byte untouched
    assert_eq!(fs::read(&src_a).expect("src_a untouched"), content);
    assert_eq!(fs::read(&src_b).expect("src_b untouched"), content);
    assert_eq!(
        fs::read_to_string(&out_file).expect("out masked"),
        "card: 4276 **** **** 5679"
    );

    #[cfg(unix)]
    {
        let out_mode = fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(out_mode, 0o600);
        // Distinct inode from source
        assert_ne!(
            fs::metadata(&out_file).unwrap().ino(),
            fs::metadata(&src_a).unwrap().ino()
        );
    }

    // Second --out without overwrite_output -> AbortedOutputExists
    let res_exists = TransactionalMasker::mask_single(
        &src_a,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(out_file.clone()),
            overwrite_output: false,
            ..MaskOptions::default()
        },
    );
    assert_eq!(
        res_exists,
        MaskOutcome::AbortedOutputExists {
            output_path: out_file.clone(),
        }
    );

    // With overwrite_output: true -> succeeds
    let res_overwrite = TransactionalMasker::mask_single(
        &src_a,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(out_file.clone()),
            overwrite_output: true,
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        res_overwrite,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
}

#[test]
fn backup_ext_appends_extension_warns_and_refuses_clobber() {
    let dir = tempdir().expect("tempdir");
    let src_path = dir.path().join("report.tar.gz");
    let original = b"4276 3800 1234 5679";
    write_file_with_mode(&src_path, original, 0o600);

    let key = LedgerMasterKey::from_bytes([0x55u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///report.tar.gz", 0, original.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    let expected_bak = fs::canonicalize(&src_path)
        .unwrap()
        .parent()
        .unwrap()
        .join("report.tar.gz.bak");
    let res_ok = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            backup_ext: Some(OsString::from(".bak")),
            ..MaskOptions::default()
        },
    );
    match res_ok {
        MaskOutcome::Masked {
            replaced_count: 1,
            warnings,
            ..
        } => {
            assert_eq!(
                warnings,
                vec![MaskWarning::BackupContainsRawPii {
                    backup_path: expected_bak.clone(),
                }]
            );
        }
        other => panic!("expected Masked with BackupContainsRawPii warning, got {other:?}"),
    }
    assert!(expected_bak.exists(), "report.tar.gz.bak must exist");
    assert!(!dir.path().join("report.tar.bak").exists());
    assert_eq!(fs::read(&expected_bak).expect("read backup"), original);
    assert_eq!(
        fs::read_to_string(&src_path).expect("read masked source"),
        "4276 **** **** 5679"
    );

    // Repeat when .bak already exists -> AbortedBackupExists without clobbering
    let second_src = dir.path().join("second.txt");
    write_file_with_mode(&second_src, original, 0o600);
    let existing_bak = fs::canonicalize(&second_src)
        .unwrap()
        .parent()
        .unwrap()
        .join("second.txt.bak");
    fs::write(&existing_bak, b"existing backup bytes").unwrap();

    let second_item = MaskItem::new(
        Locator::file_byte_range("file:///second.txt", 0, original.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );
    let res_bak_exists = TransactionalMasker::mask_single(
        &second_src,
        &second_item,
        &catalog,
        &key,
        &MaskOptions {
            backup_ext: Some(OsString::from(".bak")),
            ..MaskOptions::default()
        },
    );
    assert_eq!(
        res_bak_exists,
        MaskOutcome::AbortedBackupExists {
            backup_path: existing_bak.clone(),
        }
    );
    assert_eq!(fs::read(&existing_bak).unwrap(), b"existing backup bytes");
    assert_eq!(fs::read(&second_src).unwrap(), original);
}

#[test]
fn backup_ext_rejects_out_combo_and_invalid_extensions() {
    let dir = tempdir().expect("tempdir");
    let src_path = dir.path().join("invalid_opts.txt");
    let original = b"4276 3800 1234 5679";
    write_file_with_mode(&src_path, original, 0o600);

    let key = LedgerMasterKey::from_bytes([0x56u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///invalid_opts.txt", 0, original.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    let invalid_combo = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(dir.path().join("out.txt")),
            backup_ext: Some(OsString::from(".bak")),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        invalid_combo,
        MaskOutcome::AbortedInvalidOptions(_)
    ));

    for bad_ext in [
        "",
        ".bak/evil",
        r".bak\evil",
        ".bak\0",
        ".bak:ads",
        ":stream",
    ] {
        let res = TransactionalMasker::mask_single(
            &src_path,
            &item,
            &catalog,
            &key,
            &MaskOptions {
                backup_ext: Some(OsString::from(bad_ext)),
                ..MaskOptions::default()
            },
        );
        assert!(
            matches!(res, MaskOutcome::AbortedInvalidOptions(_)),
            "expected AbortedInvalidOptions for {bad_ext:?}, got {res:?}"
        );
    }
}

#[test]
fn unix_dir_sync_error_helper_ignores_expected_errnos_and_kinds() {
    for kind in [
        io::ErrorKind::InvalidInput,
        io::ErrorKind::Unsupported,
        io::ErrorKind::ReadOnlyFilesystem,
    ] {
        let err = io::Error::new(kind, "simulated dir fsync failure");
        assert!(
            is_ignorable_dir_sync_error(&err),
            "ErrorKind::{kind:?} must be ignored"
        );
    }

    #[cfg(target_os = "linux")]
    {
        for (name, errno) in [
            ("EINVAL", 22),
            ("EROFS", 30),
            ("ENOSYS", 38),
            ("EOPNOTSUPP", 95),
        ] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                is_ignorable_dir_sync_error(&err),
                "Linux {name} ({errno}) must be ignored"
            );
        }
        for (name, errno) in [("EIO", 5), ("EACCES", 13), ("ENOENT", 2)] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                !is_ignorable_dir_sync_error(&err),
                "Linux {name} ({errno}) must NOT be ignored"
            );
        }
    }

    assert!(!is_ignorable_dir_sync_error(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "eacces"
    )));
    assert!(!is_ignorable_dir_sync_error(&io::Error::other("eio")));
}

#[test]
fn windows_retry_dacl_and_readonly_helpers_work_cross_platform() {
    assert_eq!(WINDOWS_PERSIST_RETRY_DELAYS_MS, [25, 75, 150]);
    assert!(is_windows_file_locked_os_error(Some(32))); // ERROR_SHARING_VIOLATION
    assert!(is_windows_file_locked_os_error(Some(5))); // ERROR_ACCESS_DENIED
    assert!(!is_windows_file_locked_os_error(Some(2)));
    assert!(!is_windows_file_locked_os_error(None));

    // 1. Succeeds on 3rd attempt (after 2 retries: 25ms, 75ms)
    let mut attempts = 0usize;
    let mut recorded_sleeps = Vec::new();
    let res = persist_with_retry(
        "temp-handle",
        |h| {
            attempts += 1;
            if attempts < 3 { Err((h, 32)) } else { Ok(()) }
        },
        |&code| is_windows_file_locked_os_error(Some(code)),
        |d| recorded_sleeps.push(d),
    );
    assert_eq!(res, Ok(()));
    assert_eq!(attempts, 3);
    assert_eq!(
        recorded_sleeps,
        vec![Duration::from_millis(25), Duration::from_millis(75)]
    );

    // 2. Exhausts all 3 retries (4 total attempts: initial + 25ms + 75ms + 150ms)
    let mut attempts_exhausted = 0usize;
    let mut sleeps_exhausted = Vec::new();
    let err_res = persist_with_retry(
        "temp-handle",
        |h| {
            attempts_exhausted += 1;
            Err((h, 5))
        },
        |&code| is_windows_file_locked_os_error(Some(code)),
        |d| sleeps_exhausted.push(d),
    );
    assert_eq!(err_res, Err(("temp-handle", 5)));
    assert_eq!(attempts_exhausted, 4);
    assert_eq!(
        sleeps_exhausted,
        vec![
            Duration::from_millis(25),
            Duration::from_millis(75),
            Duration::from_millis(150),
        ]
    );

    // 3. Non-retryable error fails immediately without sleeping
    let mut non_retry_attempts = 0usize;
    let mut non_retry_sleeps = Vec::new();
    let non_retry = persist_with_retry(
        "temp-handle",
        |h| {
            non_retry_attempts += 1;
            Err((h, 2))
        },
        |&code| is_windows_file_locked_os_error(Some(code)),
        |d| non_retry_sleeps.push(d),
    );
    assert_eq!(non_retry, Err(("temp-handle", 2)));
    assert_eq!(non_retry_attempts, 1);
    assert_eq!(non_retry_sleeps, []);

    // 4. SE_DACL_PROTECTED mirroring helper
    assert_eq!(
        windows_dacl_security_info(true),
        WINDOWS_DACL_SECURITY_INFORMATION | WINDOWS_PROTECTED_DACL_SECURITY_INFORMATION
    );
    assert_eq!(
        windows_dacl_security_info(false),
        WINDOWS_DACL_SECURITY_INFORMATION | WINDOWS_UNPROTECTED_DACL_SECURITY_INFORMATION
    );
    assert_eq!(
        select_dacl_security_info(WINDOWS_SE_DACL_PROTECTED),
        WINDOWS_DACL_SECURITY_INFORMATION | WINDOWS_PROTECTED_DACL_SECURITY_INFORMATION
    );
    assert_eq!(
        select_dacl_security_info(0),
        WINDOWS_DACL_SECURITY_INFORMATION | WINDOWS_UNPROTECTED_DACL_SECURITY_INFORMATION
    );

    // 5. FILE_ATTRIBUTE_READONLY helper
    assert!(has_windows_readonly_attribute(0x1));
    assert!(has_windows_readonly_attribute(0x21));
    assert!(!has_windows_readonly_attribute(0x20));
}

#[cfg(windows)]
#[test]
fn windows_readonly_file_aborts_before_temp_and_locked_file_retries() {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x66u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );

    // 1. FILE_ATTRIBUTE_READONLY -> AbortedReadOnly
    let ro_path = dir.path().join("readonly.txt");
    let content = b"4276 3800 1234 5679";
    fs::write(&ro_path, content).unwrap();
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_path, perms).unwrap();

    let item = MaskItem::new(
        Locator::file_byte_range("file:///readonly.txt", 0, content.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );
    let ro_res =
        TransactionalMasker::mask_single(&ro_path, &item, &catalog, &key, &MaskOptions::default());
    assert_eq!(ro_res, MaskOutcome::AbortedReadOnly);

    // --out on READONLY source succeeds!
    let out_path = dir.path().join("from_ro.txt");
    let out_res = TransactionalMasker::mask_single(
        &ro_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(out_path.clone()),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        out_res,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&out_path).expect("read from_ro.txt"),
        "4276 **** **** 5679"
    );
    assert_eq!(fs::read(&ro_path).expect("ro_path untouched"), content);

    // Clear readonly so tempdir cleanup succeeds cleanly
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(false);
    fs::set_permissions(&ro_path, perms).unwrap();

    // 2. Open handle without FILE_SHARE_DELETE -> AbortedFileLocked
    let locked_path = dir.path().join("locked.txt");
    fs::write(&locked_path, content).unwrap();
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ only (no FILE_SHARE_DELETE)
        .open(&locked_path)
        .unwrap();
    let locked_item = MaskItem::new(
        Locator::file_byte_range("file:///locked.txt", 0, content.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );
    let locked_res = TransactionalMasker::mask_single(
        &locked_path,
        &locked_item,
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert_eq!(locked_res, MaskOutcome::AbortedFileLocked);
}

#[test]
fn out_mode_overwrite_rejects_same_file_as_source() {
    let dir = tempdir().expect("tempdir");
    let sub_dir = dir.path().join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    let src_path = dir.path().join("source.txt");
    let original = b"4276 3800 1234 5679";
    write_file_with_mode(&src_path, original, 0o600);

    let key = LedgerMasterKey::from_bytes([0x71u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///source.txt", 0, original.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    // 1. Direct identical path with overwrite_output: true -> AbortedInvalidOptions
    let direct_same = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(src_path.clone()),
            overwrite_output: true,
            ..MaskOptions::default()
        },
    );
    assert!(
        matches!(direct_same, MaskOutcome::AbortedInvalidOptions(_)),
        "expected AbortedInvalidOptions for identical output_path, got {direct_same:?}"
    );
    assert_eq!(fs::read(&src_path).unwrap(), original);

    // 2. Non-canonical parent/../source.txt with overwrite_output: true -> AbortedInvalidOptions
    let dotdot_same = sub_dir.join("..").join("source.txt");
    let dotdot_res = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(dotdot_same),
            overwrite_output: true,
            ..MaskOptions::default()
        },
    );
    assert!(
        matches!(dotdot_res, MaskOutcome::AbortedInvalidOptions(_)),
        "expected AbortedInvalidOptions for non-canonical same output_path, got {dotdot_res:?}"
    );
    assert_eq!(fs::read(&src_path).unwrap(), original);

    // 3. Hard-linked path to same inode -> AbortedInvalidOptions (and streaming threshold too)
    let hardlink_same = dir.path().join("hardlink_alias.txt");
    fs::hard_link(&src_path, &hardlink_same).expect("create hardlink");
    let hardlink_res = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            output_path: Some(hardlink_same),
            overwrite_output: true,
            streaming_mask_threshold_bytes: Some(4),
            ..MaskOptions::default()
        },
    );
    assert!(
        matches!(hardlink_res, MaskOutcome::AbortedInvalidOptions(_)),
        "expected AbortedInvalidOptions for hardlink to source, got {hardlink_res:?}"
    );
    assert_eq!(fs::read(&src_path).unwrap(), original);

    // 4. Unix symlink pointing to source -> AbortedInvalidOptions
    #[cfg(unix)]
    {
        let symlink_same = dir.path().join("symlink_alias.txt");
        std::os::unix::fs::symlink(&src_path, &symlink_same).expect("create symlink");
        let symlink_res = TransactionalMasker::mask_single(
            &src_path,
            &item,
            &catalog,
            &key,
            &MaskOptions {
                output_path: Some(symlink_same),
                overwrite_output: true,
                ..MaskOptions::default()
            },
        );
        assert!(
            matches!(symlink_res, MaskOutcome::AbortedInvalidOptions(_)),
            "expected AbortedInvalidOptions for symlink to source, got {symlink_res:?}"
        );
        assert_eq!(fs::read(&src_path).unwrap(), original);
    }
}

#[test]
fn streaming_backup_exists_aborts_cleanly_without_modifying_source() {
    let dir = tempdir().expect("tempdir");
    let src_path = dir.path().join("stream_bak.txt");
    let original = b"4276 3800 1234 5679";
    write_file_with_mode(&src_path, original, 0o600);

    let existing_bak = fs::canonicalize(&src_path)
        .unwrap()
        .parent()
        .unwrap()
        .join("stream_bak.txt.bak");
    fs::write(&existing_bak, b"keep me").unwrap();

    let key = LedgerMasterKey::from_bytes([0x72u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///stream_bak.txt", 0, original.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    let res = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            backup_ext: Some(OsString::from(".bak")),
            streaming_mask_threshold_bytes: Some(4),
            ..MaskOptions::default()
        },
    );
    assert_eq!(
        res,
        MaskOutcome::AbortedBackupExists {
            backup_path: existing_bak.clone(),
        }
    );
    assert_eq!(fs::read(&existing_bak).unwrap(), b"keep me");
    assert_eq!(fs::read(&src_path).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn backup_exists_precheck_runs_before_temp_file_creation() {
    let dir = tempdir().expect("tempdir");
    let src_path = dir.path().join("readonly_dir_bak.txt");
    let original = b"4276 3800 1234 5679";
    write_file_with_mode(&src_path, original, 0o600);

    let existing_bak = fs::canonicalize(&src_path)
        .unwrap()
        .parent()
        .unwrap()
        .join("readonly_dir_bak.txt.bak");
    fs::write(&existing_bak, b"existing backup").unwrap();

    // Make directory read+exec only so NamedTempFile::new_in would fail with PermissionDenied
    // if reached before the early backup_path pre-check.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();

    let key = LedgerMasterKey::from_bytes([0x73u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///readonly_dir_bak.txt", 0, original.len() as u64),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    let in_mem_res = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            backup_ext: Some(OsString::from(".bak")),
            ..MaskOptions::default()
        },
    );
    let stream_res = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            backup_ext: Some(OsString::from(".bak")),
            streaming_mask_threshold_bytes: Some(4),
            ..MaskOptions::default()
        },
    );

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        in_mem_res,
        MaskOutcome::AbortedBackupExists {
            backup_path: existing_bak.clone(),
        }
    );
    assert_eq!(
        stream_res,
        MaskOutcome::AbortedBackupExists {
            backup_path: existing_bak,
        }
    );
}

#[test]
fn dry_run_verifies_without_creating_temp_files_and_validates_options() {
    let dir = tempdir().expect("tempdir");
    let src_path = dir.path().join("dry_run_flat.txt");
    let original = b"card 4276 3800 1234 5679 end";
    write_file_with_mode(&src_path, original, 0o600);

    let key = LedgerMasterKey::from_bytes([0x74u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///dry_run_flat.txt", 5, 24),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    // 1. Invalid option combinations rejected
    let bad_out = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            output_path: Some(dir.path().join("out.txt")),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(bad_out, MaskOutcome::AbortedInvalidOptions(_)));

    let bad_bak = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            backup_ext: Some(OsString::from(".bak")),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(bad_bak, MaskOutcome::AbortedInvalidOptions(_)));

    // 2. Read-only directory proves zero temp files are created (in-memory & streaming)
    #[cfg(unix)]
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();

    let canonical_src = fs::canonicalize(&src_path).unwrap();
    let dry_in_mem = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    let dry_stream = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            streaming_mask_threshold_bytes: Some(4),
            ..MaskOptions::default()
        },
    );

    #[cfg(unix)]
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

    match dry_in_mem {
        MaskOutcome::Masked {
            resolved_path,
            replaced_count,
            used_streaming_pass,
            warnings,
            ..
        } => {
            assert_eq!(resolved_path, canonical_src);
            assert_eq!(replaced_count, 1);
            assert!(!used_streaming_pass);
            assert_eq!(warnings, []);
        }
        other => panic!("expected Masked for dry_run in-memory, got {other:?}"),
    }
    match dry_stream {
        MaskOutcome::Masked {
            resolved_path,
            replaced_count,
            used_streaming_pass,
            warnings,
            ..
        } => {
            assert_eq!(resolved_path, canonical_src);
            assert_eq!(replaced_count, 1);
            assert!(!used_streaming_pass);
            assert_eq!(warnings, []);
        }
        other => panic!("expected Masked for dry_run streaming, got {other:?}"),
    }
    assert_eq!(fs::read(&src_path).unwrap(), original);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn dry_run_without_out_skips_in_place_guards_and_never_overwrites_empty_targets() {
    let dir = tempdir().expect("tempdir");
    let src_path = dir.path().join("dry_empty.txt");
    let original = b"4276-3800-1234-5679 untouched";
    write_file_with_mode(&src_path, original, 0o600);

    // Create hard link (nlink == 2) to verify dry_run does not enforce --in-place nlink == 1.
    let hardlink_path = dir.path().join("dry_empty_link.txt");
    fs::hard_link(&src_path, &hardlink_path).unwrap();

    let key = LedgerMasterKey::from_bytes([0x75u8; 32]);
    let catalog = build_catalog();
    let card_det = card_detector();
    let hmac = key.compute_value_hmac(
        &card_det.key,
        card_det.normalizer_version,
        b"4276380012345679",
    );
    let item = MaskItem::new(
        Locator::file_byte_range("file:///dry_empty.txt", 0, 19),
        &card_det.key,
        *key.key_id(),
        hmac,
    );

    // Empty-target dry_run in both in-memory and streaming modes, plus mask_truncated with empty targets.
    #[cfg(unix)]
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();

    let empty_in_mem = TransactionalMasker::mask_batch(
        &src_path,
        &[],
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    let empty_stream = TransactionalMasker::mask_batch(
        &src_path,
        &[],
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            streaming_mask_threshold_bytes: Some(4),
            ..MaskOptions::default()
        },
    );
    let empty_trunc = TransactionalMasker::mask_truncated(
        &src_path,
        &[],
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );
    let non_empty_hardlink = TransactionalMasker::mask_single(
        &src_path,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            dry_run: true,
            ..MaskOptions::default()
        },
    );

    #[cfg(unix)]
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(
        empty_in_mem,
        MaskOutcome::Masked {
            replaced_count: 0,
            ..
        }
    ));
    assert!(matches!(
        empty_stream,
        MaskOutcome::Masked {
            replaced_count: 0,
            ..
        }
    ));
    assert!(matches!(
        empty_trunc,
        MaskOutcome::Masked {
            replaced_count: 0,
            ..
        }
    ));
    assert!(matches!(
        non_empty_hardlink,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_eq!(fs::read(&src_path).unwrap(), original);
    assert_eq!(fs::read(&hardlink_path).unwrap(), original);
}

#[test]
fn flat_masker_supports_redact_label_for_batch_streaming_and_truncated() {
    let dir = tempdir().expect("tempdir");
    let key = LedgerMasterKey::from_bytes([0x76u8; 32]);
    let mut det = card_detector();
    det.mask_default = ads_mask::MaskConfig::redact_label();
    let mut catalog = ads_reveal::InMemoryDetectorCatalog::new();
    catalog.insert(det.clone());

    let hmac = key.compute_value_hmac(&det.key, det.normalizer_version, b"4276380012345679");

    let p1 = dir.path().join("redact_batch.txt");
    fs::write(&p1, b"card=4276-3800-1234-5679;").unwrap();
    let item = MaskItem::new(
        Locator::file_byte_range("file:///redact_batch.txt", 5, 24),
        &det.key,
        *key.key_id(),
        hmac,
    );
    let out1 = TransactionalMasker::mask_single(
        &p1,
        &item,
        &catalog,
        &key,
        &MaskOptions {
            streaming_mask_threshold_bytes: Some(4),
            ..MaskOptions::default()
        },
    );
    assert!(matches!(
        out1,
        MaskOutcome::Masked {
            replaced_count: 1,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&p1).unwrap(),
        "card=[GLOBAL_PAYMENT_CARD];"
    );

    let p2 = dir.path().join("redact_trunc.txt");
    fs::write(&p2, b"a 4276-3800-1234-5679 b 4276-3800-1234-5679").unwrap();
    let target = ads_reveal::TruncatedMaskTarget::new(&det.key, *key.key_id(), hmac);
    let out2 = TransactionalMasker::mask_truncated(
        &p2,
        &[target],
        &catalog,
        &key,
        &MaskOptions::default(),
    );
    assert!(matches!(
        out2,
        MaskOutcome::Masked {
            replaced_count: 2,
            ..
        }
    ));
    assert_eq!(
        fs::read_to_string(&p2).unwrap(),
        "a [GLOBAL_PAYMENT_CARD] b [GLOBAL_PAYMENT_CARD]"
    );
}

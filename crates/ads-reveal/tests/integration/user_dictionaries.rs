#![allow(clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;

use ads_detect::{DetectionPlan, PlanOptions, UserDictionaryRule};
use ads_reveal::{
    ContextDisplayMode, DetectionPlanCatalog, InMemoryDetectorCatalog, KeyStore, LedgerMasterKey,
    MaskConfig, ObjectRevealOutcome, ObjectRevealRequest, OnDemandReveal, RevealContextRequest,
    RevealContextService, RevealOptions, RevealOutcome, RevealRequest, SpanVerifyStatus,
    UserDictionarySpec, UserSigBoundary,
};
use ads_types::{
    FindingFlags, Locator, LocatorSegment, NORMALIZER_VERSION_V1, Normalizer, ObjectFlags, Severity,
};
use tempfile::TempDir;

#[test]
fn user_dictionary_live_verification_negative_and_positive_cases() {
    let dir = TempDir::new().expect("tempdir");
    let master_key = LedgerMasterKey::from_bytes([0x42; 32]);
    let key_id = *master_key.key_id();
    let mut keys = KeyStore::new();
    keys.insert(master_key.clone());

    let dict_key = String::from("user.dict.projects");
    let entries = vec![
        String::from("Проект Альфа"),
        String::from("SecretCode-42"),
        String::from("keyword"),
    ];
    let spec = UserDictionarySpec::new(
        dict_key.clone(),
        entries.clone(),
        UserSigBoundary::WholeWord,
        true,
        MaskConfig::redact('*'),
    );

    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_dictionary(spec);

    let hmac_alpha = master_key.compute_value_hmac(
        &dict_key,
        NORMALIZER_VERSION_V1,
        Normalizer::UnicodeLowerCollapseWs
            .normalize("Проект Альфа")
            .as_bytes(),
    );
    let hmac_keyword = master_key.compute_value_hmac(
        &dict_key,
        NORMALIZER_VERSION_V1,
        Normalizer::UnicodeLowerCollapseWs
            .normalize("keyword")
            .as_bytes(),
    );

    // 1. Positive case: Cyrillic case-insensitive match with whole-word boundaries.
    let ok_path = dir.path().join("ok.txt");
    let ok_text = "Статус: ПРОЕКТ АЛЬФА активен";
    let start = ok_text.find("ПРОЕКТ АЛЬФА").expect("offset");
    let end = start + "ПРОЕКТ АЛЬФА".len();
    fs::write(&ok_path, ok_text).expect("write ok.txt");
    let out = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &ok_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///ok.txt",
                vec![LocatorSegment::FileByteRange {
                    start: start as u64,
                    end: end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_alpha,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    match out {
        RevealOutcome::Revealed { value, status } => {
            assert_eq!(value.as_str(), "ПРОЕКТ АЛЬФА");
            assert_eq!(status, SpanVerifyStatus::Verified);
        }
        other => panic!("expected Verified, got {other:?}"),
    }

    // 2. BoundaryBroken: attaching a letter to the word breaks WholeWord boundary.
    let broken_path = dir.path().join("boundary.txt");
    let broken_text = "Статус: ПРОЕКТ АЛЬФАХ активен";
    fs::write(&broken_path, broken_text).expect("write boundary.txt");
    let out = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &broken_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///boundary.txt",
                vec![LocatorSegment::FileByteRange {
                    start: start as u64,
                    end: end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_alpha,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    assert!(
        matches!(
            out,
            RevealOutcome::Revealed {
                status: SpanVerifyStatus::BoundaryBroken,
                ..
            }
        ),
        "expected BoundaryBroken, got {out:?}"
    );

    // 3. NotAMatch on double spaces ("Проект  Альфа"): proves fold_ascii_cyrillic_str is used
    //    (NOT UnicodeLowerCollapseWs which would collapse spaces!).
    let dbl_path = dir.path().join("dbl_space.txt");
    let dbl_text = "Статус: Проект  Альфа активен";
    let dbl_start = dbl_text.find("Проект  Альфа").expect("offset");
    let dbl_end = dbl_start + "Проект  Альфа".len();
    fs::write(&dbl_path, dbl_text).expect("write dbl_space.txt");
    let out = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &dbl_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///dbl_space.txt",
                vec![LocatorSegment::FileByteRange {
                    start: dbl_start as u64,
                    end: dbl_end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_alpha,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    assert!(
        matches!(
            out,
            RevealOutcome::Revealed {
                status: SpanVerifyStatus::NotAMatch,
                ..
            }
        ),
        "double spaces must be NotAMatch, got {out:?}"
    );

    // 4. NotAMatch on Kelvin sign U+212A ("\u{212A}eyword" vs "keyword"): proves fold_ascii_cyrillic_str
    //    is used (NOT UnicodeLowerCollapseWs which folds U+212A -> 'k'!).
    let kelvin_path = dir.path().join("kelvin.txt");
    let kelvin_word = "\u{212A}eyword";
    let kelvin_text = format!("word: {kelvin_word} end");
    let k_start = kelvin_text.find(kelvin_word).expect("offset");
    let k_end = k_start + kelvin_word.len();
    fs::write(&kelvin_path, &kelvin_text).expect("write kelvin.txt");
    let out = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &kelvin_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///kelvin.txt",
                vec![LocatorSegment::FileByteRange {
                    start: k_start as u64,
                    end: k_end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_keyword,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    assert!(
        matches!(
            out,
            RevealOutcome::Revealed {
                status: SpanVerifyStatus::NotAMatch,
                ..
            }
        ),
        "Kelvin sign U+212A must be NotAMatch, got {out:?}"
    );

    // 5. ValueChanged: substituting one word from the SAME dictionary with another word from the
    //    same dictionary matches the dictionary + boundaries, but fails value_hmac -> ValueChanged.
    let swapped_path = dir.path().join("swapped.txt");
    let swapped_text = "Статус: SecretCode-42 активен";
    let s_start = swapped_text.find("SecretCode-42").expect("offset");
    let s_end = s_start + "SecretCode-42".len();
    fs::write(&swapped_path, swapped_text).expect("write swapped.txt");
    let out = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &swapped_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///swapped.txt",
                vec![LocatorSegment::FileByteRange {
                    start: s_start as u64,
                    end: s_end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_alpha,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    assert!(
        matches!(
            out,
            RevealOutcome::Revealed {
                status: SpanVerifyStatus::ValueChanged,
                ..
            }
        ),
        "substituting another dictionary word must be ValueChanged, got {out:?}"
    );

    // 6. DetectionPlanCatalog + RevealContextService wires user_dictionaries from DetectionPlan.
    let plan = Arc::new(
        DetectionPlan::from_sources_with_options(
            Vec::new(),
            &BTreeSet::default(),
            &PlanOptions {
                user_dictionaries: vec![UserDictionaryRule {
                    key: dict_key.clone(),
                    entries,
                    severity: Severity::High,
                    boundary_mode: UserSigBoundary::WholeWord,
                    case_insensitive: true,
                    mask_default: MaskConfig::redact('*'),
                }],
                ..PlanOptions::default()
            },
        )
        .expect("compile plan"),
    );
    let plan_catalog = DetectionPlanCatalog::new(Arc::clone(&plan));
    assert!(ads_reveal::DetectorCatalog::get_user_dictionary(&plan_catalog, &dict_key).is_some());
    let ctx_service = RevealContextService::new(plan);
    let ctx_out = ctx_service.reveal_context(
        &RevealContextRequest {
            file_path: &ok_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///ok.txt",
                vec![LocatorSegment::FileByteRange {
                    start: start as u64,
                    end: end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_alpha,
            finding_flags: FindingFlags::EMPTY,
            encoding: None,
            mode: ContextDisplayMode::MaskAllFindings,
            context_radius_chars: 32,
            custom_validator: None,
            sibling_findings: &[],
            scan_had_analyzers: false,
            ledger_unavailable_or_truncated: false,
        },
        &keys,
    );
    assert!(
        matches!(ctx_out, ads_reveal::RevealContextOutcome::Revealed { .. }),
        "expected Revealed context, got {ctx_out:?}"
    );
}

#[test]
fn user_dictionary_case_sensitive_and_locators_truncated_streaming() {
    let dir = TempDir::new().expect("tempdir");
    let master_key = LedgerMasterKey::from_bytes([0x55; 32]);
    let key_id = *master_key.key_id();
    let mut keys = KeyStore::new();
    keys.insert(master_key.clone());

    let dict_key = String::from("user.dict.exact");
    let spec = UserDictionarySpec::new(
        dict_key.clone(),
        vec![String::from("AlphaCode"), String::from("BetaCode")],
        UserSigBoundary::WholeWord,
        false,
        MaskConfig::redact('*'),
    );
    let mut catalog = InMemoryDetectorCatalog::new();
    catalog.insert_user_dictionary(spec);

    let hmac_exact = master_key.compute_value_hmac(
        &dict_key,
        NORMALIZER_VERSION_V1,
        Normalizer::Raw.normalize("AlphaCode").as_bytes(),
    );

    // 1. case_insensitive = false rejects different case as NotAMatch.
    let wrong_case_path = dir.path().join("wrong_case.txt");
    let wrong_text = "token: alphacode end";
    let w_start = wrong_text.find("alphacode").expect("offset");
    let w_end = w_start + "alphacode".len();
    fs::write(&wrong_case_path, wrong_text).expect("write wrong_case.txt");
    let out = OnDemandReveal::reveal(
        &RevealRequest {
            file_path: &wrong_case_path,
            source_uri: None,
            locator: &Locator::new(
                "file:///wrong_case.txt",
                vec![LocatorSegment::FileByteRange {
                    start: w_start as u64,
                    end: w_end as u64,
                }],
            ),
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_exact,
            encoding: None,
        },
        &catalog,
        &keys,
        None,
    );
    assert!(
        matches!(
            out,
            RevealOutcome::Revealed {
                status: SpanVerifyStatus::NotAMatch,
                ..
            }
        ),
        "case_insensitive=false must reject different case as NotAMatch, got {out:?}"
    );

    // 2. LOCATORS_TRUNCATED triggers streaming EngineProgram::compile_with_dictionaries pass.
    let stream_path = dir.path().join("truncated.txt");
    let stream_text = "first AlphaCode middle alphacode second AlphaCode end";
    fs::write(&stream_path, stream_text).expect("write truncated.txt");
    let obj_out = OnDemandReveal::reveal_object(
        &ObjectRevealRequest {
            file_path: &stream_path,
            source_uri: None,
            object_flags: ObjectFlags::LOCATORS_TRUNCATED,
            locators: &[],
            detector_key: &dict_key,
            key_id,
            expected_value_hmac: hmac_exact,
            encoding: None,
        },
        &catalog,
        &keys,
        &RevealOptions::default(),
    );
    match obj_out {
        ObjectRevealOutcome::Revealed {
            occurrences,
            used_streaming_pass,
        } => {
            assert!(used_streaming_pass);
            assert_eq!(occurrences.len(), 2);
            assert!(occurrences.iter().all(|o| {
                o.value.as_str() == "AlphaCode" && o.status == SpanVerifyStatus::Verified
            }));
        }
        other => panic!("expected streaming Revealed occurrences, got {other:?}"),
    }
}

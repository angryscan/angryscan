use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{ADSPACK_MAGIC, RecognizerSpec, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec, WeightedCharMap};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn target_profile_dir(root: &Path) -> PathBuf {
    let target_dir =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.parent() == Some(target_dir.as_path()) {
                return ancestor.to_path_buf();
            }
        }
    }

    if cfg!(debug_assertions) {
        target_dir.join("debug")
    } else {
        target_dir.join("release")
    }
}

fn ensure_full_shared_lib(root: &Path, profile_dir: &Path) -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root).args([
        "rustc",
        "--offline",
        "-p",
        "ads-capi",
        "--lib",
        "--crate-type",
        "cdylib",
    ]);
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    if cfg!(feature = "ffi-test-hooks") {
        cmd.args(["--features", "ffi-test-hooks"]);
    }
    let status = cmd.status().expect("invoke cargo build for ads-capi");
    assert!(status.success(), "cargo build for ads-capi failed");

    let lib_name = if cfg!(target_os = "macos") {
        "libangryscan.dylib"
    } else if cfg!(target_os = "windows") {
        "angryscan.dll"
    } else {
        "libangryscan.so"
    };
    let lib_path = profile_dir.join(lib_name);
    assert!(
        lib_path.is_file(),
        "expected compiled library at {}",
        lib_path.display()
    );
    lib_path
}

fn build_signed_cbor_pack(sk: &SigningKey, payload: &ciborium::Value) -> Vec<u8> {
    let mut cbor_bytes = Vec::new();
    ciborium::into_writer(payload, &mut cbor_bytes).expect("encode cbor");
    let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

    let vk = sk.verifying_key();
    let key_id = compute_pack_key_id(vk.as_bytes());
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(ADSPACK_MAGIC);
    header.extend_from_slice(&64u32.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&key_id);
    header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
    header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

    let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
    signed_msg.extend_from_slice(&header);
    signed_msg.extend_from_slice(&compressed);
    let sig = sk.sign(&signed_msg);

    let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
    container.extend_from_slice(&header);
    container.extend_from_slice(&sig.to_bytes());
    container.extend_from_slice(&compressed);
    container
}

fn build_ru_payload(
    dicts: &ciborium::Value,
    locales: &ciborium::Value,
    mask: &ciborium::Value,
    word_boundary: &ciborium::Value,
) -> ciborium::Value {
    let digit_boundary =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap();
    let inn_validators = ciborium::Value::serialized(&vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 10,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
        ValidatorSpec::WeightedMod {
            weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 11,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ])
    .unwrap();
    let kv_rec = ciborium::Value::serialized(&RecognizerSpec::KeyValueAssign {
        keys: vec![String::from("api_key")],
        operators: vec![String::from("=")],
        allow_quoted: true,
        max_gap_bytes: 16,
        also_cell_only: false,
    })
    .unwrap();

    cbor!({
        "pack_id" => "ads.pii.ru",
        "pack_version" => "2.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [
            {
                "key" => "ru.inn.12",
                "version" => "2.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => r"\d{12}",
                "capabilities_required" => [],
                "boundary" => digit_boundary,
                "normalizer" => "DigitsOnly",
                "normalizer_version" => 1u64,
                "validators" => inn_validators,
                "scoring" => {
                    "prior" => -3.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => -0.5,
                    "high_recall_threshold" => 0.01,
                    "field_weights" => { "inn" => 4.5 },
                    "context_weights" => {},
                    "left_ctx" => 48,
                    "right_ctx" => 48
                },
                "mask_default" => mask.clone()
            },
            {
                "key" => "ru.secret.kv",
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "secret",
                "jurisdiction" => "ru",
                "pattern" => r"SEC-[A-Z0-9]{6}",
                "capabilities_required" => [],
                "boundary" => word_boundary.clone(),
                "normalizer" => "Raw",
                "normalizer_version" => 1u64,
                "validators" => [],
                "recognizer" => kv_rec,
                "scoring" => {
                    "prior" => 0.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 3.0,
                    "field_weights" => {},
                    "context_weights" => {},
                    "left_ctx" => 0,
                    "right_ctx" => 0
                },
                "mask_default" => mask.clone()
            }
        ],
        "dictionaries" => dicts.clone(),
        "locales" => locales.clone()
    })
    .unwrap()
}

fn build_us_payload(
    dicts: &ciborium::Value,
    locales: &ciborium::Value,
    mask: &ciborium::Value,
    word_boundary: &ciborium::Value,
) -> ciborium::Value {
    cbor!({
        "pack_id" => "ads.pii.us",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [
            {
                "key" => "us.tag",
                "version" => "1.0.0",
                "severity" => "low",
                "category" => "pii",
                "jurisdiction" => "us",
                "pattern" => r"USTAG-[0-9]{4}",
                "capabilities_required" => [],
                "boundary" => word_boundary.clone(),
                "normalizer" => "Raw",
                "normalizer_version" => 1u64,
                "validators" => [],
                "scoring" => {
                    "prior" => 1.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 2.0,
                    "field_weights" => {},
                    "context_weights" => {},
                    "left_ctx" => 0,
                    "right_ctx" => 0
                },
                "mask_default" => mask.clone()
            }
        ],
        "dictionaries" => dicts.clone(),
        "locales" => locales.clone()
    })
    .unwrap()
}

#[allow(clippy::too_many_lines)]
fn build_m2_calib_payload(
    dicts: &ciborium::Value,
    locales: &ciborium::Value,
    mask: &ciborium::Value,
    word_boundary: &ciborium::Value,
) -> ciborium::Value {
    let digit_boundary =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap();
    let inn_validators = ciborium::Value::serialized(&vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 10,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
        ValidatorSpec::WeightedMod {
            weights: vec![3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0],
            modulus: 11,
            secondary_mod: Some(10),
            check_digit_index: 11,
            check_len: 1,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ])
    .unwrap();
    let snils_validators = ciborium::Value::serialized(&vec![
        ValidatorSpec::NotDegenerate,
        ValidatorSpec::WeightedMod {
            weights: vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
            modulus: 101,
            secondary_mod: Some(100),
            check_digit_index: 9,
            check_len: 2,
            fallback_weights: None,
            fallback_trigger: None,
            char_map: WeightedCharMap::Digits,
            check_alphabet: None,
        },
    ])
    .unwrap();

    cbor!({
        "pack_id" => "ads.calib.c11",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [
            {
                "key" => "ru.inn.12",
                "version" => "2.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => r"\d{12}",
                "capabilities_required" => [],
                "boundary" => digit_boundary,
                "normalizer" => "DigitsOnly",
                "normalizer_version" => 1u64,
                "validators" => inn_validators,
                "scoring" => {
                    "prior" => -3.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => -0.5,
                    "field_weights" => { "inn" => 4.5 },
                    "context_weights" => {},
                    "left_ctx" => 48,
                    "right_ctx" => 48
                },
                "mask_default" => mask.clone()
            },
            {
                "key" => "ru.snils",
                "version" => "1.0.0",
                "severity" => "high",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => r"\d{3}-\d{3}-\d{3} \d{2}",
                "capabilities_required" => [],
                "boundary" => digit_boundary,
                "normalizer" => "DigitsOnly",
                "normalizer_version" => 1u64,
                "validators" => snils_validators,
                "scoring" => {
                    "prior" => -2.5,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 0.5,
                    "field_weights" => {},
                    "context_weights" => {},
                    "peer_detector_weights" => { "ru.inn.12" => 1.25 },
                    "left_ctx" => 16,
                    "right_ctx" => 16
                },
                "mask_default" => mask.clone()
            },
            {
                "key" => "ru.snils_peer",
                "version" => "1.0.0",
                "severity" => "medium",
                "category" => "pii",
                "jurisdiction" => "ru",
                "pattern" => r"SNILSPEER-[0-9]{4}",
                "capabilities_required" => [],
                "boundary" => word_boundary.clone(),
                "normalizer" => "Raw",
                "normalizer_version" => 1u64,
                "validators" => [],
                "scoring" => {
                    "prior" => -2.0,
                    "report_threshold" => 0.7,
                    "pattern_llr" => 0.5,
                    "field_weights" => {},
                    "context_weights" => {},
                    "peer_detector_weights" => { "ru.snils" => 5.0 },
                    "left_ctx" => 0,
                    "right_ctx" => 0
                },
                "mask_default" => mask.clone()
            }
        ],
        "dictionaries" => dicts.clone(),
        "locales" => locales.clone()
    })
    .unwrap()
}

fn write_m1_multi_packs(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let mut vk_hex = String::with_capacity(64);
    for b in sk.verifying_key().as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(vk_hex, "{b:02x}");
    }
    let pub_path = dir.join("m1.pub");
    std::fs::write(&pub_path, vk_hex).expect("write pubkey");

    let dicts = ciborium::Value::serialized(&InMemoryDictionaryProvider::default()).unwrap();
    let locales = ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap();
    let word_boundary =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordAscii)).unwrap();
    let mask = ciborium::Value::serialized(&MaskConfig {
        strategy: MaskStrategy::KeepLast,
        keep_first: 0,
        keep_last: 4,
        mask_char: '*',
    })
    .unwrap();

    let ru_payload = build_ru_payload(&dicts, &locales, &mask, &word_boundary);
    let ru_path = dir.join("m1_ru.adspack");
    std::fs::write(&ru_path, build_signed_cbor_pack(&sk, &ru_payload)).expect("write m1_ru pack");

    let us_payload = build_us_payload(&dicts, &locales, &mask, &word_boundary);
    let us_path = dir.join("m1_us.adspack");
    std::fs::write(&us_path, build_signed_cbor_pack(&sk, &us_payload)).expect("write m1_us pack");

    let calib_payload = build_m2_calib_payload(&dicts, &locales, &mask, &word_boundary);
    let calib_path = dir.join("m2_calib.adspack");
    std::fs::write(&calib_path, build_signed_cbor_pack(&sk, &calib_payload))
        .expect("write m2_calib pack");

    (ru_path, us_path, pub_path, calib_path)
}

#[test]
fn c11_full_integration() {
    let root = repo_root();
    let profile_dir = target_profile_dir(&root);
    let lib_path = ensure_full_shared_lib(&root, &profile_dir);

    let tmp = tempfile::tempdir().expect("tempdir");
    let exe_path = tmp.path().join(if cfg!(windows) {
        "c11_full.exe"
    } else {
        "c11_full"
    });
    let c_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/c11_full.c");
    let spec_c = root.join("spec/c");

    let cc = std::env::var("CC").unwrap_or_else(|_| String::from("cc"));
    let mut cmd = Command::new(&cc);
    cmd.arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(&spec_c);
    if cfg!(feature = "ffi-test-hooks") {
        cmd.arg("-DADS_FFI_TEST_HOOKS=1");
    }
    cmd.arg(&c_src).arg(&lib_path).arg("-o").arg(&exe_path);
    if !cfg!(windows) {
        cmd.arg("-lpthread");
    }
    if cfg!(target_os = "linux") || cfg!(target_os = "macos") {
        cmd.arg(format!("-Wl,-rpath,{}", profile_dir.display()));
    }

    let compile_out = cmd.output().expect("run C11 compiler");
    assert!(
        compile_out.status.success(),
        "C11 compilation failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile_out.stdout),
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let (m1_ru, m1_us, m1_pub, m2_calib) = write_m1_multi_packs(tmp.path());
    let fixtures = root.join("crates/ads-capi-detect/tests/fixtures");
    let run_out = Command::new(&exe_path)
        .arg(fixtures.join("fixture.adspack"))
        .arg(fixtures.join("fixture.pub"))
        .arg(&m1_ru)
        .arg(&m1_us)
        .arg(&m1_pub)
        .arg(&m2_calib)
        .output()
        .expect("run c11_full binary");
    assert!(
        run_out.status.success(),
        "c11_full failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

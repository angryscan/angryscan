use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use ads_mask::{MaskConfig, MaskStrategy};
use ads_pack::{ADSPACK_MAGIC, RecognizerSpec, compute_pack_key_id};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_validate::InMemoryDictionaryProvider;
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

fn ensure_detect_shared_lib(root: &Path, profile_dir: &Path) -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root).args([
        "rustc",
        "--offline",
        "-p",
        "ads-capi-detect",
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
    let status = cmd
        .status()
        .expect("invoke cargo build for ads-capi-detect");
    assert!(status.success(), "cargo build for ads-capi-detect failed");

    let lib_name = if cfg!(target_os = "macos") {
        "libangryscan_detect.dylib"
    } else if cfg!(target_os = "windows") {
        "angryscan_detect.dll"
    } else {
        "libangryscan_detect.so"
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

fn simple_detector_cbor(
    key: &str,
    severity: &str,
    category: &str,
    jurisdiction: &str,
    pattern: &str,
    boundary: &ciborium::Value,
    mask_default: &ciborium::Value,
) -> ciborium::Value {
    cbor!({
        "key" => key,
        "version" => "1.0.0",
        "severity" => severity,
        "category" => category,
        "jurisdiction" => jurisdiction,
        "pattern" => pattern,
        "capabilities_required" => [],
        "boundary" => boundary,
        "normalizer" => "Raw",
        "normalizer_version" => 1u64,
        "validators" => [],
        "scoring" => {
            "prior" => -1.0,
            "report_threshold" => 0.7,
            "pattern_llr" => 2.0,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 0,
            "right_ctx" => 0
        },
        "mask_default" => mask_default
    })
    .unwrap()
}

fn write_m1_test_packs(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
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
    let boundary =
        ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::Digit)).unwrap();
    let mask = ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap();
    let redact_label_mask = ciborium::Value::serialized(&MaskConfig::redact_label()).unwrap();
    let kv_rec = ciborium::Value::serialized(&RecognizerSpec::KeyValueAssign {
        keys: vec![String::from("api_key")],
        operators: vec![String::from("=")],
        allow_quoted: true,
        max_gap_bytes: 16,
        also_cell_only: false,
    })
    .unwrap();

    let card_det = simple_detector_cbor(
        "finance.card_test",
        "critical",
        "finance",
        "global",
        r"\d{4}",
        &boundary,
        &mask,
    );
    let redact_label_det = simple_detector_cbor(
        "ru.redact.label",
        "medium",
        "pii",
        "ru",
        r"\d{6}",
        &boundary,
        &redact_label_mask,
    );
    let kv_det = cbor!({
        "key" => "ru.secret.kv",
        "version" => "1.0.0",
        "severity" => "high",
        "category" => "secret",
        "jurisdiction" => "ru",
        "pattern" => r"[A-Z0-9]{6}",
        "capabilities_required" => [],
        "boundary" => boundary,
        "normalizer" => "Raw",
        "normalizer_version" => 1u64,
        "validators" => [],
        "recognizer" => kv_rec,
        "scoring" => {
            "prior" => 5.0,
            "report_threshold" => 0.7,
            "pattern_llr" => 5.0,
            "field_weights" => {},
            "context_weights" => {},
            "left_ctx" => 0,
            "right_ctx" => 0
        },
        "mask_default" => ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        }).unwrap()
    })
    .unwrap();

    let m1_payload = cbor!({
        "pack_id" => "ads.finance",
        "pack_version" => "1.0.0",
        "min_engine_abi" => 1u64,
        "detectors" => [card_det, kv_det, redact_label_det],
        "dictionaries" => dicts.clone(),
        "locales" => locales.clone()
    })
    .unwrap();
    let m1_path = dir.join("m1.adspack");
    std::fs::write(&m1_path, build_signed_cbor_pack(&sk, &m1_payload)).expect("write m1 pack");

    let abi_v3_payload = cbor!({
        "pack_id" => "ads.future",
        "pack_version" => "3.0.0",
        "min_engine_abi" => 3u64,
        "future_header" => true,
        "detectors" => [],
        "dictionaries" => dicts,
        "locales" => locales
    })
    .unwrap();
    let abi_v3_path = dir.join("abi_v3.adspack");
    std::fs::write(&abi_v3_path, build_signed_cbor_pack(&sk, &abi_v3_payload))
        .expect("write abi_v3 pack");

    (m1_path, pub_path, abi_v3_path)
}

#[test]
fn c11_detect_integration() {
    let root = repo_root();
    let profile_dir = target_profile_dir(&root);
    let lib_path = ensure_detect_shared_lib(&root, &profile_dir);

    let tmp = tempfile::tempdir().expect("tempdir");
    let exe_path = tmp.path().join(if cfg!(windows) {
        "c11_detect.exe"
    } else {
        "c11_detect"
    });
    let c_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/c11_detect.c");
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

    let (m1_pack, m1_pub, abi_v3_pack) = write_m1_test_packs(tmp.path());
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let run_out = Command::new(&exe_path)
        .arg(fixtures.join("fixture.adspack"))
        .arg(fixtures.join("fixture.pub"))
        .arg(&m1_pack)
        .arg(&m1_pub)
        .arg(&abi_v3_pack)
        .output()
        .expect("run c11_detect binary");
    assert!(
        run_out.status.success(),
        "c11_detect failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
}

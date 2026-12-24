use std::io::Cursor;

use ads_plugin::{
    BundleError, BundleStreamLimits, NativeTrustOrigin, RegistryTrustStore,
    install_adsbundle_to_modules_dir,
};
use ads_plugin_runtime::{current_native_target_triple, verify_installed_module_dir};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn build_signed_bundle(
    signing_key: &SigningKey,
    index_json: &[u8],
    artifacts: &[(&str, &[u8])],
) -> Vec<u8> {
    let sig = signing_key.sign(index_json);
    let mut builder = tar::Builder::new(Vec::new());

    let mut append = |path: &str, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, path, Cursor::new(data))
            .expect("append tar entry");
    };

    append("index.json", index_json);
    append("index.sig", &sig.to_bytes());
    for (name, bytes) in artifacts {
        append(&format!("artifacts/{name}"), bytes);
    }

    builder.into_inner().expect("finish tar")
}

fn make_multi_module_bundle(
    signing_key: &SigningKey,
    target: &str,
) -> (Vec<u8>, RegistryTrustStore) {
    let pdf_main = b"fake-pdfium-plugin-binary";
    let pdf_lib = b"fake-libpdfium-companion";
    let pdf_manifest = b"id = \"ads-extractor-pdfium\"\n";
    let pdf_ftl = b"hello = Privet\n";
    let parquet_main = b"fake-parquet-exporter-binary";

    let index = serde_json::json!({
        "schema_version": 1,
        "generated_at": "2026-04-01T00:00:00Z",
        "modules": [
            {
                "id": "ads-extractor-pdfium",
                "version": "1.0.0",
                "kind": "extractor",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": "libads_extractor_pdfium.so",
                "sha256_hex": sha256_hex(pdf_main),
                "size_bytes": pdf_main.len(),
                "requires_core": ">=0.1.0",
                "companions": [
                    {
                        "filename": "libpdfium.so",
                        "sha256_hex": sha256_hex(pdf_lib),
                        "size_bytes": pdf_lib.len()
                    },
                    {
                        "filename": "pdfium.manifest.toml",
                        "sha256_hex": sha256_hex(pdf_manifest),
                        "size_bytes": pdf_manifest.len(),
                        "install_relpath": "manifest.toml"
                    },
                    {
                        "filename": "pdfium.ru.ftl",
                        "sha256_hex": sha256_hex(pdf_ftl),
                        "size_bytes": pdf_ftl.len(),
                        "install_relpath": "locales/ru.ftl"
                    }
                ]
            },
            {
                "id": "ads-exporter-parquet",
                "version": "1.0.0",
                "kind": "exporter",
                "abi": "native-c-abi",
                "target_triple": target,
                "filename": "libads_exporter_parquet.so",
                "sha256_hex": sha256_hex(parquet_main),
                "size_bytes": parquet_main.len(),
                "requires_core": ">=0.1.0"
            }
        ]
    });
    let index_bytes = serde_json::to_vec(&index).expect("serialize index");

    let bundle_bytes = build_signed_bundle(
        signing_key,
        &index_bytes,
        &[
            ("libads_extractor_pdfium.so", pdf_main),
            ("libpdfium.so", pdf_lib),
            ("pdfium.manifest.toml", pdf_manifest),
            ("pdfium.ru.ftl", pdf_ftl),
            ("libads_exporter_parquet.so", parquet_main),
        ],
    );

    let mut trust_store = RegistryTrustStore::empty();
    trust_store
        .add_official_pubkey(&signing_key.verifying_key().to_bytes())
        .expect("add pubkey");

    (bundle_bytes, trust_store)
}

#[test]
fn verifies_installed_module_with_companions_and_ignores_sibling_modules() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let target = current_native_target_triple();
    let (bundle_bytes, trust_store) = make_multi_module_bundle(&signing_key, target);

    let bundle_path = tmp.path().join("m3a.adsbundle");
    std::fs::write(&bundle_path, &bundle_bytes).expect("write bundle");
    let modules_dir = tmp.path().join("modules");

    install_adsbundle_to_modules_dir(
        &bundle_path,
        &modules_dir,
        &trust_store,
        &BundleStreamLimits::default(),
    )
    .expect("install bundle");

    // Delete sibling module completely — verifying `ads-extractor-pdfium` must ignore it.
    std::fs::remove_dir_all(modules_dir.join("ads-exporter-parquet")).expect("remove sibling");

    let mod_dir = modules_dir.join("ads-extractor-pdfium");
    let verified =
        verify_installed_module_dir(&mod_dir, "ads-extractor-pdfium", target, &trust_store)
            .expect("verify installed module");

    assert_eq!(verified.trust_origin, NativeTrustOrigin::OfficialRelease);
    assert_eq!(verified.module.id, "ads-extractor-pdfium");
    assert!(verified.module_dir.is_absolute());
    assert!(verified.artifact_path.is_file());
    assert_eq!(verified.companion_paths.len(), 3);
    assert!(verified.companion_paths["libpdfium.so"].is_file());
    assert!(verified.companion_paths["manifest.toml"].is_file());
    assert!(verified.companion_paths["locales/ru.ftl"].is_file());
}

#[test]
fn rejects_tampered_companion_with_artifact_digest_mismatch() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let signing_key = SigningKey::from_bytes(&[9u8; 32]);
    let target = current_native_target_triple();
    let (bundle_bytes, trust_store) = make_multi_module_bundle(&signing_key, target);

    let bundle_path = tmp.path().join("m3a.adsbundle");
    std::fs::write(&bundle_path, &bundle_bytes).expect("write bundle");
    let modules_dir = tmp.path().join("modules");

    install_adsbundle_to_modules_dir(
        &bundle_path,
        &modules_dir,
        &trust_store,
        &BundleStreamLimits::default(),
    )
    .expect("install bundle");

    let mod_dir = modules_dir.join("ads-extractor-pdfium");
    // Tamper with companion library on disk (same size or different size).
    std::fs::write(mod_dir.join("libpdfium.so"), b"EVIL-libpdfium-companion")
        .expect("tamper companion");

    let err = verify_installed_module_dir(&mod_dir, "ads-extractor-pdfium", target, &trust_store)
        .expect_err("tampered companion must fail");
    assert!(
        matches!(err, BundleError::ArtifactDigestMismatch { ref filename, .. } if filename == "libpdfium.so"),
        "expected ArtifactDigestMismatch for libpdfium.so, got: {err:?}"
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlinked_companion_as_unsafe_path() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let signing_key = SigningKey::from_bytes(&[11u8; 32]);
    let target = current_native_target_triple();
    let (bundle_bytes, trust_store) = make_multi_module_bundle(&signing_key, target);

    let bundle_path = tmp.path().join("m3a.adsbundle");
    std::fs::write(&bundle_path, &bundle_bytes).expect("write bundle");
    let modules_dir = tmp.path().join("modules");

    install_adsbundle_to_modules_dir(
        &bundle_path,
        &modules_dir,
        &trust_store,
        &BundleStreamLimits::default(),
    )
    .expect("install bundle");

    let mod_dir = modules_dir.join("ads-extractor-pdfium");
    let outside = tmp.path().join("outside.so");
    std::fs::write(&outside, b"fake-libpdfium-companion").expect("write outside");
    let companion_path = mod_dir.join("libpdfium.so");
    std::fs::remove_file(&companion_path).expect("remove original");
    symlink(&outside, &companion_path).expect("create symlink");

    let err = verify_installed_module_dir(&mod_dir, "ads-extractor-pdfium", target, &trust_store)
        .expect_err("symlinked companion must fail");
    assert!(
        matches!(err, BundleError::UnsafeBundlePath(_)),
        "expected UnsafeBundlePath, got: {err:?}"
    );
}

#[test]
fn missing_sig_returns_invalid_registry_signature_and_unsigned_test_helper_returns_untrusted() {
    use ads_plugin_runtime::verify_installed_module_dir_lazy_unsigned_for_test;

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let signing_key = SigningKey::from_bytes(&[13u8; 32]);
    let target = current_native_target_triple();
    let (bundle_bytes, trust_store) = make_multi_module_bundle(&signing_key, target);

    let bundle_path = tmp.path().join("m3a.adsbundle");
    std::fs::write(&bundle_path, &bundle_bytes).expect("write bundle");
    let modules_dir = tmp.path().join("modules");

    install_adsbundle_to_modules_dir(
        &bundle_path,
        &modules_dir,
        &trust_store,
        &BundleStreamLimits::default(),
    )
    .expect("install bundle");

    let mod_dir = modules_dir.join("ads-extractor-pdfium");
    std::fs::remove_file(mod_dir.join("bundle-index.sig")).expect("remove sig");

    let err = verify_installed_module_dir(&mod_dir, "ads-extractor-pdfium", target, &trust_store)
        .expect_err("missing bundle-index.sig must fail closed with InvalidRegistrySignature");
    assert!(
        matches!(err, BundleError::InvalidRegistrySignature),
        "expected InvalidRegistrySignature, got: {err:?}"
    );

    let unsigned = verify_installed_module_dir_lazy_unsigned_for_test(
        &mod_dir,
        "ads-extractor-pdfium",
        target,
    )
    .expect("unsigned test helper must validate schema and sha256");
    assert_eq!(unsigned.trust_origin(), NativeTrustOrigin::Untrusted);
    assert_eq!(unsigned.module().id, "ads-extractor-pdfium");
}

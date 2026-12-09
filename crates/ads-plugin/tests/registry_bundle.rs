use ads_plugin::{
    BundleError, ExecutionMode, NativeTrustOrigin, RegistryTrustStore, verify_adsbundle_bytes,
    verify_adsbundle_file,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

fn build_index_json(modules_json: &str) -> Vec<u8> {
    format!(
        r#"{{
  "schema_version": 1,
  "generated_at": "2026-12-09T12:00:00Z",
  "modules": {modules_json}
}}"#
    )
    .into_bytes()
}

fn module_json(id: &str, filename: &str, artifact: &[u8]) -> String {
    let sha = hex::encode(Sha256::digest(artifact));
    format!(
        r#"{{
    "id": "{id}",
    "version": "1.0.0",
    "kind": "validator",
    "abi": "native-c-abi",
    "target_triple": "x86_64-unknown-linux-gnu",
    "filename": "{filename}",
    "sha256_hex": "{sha}",
    "size_bytes": {},
    "requires_core": ">=1.0.0"
}}"#,
        artifact.len()
    )
}

fn build_tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut out);
        for (path, data) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder
                .append_data(&mut header, *path, *data)
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    out
}

/// Crafts a raw 512-byte ustar header for unsafe paths like `../evil` or symlinks
/// that `tar::Builder::set_path` refuses to emit directly.
fn append_raw_tar_entry(out: &mut Vec<u8>, path: &str, entry_type: u8, data: &[u8]) {
    let mut header = [0u8; 512];
    let path_bytes = path.as_bytes();
    header[..path_bytes.len()].copy_from_slice(path_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].fill(b' ');
    header[156] = entry_type;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_oct = format!("{cksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_oct.as_bytes());

    out.extend_from_slice(&header);
    if !data.is_empty() {
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
}

fn finish_raw_tar(out: &mut Vec<u8>) {
    out.resize(out.len() + 1024, 0);
}

#[test]
fn verifies_valid_bundle_bytes_and_file() {
    let official_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let artifact_bytes = b"\x7fELF-mock-validator-so-payload";
    let mod_json = module_json("my-validator", "libmy_validator.so", artifact_bytes);
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let sig = official_sk.sign(&index_json).to_bytes();

    let valid_tar = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &sig),
        ("artifacts/libmy_validator.so", artifact_bytes),
    ]);
    let verified = verify_adsbundle_bytes(&valid_tar, &trust).expect("valid bundle");
    assert_eq!(verified.trust_origin, NativeTrustOrigin::OfficialRelease);
    assert_eq!(verified.index.modules.len(), 1);
    assert_eq!(
        verified.execution_mode_for(&verified.index.modules[0]),
        ExecutionMode::NativeInProcess
    );
    assert_eq!(
        verified.artifacts.get("libmy_validator.so").unwrap(),
        artifact_bytes
    );

    let mut admin_trust = RegistryTrustStore::empty();
    admin_trust
        .add_admin_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("admin key");
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let bundle_path = tmp.path().join("plugins.adsbundle");
    std::fs::write(&bundle_path, &valid_tar).expect("write bundle");
    let verified_file = verify_adsbundle_file(&bundle_path, &admin_trust).expect("valid file");
    assert_eq!(verified_file.trust_origin, NativeTrustOrigin::AdminKey);
    assert_eq!(
        verified_file.execution_mode_for(&verified_file.index.modules[0]),
        ExecutionMode::NativeInProcess
    );
}

#[test]
fn rejects_forged_signature_bad_schema_and_tampered_artifacts() {
    let official_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let untrusted_sk = SigningKey::from_bytes(&[0x22u8; 32]);

    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let artifact_bytes = b"\x7fELF-mock-validator-so-payload";
    let mod_json = module_json("my-validator", "libmy_validator.so", artifact_bytes);
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let sig = official_sk.sign(&index_json).to_bytes();

    // Forged Ed25519 signature -> InvalidRegistrySignature
    let forged_sig = untrusted_sk.sign(&index_json).to_bytes();
    let forged_tar = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &forged_sig),
        ("artifacts/libmy_validator.so", artifact_bytes),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&forged_tar, &trust),
        Err(BundleError::InvalidRegistrySignature)
    ));

    // Validly signed but invalid index.json schema (exporter with wasm-wit) -> InvalidRegistryIndex
    let bad_schema_index = br#"{
        "schema_version": 1,
        "generated_at": "2026-12-09T12:00:00Z",
        "modules": [{
            "id": "bad-exp",
            "version": "1.0.0",
            "kind": "exporter",
            "abi": "wasm-wit",
            "target_triple": "x86_64-unknown-linux-gnu",
            "filename": "bad.wasm",
            "sha256_hex": "0000000000000000000000000000000000000000000000000000000000000000",
            "size_bytes": 0,
            "requires_core": ">=1.0.0"
        }]
    }"#;
    let bad_schema_sig = official_sk.sign(bad_schema_index).to_bytes();
    let bad_schema_tar = build_tar_entries(&[
        ("index.json", bad_schema_index),
        ("index.sig", &bad_schema_sig),
        ("artifacts/bad.wasm", b""),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&bad_schema_tar, &trust),
        Err(BundleError::InvalidRegistryIndex(_))
    ));

    // Corrupt artifact SHA-256 -> ArtifactDigestMismatch
    let mut tampered_artifact = artifact_bytes.to_vec();
    tampered_artifact[0] ^= 0xFF;
    let bad_sha_tar = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &sig),
        ("artifacts/libmy_validator.so", &tampered_artifact),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&bad_sha_tar, &trust),
        Err(BundleError::ArtifactDigestMismatch { .. })
    ));

    // Invalid RFC 3339 date-time in generated_at -> InvalidRegistryIndex (even when validly signed)
    let bad_date_index = br#"{
        "schema_version": 1,
        "generated_at": "not-a-datetime",
        "modules": []
    }"#;
    let bad_date_sig = official_sk.sign(bad_date_index).to_bytes();
    let bad_date_tar =
        build_tar_entries(&[("index.json", bad_date_index), ("index.sig", &bad_date_sig)]);
    assert!(matches!(
        verify_adsbundle_bytes(&bad_date_tar, &trust),
        Err(BundleError::InvalidRegistryIndex(_))
    ));

    // Wrong index.sig length rejected eagerly by header size check -> InvalidRegistrySignature
    let wrong_sig_tar = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &[0u8; 128]),
        ("artifacts/libmy_validator.so", artifact_bytes),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&wrong_sig_tar, &trust),
        Err(BundleError::InvalidRegistrySignature)
    ));
}

#[test]
fn rejects_zip_slip_symlinks_duplicates_and_missing_or_extra_entries() {
    let official_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let artifact_bytes = b"\x7fELF-mock-validator-so-payload";
    let mod_json = module_json("my-validator", "libmy_validator.so", artifact_bytes);
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let sig = official_sk.sign(&index_json).to_bytes();

    // Zip-slip `../evil` -> UnsafeBundlePath
    let mut traversal_tar = Vec::new();
    append_raw_tar_entry(&mut traversal_tar, "index.json", b'0', &index_json);
    append_raw_tar_entry(&mut traversal_tar, "index.sig", b'0', &sig);
    append_raw_tar_entry(&mut traversal_tar, "../evil", b'0', b"pwn");
    finish_raw_tar(&mut traversal_tar);
    assert!(matches!(
        verify_adsbundle_bytes(&traversal_tar, &trust),
        Err(BundleError::UnsafeBundlePath(_))
    ));

    // Symlink entry -> UnsafeBundlePath
    let mut symlink_tar = Vec::new();
    append_raw_tar_entry(&mut symlink_tar, "index.json", b'0', &index_json);
    append_raw_tar_entry(&mut symlink_tar, "index.sig", b'0', &sig);
    append_raw_tar_entry(&mut symlink_tar, "artifacts/libmy_validator.so", b'2', b"");
    finish_raw_tar(&mut symlink_tar);
    assert!(matches!(
        verify_adsbundle_bytes(&symlink_tar, &trust),
        Err(BundleError::UnsafeBundlePath(_))
    ));

    // Duplicate tar entry -> DuplicateBundleEntry
    let dup_entry_tar = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &sig),
        ("artifacts/libmy_validator.so", artifact_bytes),
        ("artifacts/libmy_validator.so", artifact_bytes),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&dup_entry_tar, &trust),
        Err(BundleError::DuplicateBundleEntry(_))
    ));

    // Unexpected extra entry -> UnexpectedBundleEntry
    let extra_entry_tar = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &sig),
        ("artifacts/libmy_validator.so", artifact_bytes),
        ("artifacts/unlisted.so", b"extra"),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&extra_entry_tar, &trust),
        Err(BundleError::UnexpectedBundleEntry(_))
    ));

    // Missing artifact -> MissingBundleArtifact
    let missing_artifact_tar =
        build_tar_entries(&[("index.json", &index_json), ("index.sig", &sig)]);
    assert!(matches!(
        verify_adsbundle_bytes(&missing_artifact_tar, &trust),
        Err(BundleError::MissingBundleArtifact(_))
    ));

    // Duplicate filename in index.json -> DuplicateArtifactFilename
    let mod1 = module_json("m1", "shared.so", artifact_bytes);
    let mod2 = module_json("m2", "shared.so", artifact_bytes);
    let dup_idx = build_index_json(&format!("[{mod1},{mod2}]"));
    let dup_sig = official_sk.sign(&dup_idx).to_bytes();
    let dup_filename_tar = build_tar_entries(&[
        ("index.json", &dup_idx),
        ("index.sig", &dup_sig),
        ("artifacts/shared.so", artifact_bytes),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&dup_filename_tar, &trust),
        Err(BundleError::DuplicateArtifactFilename(_))
    ));
}

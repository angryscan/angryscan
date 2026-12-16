use std::io::{BufWriter, Read, Seek, SeekFrom, Write};

use ads_plugin::{
    BUNDLE_STREAM_CHUNK_BYTES, BundleError, BundleStreamLimits, DEFAULT_MAX_BUNDLE_ENTRIES,
    ExecutionMode, MAX_REGISTRY_INDEX_BYTES, NativeTrustOrigin, RegistryTrustStore,
    install_adsbundle_to_modules_dir, verify_adsbundle_bytes, verify_adsbundle_file,
    verify_adsbundle_file_streaming,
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

struct RepeatingPatternReader {
    remaining: u64,
    offset: u64,
}

impl RepeatingPatternReader {
    fn new(size: u64) -> Self {
        Self {
            remaining: size,
            offset: 0,
        }
    }

    fn byte_at(pos: u64) -> u8 {
        ((pos.wrapping_mul(131) ^ (pos >> 12)) & 0xFF) as u8
    }
}

impl Read for RepeatingPatternReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let to_write = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        for slot in &mut buf[..to_write] {
            *slot = Self::byte_at(self.offset);
            self.offset += 1;
        }
        self.remaining -= to_write as u64;
        Ok(to_write)
    }
}

fn compute_pattern_sha256_hex(size: u64) -> String {
    let mut reader = RepeatingPatternReader::new(size);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).expect("pattern read");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    hex::encode(hasher.finalize())
}

fn write_streaming_tar(
    path: &std::path::Path,
    index_json: &[u8],
    index_sig: &[u8],
    artifact: Option<(&str, u64)>,
) {
    let file = std::fs::File::create(path).expect("create tar file");
    let mut builder = tar::Builder::new(BufWriter::new(file));

    let mut idx_hdr = tar::Header::new_ustar();
    idx_hdr.set_size(index_json.len() as u64);
    idx_hdr.set_mode(0o644);
    idx_hdr.set_entry_type(tar::EntryType::Regular);
    idx_hdr.set_cksum();
    builder
        .append_data(&mut idx_hdr, "index.json", index_json)
        .expect("append index.json");

    let mut sig_hdr = tar::Header::new_ustar();
    sig_hdr.set_size(index_sig.len() as u64);
    sig_hdr.set_mode(0o644);
    sig_hdr.set_entry_type(tar::EntryType::Regular);
    sig_hdr.set_cksum();
    builder
        .append_data(&mut sig_hdr, "index.sig", index_sig)
        .expect("append index.sig");

    if let Some((art_path, art_size)) = artifact {
        let mut art_hdr = tar::Header::new_ustar();
        art_hdr.set_size(art_size);
        art_hdr.set_mode(0o644);
        art_hdr.set_entry_type(tar::EntryType::Regular);
        art_hdr.set_cksum();
        builder
            .append_data(
                &mut art_hdr,
                art_path,
                RepeatingPatternReader::new(art_size),
            )
            .expect("append artifact");
    }

    builder.finish().expect("finish tar");
}

fn dir_entries_sorted(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read_dir")
        .map(|res| {
            res.expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

fn assert_dir_empty(dir: &std::path::Path) {
    assert_eq!(dir_entries_sorted(dir), Vec::<String>::new());
}

fn large_bundle_fixture(
    official_sk: &SigningKey,
    artifact_size: u64,
) -> (Vec<u8>, [u8; 64], String) {
    let artifact_sha = compute_pattern_sha256_hex(artifact_size);
    let mod_json = format!(
        r#"{{
    "id": "large-native-engine",
    "version": "1.2.0",
    "kind": "engine",
    "abi": "native-c-abi",
    "target_triple": "x86_64-unknown-linux-gnu",
    "filename": "liblarge_engine.so",
    "sha256_hex": "{artifact_sha}",
    "size_bytes": {artifact_size},
    "requires_core": ">=1.0.0"
}}"#
    );
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let valid_sig = official_sk.sign(&index_json).to_bytes();
    (index_json, valid_sig, artifact_sha)
}

#[test]
fn streaming_verifier_rejects_forged_large_bundle_without_touching_dest() {
    assert_eq!(MAX_REGISTRY_INDEX_BYTES, 16 * 1024 * 1024);
    assert_eq!(BUNDLE_STREAM_CHUNK_BYTES, 64 * 1024);
    let default_limits = BundleStreamLimits::default();
    assert_eq!(default_limits.max_index_bytes, MAX_REGISTRY_INDEX_BYTES);

    let official_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let untrusted_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let artifact_size: u64 = 33 * 1024 * 1024;
    let (index_json, _, _) = large_bundle_fixture(&official_sk, artifact_size);
    let forged_sig = untrusted_sk.sign(&index_json).to_bytes();

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let forged_bundle = tmp.path().join("forged-large.adsbundle");
    write_streaming_tar(
        &forged_bundle,
        &index_json,
        &forged_sig,
        Some(("artifacts/liblarge_engine.so", artifact_size)),
    );

    let uncreated_dest = tmp.path().join("never-created-dest");
    assert!(matches!(
        verify_adsbundle_file_streaming(&forged_bundle, &uncreated_dest, &trust, &default_limits),
        Err(BundleError::InvalidRegistrySignature)
    ));
    assert!(!uncreated_dest.exists());

    let empty_dest = tmp.path().join("empty-dest");
    std::fs::create_dir(&empty_dest).expect("create empty_dest");
    assert!(matches!(
        verify_adsbundle_file_streaming(&forged_bundle, &empty_dest, &trust, &default_limits),
        Err(BundleError::InvalidRegistrySignature)
    ));
    assert_dir_empty(&empty_dest);
}

#[test]
fn streaming_verifier_installs_valid_large_bundle_and_cleans_up_on_tail_corruption() {
    let official_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let artifact_size: u64 = 33 * 1024 * 1024;
    let (index_json, valid_sig, artifact_sha) = large_bundle_fixture(&official_sk, artifact_size);
    let default_limits = BundleStreamLimits::default();
    let tmp = tempfile::TempDir::new().expect("tempdir");

    let valid_bundle = tmp.path().join("valid-large.adsbundle");
    write_streaming_tar(
        &valid_bundle,
        &index_json,
        &valid_sig,
        Some(("artifacts/liblarge_engine.so", artifact_size)),
    );
    let install_dest = tmp.path().join("install-dest");
    let installed =
        verify_adsbundle_file_streaming(&valid_bundle, &install_dest, &trust, &default_limits)
            .expect("valid large streaming bundle");
    assert_eq!(installed.trust_origin, NativeTrustOrigin::OfficialRelease);
    assert_eq!(installed.index.modules.len(), 1);
    assert_eq!(
        installed.execution_mode_for(&installed.index.modules[0]),
        ExecutionMode::NativeInProcess
    );
    assert_eq!(
        dir_entries_sorted(&install_dest),
        vec![String::from("liblarge_engine.so")]
    );
    let installed_path = installed
        .artifacts
        .get("liblarge_engine.so")
        .expect("installed artifact path");
    assert_eq!(installed_path, &install_dest.join("liblarge_engine.so"));
    assert_eq!(
        std::fs::metadata(installed_path).expect("metadata").len(),
        artifact_size
    );

    let mut f = std::fs::File::open(installed_path).expect("open installed artifact");
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).expect("read installed");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    assert_eq!(hex::encode(hasher.finalize()), artifact_sha);

    // Flip the last byte of the 33 MiB artifact in a copy -> ArtifactDigestMismatch + clean dest.
    let corrupt_bundle = tmp.path().join("corrupt-tail-large.adsbundle");
    std::fs::copy(&valid_bundle, &corrupt_bundle).expect("copy valid bundle");
    {
        let mut cf = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&corrupt_bundle)
            .expect("open corrupt copy");
        let len = cf.metadata().expect("metadata").len();
        let last_artifact_byte_offset = len - 1024 - 1;
        cf.seek(SeekFrom::Start(last_artifact_byte_offset))
            .expect("seek last artifact byte");
        let mut byte = [0u8; 1];
        cf.read_exact(&mut byte).expect("read last byte");
        assert_eq!(byte[0], RepeatingPatternReader::byte_at(artifact_size - 1));
        byte[0] ^= 0xFF;
        cf.seek(SeekFrom::Start(last_artifact_byte_offset))
            .expect("seek back");
        cf.write_all(&byte).expect("write flipped byte");
        cf.flush().expect("flush");
    }

    let guarded_dest = tmp.path().join("guarded-dest");
    std::fs::create_dir(&guarded_dest).expect("create guarded_dest");
    std::fs::write(guarded_dest.join("liblarge_engine.so"), b"previous-good")
        .expect("write existing file");
    assert!(matches!(
        verify_adsbundle_file_streaming(&corrupt_bundle, &guarded_dest, &trust, &default_limits),
        Err(BundleError::ArtifactDigestMismatch { .. })
    ));
    assert_eq!(
        dir_entries_sorted(&guarded_dest),
        vec![String::from("liblarge_engine.so")]
    );
    assert_eq!(
        std::fs::read(guarded_dest.join("liblarge_engine.so")).expect("read existing"),
        b"previous-good"
    );
}

#[test]
fn streaming_verifier_enforces_index_and_artifact_size_limits() {
    let official_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid pubkey");

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let default_limits = BundleStreamLimits::default();

    // 1. index.json > 16 MiB (MAX_REGISTRY_INDEX_BYTES + 1) -> InvalidRegistryIndex
    let oversized_index_bundle = tmp.path().join("oversized-index-16mib.adsbundle");
    {
        let file = std::fs::File::create(&oversized_index_bundle).expect("create tar");
        let mut builder = tar::Builder::new(BufWriter::new(file));
        let oversized_len = (MAX_REGISTRY_INDEX_BYTES as u64) + 1;
        let mut idx_hdr = tar::Header::new_ustar();
        idx_hdr.set_size(oversized_len);
        idx_hdr.set_mode(0o644);
        idx_hdr.set_entry_type(tar::EntryType::Regular);
        idx_hdr.set_cksum();
        builder
            .append_data(
                &mut idx_hdr,
                "index.json",
                RepeatingPatternReader::new(oversized_len),
            )
            .expect("append oversized index.json");
        let mut sig_hdr = tar::Header::new_ustar();
        sig_hdr.set_size(64);
        sig_hdr.set_mode(0o644);
        sig_hdr.set_entry_type(tar::EntryType::Regular);
        sig_hdr.set_cksum();
        builder
            .append_data(&mut sig_hdr, "index.sig", &[0u8; 64][..])
            .expect("append dummy sig");
        builder.finish().expect("finish");
    }
    let dest = tmp.path().join("dest");
    std::fs::create_dir(&dest).expect("create dest");
    assert!(matches!(
        verify_adsbundle_file_streaming(&oversized_index_bundle, &dest, &trust, &default_limits),
        Err(BundleError::InvalidRegistryIndex(_))
    ));
    assert_dir_empty(&dest);

    // 2. index.json > custom limits.max_index_bytes and artifact > max_artifact_bytes
    let artifact_bytes = b"\x7fELF-small-plugin";
    let mod_json = module_json("small-mod", "libsmall.so", artifact_bytes);
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let sig = official_sk.sign(&index_json).to_bytes();
    let valid_small = tmp.path().join("valid-small.adsbundle");
    std::fs::write(
        &valid_small,
        build_tar_entries(&[
            ("index.json", &index_json),
            ("index.sig", &sig),
            ("artifacts/libsmall.so", artifact_bytes),
        ]),
    )
    .expect("write small bundle");

    let tight_index_limits = BundleStreamLimits {
        max_index_bytes: index_json.len() - 1,
        ..Default::default()
    };
    assert!(matches!(
        verify_adsbundle_file_streaming(&valid_small, &dest, &trust, &tight_index_limits),
        Err(BundleError::InvalidRegistryIndex(_))
    ));
    assert_dir_empty(&dest);

    let tight_artifact_limits = BundleStreamLimits {
        max_artifact_bytes: (artifact_bytes.len() - 1) as u64,
        ..Default::default()
    };
    assert!(matches!(
        verify_adsbundle_file_streaming(&valid_small, &dest, &trust, &tight_artifact_limits),
        Err(BundleError::InvalidRegistryIndex(_))
    ));
    assert_dir_empty(&dest);
}

#[test]
fn streaming_verifier_rejects_zip_slip_duplicates_and_missing_or_extra_entries() {
    let official_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid pubkey");

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let default_limits = BundleStreamLimits::default();
    let dest = tmp.path().join("dest");
    std::fs::create_dir(&dest).expect("create dest");

    let artifact_bytes = b"\x7fELF-small-plugin";
    let mod_json = module_json("small-mod", "libsmall.so", artifact_bytes);
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let sig = official_sk.sign(&index_json).to_bytes();

    // 1. Zip-slip `../evil` -> UnsafeBundlePath
    let traversal_path = tmp.path().join("traversal.adsbundle");
    let mut traversal_tar = Vec::new();
    append_raw_tar_entry(&mut traversal_tar, "index.json", b'0', &index_json);
    append_raw_tar_entry(&mut traversal_tar, "index.sig", b'0', &sig);
    append_raw_tar_entry(&mut traversal_tar, "../evil", b'0', b"pwn");
    finish_raw_tar(&mut traversal_tar);
    std::fs::write(&traversal_path, &traversal_tar).expect("write traversal");
    assert!(matches!(
        verify_adsbundle_file_streaming(&traversal_path, &dest, &trust, &default_limits),
        Err(BundleError::UnsafeBundlePath(_))
    ));
    assert_dir_empty(&dest);

    // 2. Duplicate tar entry -> DuplicateBundleEntry
    let dup_path = tmp.path().join("dup-entry.adsbundle");
    std::fs::write(
        &dup_path,
        build_tar_entries(&[
            ("index.json", &index_json),
            ("index.sig", &sig),
            ("artifacts/libsmall.so", artifact_bytes),
            ("artifacts/libsmall.so", artifact_bytes),
        ]),
    )
    .expect("write dup");
    assert!(matches!(
        verify_adsbundle_file_streaming(&dup_path, &dest, &trust, &default_limits),
        Err(BundleError::DuplicateBundleEntry(_))
    ));
    assert_dir_empty(&dest);

    // 3. Unexpected extra artifact -> UnexpectedBundleEntry
    let extra_path = tmp.path().join("extra-entry.adsbundle");
    std::fs::write(
        &extra_path,
        build_tar_entries(&[
            ("index.json", &index_json),
            ("index.sig", &sig),
            ("artifacts/libsmall.so", artifact_bytes),
            ("artifacts/unlisted.so", b"extra"),
        ]),
    )
    .expect("write extra");
    assert!(matches!(
        verify_adsbundle_file_streaming(&extra_path, &dest, &trust, &default_limits),
        Err(BundleError::UnexpectedBundleEntry(_))
    ));
    assert_dir_empty(&dest);

    // 4. Missing artifact -> MissingBundleArtifact
    let missing_path = tmp.path().join("missing-artifact.adsbundle");
    std::fs::write(
        &missing_path,
        build_tar_entries(&[("index.json", &index_json), ("index.sig", &sig)]),
    )
    .expect("write missing");
    assert!(matches!(
        verify_adsbundle_file_streaming(&missing_path, &dest, &trust, &default_limits),
        Err(BundleError::MissingBundleArtifact(_))
    ));
    assert_dir_empty(&dest);

    // 5. Duplicate filename in index.json -> DuplicateArtifactFilename
    let mod1 = module_json("m1", "shared.so", artifact_bytes);
    let mod2 = module_json("m2", "shared.so", artifact_bytes);
    let dup_idx = build_index_json(&format!("[{mod1},{mod2}]"));
    let dup_sig = official_sk.sign(&dup_idx).to_bytes();
    let dup_fn_path = tmp.path().join("dup-filename.adsbundle");
    std::fs::write(
        &dup_fn_path,
        build_tar_entries(&[
            ("index.json", &dup_idx),
            ("index.sig", &dup_sig),
            ("artifacts/shared.so", artifact_bytes),
        ]),
    )
    .expect("write dup filename");
    assert!(matches!(
        verify_adsbundle_file_streaming(&dup_fn_path, &dest, &trust, &default_limits),
        Err(BundleError::DuplicateArtifactFilename(_))
    ));
    assert_dir_empty(&dest);
}

#[test]
fn streaming_verifier_enforces_max_total_bytes_and_handles_pax_size() {
    let official_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid pubkey");

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let dest = tmp.path().join("dest");
    std::fs::create_dir(&dest).expect("create dest");

    // 1. Two modules each <= max_artifact_bytes, but sum > max_total_bytes -> InvalidRegistryIndex
    let part_a = b"aaaaaaaaaa"; // 10 bytes
    let part_b = b"bbbbbbbbbb"; // 10 bytes
    let mod_a = module_json("mod-a", "liba.so", part_a);
    let mod_b = module_json("mod-b", "libb.so", part_b);
    let two_idx = build_index_json(&format!("[{mod_a},{mod_b}]"));
    let two_sig = official_sk.sign(&two_idx).to_bytes();
    let two_path = tmp.path().join("two-mods.adsbundle");
    std::fs::write(
        &two_path,
        build_tar_entries(&[
            ("index.json", &two_idx),
            ("index.sig", &two_sig),
            ("artifacts/liba.so", part_a),
            ("artifacts/libb.so", part_b),
        ]),
    )
    .expect("write two mods");

    let tight_total_limits = BundleStreamLimits {
        max_artifact_bytes: 15,
        max_total_bytes: 19,
        ..Default::default()
    };
    assert!(matches!(
        verify_adsbundle_file_streaming(&two_path, &dest, &trust, &tight_total_limits),
        Err(BundleError::InvalidRegistryIndex(_))
    ));
    assert_dir_empty(&dest);

    // 2. PAX extended header overrides ustar size = 0 with actual 16-byte size (F4)
    let pax_payload = [0x42u8; 16];
    let pax_mod = module_json("pax-mod", "libpax.so", &pax_payload);
    let pax_idx = build_index_json(&format!("[{pax_mod}]"));
    let pax_sig = official_sk.sign(&pax_idx).to_bytes();
    let mut pax_tar = Vec::new();
    append_raw_tar_entry(&mut pax_tar, "index.json", b'0', &pax_idx);
    append_raw_tar_entry(&mut pax_tar, "index.sig", b'0', &pax_sig);
    append_raw_tar_entry(
        &mut pax_tar,
        "PaxHeaders.0/libpax.so",
        b'x',
        b"11 size=16\n",
    );
    // Write ustar entry with header size = 0, followed by 16-byte payload + padding.
    append_raw_tar_entry(&mut pax_tar, "artifacts/libpax.so", b'0', &[]);
    pax_tar.extend_from_slice(&pax_payload);
    pax_tar.resize(pax_tar.len() + (512 - pax_payload.len()), 0);
    finish_raw_tar(&mut pax_tar);

    let pax_path = tmp.path().join("pax-size.adsbundle");
    std::fs::write(&pax_path, &pax_tar).expect("write pax tar");
    let pax_dest = tmp.path().join("pax-dest");
    let installed = verify_adsbundle_file_streaming(
        &pax_path,
        &pax_dest,
        &trust,
        &BundleStreamLimits::default(),
    )
    .expect("PAX size bundle should install");
    assert_eq!(
        std::fs::read(installed.artifacts.get("libpax.so").unwrap()).expect("read libpax.so"),
        pax_payload
    );
}

#[test]
fn streaming_verifier_overwrites_safely_and_refuses_dest_directory_with_rollback() {
    let official_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid pubkey");

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let default_limits = BundleStreamLimits::default();

    // 1. Overwrite existing file AND use artifact named `.backups` (F1 + F2)
    let backup_named_payload = b"new-dot-backups-binary";
    let mod_backups = module_json("mod-backups", ".backups", backup_named_payload);
    let idx1 = build_index_json(&format!("[{mod_backups}]"));
    let sig1 = official_sk.sign(&idx1).to_bytes();
    let bundle1 = tmp.path().join("dot-backups.adsbundle");
    std::fs::write(
        &bundle1,
        build_tar_entries(&[
            ("index.json", &idx1),
            ("index.sig", &sig1),
            ("artifacts/.backups", backup_named_payload),
        ]),
    )
    .expect("write dot-backups bundle");

    let overwrite_dest = tmp.path().join("overwrite-dest");
    std::fs::create_dir(&overwrite_dest).expect("create overwrite_dest");
    std::fs::write(overwrite_dest.join(".backups"), b"old-dot-backups-content")
        .expect("write existing .backups file");

    verify_adsbundle_file_streaming(&bundle1, &overwrite_dest, &trust, &default_limits)
        .expect("overwriting .backups file succeeds without staging collision");
    assert_eq!(
        dir_entries_sorted(&overwrite_dest),
        vec![String::from(".backups")]
    );
    assert_eq!(
        std::fs::read(overwrite_dest.join(".backups")).expect("read overwritten"),
        backup_named_payload
    );

    // 2. Multi-module bundle where second destination path is an existing directory:
    //    must fail with Io(IsADirectory), preserve the directory contents, and roll back first artifact!
    let first_payload = b"new-first-so";
    let second_payload = b"new-second-so";
    let m1 = module_json("m1", "first.so", first_payload);
    let m2 = module_json("m2", "second.so", second_payload);
    let idx2 = build_index_json(&format!("[{m1},{m2}]"));
    let sig2 = official_sk.sign(&idx2).to_bytes();
    let bundle2 = tmp.path().join("dir-conflict.adsbundle");
    std::fs::write(
        &bundle2,
        build_tar_entries(&[
            ("index.json", &idx2),
            ("index.sig", &sig2),
            ("artifacts/first.so", first_payload),
            ("artifacts/second.so", second_payload),
        ]),
    )
    .expect("write dir-conflict bundle");

    let dir_conflict_dest = tmp.path().join("dir-conflict-dest");
    std::fs::create_dir(&dir_conflict_dest).expect("create dir_conflict_dest");
    std::fs::write(dir_conflict_dest.join("first.so"), b"prior-first-so")
        .expect("write prior first.so");
    std::fs::create_dir(dir_conflict_dest.join("second.so"))
        .expect("create directory blocking second.so");
    std::fs::write(
        dir_conflict_dest.join("second.so").join("keep.txt"),
        b"must-not-be-deleted",
    )
    .expect("write keep.txt inside blocking dir");

    let err =
        verify_adsbundle_file_streaming(&bundle2, &dir_conflict_dest, &trust, &default_limits)
            .expect_err("existing directory at destination must be rejected");
    assert!(matches!(
        err,
        BundleError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::IsADirectory
    ));
    assert_eq!(
        dir_entries_sorted(&dir_conflict_dest),
        vec![String::from("first.so"), String::from("second.so")]
    );
    assert_eq!(
        std::fs::read(dir_conflict_dest.join("first.so")).expect("first.so rolled back"),
        b"prior-first-so"
    );
    assert!(dir_conflict_dest.join("second.so").is_dir());
    assert_eq!(
        std::fs::read(dir_conflict_dest.join("second.so").join("keep.txt"))
            .expect("blocking directory contents preserved"),
        b"must-not-be-deleted"
    );
}

#[test]
fn verifies_bundle_bytes_with_pax_extended_header_sizes() {
    let official_sk = SigningKey::from_bytes(&[0x88u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let pax_payload = [0x42u8; 16];
    let pax_mod = module_json("pax-mod", "libpax.so", &pax_payload);
    let pax_idx = build_index_json(&format!("[{pax_mod}]"));
    let pax_sig = official_sk.sign(&pax_idx).to_bytes();

    let mut pax_tar = Vec::new();
    append_raw_tar_entry(&mut pax_tar, "index.json", b'0', &pax_idx);
    // PAX extended header overrides ustar size = 0 with actual 64-byte signature size.
    append_raw_tar_entry(
        &mut pax_tar,
        "PaxHeaders.0/index.sig",
        b'x',
        b"11 size=64\n",
    );
    append_raw_tar_entry(&mut pax_tar, "index.sig", b'0', &[]);
    pax_tar.extend_from_slice(&pax_sig);
    pax_tar.resize(pax_tar.len() + (512 - pax_sig.len()), 0);
    // PAX extended header overrides ustar size = 0 with actual 16-byte payload size.
    append_raw_tar_entry(
        &mut pax_tar,
        "PaxHeaders.0/libpax.so",
        b'x',
        b"11 size=16\n",
    );
    append_raw_tar_entry(&mut pax_tar, "artifacts/libpax.so", b'0', &[]);
    pax_tar.extend_from_slice(&pax_payload);
    pax_tar.resize(pax_tar.len() + (512 - pax_payload.len()), 0);
    finish_raw_tar(&mut pax_tar);

    let verified =
        verify_adsbundle_bytes(&pax_tar, &trust).expect("PAX bundle bytes should verify");
    assert_eq!(verified.artifacts.get("libpax.so").unwrap(), &pax_payload);
}

#[test]
fn streaming_verifier_enforces_max_entries_before_signature_check() {
    assert_eq!(DEFAULT_MAX_BUNDLE_ENTRIES, 10_000);
    let default_limits = BundleStreamLimits::default();
    assert_eq!(default_limits.max_entries, DEFAULT_MAX_BUNDLE_ENTRIES);

    let official_sk = SigningKey::from_bytes(&[0x99u8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid official pubkey");

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let dest = tmp.path().join("dest");
    std::fs::create_dir(&dest).expect("create dest");

    // Unsigned/forged bundle with 4 entries and max_entries = 2 must fail with InvalidRegistryIndex
    // before signature verification runs.
    let artifact_bytes = b"abc";
    let mod_json = module_json("entry-mod", "libentry.so", artifact_bytes);
    let index_json = build_index_json(&format!("[{mod_json}]"));
    let valid_sig = official_sk.sign(&index_json).to_bytes();

    let unsigned_four_entries = tmp.path().join("unsigned-four.adsbundle");
    std::fs::write(
        &unsigned_four_entries,
        build_tar_entries(&[
            ("artifacts/a.so", b"a"),
            ("artifacts/b.so", b"b"),
            ("artifacts/c.so", b"c"),
            ("index.json", &index_json),
        ]),
    )
    .expect("write unsigned four-entry bundle");

    let tight_entry_limits = BundleStreamLimits {
        max_entries: 2,
        ..Default::default()
    };
    assert!(matches!(
        verify_adsbundle_file_streaming(&unsigned_four_entries, &dest, &trust, &tight_entry_limits),
        Err(BundleError::InvalidRegistryIndex(_))
    ));
    assert_dir_empty(&dest);

    // Validly signed 3-entry bundle fails at max_entries = 2 and succeeds at max_entries = 3.
    let valid_three_entries = tmp.path().join("valid-three.adsbundle");
    std::fs::write(
        &valid_three_entries,
        build_tar_entries(&[
            ("index.json", &index_json),
            ("index.sig", &valid_sig),
            ("artifacts/libentry.so", artifact_bytes),
        ]),
    )
    .expect("write valid three-entry bundle");

    assert!(matches!(
        verify_adsbundle_file_streaming(&valid_three_entries, &dest, &trust, &tight_entry_limits),
        Err(BundleError::InvalidRegistryIndex(_))
    ));
    assert_dir_empty(&dest);

    let exact_entry_limits = BundleStreamLimits {
        max_entries: 3,
        ..Default::default()
    };
    let installed =
        verify_adsbundle_file_streaming(&valid_three_entries, &dest, &trust, &exact_entry_limits)
            .expect("exact max_entries=3 should succeed");
    assert_eq!(
        std::fs::read(installed.artifacts.get("libentry.so").unwrap()).expect("read libentry.so"),
        artifact_bytes
    );
}

#[allow(clippy::too_many_arguments)]
fn companion_json(
    filename: &str,
    bytes: &[u8],
    install_relpath: Option<&str>,
) -> String {
    let sha = hex::encode(Sha256::digest(bytes));
    let rel_field = match install_relpath {
        Some(rel) => format!(r#", "install_relpath": "{}""#, rel.replace('\\', "\\\\")),
        None => String::new(),
    };
    format!(
        r#"{{ "filename": "{filename}", "sha256_hex": "{sha}", "size_bytes": {}{rel_field} }}"#,
        bytes.len()
    )
}

fn module_with_companions_json(
    id: &str,
    kind: &str,
    filename: &str,
    artifact: &[u8],
    companions_json: &[String],
) -> String {
    let sha = hex::encode(Sha256::digest(artifact));
    format!(
        r#"{{
    "id": "{id}",
    "version": "1.0.0",
    "kind": "{kind}",
    "abi": "native-c-abi",
    "target_triple": "x86_64-unknown-linux-gnu",
    "filename": "{filename}",
    "sha256_hex": "{sha}",
    "size_bytes": {},
    "requires_core": ">=1.0.0",
    "companions": [{}]
}}"#,
        artifact.len(),
        companions_json.join(", ")
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn companions_verified_by_bytes_and_streaming_and_installed_per_module() {
    let official_sk = SigningKey::from_bytes(&[0xAAu8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid pubkey");

    let pdfium_so = b"\x7fELF-pdfium-plugin";
    let libpdfium_so = b"\x7fELF-libpdfium-companion";
    let pdfium_manifest = b"id = \"ads-extractor-pdfium\"\n";
    let pdfium_schema = b"{\"type\":\"object\"}";
    let pdfium_ftl = b"plugin-title = PDFium\n";

    let parquet_so = b"\x7fELF-parquet-exporter";
    let parquet_manifest = b"id = \"ads-exporter-parquet\"\n";

    let mod1 = module_with_companions_json(
        "ads-extractor-pdfium",
        "extractor",
        "libads_extractor_pdfium.so",
        pdfium_so,
        &[
            companion_json("libpdfium.so", libpdfium_so, None),
            companion_json(
                "pdfium-manifest.toml",
                pdfium_manifest,
                Some("manifest.toml"),
            ),
            companion_json(
                "pdfium-config.schema.json",
                pdfium_schema,
                Some("config.schema.json"),
            ),
            companion_json("pdfium-ru.ftl", pdfium_ftl, Some("locales/ru.ftl")),
        ],
    );
    let mod2 = module_with_companions_json(
        "ads-exporter-parquet",
        "exporter",
        "libads_exporter_parquet.so",
        parquet_so,
        &[companion_json(
            "parquet-manifest.toml",
            parquet_manifest,
            Some("manifest.toml"),
        )],
    );

    let index_json = build_index_json(&format!("[{mod1}, {mod2}]"));
    let sig = official_sk.sign(&index_json).to_bytes();
    let tar_bytes = build_tar_entries(&[
        ("index.json", &index_json),
        ("index.sig", &sig),
        ("artifacts/libads_extractor_pdfium.so", pdfium_so),
        ("artifacts/libpdfium.so", libpdfium_so),
        ("artifacts/pdfium-manifest.toml", pdfium_manifest),
        ("artifacts/pdfium-config.schema.json", pdfium_schema),
        ("artifacts/pdfium-ru.ftl", pdfium_ftl),
        ("artifacts/libads_exporter_parquet.so", parquet_so),
        ("artifacts/parquet-manifest.toml", parquet_manifest),
    ]);

    // 1. verify_adsbundle_bytes verifies main artifacts + all companions.
    let verified = verify_adsbundle_bytes(&tar_bytes, &trust).expect("bytes verify");
    assert_eq!(verified.index.modules.len(), 2);
    assert_eq!(verified.index.modules[0].companions.len(), 4);
    assert_eq!(
        verified.artifacts.get("libpdfium.so").unwrap(),
        libpdfium_so
    );
    assert_eq!(
        verified.artifacts.get("pdfium-ru.ftl").unwrap(),
        pdfium_ftl
    );

    // 2. verify_adsbundle_file_streaming verifies main artifacts + all companions.
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let bundle_path = tmp.path().join("multi.adsbundle");
    std::fs::write(&bundle_path, &tar_bytes).expect("write bundle");
    let stream_dest = tmp.path().join("stream-dest");
    let streamed = verify_adsbundle_file_streaming(
        &bundle_path,
        &stream_dest,
        &trust,
        &BundleStreamLimits::default(),
    )
    .expect("streaming verify");
    assert_eq!(
        std::fs::read(streamed.artifacts.get("libpdfium.so").unwrap()).unwrap(),
        libpdfium_so
    );

    // 3. install_adsbundle_to_modules_dir installs per-module directories with bundle-index.{json,sig}.
    let modules_dir = tmp.path().join("modules");
    let installed = install_adsbundle_to_modules_dir(
        &bundle_path,
        &modules_dir,
        &trust,
        &BundleStreamLimits::default(),
    )
    .expect("per-module install");
    assert_eq!(installed.trust_origin, NativeTrustOrigin::OfficialRelease);

    let pdfium_dir = modules_dir.join("ads-extractor-pdfium");
    assert_eq!(
        std::fs::read(pdfium_dir.join("libads_extractor_pdfium.so")).unwrap(),
        pdfium_so
    );
    assert_eq!(
        std::fs::read(pdfium_dir.join("libpdfium.so")).unwrap(),
        libpdfium_so
    );
    assert_eq!(
        std::fs::read(pdfium_dir.join("manifest.toml")).unwrap(),
        pdfium_manifest
    );
    assert_eq!(
        std::fs::read(pdfium_dir.join("config.schema.json")).unwrap(),
        pdfium_schema
    );
    assert_eq!(
        std::fs::read(pdfium_dir.join("locales/ru.ftl")).unwrap(),
        pdfium_ftl
    );
    assert_eq!(
        std::fs::read(pdfium_dir.join("bundle-index.json")).unwrap(),
        index_json
    );
    assert_eq!(
        std::fs::read(pdfium_dir.join("bundle-index.sig")).unwrap(),
        sig
    );

    let parquet_dir = modules_dir.join("ads-exporter-parquet");
    assert_eq!(
        std::fs::read(parquet_dir.join("libads_exporter_parquet.so")).unwrap(),
        parquet_so
    );
    assert_eq!(
        std::fs::read(parquet_dir.join("manifest.toml")).unwrap(),
        parquet_manifest
    );
    assert_eq!(
        std::fs::read(parquet_dir.join("bundle-index.json")).unwrap(),
        index_json
    );
    assert_eq!(
        std::fs::read(parquet_dir.join("bundle-index.sig")).unwrap(),
        sig
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn companions_reject_tampered_digest_traversal_reserved_names_and_duplicate_targets() {
    let official_sk = SigningKey::from_bytes(&[0xBBu8; 32]);
    let mut trust = RegistryTrustStore::empty();
    trust
        .add_official_pubkey(&official_sk.verifying_key().to_bytes())
        .expect("valid pubkey");

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let main_so = b"main-plugin";
    let comp_bytes = b"good-companion";

    // 1. Tampered companion -> ArtifactDigestMismatch in BOTH bytes & streaming & install_adsbundle_to_modules_dir.
    let mod_tamper = module_with_companions_json(
        "tamper-mod",
        "extractor",
        "libtamper.so",
        main_so,
        &[companion_json("libcomp.so", comp_bytes, None)],
    );
    let idx_tamper = build_index_json(&format!("[{mod_tamper}]"));
    let sig_tamper = official_sk.sign(&idx_tamper).to_bytes();
    let tamper_tar = build_tar_entries(&[
        ("index.json", &idx_tamper),
        ("index.sig", &sig_tamper),
        ("artifacts/libtamper.so", main_so),
        ("artifacts/libcomp.so", b"evil-companion"),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&tamper_tar, &trust),
        Err(BundleError::ArtifactDigestMismatch { ref filename, .. }) if filename == "libcomp.so"
    ));

    let tamper_path = tmp.path().join("tamper.adsbundle");
    std::fs::write(&tamper_path, &tamper_tar).expect("write tamper");
    let stream_dest = tmp.path().join("tamper-stream-dest");
    std::fs::create_dir(&stream_dest).expect("create stream_dest");
    assert!(matches!(
        verify_adsbundle_file_streaming(
            &tamper_path,
            &stream_dest,
            &trust,
            &BundleStreamLimits::default()
        ),
        Err(BundleError::ArtifactDigestMismatch { ref filename, .. }) if filename == "libcomp.so"
    ));
    assert_dir_empty(&stream_dest);

    let modules_dest = tmp.path().join("tamper-modules-dest");
    std::fs::create_dir(&modules_dest).expect("create modules_dest");
    assert!(matches!(
        install_adsbundle_to_modules_dir(
            &tamper_path,
            &modules_dest,
            &trust,
            &BundleStreamLimits::default()
        ),
        Err(BundleError::ArtifactDigestMismatch { ref filename, .. }) if filename == "libcomp.so"
    ));
    assert_dir_empty(&modules_dest);

    // 2. Traversal, absolute, backslash, drive letter, reserved bundle-index.* -> UnsafeBundlePath.
    for bad_rel in [
        "../evil",
        "/etc/passwd",
        "sub\\evil",
        "C:evil",
        "bundle-index.json",
        "bundle-index.sig",
    ] {
        let mod_bad_rel = module_with_companions_json(
            "bad-rel-mod",
            "extractor",
            "libmain.so",
            main_so,
            &[companion_json("comp.bin", comp_bytes, Some(bad_rel))],
        );
        let idx = build_index_json(&format!("[{mod_bad_rel}]"));
        let sig = official_sk.sign(&idx).to_bytes();
        let tar = build_tar_entries(&[
            ("index.json", &idx),
            ("index.sig", &sig),
            ("artifacts/libmain.so", main_so),
            ("artifacts/comp.bin", comp_bytes),
        ]);
        assert!(
            matches!(
                verify_adsbundle_bytes(&tar, &trust),
                Err(BundleError::UnsafeBundlePath(_))
            ),
            "bytes must reject unsafe install_relpath '{bad_rel}'"
        );
        let p = tmp.path().join("bad-rel.adsbundle");
        std::fs::write(&p, &tar).unwrap();
        assert!(
            matches!(
                verify_adsbundle_file_streaming(
                    &p,
                    &stream_dest,
                    &trust,
                    &BundleStreamLimits::default()
                ),
                Err(BundleError::UnsafeBundlePath(_))
            ),
            "streaming must reject unsafe install_relpath '{bad_rel}'"
        );
        assert_dir_empty(&stream_dest);
    }

    // Reserved filename without install_relpath -> UnsafeBundlePath.
    for reserved_name in ["bundle-index.json", "bundle-index.sig"] {
        let mod_res = module_with_companions_json(
            "res-mod",
            "extractor",
            "libmain.so",
            main_so,
            &[companion_json(reserved_name, comp_bytes, None)],
        );
        let idx = build_index_json(&format!("[{mod_res}]"));
        let sig = official_sk.sign(&idx).to_bytes();
        let tar = build_tar_entries(&[
            ("index.json", &idx),
            ("index.sig", &sig),
            ("artifacts/libmain.so", main_so),
            (&format!("artifacts/{reserved_name}"), comp_bytes),
        ]);
        assert!(matches!(
            verify_adsbundle_bytes(&tar, &trust),
            Err(BundleError::UnsafeBundlePath(_))
        ));
    }

    // 3. Duplicate install_relpath target within the same module -> DuplicateArtifactFilename.
    let mod_dup_target = module_with_companions_json(
        "dup-target-mod",
        "extractor",
        "libmain.so",
        main_so,
        &[
            companion_json("a.toml", comp_bytes, Some("manifest.toml")),
            companion_json("b.toml", comp_bytes, Some("manifest.toml")),
        ],
    );
    let idx_dup = build_index_json(&format!("[{mod_dup_target}]"));
    let sig_dup = official_sk.sign(&idx_dup).to_bytes();
    let tar_dup = build_tar_entries(&[
        ("index.json", &idx_dup),
        ("index.sig", &sig_dup),
        ("artifacts/libmain.so", main_so),
        ("artifacts/a.toml", comp_bytes),
        ("artifacts/b.toml", comp_bytes),
    ]);
    assert!(matches!(
        verify_adsbundle_bytes(&tar_dup, &trust),
        Err(BundleError::DuplicateArtifactFilename(_))
    ));
    let dup_path = tmp.path().join("dup-target.adsbundle");
    std::fs::write(&dup_path, &tar_dup).unwrap();
    assert!(matches!(
        verify_adsbundle_file_streaming(
            &dup_path,
            &stream_dest,
            &trust,
            &BundleStreamLimits::default()
        ),
        Err(BundleError::DuplicateArtifactFilename(_))
    ));

    // 4. Reserved path prefixes (e.g. `bundle-index.json/sub`, `bundle-index.sig/foo`) -> UnsafeBundlePath.
    for bad_prefix in [
        "bundle-index.json/sub",
        "bundle-index.sig/foo",
        "BUNDLE-INDEX.JSON/nested/file",
    ] {
        let mod_bad_prefix = module_with_companions_json(
            "bad-prefix-mod",
            "extractor",
            "libmain.so",
            main_so,
            &[companion_json("comp.bin", comp_bytes, Some(bad_prefix))],
        );
        let idx = build_index_json(&format!("[{mod_bad_prefix}]"));
        let sig = official_sk.sign(&idx).to_bytes();
        let tar = build_tar_entries(&[
            ("index.json", &idx),
            ("index.sig", &sig),
            ("artifacts/libmain.so", main_so),
            ("artifacts/comp.bin", comp_bytes),
        ]);
        assert!(
            matches!(
                verify_adsbundle_bytes(&tar, &trust),
                Err(BundleError::UnsafeBundlePath(_))
            ),
            "bytes must reject reserved prefix '{bad_prefix}'"
        );
    }

    // 5. File-vs-directory prefix conflicts within a module (both orderings) -> UnsafeBundlePath.
    for (first_rel, second_rel) in [
        ("locales", "locales/ru.ftl"),
        ("locales/ru.ftl", "locales"),
        ("a/b", "a/b/c.txt"),
    ] {
        let mod_conflict = module_with_companions_json(
            "conflict-mod",
            "extractor",
            "libmain.so",
            main_so,
            &[
                companion_json("c1.bin", comp_bytes, Some(first_rel)),
                companion_json("c2.bin", comp_bytes, Some(second_rel)),
            ],
        );
        let idx = build_index_json(&format!("[{mod_conflict}]"));
        let sig = official_sk.sign(&idx).to_bytes();
        let tar = build_tar_entries(&[
            ("index.json", &idx),
            ("index.sig", &sig),
            ("artifacts/libmain.so", main_so),
            ("artifacts/c1.bin", comp_bytes),
            ("artifacts/c2.bin", comp_bytes),
        ]);
        assert!(
            matches!(
                verify_adsbundle_bytes(&tar, &trust),
                Err(BundleError::UnsafeBundlePath(_))
            ),
            "bytes must reject file/dir conflict '{first_rel}' vs '{second_rel}'"
        );
    }
}

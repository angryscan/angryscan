use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use ads_reveal::{
    KeySource, LedgerMasterKey, MAX_VAULT_FILE_BYTES, RotateReport, SecretEntryMeta, SecretVault,
    SecretVaultError, VAULT_AEAD_XCHACHA20_POLY1305, VAULT_FORMAT_VERSION, VAULT_HEADER_LEN,
    VAULT_KDF_HKDF_SHA256, VAULT_MAGIC, WINDOWS_SID_BUILTIN_ADMINS, WINDOWS_SID_LOCAL_SYSTEM,
    WindowsAceDescriptor, WindowsAceKind, WindowsDaclDescriptor, evaluate_windows_dacl,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use tempfile::tempdir;

fn make_vault(dir: &Path) -> SecretVault {
    let secrets_dir = dir.join("secrets");
    SecretVault::new(
        secrets_dir.join("vault.enc"),
        secrets_dir.join(".vault.lock"),
    )
}

fn write_restricted_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, bytes).expect("write vault bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

#[test]
fn round_trip_crud_metadata_timestamps_and_zero_leak_debug() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key = LedgerMasterKey::from_bytes([0x12; 32]);

    let initial_meta = vault
        .set(&key, KeySource::LocalKeyFile, "pg_prod", "secret_alpha")
        .expect("set pg_prod");
    assert_eq!(initial_meta.key, "pg_prod");
    assert!(initial_meta.created_at_ns > 0);
    assert_eq!(initial_meta.updated_at_ns, initial_meta.created_at_ns);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(vault.vault_path())
            .expect("stat vault.enc")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert!(vault.contains(&key, "pg_prod").expect("contains pg_prod"));
    assert!(!vault.contains(&key, "missing").expect("contains missing"));
    assert_eq!(
        vault
            .get(&key, "pg_prod")
            .expect("get pg_prod")
            .as_deref()
            .map(String::as_str),
        Some("secret_alpha")
    );

    thread::sleep(Duration::from_millis(2));

    let updated_meta = vault
        .set(&key, KeySource::LocalKeyFile, "pg_prod", "secret_beta")
        .expect("update pg_prod");
    assert_eq!(updated_meta.key, "pg_prod");
    assert_eq!(updated_meta.created_at_ns, initial_meta.created_at_ns);
    assert!(updated_meta.updated_at_ns > initial_meta.updated_at_ns);

    assert_eq!(
        vault
            .get(&key, "pg_prod")
            .expect("get updated pg_prod")
            .as_deref()
            .map(String::as_str),
        Some("secret_beta")
    );

    let api_meta = vault
        .set(&key, KeySource::OsKeystore, "api_token", "tok_secret_999")
        .expect("set api_token");

    let listed: Vec<SecretEntryMeta> = vault.list_entries(&key).expect("list_entries");
    assert_eq!(listed, vec![api_meta, updated_meta]);

    let debug_summary = format!("{vault:?} {listed:?}");
    assert!(!debug_summary.contains("secret_beta"));
    assert!(!debug_summary.contains("tok_secret_999"));

    assert!(
        vault
            .delete(&key, KeySource::ExplicitKeyFile, "pg_prod")
            .expect("delete pg_prod")
    );
    assert!(
        !vault
            .delete(&key, KeySource::ExplicitKeyFile, "pg_prod")
            .expect("delete pg_prod again")
    );
    assert_eq!(
        vault.get(&key, "pg_prod").expect("get deleted pg_prod"),
        None
    );
    assert!(!vault.contains(&key, "pg_prod").expect("contains deleted"));
    assert_eq!(
        vault
            .get(&key, "api_token")
            .expect("get api_token")
            .as_deref()
            .map(String::as_str),
        Some("tok_secret_999")
    );
}

#[test]
fn empty_workspace_without_vault_file_behavior() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key1 = LedgerMasterKey::from_bytes([0x21; 32]);
    let key2 = LedgerMasterKey::from_bytes([0x22; 32]);

    assert_eq!(vault.get(&key1, "absent").expect("get"), None);
    assert!(!vault.contains(&key1, "absent").expect("contains"));
    assert_eq!(vault.list_entries(&key1).expect("list"), Vec::new());

    assert_eq!(
        vault.delete(&key1, KeySource::Ephemeral, "absent"),
        Err(SecretVaultError::EphemeralKeyForbidden)
    );
    assert!(
        !vault
            .delete(&key1, KeySource::LocalKeyFile, "absent")
            .expect("delete missing")
    );

    assert_eq!(
        vault.rotate_key(&key1, &key2, KeySource::Ephemeral),
        Err(SecretVaultError::EphemeralKeyForbidden)
    );
    assert_eq!(
        vault
            .rotate_key(&key1, &key2, KeySource::LocalKeyFile)
            .expect("rotate missing"),
        RotateReport {
            vault_existed: false,
            reencrypted_entries: 0,
        }
    );
    assert!(!vault.vault_path().exists());
}

#[test]
fn cryptographic_isolation_of_vault_kek_vs_value_hmac_and_fresh_nonce_salt() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key = LedgerMasterKey::from_bytes([0x34; 32]);

    vault
        .set(&key, KeySource::LocalKeyFile, "db", "hunter2")
        .expect("set 1");
    let raw1 = fs::read(vault.vault_path()).expect("read raw1");
    assert!(raw1.len() >= VAULT_HEADER_LEN + 16);
    assert_eq!(&raw1[0..8], &VAULT_MAGIC);
    assert_eq!(u16::from_le_bytes([raw1[8], raw1[9]]), VAULT_FORMAT_VERSION);
    assert_eq!(raw1[10], VAULT_KDF_HKDF_SHA256);
    assert_eq!(raw1[11], VAULT_AEAD_XCHACHA20_POLY1305);
    assert_eq!(&raw1[12..16], &[0, 0, 0, 0]);
    assert_eq!(&raw1[16..48], key.key_id());

    let (header_bytes, ciphertext) = raw1.split_at(VAULT_HEADER_LEN);
    let salt: [u8; 32] = header_bytes[48..80].try_into().expect("32-byte salt");
    let nonce: [u8; 24] = header_bytes[80..104].try_into().expect("24-byte nonce");

    let mut derived_kek = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), key.as_bytes())
        .expand(b"ads.v1.secret_vault.kek", &mut derived_kek)
        .expect("hkdf expand");
    let hmac_key = key.compute_value_hmac("ads.v1.secret_vault.kek", 1, &salt);

    assert_ne!(&derived_kek, key.as_bytes());
    assert_ne!(&derived_kek, hmac_key.as_bytes());

    // Independent AEAD decryption using HKDF-isolated KEK succeeds.
    let decrypted = XChaCha20Poly1305::new((&derived_kek).into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: header_bytes,
            },
        )
        .expect("decrypt with isolated KEK");
    let decrypted_str = String::from_utf8(decrypted).expect("utf8 json");
    assert!(decrypted_str.contains("hunter2"));

    // Raw master key or value_hmac cannot decrypt the vault.
    assert!(
        XChaCha20Poly1305::new(key.as_bytes().into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: header_bytes,
                },
            )
            .is_err()
    );
    assert!(
        XChaCha20Poly1305::new(hmac_key.as_bytes().into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: header_bytes,
                },
            )
            .is_err()
    );

    // Subsequent set writes fresh salt and nonce.
    vault
        .set(&key, KeySource::LocalKeyFile, "db", "hunter2")
        .expect("set 2");
    let raw2 = fs::read(vault.vault_path()).expect("read raw2");
    assert_ne!(&raw1[48..80], &raw2[48..80], "hkdf_salt must rotate");
    assert_ne!(&raw1[80..104], &raw2[80..104], "nonce must rotate");

    // Subsequent rotate_key (even with same key) writes fresh salt and nonce.
    vault
        .rotate_key(&key, &key, KeySource::LocalKeyFile)
        .expect("rotate_key same");
    let raw3 = fs::read(vault.vault_path()).expect("read raw3");
    assert_ne!(&raw2[48..80], &raw3[48..80], "rotate_key salt must rotate");
    assert_ne!(
        &raw2[80..104],
        &raw3[80..104],
        "rotate_key nonce must rotate"
    );
}

#[test]
fn wrong_master_key_returns_key_mismatch_and_preserves_vault_intact() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key1 = LedgerMasterKey::from_bytes([0x41; 32]);
    let key2 = LedgerMasterKey::from_bytes([0x42; 32]);

    vault
        .set(&key1, KeySource::LocalKeyFile, "k1", "v1")
        .expect("set initial");
    let before = fs::read(vault.vault_path()).expect("read before");

    let expected_err = SecretVaultError::KeyMismatch {
        expected_key_id: *key1.key_id(),
        actual_key_id: *key2.key_id(),
    };
    assert_eq!(vault.get(&key2, "k1"), Err(expected_err.clone()));
    assert_eq!(vault.contains(&key2, "k1"), Err(expected_err.clone()));
    assert_eq!(vault.list_entries(&key2), Err(expected_err.clone()));
    assert_eq!(
        vault.set(&key2, KeySource::LocalKeyFile, "k2", "v2"),
        Err(expected_err.clone())
    );
    assert_eq!(
        vault.delete(&key2, KeySource::LocalKeyFile, "k1"),
        Err(expected_err.clone())
    );
    assert_eq!(
        vault.rotate_key(&key2, &key1, KeySource::LocalKeyFile),
        Err(expected_err)
    );

    let after = fs::read(vault.vault_path()).expect("read after");
    assert_eq!(before, after, "vault.enc must remain byte-for-byte intact");
    assert_eq!(
        vault
            .get(&key1, "k1")
            .expect("get with key1")
            .as_deref()
            .map(String::as_str),
        Some("v1")
    );
}

#[test]
fn tamper_aad_ciphertext_and_poly1305_tag_returns_authentication_failed() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key = LedgerMasterKey::from_bytes([0x55; 32]);

    vault
        .set(&key, KeySource::LocalKeyFile, "secret", "top_secret_val")
        .expect("set");
    let baseline = fs::read(vault.vault_path()).expect("read baseline");

    // Flip 1 bit in hkdf_salt (AAD [48..80], flags == 0 preserved) -> AuthenticationFailed
    let mut bad_salt = baseline.clone();
    bad_salt[48] ^= 0x01;
    write_restricted_bytes(vault.vault_path(), &bad_salt);
    assert_eq!(
        vault.get(&key, "secret"),
        Err(SecretVaultError::AuthenticationFailed)
    );

    // Flip 1 bit in nonce (AAD [80..104], flags == 0 preserved) -> AuthenticationFailed
    let mut bad_nonce = baseline.clone();
    bad_nonce[80] ^= 0x01;
    write_restricted_bytes(vault.vault_path(), &bad_nonce);
    assert_eq!(
        vault.get(&key, "secret"),
        Err(SecretVaultError::AuthenticationFailed)
    );

    // Flip 1 bit in ciphertext body -> AuthenticationFailed
    let mut bad_ct = baseline.clone();
    bad_ct[VAULT_HEADER_LEN] ^= 0x01;
    write_restricted_bytes(vault.vault_path(), &bad_ct);
    assert_eq!(
        vault.get(&key, "secret"),
        Err(SecretVaultError::AuthenticationFailed)
    );

    // Flip 1 bit in Poly1305 tag -> AuthenticationFailed
    let mut bad_tag = baseline;
    let last_idx = bad_tag.len() - 1;
    bad_tag[last_idx] ^= 0x01;
    write_restricted_bytes(vault.vault_path(), &bad_tag);
    assert_eq!(
        vault.get(&key, "secret"),
        Err(SecretVaultError::AuthenticationFailed)
    );
}

#[test]
fn invalid_header_truncated_oversize_and_non_regular_vault_errors() {
    type HeaderMutator = fn(&mut [u8]);

    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key = LedgerMasterKey::from_bytes([0x56; 32]);

    vault
        .set(&key, KeySource::LocalKeyFile, "secret", "top_secret_val")
        .expect("set");
    let baseline = fs::read(vault.vault_path()).expect("read baseline");

    let header_mutations: [(&str, HeaderMutator); 5] = [
        ("non-zero flags", |b| b[12] = 0x01),
        ("bad magic", |b| b[0] = b'Z'),
        ("bad format version", |b| {
            b[8..10].copy_from_slice(&99u16.to_le_bytes());
        }),
        ("bad kdf alg", |b| b[10] = 7),
        ("bad aead alg", |b| b[11] = 7),
    ];

    for (label, mutate) in header_mutations {
        let mut mutated = baseline.clone();
        mutate(&mut mutated);
        write_restricted_bytes(vault.vault_path(), &mutated);
        assert!(
            matches!(
                vault.get(&key, "secret"),
                Err(SecretVaultError::UnsupportedFormat { .. })
            ),
            "expected UnsupportedFormat for {label}"
        );
    }

    // Truncated files (< 104 and < 120 bytes) -> UnsupportedFormat
    for trunc_len in [0usize, 50, 103, 104, 119] {
        write_restricted_bytes(vault.vault_path(), &baseline[..trunc_len]);
        assert!(
            matches!(
                vault.get(&key, "secret"),
                Err(SecretVaultError::UnsupportedFormat { .. })
            ),
            "expected UnsupportedFormat for truncated len {trunc_len}"
        );
    }

    // Oversized sparse file (> MAX_VAULT_FILE_BYTES) -> FileTooLarge
    let oversized_len = (MAX_VAULT_FILE_BYTES as u64) + 1;
    let sparse = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(vault.vault_path())
        .expect("open sparse");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        sparse
            .set_permissions(fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }
    sparse.set_len(oversized_len).expect("set_len");
    drop(sparse);
    assert_eq!(
        vault.get(&key, "secret"),
        Err(SecretVaultError::FileTooLarge {
            size: oversized_len,
            max: MAX_VAULT_FILE_BYTES,
        })
    );

    // Non-regular file (directory at vault.enc path) -> UnsupportedFormat
    fs::remove_file(vault.vault_path()).expect("remove sparse file");
    fs::create_dir(vault.vault_path()).expect("create directory at vault path");
    assert!(matches!(
        vault.get(&key, "secret"),
        Err(SecretVaultError::UnsupportedFormat { .. })
    ));
}

#[test]
fn ephemeral_key_is_forbidden_on_mutations_and_rotation_of_existing_vault() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key1 = LedgerMasterKey::from_bytes([0x61; 32]);
    let key2 = LedgerMasterKey::from_bytes([0x62; 32]);

    vault
        .set(&key1, KeySource::LocalKeyFile, "token", "val_1")
        .expect("set");
    let before = fs::read(vault.vault_path()).expect("read before");

    assert_eq!(
        vault.set(&key1, KeySource::Ephemeral, "token2", "val_2"),
        Err(SecretVaultError::EphemeralKeyForbidden)
    );
    assert_eq!(
        vault.delete(&key1, KeySource::Ephemeral, "token"),
        Err(SecretVaultError::EphemeralKeyForbidden)
    );
    assert_eq!(
        vault.rotate_key(&key1, &key2, KeySource::Ephemeral),
        Err(SecretVaultError::EphemeralKeyForbidden)
    );

    let after = fs::read(vault.vault_path()).expect("read after");
    assert_eq!(before, after);
}

#[cfg(unix)]
#[test]
fn unix_permissions_and_symlink_checks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key = LedgerMasterKey::from_bytes([0x71; 32]);

    vault
        .set(&key, KeySource::LocalKeyFile, "k", "v")
        .expect("set");

    for bad_mode in [0o644u32, 0o640, 0o604, 0o660, 0o666] {
        fs::set_permissions(vault.vault_path(), fs::Permissions::from_mode(bad_mode))
            .expect("chmod");
        assert!(
            matches!(
                vault.get(&key, "k"),
                Err(SecretVaultError::InsecurePermissions { .. })
            ),
            "mode {bad_mode:#o} must be rejected"
        );
        assert!(matches!(
            vault.set(&key, KeySource::LocalKeyFile, "k2", "v2"),
            Err(SecretVaultError::InsecurePermissions { .. })
        ));
    }

    // Restore 0o600 and verify vault is readable again
    fs::set_permissions(vault.vault_path(), fs::Permissions::from_mode(0o600))
        .expect("restore 0600");
    assert_eq!(
        vault
            .get(&key, "k")
            .expect("get after restore")
            .as_deref()
            .map(String::as_str),
        Some("v")
    );

    // Replace vault.enc with a symlink -> InsecurePermissions
    let real_target = dir.path().join("real_vault.enc");
    fs::rename(vault.vault_path(), &real_target).expect("rename vault");
    symlink(&real_target, vault.vault_path()).expect("create symlink");
    assert!(matches!(
        vault.get(&key, "k"),
        Err(SecretVaultError::InsecurePermissions { .. })
    ));
}

#[test]
fn windows_dacl_descriptor_validation_for_vault_files() {
    let user_sid = "S-1-5-21-1000-2000-3000-1001";

    // NULL DACL rejected
    let null_err =
        evaluate_windows_dacl(None, user_sid).expect_err("NULL DACL must fail permissions check");
    assert!(matches!(
        SecretVaultError::from(null_err),
        SecretVaultError::InsecurePermissions { .. }
    ));

    // Foreign owner rejected
    let foreign_owner = WindowsDaclDescriptor {
        owner_sid: String::from("S-1-5-21-1000-2000-3000-9999"),
        aces: vec![WindowsAceDescriptor {
            kind: WindowsAceKind::Allow,
            sid: String::from(user_sid),
        }],
    };
    let owner_err = evaluate_windows_dacl(Some(&foreign_owner), user_sid)
        .expect_err("foreign owner must be rejected");
    assert!(matches!(
        SecretVaultError::from(owner_err),
        SecretVaultError::InsecurePermissions { .. }
    ));

    // Permissive foreign ALLOW ACE (Everyone) rejected
    let permissive = WindowsDaclDescriptor {
        owner_sid: String::from(user_sid),
        aces: vec![
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(user_sid),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from("S-1-1-0"),
            },
        ],
    };
    let perm_err = evaluate_windows_dacl(Some(&permissive), user_sid)
        .expect_err("foreign ALLOW ACE must be rejected");
    assert!(matches!(
        SecretVaultError::from(perm_err),
        SecretVaultError::InsecurePermissions { .. }
    ));

    // Non-standard ACE rejected
    let other_ace = WindowsDaclDescriptor {
        owner_sid: String::from(user_sid),
        aces: vec![WindowsAceDescriptor {
            kind: WindowsAceKind::Other,
            sid: String::new(),
        }],
    };
    let other_err = evaluate_windows_dacl(Some(&other_ace), user_sid)
        .expect_err("WindowsAceKind::Other must fail closed");
    assert!(matches!(
        SecretVaultError::from(other_err),
        SecretVaultError::InsecurePermissions { .. }
    ));

    // Restricted DACL (current user + LocalSystem + BUILTIN\Administrators + Deny) accepted
    let restricted = WindowsDaclDescriptor {
        owner_sid: String::from(user_sid),
        aces: vec![
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(user_sid),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(WINDOWS_SID_LOCAL_SYSTEM),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Allow,
                sid: String::from(WINDOWS_SID_BUILTIN_ADMINS),
            },
            WindowsAceDescriptor {
                kind: WindowsAceKind::Deny,
                sid: String::from("S-1-1-0"),
            },
        ],
    };
    evaluate_windows_dacl(Some(&restricted), user_sid).expect("restricted DACL must pass");
}

#[test]
fn rotate_key_k1_to_k2_reencrypts_and_invalidates_k1_without_wiping() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key1 = LedgerMasterKey::from_bytes([0x81; 32]);
    let key2 = LedgerMasterKey::from_bytes([0x82; 32]);

    vault
        .set(&key1, KeySource::LocalKeyFile, "pg_prod", "pg_pw_1")
        .expect("set pg_prod");
    vault
        .set(&key1, KeySource::LocalKeyFile, "s3_prod", "s3_pw_2")
        .expect("set s3_prod");

    let report = vault
        .rotate_key(&key1, &key2, KeySource::ExplicitKeyFile)
        .expect("rotate_key");
    assert_eq!(
        report,
        RotateReport {
            vault_existed: true,
            reencrypted_entries: 2,
        }
    );

    let rotated_bytes = fs::read(vault.vault_path()).expect("read rotated vault");
    assert_eq!(
        vault.get(&key1, "pg_prod"),
        Err(SecretVaultError::KeyMismatch {
            expected_key_id: *key2.key_id(),
            actual_key_id: *key1.key_id(),
        })
    );
    assert_eq!(
        fs::read(vault.vault_path()).expect("vault still intact after K1 mismatch"),
        rotated_bytes
    );

    assert_eq!(
        vault
            .get(&key2, "pg_prod")
            .expect("get pg_prod with K2")
            .as_deref()
            .map(String::as_str),
        Some("pg_pw_1")
    );
    assert_eq!(
        vault
            .get(&key2, "s3_prod")
            .expect("get s3_prod with K2")
            .as_deref()
            .map(String::as_str),
        Some("s3_pw_2")
    );
}

#[test]
fn multi_threaded_concurrent_sets_preserve_all_keys() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key = LedgerMasterKey::from_bytes([0x91; 32]);

    let threads = 4usize;
    let keys_per_thread = 5usize;

    thread::scope(|s| {
        for t in 0..threads {
            let vault_ref = &vault;
            let key_ref = &key;
            s.spawn(move || {
                for k in 0..keys_per_thread {
                    let secret_key = format!("thread_{t}_key_{k}");
                    let secret_val = format!("thread_{t}_val_{k}");
                    vault_ref
                        .set(key_ref, KeySource::LocalKeyFile, &secret_key, &secret_val)
                        .expect("concurrent thread set");
                }
            });
        }
    });

    let entries = vault.list_entries(&key).expect("list after thread writes");
    assert_eq!(entries.len(), threads * keys_per_thread);
    for t in 0..threads {
        for k in 0..keys_per_thread {
            let secret_key = format!("thread_{t}_key_{k}");
            let expected_val = format!("thread_{t}_val_{k}");
            assert_eq!(
                vault
                    .get(&key, &secret_key)
                    .expect("get thread key")
                    .as_deref()
                    .map(String::as_str),
                Some(expected_val.as_str())
            );
        }
    }
}

#[test]
fn multi_process_concurrent_sets_preserve_all_keys_under_vault_lock() {
    let dir = tempdir().expect("tempdir");
    let vault = make_vault(dir.path());
    let key_bytes = [0x99u8; 32];
    let key = LedgerMasterKey::from_bytes(key_bytes);
    let key_hex = hex::encode(key_bytes);
    let exe = std::env::current_exe().expect("current test executable");
    let child_name = module_path!().split_once("::").map_or_else(
        || String::from("multi_process_concurrent_set_child"),
        |(_, rest)| format!("{rest}::multi_process_concurrent_set_child"),
    );

    let child_a = Command::new(&exe)
        .arg("--exact")
        .arg(&child_name)
        .arg("--nocapture")
        .env("ADS_VAULT_TEST_CHILD", "1")
        .env("ADS_VAULT_TEST_DIR", dir.path())
        .env("ADS_VAULT_TEST_KEY_HEX", &key_hex)
        .env("ADS_VAULT_TEST_PREFIX", "proc_a")
        .env("ADS_VAULT_TEST_COUNT", "6")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child A");

    let child_b = Command::new(&exe)
        .arg("--exact")
        .arg(&child_name)
        .arg("--nocapture")
        .env("ADS_VAULT_TEST_CHILD", "1")
        .env("ADS_VAULT_TEST_DIR", dir.path())
        .env("ADS_VAULT_TEST_KEY_HEX", &key_hex)
        .env("ADS_VAULT_TEST_PREFIX", "proc_b")
        .env("ADS_VAULT_TEST_COUNT", "6")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child B");

    let out_a = child_a.wait_with_output().expect("wait child A");
    let out_b = child_b.wait_with_output().expect("wait child B");

    for (label, out) in [("child_a", &out_a), ("child_b", &out_b)] {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "{label} failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed; 0 failed"),
            "{label} did not execute child test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    let entries = vault.list_entries(&key).expect("list after multiprocess");
    assert_eq!(entries.len(), 12);
    for prefix in ["proc_a", "proc_b"] {
        for idx in 0..6 {
            let k = format!("{prefix}_{idx}");
            let expected_v = format!("{prefix}_secret_{idx}");
            assert_eq!(
                vault
                    .get(&key, &k)
                    .expect("get multiprocess key")
                    .as_deref()
                    .map(String::as_str),
                Some(expected_v.as_str())
            );
        }
    }

    let secrets_dir = dir.path().join("secrets");
    let mut filenames: Vec<String> = fs::read_dir(&secrets_dir)
        .expect("read secrets dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    filenames.sort();
    assert_eq!(
        filenames,
        vec![String::from(".vault.lock"), String::from("vault.enc")]
    );
}

#[test]
fn multi_process_concurrent_set_child() {
    if std::env::var_os("ADS_VAULT_TEST_CHILD").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }

    let dir_path = std::env::var_os("ADS_VAULT_TEST_DIR").expect("ADS_VAULT_TEST_DIR");
    let key_hex = std::env::var("ADS_VAULT_TEST_KEY_HEX").expect("ADS_VAULT_TEST_KEY_HEX");
    let prefix = std::env::var("ADS_VAULT_TEST_PREFIX").expect("ADS_VAULT_TEST_PREFIX");
    let count: usize = std::env::var("ADS_VAULT_TEST_COUNT")
        .expect("ADS_VAULT_TEST_COUNT")
        .parse()
        .expect("parse count");

    let key_vec = hex::decode(key_hex).expect("decode key hex");
    let key_bytes: [u8; 32] = key_vec.try_into().expect("32-byte key");
    let key = LedgerMasterKey::from_bytes(key_bytes);
    let vault = make_vault(Path::new(&dir_path));

    for idx in 0..count {
        let k = format!("{prefix}_{idx}");
        let v = format!("{prefix}_secret_{idx}");
        vault
            .set(&key, KeySource::LocalKeyFile, &k, &v)
            .expect("child process set");
    }
}

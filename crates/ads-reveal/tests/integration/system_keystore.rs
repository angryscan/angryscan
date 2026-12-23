#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use ads_reveal::{
    DEFAULT_KEYSTORE_SERVICE, KeyProviderConfig, KeyProviderError, KeyProviderWarning, KeySource,
    LedgerMasterKey, OsKeystoreBackend, SystemKeystoreBackend,
};
use tempfile::tempdir;

struct KeystoreCleanupGuard<'a> {
    backend: &'a SystemKeystoreBackend,
    workspace_id: &'a str,
}

impl Drop for KeystoreCleanupGuard<'_> {
    fn drop(&mut self) {
        let _ = self.backend.delete_key(self.workspace_id);
    }
}

fn unique_workspace_id(tag: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("ads-test-{tag}-{}-{nanos}", std::process::id())
}

#[test]
fn system_keystore_constructors_and_empty_workspace_id_validation() {
    let default_backend = SystemKeystoreBackend::new();
    assert_eq!(default_backend, SystemKeystoreBackend::default());
    assert_eq!(default_backend.service(), DEFAULT_KEYSTORE_SERVICE);
    assert_ne!(DEFAULT_KEYSTORE_SERVICE, "");

    let custom_backend = SystemKeystoreBackend::with_service("org.angryscan.custom-test");
    assert_eq!(custom_backend.service(), "org.angryscan.custom-test");

    for invalid_ws in ["", "   ", "\t\n"] {
        assert!(
            matches!(
                default_backend.load_key(invalid_ws),
                Err(KeyProviderError::KeystoreFailure(_))
            ),
            "load_key must reject empty/blank workspace_id {invalid_ws:?}"
        );
        assert!(
            matches!(
                default_backend.store_key(invalid_ws, &[0x11u8; 32]),
                Err(KeyProviderError::KeystoreFailure(_))
            ),
            "store_key must reject empty/blank workspace_id {invalid_ws:?}"
        );
        assert!(
            matches!(
                default_backend.delete_key(invalid_ws),
                Err(KeyProviderError::KeystoreFailure(_))
            ),
            "delete_key must reject empty/blank workspace_id {invalid_ws:?}"
        );
    }

    let empty_service = SystemKeystoreBackend::with_service("   ");
    assert!(matches!(
        empty_service.load_key("ws-valid"),
        Err(KeyProviderError::KeystoreFailure(_))
    ));
}

#[test]
#[ignore = "touches live host OS keyring; run explicitly with --ignored"]
fn system_keystore_auto_mode_round_trip_or_fallback() {
    let dir = tempdir().expect("tempdir");
    let backend = SystemKeystoreBackend::new();

    // 1. Auto with allow_disk_key_fallback = true
    let ws_disk = unique_workspace_id("auto-disk");
    let _guard_disk = KeystoreCleanupGuard {
        backend: &backend,
        workspace_id: &ws_disk,
    };
    let disk_key_path = dir.path().join("auto_disk.key");
    let cfg_disk = KeyProviderConfig::Auto {
        allow_disk_key_fallback: true,
        disk_key_path: disk_key_path.clone(),
        workspace_id: ws_disk.clone(),
    };

    let first = LedgerMasterKey::initialize_with_system_keystore(&cfg_disk)
        .expect("Auto(true) with SystemKeystoreBackend must succeed");
    assert_eq!(first.warning, None);

    match first.source {
        KeySource::OsKeystore => {
            assert!(!disk_key_path.exists());
            let second = LedgerMasterKey::initialize(&cfg_disk, Some(&backend))
                .expect("reload from SystemKeystoreBackend");
            assert_eq!(second.source, KeySource::OsKeystore);
            assert_eq!(second.master_key.key_id(), first.master_key.key_id());

            backend
                .delete_key(&ws_disk)
                .expect("delete test key from OS keystore");
            assert_eq!(
                backend
                    .load_key(&ws_disk)
                    .expect("load deleted key returns None"),
                None
            );
        }
        KeySource::LocalKeyFile => {
            assert!(disk_key_path.exists());
            #[cfg(unix)]
            {
                let mode = fs::metadata(&disk_key_path)
                    .expect("stat local key")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600);
            }
            let second = LedgerMasterKey::initialize_with_system_keystore(&cfg_disk)
                .expect("reload LocalKeyFile");
            assert_eq!(second.source, KeySource::LocalKeyFile);
            assert_eq!(second.master_key.key_id(), first.master_key.key_id());
        }
        other => panic!("unexpected key source for Auto(true): {other:?}"),
    }

    // 2. Auto with allow_disk_key_fallback = false
    let ws_nodisk = unique_workspace_id("auto-nodisk");
    let _guard_nodisk = KeystoreCleanupGuard {
        backend: &backend,
        workspace_id: &ws_nodisk,
    };
    let forbidden_disk_path = dir.path().join("must_not_be_created.key");
    let cfg_nodisk = KeyProviderConfig::Auto {
        allow_disk_key_fallback: false,
        disk_key_path: forbidden_disk_path.clone(),
        workspace_id: ws_nodisk.clone(),
    };

    let res_nodisk = LedgerMasterKey::initialize_with_system_keystore(&cfg_nodisk)
        .expect("Auto(false) with SystemKeystoreBackend must not fail");
    assert!(!forbidden_disk_path.exists());
    match res_nodisk.source {
        KeySource::OsKeystore => {
            assert_eq!(res_nodisk.warning, None);
            let reloaded = LedgerMasterKey::initialize_with_system_keystore(&cfg_nodisk)
                .expect("reload from OS keystore");
            assert_eq!(reloaded.master_key.key_id(), res_nodisk.master_key.key_id());
            backend
                .delete_key(&ws_nodisk)
                .expect("cleanup nodisk key from OS keystore");
        }
        KeySource::Ephemeral => {
            assert_eq!(
                res_nodisk.warning,
                Some(KeyProviderWarning::EphemeralSessionKey)
            );
        }
        other => panic!("unexpected key source for Auto(false): {other:?}"),
    }
}

#[cfg(target_os = "linux")]
mod linux_headless {
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use super::{
        KeyProviderConfig, KeyProviderError, KeyProviderWarning, KeySource, LedgerMasterKey,
        OsKeystoreBackend, SystemKeystoreBackend, tempdir, unique_workspace_id,
    };

    fn write_file_with_mode(path: &Path, content: &[u8], mode: u32) {
        let mut f = File::create(path).expect("create file");
        f.write_all(content).expect("write content");
        f.set_permissions(fs::Permissions::from_mode(mode))
            .expect("set permissions");
        f.sync_all().expect("sync file");
    }

    #[test]
    fn system_keystore_headless_dbus_disabled_falls_back_cleanly() {
        let exe = std::env::current_exe().expect("current test executable");
        let child_name = module_path!().split_once("::").map_or_else(
            || String::from("system_keystore_headless_child"),
            |(_, rest)| format!("{rest}::system_keystore_headless_child"),
        );
        let output = Command::new(exe)
            .arg("--exact")
            .arg(&child_name)
            .arg("--nocapture")
            .env("DBUS_SESSION_BUS_ADDRESS", "")
            .env("ADS_TEST_HEADLESS_CHILD", "1")
            .output()
            .expect("spawn headless child test");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "headless child test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed; 0 failed"),
            "expected child test to execute exactly 1 test, got:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    #[test]
    fn system_keystore_headless_child() {
        if std::env::var_os("ADS_TEST_HEADLESS_CHILD").as_deref() != Some(std::ffi::OsStr::new("1"))
        {
            return;
        }

        let backend = SystemKeystoreBackend::new();
        let dir = tempdir().expect("tempdir");

        // With DBUS_SESSION_BUS_ADDRESS="", load_key must return Err(...) so init_auto falls back.
        let ws = unique_workspace_id("headless");
        let load_err = backend
            .load_key(&ws)
            .expect_err("empty DBUS_SESSION_BUS_ADDRESS must report keystore error");
        assert!(
            matches!(
                load_err,
                KeyProviderError::KeystoreUnavailable(_) | KeyProviderError::KeystoreFailure(_)
            ),
            "unexpected error variant: {load_err:?}"
        );

        // Auto(true) -> LocalKeyFile (0600)
        let local_path = dir.path().join("headless_local.key");
        let cfg_disk = KeyProviderConfig::auto(&ws, &local_path);
        let r1 = LedgerMasterKey::initialize_with_system_keystore(&cfg_disk)
            .expect("headless Auto(true) falls back to 0600 local key");
        assert_eq!(r1.source, KeySource::LocalKeyFile);
        assert_eq!(r1.warning, None);
        let mode = fs::metadata(&local_path)
            .expect("stat local key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let r2 = LedgerMasterKey::initialize_with_system_keystore(&cfg_disk)
            .expect("headless reload 0600 local key");
        assert_eq!(r2.source, KeySource::LocalKeyFile);
        assert_eq!(r2.master_key.key_id(), r1.master_key.key_id());

        // Auto(false) -> Ephemeral with EphemeralSessionKey warning
        let no_disk_path = dir.path().join("headless_no_disk.key");
        let r_eph = LedgerMasterKey::initialize_with_system_keystore(&KeyProviderConfig::Auto {
            allow_disk_key_fallback: false,
            disk_key_path: no_disk_path.clone(),
            workspace_id: unique_workspace_id("headless-eph"),
        })
        .expect("headless Auto(false) falls back to ephemeral");
        assert_eq!(r_eph.source, KeySource::Ephemeral);
        assert_eq!(r_eph.warning, Some(KeyProviderWarning::EphemeralSessionKey));
        assert!(!no_disk_path.exists());

        // Existing 0644 disk key -> still hard-fails with InsecureKeyFilePermissions
        let insecure_path = dir.path().join("headless_insecure.key");
        write_file_with_mode(
            &insecure_path,
            format!("{}\n", hex::encode([0x22u8; 32])).as_bytes(),
            0o644,
        );
        let err = LedgerMasterKey::initialize_with_system_keystore(&KeyProviderConfig::auto(
            unique_workspace_id("headless-insecure"),
            &insecure_path,
        ))
        .expect_err("Auto(true) with unavailable keystore must reject 0644 key file");
        assert!(matches!(
            err,
            KeyProviderError::InsecureKeyFilePermissions { .. }
        ));
    }
}

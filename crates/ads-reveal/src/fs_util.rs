//! Cross-process `fs4` file lock guard and parent-directory `fsync` helper.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::Path;

use fs4::fs_std::FileExt;

/// Synchronizes a directory's entry table to disk on Unix, ignoring benign virtual,
/// network, or read-only filesystem errors ([`crate::is_ignorable_dir_sync_error`]).
///
/// On non-Unix platforms, this is a no-op returning `Ok(())`.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        match File::open(dir).and_then(|handle| handle.sync_all()) {
            Ok(()) => Ok(()),
            Err(err) if crate::is_ignorable_dir_sync_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Cross-process `fs4` advisory file lock guard that unlocks the underlying handle on [`Drop`].
///
/// The lock file itself is intentionally preserved on disk when dropped so concurrent waiters
/// never lock an unlinked inode.
#[derive(Debug)]
pub struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    fn open_lock_file_with_mode(lock_path: &Path, restricted: bool) -> io::Result<File> {
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if restricted {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir_all(parent)?;
                }
            } else {
                fs::create_dir_all(parent)?;
            }
        }

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        if restricted {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(lock_path)
    }

    fn acquire_shared_with_mode(lock_path: &Path, restricted: bool) -> io::Result<Self> {
        let file = Self::open_lock_file_with_mode(lock_path, restricted)?;
        FileExt::lock_shared(&file)?;
        Ok(Self { file })
    }

    fn acquire_exclusive_with_mode(lock_path: &Path, restricted: bool) -> io::Result<Self> {
        let file = Self::open_lock_file_with_mode(lock_path, restricted)?;
        FileExt::lock_exclusive(&file)?;
        Ok(Self { file })
    }

    /// Opens (creating parent directories with standard permissions if needed) and acquires a
    /// blocking shared `fs4` lock on `lock_path`.
    pub fn acquire_shared(lock_path: &Path) -> io::Result<Self> {
        Self::acquire_shared_with_mode(lock_path, false)
    }

    /// Opens (creating parent directories with restricted `0o700` and lock file with `0o600` on
    /// Unix) and acquires a blocking shared `fs4` lock on `lock_path`.
    pub fn acquire_shared_restricted(lock_path: &Path) -> io::Result<Self> {
        Self::acquire_shared_with_mode(lock_path, true)
    }

    /// Opens (creating parent directories with standard permissions if needed) and acquires a
    /// blocking exclusive `fs4` lock on `lock_path`.
    pub fn acquire_exclusive(lock_path: &Path) -> io::Result<Self> {
        Self::acquire_exclusive_with_mode(lock_path, false)
    }

    /// Opens (creating parent directories with restricted `0o700` and lock file with `0o600` on
    /// Unix) and acquires a blocking exclusive `fs4` lock on `lock_path`.
    pub fn acquire_exclusive_restricted(lock_path: &Path) -> io::Result<Self> {
        Self::acquire_exclusive_with_mode(lock_path, true)
    }

    /// Opens (creating parent directories with standard permissions if needed) and attempts a
    /// non-blocking exclusive `fs4` lock on `lock_path`, returning `Ok(None)` when contended.
    pub fn try_acquire_exclusive(lock_path: &Path) -> io::Result<Option<Self>> {
        let file = Self::open_lock_file_with_mode(lock_path, false)?;
        match FileExt::try_lock_exclusive(&file) {
            Ok(true) => Ok(Some(Self { file })),
            Ok(false) => Ok(None),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn sync_dir_succeeds_on_existing_directory_and_propagates_missing_dir_on_unix() {
        let temp = tempfile::tempdir().expect("tempdir");
        fs::write(temp.path().join("entry.txt"), b"payload").expect("write file");
        sync_dir(temp.path()).expect("sync_dir on existing directory");

        #[cfg(unix)]
        {
            let missing = temp.path().join("does-not-exist");
            let err = sync_dir(&missing).expect_err("missing directory must return NotFound");
            assert_eq!(err.kind(), ErrorKind::NotFound);
        }
    }

    #[test]
    fn file_lock_guard_restricted_enforces_unix_0700_and_0600_and_keeps_lockfile_on_drop() {
        let temp = tempfile::tempdir().expect("tempdir");

        let excl_dir = temp.path().join("secrets_excl");
        let excl_lock = excl_dir.join(".vault.lock");
        let guard =
            FileLockGuard::acquire_exclusive_restricted(&excl_lock).expect("acquire restricted");
        assert!(format!("{guard:?}").contains("FileLockGuard"));
        assert!(excl_lock.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&excl_dir)
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&excl_lock)
                .expect("lock metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "restricted lock parent must be 0o700");
            assert_eq!(file_mode, 0o600, "restricted lock file must be 0o600");
        }

        drop(guard);
        assert!(
            excl_lock.is_file(),
            "dropping FileLockGuard must unlock without unlinking the lock file"
        );

        let shared_dir = temp.path().join("secrets_shared");
        let shared_lock = shared_dir.join(".vault.lock");
        let shared_guard = FileLockGuard::acquire_shared_restricted(&shared_lock)
            .expect("acquire shared restricted");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&shared_dir)
                .expect("shared dir metadata")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&shared_lock)
                .expect("shared lock metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "shared restricted parent must be 0o700");
            assert_eq!(
                file_mode, 0o600,
                "shared restricted lock file must be 0o600"
            );
        }

        drop(shared_guard);
    }

    #[test]
    fn file_lock_guard_standard_preserves_default_directory_and_file_permissions() {
        let temp = tempfile::tempdir().expect("tempdir");
        let ref_dir = temp.path().join("ref_dir");
        fs::create_dir_all(&ref_dir).expect("create ref_dir");
        let ref_file = ref_dir.join("ref.lock");
        drop(
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&ref_file)
                .expect("create ref_file"),
        );

        let std_dir = temp.path().join("scans");
        let std_lock = std_dir.join(".index.lock");
        let guard = FileLockGuard::acquire_exclusive(&std_lock).expect("acquire standard");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let expected_dir_mode = fs::metadata(&ref_dir)
                .expect("ref dir meta")
                .permissions()
                .mode()
                & 0o777;
            let expected_file_mode = fs::metadata(&ref_file)
                .expect("ref file meta")
                .permissions()
                .mode()
                & 0o777;
            let actual_dir_mode = fs::metadata(&std_dir)
                .expect("std dir meta")
                .permissions()
                .mode()
                & 0o777;
            let actual_file_mode = fs::metadata(&std_lock)
                .expect("std file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(actual_dir_mode, expected_dir_mode);
            assert_eq!(actual_file_mode, expected_file_mode);
        }

        drop(guard);
    }

    #[test]
    fn file_lock_guard_enforces_mutual_exclusion_and_shared_reader_compatibility() {
        let temp = tempfile::tempdir().expect("tempdir");
        let lock_path = temp.path().join("registry").join(".registry.lock");

        // Concurrent shared locks coexist, while non-blocking exclusive lock reports contention.
        let shared_a = FileLockGuard::acquire_shared(&lock_path).expect("shared A");
        let shared_b = FileLockGuard::acquire_shared(&lock_path).expect("shared B");
        assert!(
            FileLockGuard::try_acquire_exclusive(&lock_path)
                .expect("try_acquire while shared")
                .is_none()
        );
        drop(shared_a);
        assert!(
            FileLockGuard::try_acquire_exclusive(&lock_path)
                .expect("try_acquire while one shared still held")
                .is_none()
        );
        drop(shared_b);

        // Exclusive lock succeeds once shared locks drop, and blocks concurrent writers/readers.
        let exclusive = FileLockGuard::try_acquire_exclusive(&lock_path)
            .expect("try_acquire uncontended")
            .expect("must acquire uncontended exclusive lock");
        assert!(
            FileLockGuard::try_acquire_exclusive(&lock_path)
                .expect("try_acquire while exclusive")
                .is_none()
        );

        let waiter_path = lock_path.clone();
        let (tx, rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let _acquired =
                FileLockGuard::acquire_exclusive(&waiter_path).expect("blocking acquire_exclusive");
            tx.send(()).expect("notify acquired");
        });

        assert!(
            rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "blocking acquire_exclusive must wait while another exclusive guard is alive"
        );

        drop(exclusive);
        rx.recv_timeout(Duration::from_secs(2))
            .expect("waiter must acquire lock once exclusive guard drops");
        waiter.join().expect("join waiter");
    }
}

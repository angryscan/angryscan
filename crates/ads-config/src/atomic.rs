//! Atomic `NamedTempFile -> sync_all -> persist -> sync_dir` persistence helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use ads_reveal::sync_dir;
use fs4::fs_std::FileExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::{Builder as TempFileBuilder, NamedTempFile};

use crate::error::ConfigError;

/// Atomically writes `bytes` to `path` (`NamedTempFile::new_in(parent)` -> `write_all` -> `sync_all` -> `persist` -> `sync_dir`).
pub(crate) fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| ConfigError::io(parent, err))?;

    let mut tmp = NamedTempFile::new_in(parent).map_err(|err| ConfigError::io(parent, err))?;
    tmp.write_all(bytes)
        .map_err(|err| ConfigError::io(path, err))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| ConfigError::io(path, err))?;
    tmp.persist(path)
        .map_err(|err| ConfigError::io(path, err.error))?;
    sync_dir(parent).map_err(|err| ConfigError::io(parent, err))?;
    Ok(())
}

/// Atomically writes `bytes` to `path` with strict owner-only permissions
/// (`0o600` on Unix, owner-only DACL on Windows) applied before any data is written.
pub(crate) fn write_atomic_restricted_bytes(
    path: &Path,
    temp_prefix: &str,
    bytes: &[u8],
) -> Result<(), ConfigError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| ConfigError::io(parent, err))?;

    let mut tmp = TempFileBuilder::new()
        .prefix(temp_prefix)
        .tempfile_in(parent)
        .map_err(|err| ConfigError::io(parent, err))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| ConfigError::io(tmp.path(), err))?;
    }

    #[cfg(windows)]
    {
        ads_reveal::set_restricted_file_dacl(tmp.path())
            .map_err(|err| ConfigError::io(tmp.path(), io::Error::other(err.to_string())))?;
    }

    tmp.write_all(bytes)
        .map_err(|err| ConfigError::io(path, err))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| ConfigError::io(path, err))?;
    tmp.persist(path)
        .map_err(|err| ConfigError::io(path, err.error))?;
    sync_dir(parent).map_err(|err| ConfigError::io(parent, err))?;
    Ok(())
}

/// Atomically serializes `value` as pretty TOML and persists it to `path`.
pub(crate) fn write_toml_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), ConfigError> {
    let content = toml::to_string_pretty(value).map_err(|err| ConfigError::TomlSerialize {
        message: err.to_string(),
    })?;
    write_atomic_bytes(path, content.as_bytes())
}

/// Atomically serializes `value` as pretty TOML and persists it to `path` with `0o600`/DACL
/// permissions, rejecting payloads larger than `max_bytes` before creating any temp file.
pub(crate) fn write_toml_atomic_restricted_bounded<T: Serialize>(
    path: &Path,
    temp_prefix: &str,
    value: &T,
    max_bytes: usize,
) -> Result<(), ConfigError> {
    let content = toml::to_string_pretty(value).map_err(|err| ConfigError::TomlSerialize {
        message: err.to_string(),
    })?;
    if content.len() > max_bytes {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "serialized file '{}' size ({} bytes) exceeds maximum {max_bytes} bytes",
                path.display(),
                content.len()
            ),
        });
    }
    write_atomic_restricted_bytes(path, temp_prefix, content.as_bytes())
}

/// Atomically serializes `value` as pretty JSON and persists it to `path`.
pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), ConfigError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|err| ConfigError::JsonSerialize {
        message: err.to_string(),
    })?;
    write_atomic_bytes(path, &bytes)
}

/// Reads and deserializes a TOML file from `path`.
pub(crate) fn read_toml_file<T: DeserializeOwned>(path: &Path) -> Result<T, ConfigError> {
    let content = fs::read_to_string(path).map_err(|err| ConfigError::io(path, err))?;
    toml::from_str(&content).map_err(|err| ConfigError::TomlParse {
        path: Some(path.to_path_buf()),
        message: err.to_string(),
    })
}

/// Reads a regular file without following symlinks (`O_NOFOLLOW` on Unix + `symlink_metadata`),
/// enforcing an upper bound of `max_bytes`.
pub(crate) fn read_file_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, ConfigError> {
    let lmeta = fs::symlink_metadata(path).map_err(|err| ConfigError::io(path, err))?;
    if lmeta.file_type().is_symlink() {
        return Err(ConfigError::InvalidConfig {
            reason: format!("file '{}' must not be a symbolic link", path.display()),
        });
    }
    if !lmeta.file_type().is_file() {
        return Err(ConfigError::InvalidConfig {
            reason: format!("path '{}' is not a regular file", path.display()),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true);

    #[cfg(unix)]
    let o_nofollow = unix_o_nofollow_flag();
    #[cfg(unix)]
    if o_nofollow != 0 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(o_nofollow);
    }

    let file = opts.open(path).map_err(|err| {
        if is_symlink_loop_error(&err) {
            ConfigError::InvalidConfig {
                reason: format!("file '{}' must not be a symbolic link", path.display()),
            }
        } else {
            ConfigError::io(path, err)
        }
    })?;

    let fmeta = file.metadata().map_err(|err| ConfigError::io(path, err))?;
    if !fmeta.is_file() {
        return Err(ConfigError::InvalidConfig {
            reason: format!("path '{}' is not a regular file", path.display()),
        });
    }
    #[cfg(unix)]
    if o_nofollow == 0 {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "file '{}' changed concurrently while opening",
                    path.display()
                ),
            });
        }
    }

    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| ConfigError::io(path, err))?;
    if bytes.len() > max_bytes {
        return Err(ConfigError::InvalidConfig {
            reason: format!(
                "file '{}' exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        });
    }
    Ok(bytes)
}

/// Exclusive lock handle on a restricted (`0o600` / owner-only DACL) lock file opened with
/// symlink rejection (`symlink_metadata` + `O_NOFOLLOW`).
pub(crate) struct RestrictedFileLock(fs::File);

impl Drop for RestrictedFileLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

fn open_restricted_lock_file(lock_path: &Path) -> Result<fs::File, ConfigError> {
    let pre_meta = match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ConfigError::InvalidConfig {
                    reason: format!(
                        "lock file '{}' must not be a symbolic link",
                        lock_path.display()
                    ),
                });
            }
            if !meta.file_type().is_file() {
                return Err(ConfigError::InvalidConfig {
                    reason: format!("lock path '{}' is not a regular file", lock_path.display()),
                });
            }
            Some(meta)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(ConfigError::io(lock_path, err)),
    };

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    let o_nofollow = unix_o_nofollow_flag();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        if o_nofollow != 0 {
            opts.custom_flags(o_nofollow);
        }
    }

    let file = opts.open(lock_path).map_err(|err| {
        if is_symlink_loop_error(&err) {
            ConfigError::InvalidConfig {
                reason: format!(
                    "lock file '{}' must not be a symbolic link",
                    lock_path.display()
                ),
            }
        } else {
            ConfigError::io(lock_path, err)
        }
    })?;

    let fmeta = file
        .metadata()
        .map_err(|err| ConfigError::io(lock_path, err))?;
    if !fmeta.is_file() {
        return Err(ConfigError::InvalidConfig {
            reason: format!("lock path '{}' is not a regular file", lock_path.display()),
        });
    }
    #[cfg(unix)]
    if o_nofollow == 0
        && let Some(lmeta) = pre_meta
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(ConfigError::InvalidConfig {
                reason: format!(
                    "lock file '{}' changed concurrently while opening",
                    lock_path.display()
                ),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| ConfigError::io(lock_path, err))?;
    }

    Ok(file)
}

/// Acquires a blocking exclusive lock on a restricted lock file without following symlinks.
pub(crate) fn acquire_restricted_exclusive_lock(
    lock_path: &Path,
) -> Result<RestrictedFileLock, ConfigError> {
    let file = open_restricted_lock_file(lock_path)?;
    FileExt::lock_exclusive(&file).map_err(|err| ConfigError::io(lock_path, err))?;
    let guard = RestrictedFileLock(file);
    #[cfg(windows)]
    ads_reveal::set_restricted_file_dacl(lock_path)
        .map_err(|err| ConfigError::io(lock_path, io::Error::other(err.to_string())))?;
    Ok(guard)
}

/// Attempts a non-blocking exclusive lock on a restricted lock file without following symlinks.
pub(crate) fn try_acquire_restricted_exclusive_lock(
    lock_path: &Path,
) -> Result<Option<RestrictedFileLock>, ConfigError> {
    let file = open_restricted_lock_file(lock_path)?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(true) => {
            let guard = RestrictedFileLock(file);
            #[cfg(windows)]
            ads_reveal::set_restricted_file_dacl(lock_path)
                .map_err(|err| ConfigError::io(lock_path, io::Error::other(err.to_string())))?;
            Ok(Some(guard))
        }
        Ok(false) => Ok(None),
        Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(err) => Err(ConfigError::io(lock_path, err)),
    }
}

/// Returns the platform `O_NOFOLLOW` open flag without requiring a `libc` dependency in `ads-config`.
///
/// Covers Linux (all standard Rust tier-1/tier-2 architectures) and BSD/macOS targets.
/// On unlisted Unix platforms returns `0` and falls back to `symlink_metadata` + `fstat` (`dev`/`ino`) checks.
#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    {
        0o400_000 // 0x20000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000 // 0x8000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "loongarch64",
                target_arch = "s390x",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn is_symlink_loop_error(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(40) {
        return true;
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    if err.raw_os_error() == Some(62) {
        return true;
    }
    // FreeBSD returns ELOOP (62) for symlink loops and EMLINK (31) specifically when open(O_NOFOLLOW)
    // encounters a symbolic link.
    #[cfg(target_os = "freebsd")]
    if matches!(err.raw_os_error(), Some(62 | 31)) {
        return true;
    }
    let _ = err;
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use tempfile::TempDir;

    #[derive(Serialize)]
    struct DummyToml {
        payload: String,
    }

    #[test]
    fn write_toml_atomic_restricted_bounded_rejects_oversized_without_clobbering() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("allowlist.toml");
        let initial = DummyToml {
            payload: String::from("ok"),
        };
        write_toml_atomic_restricted_bounded(&path, ".tmp_allowlist_", &initial, 1024)
            .expect("write initial");
        let before = fs::read(&path).expect("read initial");

        let oversized = DummyToml {
            payload: "x".repeat(256),
        };
        let err = write_toml_atomic_restricted_bounded(&path, ".tmp_allowlist_", &oversized, 64)
            .expect_err("oversized TOML write must fail");
        assert!(matches!(err, ConfigError::InvalidConfig { .. }));
        assert_eq!(fs::read(&path).expect("read after"), before);

        let leftover_temps: Vec<_> = fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".tmp_allowlist_"))
            })
            .collect();
        assert!(leftover_temps.is_empty(), "no temp file should be created");
    }
}

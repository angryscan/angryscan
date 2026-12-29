//! Atomic `NamedTempFile -> sync_all -> persist -> sync_dir` persistence helpers.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use ads_reveal::sync_dir;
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

/// Atomically serializes `value` as pretty TOML and persists it to `path` with `0o600`/DACL permissions.
pub(crate) fn write_toml_atomic_restricted<T: Serialize>(
    path: &Path,
    temp_prefix: &str,
    value: &T,
) -> Result<(), ConfigError> {
    let content = toml::to_string_pretty(value).map_err(|err| ConfigError::TomlSerialize {
        message: err.to_string(),
    })?;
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
    {
        let o_nofollow = unix_o_nofollow_flag();
        if o_nofollow != 0 {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(o_nofollow);
        }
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
    {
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

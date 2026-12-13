//! Atomic `NamedTempFile -> sync_all -> persist -> sync_dir` persistence helpers.

use std::fs;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::ErrorKind;
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::NamedTempFile;

use crate::error::ConfigError;

/// Synchronizes a directory entry table to disk, ignoring unsupported Unix filesystem errors.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        match File::open(dir) {
            Ok(handle) => match handle.sync_all() {
                Ok(()) => Ok(()),
                Err(err) if is_ignorable_dir_sync_error(&err) => Ok(()),
                Err(err) => Err(ConfigError::io(dir, err)),
            },
            Err(err) if is_ignorable_dir_sync_error(&err) => Ok(()),
            Err(err) => Err(ConfigError::io(dir, err)),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(unix)]
fn is_ignorable_dir_sync_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::InvalidInput | ErrorKind::Unsupported | ErrorKind::ReadOnlyFilesystem
    )
}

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
    sync_dir(parent)?;
    Ok(())
}

/// Atomically serializes `value` as pretty TOML and persists it to `path`.
pub(crate) fn write_toml_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), ConfigError> {
    let content = toml::to_string_pretty(value).map_err(|err| ConfigError::TomlSerialize {
        message: err.to_string(),
    })?;
    write_atomic_bytes(path, content.as_bytes())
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

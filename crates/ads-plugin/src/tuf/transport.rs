//! Transport abstraction for fetching TUF metadata and target streams, plus local `FileTufTransport`.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::registry::is_safe_relative_path;
use crate::tuf::types::TufError;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Abstract byte transport for TUF v1.0.x repositories (local directory, HTTP mirror, or mock).
pub trait TufTransport {
    /// Fetches a metadata JSON document at `relative_path` (e.g. `metadata/timestamp.json`),
    /// enforcing a strict maximum byte limit of `max_bytes`.
    fn fetch_metadata(&self, relative_path: &str, max_bytes: usize) -> Result<Vec<u8>, TufError>;

    /// Streams a target file at `relative_path` (e.g. `targets/<sha256>.<name>.adsbundle`)
    /// into `writer`, enforcing a strict maximum byte limit of `max_bytes` and returning bytes written.
    fn fetch_target_to_writer(
        &self,
        relative_path: &str,
        max_bytes: u64,
        writer: &mut dyn Write,
    ) -> Result<u64, TufError>;
}

/// Local filesystem TUF mirror transport with path-traversal and symlink rejection.
#[derive(Debug, Clone)]
pub struct FileTufTransport {
    root_dir: PathBuf,
}

impl FileTufTransport {
    /// Creates a [`FileTufTransport`] rooted at `root_dir`.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    /// Returns the configured mirror root directory.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    fn resolve_safe_file(&self, relative_path: &str) -> Result<PathBuf, TufError> {
        if !is_safe_relative_path(relative_path) {
            return Err(TufError::Transport(format!(
                "unsafe relative TUF path: '{relative_path}'"
            )));
        }

        let canonical_root = match self.root_dir.canonicalize() {
            Ok(p) => p,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(TufError::NotFound(relative_path.to_owned()));
            }
            Err(err) => return Err(TufError::Io(err)),
        };

        let mut current = self.root_dir.clone();
        let mut last_meta = None;
        for segment in relative_path.split('/') {
            current.push(segment);
            let meta = match current.symlink_metadata() {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return Err(TufError::NotFound(relative_path.to_owned()));
                }
                Err(err) => return Err(TufError::Io(err)),
            };
            if meta.file_type().is_symlink() {
                return Err(TufError::Transport(format!(
                    "refusing symlink in TUF mirror path: '{relative_path}'"
                )));
            }
            last_meta = Some(meta);
        }

        if !last_meta.is_some_and(|meta| meta.is_file()) {
            return Err(TufError::Transport(format!(
                "TUF mirror path is not a regular file: '{relative_path}'"
            )));
        }

        let canonical_target = current.canonicalize()?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(TufError::Transport(format!(
                "TUF mirror path escapes root directory: '{relative_path}'"
            )));
        }

        Ok(canonical_target)
    }
}

impl TufTransport for FileTufTransport {
    fn fetch_metadata(&self, relative_path: &str, max_bytes: usize) -> Result<Vec<u8>, TufError> {
        let path = self.resolve_safe_file(relative_path)?;
        let file = File::open(path)?;
        let limit_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let mut buf = Vec::new();
        file.take(limit_u64.saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            return Err(TufError::SizeLimitExceeded {
                path: relative_path.to_owned(),
                max_bytes: limit_u64,
            });
        }
        Ok(buf)
    }

    fn fetch_target_to_writer(
        &self,
        relative_path: &str,
        max_bytes: u64,
        writer: &mut dyn Write,
    ) -> Result<u64, TufError> {
        let path = self.resolve_safe_file(relative_path)?;
        let file = File::open(path)?;
        let mut reader = file.take(max_bytes.saturating_add(1));
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut total: u64 = 0;

        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(TufError::Io(err)),
            };
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            let next_total = total.saturating_add(n_u64);
            if next_total > max_bytes {
                return Err(TufError::SizeLimitExceeded {
                    path: relative_path.to_owned(),
                    max_bytes,
                });
            }
            writer.write_all(&buf[..n])?;
            total = next_total;
        }

        Ok(total)
    }
}

//! Cross-process locked (`fs4`) and generation-switched atomic local store for verified TUF metadata.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ads_config::WorkspacePaths;
use ads_plugin::tuf::{
    MAX_ROOT_BYTES, MAX_SNAPSHOT_BYTES, MAX_TARGETS_BYTES, MAX_TIMESTAMP_BYTES, TargetsMetadata,
    TufClient, TufError, TufMetadataBundle, TufMetadataRaw, TufTransport,
};
use fs4::fs_std::FileExt;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::error::AppError;

const CURRENT_POINTER_SCHEMA_VERSION: u32 = 1;
const CURRENT_POINTER_FILENAME: &str = "current.json";
const MAX_POINTER_BYTES: usize = 16 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentGenerationPointer {
    schema_version: u32,
    generation: String,
    generation_num: u64,
    has_full_metadata: bool,
}

struct RegistryLockGuard {
    file: File,
}

impl RegistryLockGuard {
    fn open_lock_file(lock_path: &Path) -> Result<File, AppError> {
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        Ok(file)
    }

    fn acquire_shared(lock_path: &Path) -> Result<Self, AppError> {
        let file = Self::open_lock_file(lock_path)?;
        FileExt::lock_shared(&file)?;
        Ok(Self { file })
    }

    fn acquire_exclusive(lock_path: &Path) -> Result<Self, AppError> {
        let file = Self::open_lock_file(lock_path)?;
        FileExt::lock_exclusive(&file)?;
        Ok(Self { file })
    }
}

impl Drop for RegistryLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

struct StageDirGuard {
    path: Option<PathBuf>,
}

impl StageDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// Cross-process locked, generation-switched atomic store for TUF v1.0.x metadata under
/// `<data_dir>/plugins/registry/tuf/`.
///
/// Concurrent readers acquire a shared `fs4` lock on `<data_dir>/plugins/registry/.registry.lock`,
/// while writers acquire an exclusive lock, stage verified JSON files into `tuf/stage-<pid>-<seq>/`,
/// `sync_all` every file, rename into `tuf/gen-<num>/`, atomically swap `tuf/current.json`, and
/// best-effort remove the superseded generation directory.
#[derive(Debug, Clone)]
pub struct TufMetadataStore {
    lock_path: PathBuf,
    tuf_dir: PathBuf,
}

impl TufMetadataStore {
    /// Constructs a [`TufMetadataStore`] from workspace paths without creating directories eagerly.
    #[must_use]
    pub fn new(paths: &WorkspacePaths) -> Self {
        Self {
            lock_path: paths.plugins_registry_lock_file(),
            tuf_dir: paths.plugins_registry_tuf_dir(),
        }
    }

    /// Path to `<data_dir>/plugins/registry/tuf/`.
    #[must_use]
    pub fn tuf_dir(&self) -> &Path {
        &self.tuf_dir
    }

    /// Path to `<data_dir>/plugins/registry/.registry.lock`.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Returns `true` if a valid active TUF generation containing `root.json` exists.
    pub fn is_initialized(&self) -> Result<bool, AppError> {
        if !self.tuf_dir.join(CURRENT_POINTER_FILENAME).exists() {
            return Ok(false);
        }
        let _shared = RegistryLockGuard::acquire_shared(&self.lock_path)?;
        let Some(pointer) = self.read_pointer_unlocked()? else {
            return Ok(false);
        };
        Ok(self
            .tuf_dir
            .join(&pointer.generation)
            .join("root.json")
            .is_file())
    }

    /// Verifies and atomically persists a bootstrap `root.json` as the new active generation
    /// (containing only `root.json` until the first TUF metadata refresh).
    pub fn save_bootstrap_root(&self, root_bytes: &[u8]) -> Result<(), AppError> {
        let _verified = TufClient::from_trusted_root(root_bytes.to_vec())?;
        let _exclusive = RegistryLockGuard::acquire_exclusive(&self.lock_path)?;
        self.commit_generation_unlocked(root_bytes, None)
    }

    /// Verifies and atomically persists all four TUF role metadata files (`root.json`,
    /// `timestamp.json`, `snapshot.json`, `targets.json`) as the new active generation.
    pub fn save_metadata_raw(&self, raw: &TufMetadataRaw) -> Result<(), AppError> {
        let _verified = TufClient::from_cached_raw(raw.clone())?;
        let _exclusive = RegistryLockGuard::acquire_exclusive(&self.lock_path)?;
        self.commit_generation_unlocked(&raw.root, Some(raw))
    }

    /// Loads and cryptographically verifies the current [`TufClient`] from the active generation
    /// under a shared lock. Returns `Ok(None)` if the registry has not been initialized yet.
    pub fn load_client(&self) -> Result<Option<TufClient>, AppError> {
        if !self.tuf_dir.join(CURRENT_POINTER_FILENAME).exists() {
            return Ok(None);
        }
        let _shared = RegistryLockGuard::acquire_shared(&self.lock_path)?;
        self.load_client_unlocked()
    }

    /// Loads the complete cached [`TufMetadataBundle`] if all four roles are present and valid.
    pub fn load_cached_bundle(&self) -> Result<Option<TufMetadataBundle>, AppError> {
        Ok(self
            .load_client()?
            .and_then(|client| client.metadata_bundle()))
    }

    /// Loads the cached [`TargetsMetadata`] if a full refresh has previously been committed.
    pub fn load_cached_targets(&self) -> Result<Option<TargetsMetadata>, AppError> {
        Ok(self
            .load_client()?
            .and_then(|client| client.targets().cloned()))
    }

    /// Runs a full TUF metadata refresh under an exclusive `.registry.lock` and atomically commits
    /// the newly verified generation. If refresh or verification fails, the previous generation
    /// remains untouched.
    pub fn refresh_and_commit(
        &self,
        transport: &dyn TufTransport,
        now_unix_secs: u64,
    ) -> Result<TufMetadataBundle, AppError> {
        let _exclusive = RegistryLockGuard::acquire_exclusive(&self.lock_path)?;
        let mut client = self
            .load_client_unlocked()?
            .ok_or_else(|| TufError::NotFound(String::from("root.json")))?;
        let bundle = client.refresh(transport, now_unix_secs)?;
        self.commit_generation_unlocked(&bundle.raw.root, Some(&bundle.raw))?;
        Ok(bundle)
    }

    fn load_client_unlocked(&self) -> Result<Option<TufClient>, AppError> {
        let Some(pointer) = self.read_pointer_unlocked()? else {
            return Ok(None);
        };
        let gen_dir = self.tuf_dir.join(&pointer.generation);
        let gen_meta = fs::symlink_metadata(&gen_dir)?;
        if gen_meta.file_type().is_symlink() || !gen_meta.is_dir() {
            return Err(AppError::Tuf(TufError::InvalidMetadata {
                role: pointer.generation,
                details: String::from("refusing symlink or non-directory TUF generation"),
            }));
        }
        let root = read_bounded_file(&gen_dir.join("root.json"), MAX_ROOT_BYTES, "root.json")?;
        if pointer.has_full_metadata {
            let timestamp = read_bounded_file(
                &gen_dir.join("timestamp.json"),
                MAX_TIMESTAMP_BYTES,
                "timestamp.json",
            )?;
            let snapshot = read_bounded_file(
                &gen_dir.join("snapshot.json"),
                MAX_SNAPSHOT_BYTES,
                "snapshot.json",
            )?;
            let targets = read_bounded_file(
                &gen_dir.join("targets.json"),
                MAX_TARGETS_BYTES,
                "targets.json",
            )?;
            let client = TufClient::from_cached_raw(TufMetadataRaw {
                root,
                timestamp,
                snapshot,
                targets,
            })?;
            Ok(Some(client))
        } else {
            let client = TufClient::from_trusted_root(root)?;
            Ok(Some(client))
        }
    }

    fn read_pointer_unlocked(&self) -> Result<Option<CurrentGenerationPointer>, AppError> {
        let pointer_path = self.tuf_dir.join(CURRENT_POINTER_FILENAME);
        let bytes =
            match read_bounded_file(&pointer_path, MAX_POINTER_BYTES, CURRENT_POINTER_FILENAME) {
                Ok(bytes) => bytes,
                Err(AppError::Io(err)) if err.kind() == ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err),
            };
        let pointer: CurrentGenerationPointer = serde_json::from_slice(&bytes).map_err(|err| {
            AppError::Tuf(TufError::InvalidMetadata {
                role: String::from("current.json"),
                details: format!("failed to parse TUF generation pointer: {err}"),
            })
        })?;
        if pointer.schema_version != CURRENT_POINTER_SCHEMA_VERSION {
            return Err(AppError::Tuf(TufError::InvalidMetadata {
                role: String::from("current.json"),
                details: format!(
                    "unsupported current.json schema_version {} (expected {})",
                    pointer.schema_version, CURRENT_POINTER_SCHEMA_VERSION
                ),
            }));
        }
        if !is_valid_generation_name(&pointer.generation) {
            return Err(AppError::Tuf(TufError::InvalidMetadata {
                role: String::from("current.json"),
                details: format!("unsafe generation directory name '{}'", pointer.generation),
            }));
        }
        Ok(Some(pointer))
    }

    fn commit_generation_unlocked(
        &self,
        root_bytes: &[u8],
        full_raw: Option<&TufMetadataRaw>,
    ) -> Result<(), AppError> {
        fs::create_dir_all(&self.tuf_dir)?;

        let prev_pointer = self.read_pointer_unlocked().ok().flatten();
        let mut next_gen_num = match prev_pointer.as_ref() {
            Some(p) => p.generation_num.checked_add(1).ok_or_else(|| {
                AppError::Tuf(TufError::InvalidMetadata {
                    role: String::from("current.json"),
                    details: String::from("TUF generation counter overflow"),
                })
            })?,
            None => 1,
        };

        let mut next_gen_name = format_generation_name(next_gen_num);
        while self.tuf_dir.join(&next_gen_name).exists() {
            next_gen_num = next_gen_num.checked_add(1).ok_or_else(|| {
                AppError::Tuf(TufError::InvalidMetadata {
                    role: String::from("current.json"),
                    details: String::from("TUF generation counter overflow"),
                })
            })?;
            next_gen_name = format_generation_name(next_gen_num);
        }

        let stage_dir = self.create_unique_stage_dir()?;
        let mut stage_guard = StageDirGuard::new(stage_dir.clone());

        write_and_sync_file(&stage_dir.join("root.json"), root_bytes)?;
        if let Some(raw) = full_raw {
            write_and_sync_file(&stage_dir.join("timestamp.json"), &raw.timestamp)?;
            write_and_sync_file(&stage_dir.join("snapshot.json"), &raw.snapshot)?;
            write_and_sync_file(&stage_dir.join("targets.json"), &raw.targets)?;
        }
        sync_dir(&stage_dir)?;

        let target_gen_dir = self.tuf_dir.join(&next_gen_name);
        fs::rename(&stage_dir, &target_gen_dir)?;
        stage_guard.disarm();
        sync_dir(&self.tuf_dir)?;

        let new_pointer = CurrentGenerationPointer {
            schema_version: CURRENT_POINTER_SCHEMA_VERSION,
            generation: next_gen_name.clone(),
            generation_num: next_gen_num,
            has_full_metadata: full_raw.is_some(),
        };
        let pointer_bytes = serde_json::to_vec_pretty(&new_pointer).map_err(|err| {
            AppError::InvalidInput(format!("failed to serialize current.json: {err}"))
        })?;
        write_atomic_bytes(&self.tuf_dir.join(CURRENT_POINTER_FILENAME), &pointer_bytes)?;

        // Best-effort removal of superseded generation; failures must not invalidate the committed generation.
        if let Some(prev) = prev_pointer
            && prev.generation != next_gen_name
            && is_valid_generation_name(&prev.generation)
        {
            let _ = fs::remove_dir_all(self.tuf_dir.join(&prev.generation));
        }

        Ok(())
    }

    fn create_unique_stage_dir(&self) -> Result<PathBuf, AppError> {
        let pid = std::process::id();
        for _ in 0..1024 {
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = self.tuf_dir.join(format!("stage-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(AppError::Io(err)),
            }
        }
        Err(AppError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique TUF staging directory",
        )))
    }
}

fn format_generation_name(num: u64) -> String {
    format!("gen-{num:016}")
}

fn is_valid_generation_name(name: &str) -> bool {
    name.starts_with("gen-")
        && name.len() > 4
        && name[4..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !name.contains("..")
}

fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, AppError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AppError::Tuf(TufError::InvalidMetadata {
            role: label.to_owned(),
            details: String::from("refusing symlink or non-regular TUF cache file"),
        }));
    }
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_u64.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(AppError::Tuf(TufError::SizeLimitExceeded {
            path: label.to_owned(),
            max_bytes: max_u64,
        }));
    }
    Ok(buf)
}

fn write_and_sync_file(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| AppError::Io(err.error))?;
    sync_dir(parent)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        match File::open(dir) {
            Ok(handle) => match handle.sync_all() {
                Ok(()) => Ok(()),
                Err(err) if is_ignorable_dir_sync_error(&err) => Ok(()),
                Err(err) => Err(AppError::Io(err)),
            },
            Err(err) if is_ignorable_dir_sync_error(&err) => Ok(()),
            Err(err) => Err(AppError::Io(err)),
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

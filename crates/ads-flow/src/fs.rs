//! Safe, cross-platform local filesystem [`DataSource`] (`FsDataSource`) and
//! concurrent `&self` random-access file reader (`FsFileReader`).

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use ads_extract::RandomAccessSource;
use ads_sink::SkipReason;
use ads_types::SourceFingerprint;
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};

use crate::source::{
    DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject,
    classify_io_error_kind,
};

/// Logical source identifier for [`FsDataSource`].
pub const FS_SOURCE_ID: &str = "fs";

/// Hard directory traversal depth bound preventing stack overflow on pathological trees.
pub const MAX_DIR_DEPTH: usize = 256;

/// Windows legacy `MAX_PATH` safety threshold (`248` chars for directories/paths before `\\?\`).
pub const WINDOWS_MAX_PATH_THRESHOLD: usize = 248;

#[cfg(unix)]
const UNIX_HEX_OPAQUE_PREFIX: &str = "\0unix-hex:";

/// Discovery configuration for [`FsDataSource`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FsDiscoveryConfig {
    /// Root directories or individual files to enumerate.
    pub roots: Vec<PathBuf>,
    /// Glob patterns that files must match to be selected (empty = include all).
    pub include_globs: Vec<String>,
    /// Glob patterns excluding files or whole directory subtrees.
    pub exclude_globs: Vec<String>,
    /// Optional minimum regular-file byte length (inclusive).
    pub min_file_size: Option<u64>,
    /// Optional maximum regular-file byte length (inclusive).
    pub max_file_size: Option<u64>,
    /// Whether to follow symbolic links (defaults to `false`).
    pub follow_symlinks: bool,
    /// On Unix, stay on each root's filesystem device (`dev()`).
    pub one_file_system: bool,
}

impl FsDiscoveryConfig {
    /// Creates a default [`FsDiscoveryConfig`] for `roots` (`follow_symlinks = false`).
    #[must_use]
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            ..Self::default()
        }
    }

    /// Sets `include_globs`.
    #[must_use]
    pub fn with_include_globs<I, S>(mut self, globs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.include_globs = globs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `exclude_globs`.
    #[must_use]
    pub fn with_exclude_globs<I, S>(mut self, globs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.exclude_globs = globs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets `min_file_size`.
    #[must_use]
    pub const fn with_min_file_size(mut self, min: Option<u64>) -> Self {
        self.min_file_size = min;
        self
    }

    /// Sets `max_file_size`.
    #[must_use]
    pub const fn with_max_file_size(mut self, max: Option<u64>) -> Self {
        self.max_file_size = max;
        self
    }

    /// Sets `follow_symlinks`.
    #[must_use]
    pub const fn with_follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }

    /// Sets `one_file_system`.
    #[must_use]
    pub const fn with_one_file_system(mut self, one_fs: bool) -> Self {
        self.one_file_system = one_fs;
        self
    }
}

/// Safe, cross-platform local filesystem [`DataSource`].
#[derive(Debug, Clone)]
pub struct FsDataSource {
    config: FsDiscoveryConfig,
    include_globs: CompiledGlobs,
    exclude_file_globs: CompiledGlobs,
    exclude_dir_globs: CompiledGlobs,
}

#[derive(Debug, Clone, Default)]
struct CompiledGlobs {
    relative: Option<GlobSet>,
    absolute: Option<GlobSet>,
}

impl FsDataSource {
    /// Validates and compiles glob filters, returning a new [`FsDataSource`].
    pub fn new(config: FsDiscoveryConfig) -> Result<Self, DataSourceError> {
        let include_globs = compile_glob_set(&config.include_globs, false)?;
        let exclude_file_globs = compile_glob_set(&config.exclude_globs, false)?;
        let exclude_dir_globs = compile_glob_set(&config.exclude_globs, true)?;
        Ok(Self {
            config,
            include_globs,
            exclude_file_globs,
            exclude_dir_globs,
        })
    }

    /// Returns the underlying [`FsDiscoveryConfig`].
    #[must_use]
    pub const fn config(&self) -> &FsDiscoveryConfig {
        &self.config
    }

    fn is_dir_excluded(&self, rel: Option<&Path>, full: &Path, name: Option<&str>) -> bool {
        self.exclude_dir_globs.matches(rel, full, name, true)
    }

    fn is_file_excluded(&self, rel: Option<&Path>, full: &Path, name: Option<&str>) -> bool {
        self.exclude_file_globs.matches(rel, full, name, false)
    }

    fn is_file_included(&self, rel: Option<&Path>, full: &Path, name: Option<&str>) -> bool {
        if self.include_globs.is_empty() {
            return true;
        }
        self.include_globs.matches(rel, full, name, false)
    }

    fn is_cross_device(&self, root_dev: Option<u64>, meta: &Metadata) -> bool {
        self.config.one_file_system
            && matches!((root_dev, unix_device_id(meta)), (Some(r), Some(d)) if r != d)
    }
}

impl DataSource for FsDataSource {
    fn source_id(&self) -> &str {
        FS_SOURCE_ID
    }

    fn discover(
        &self,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<(), DataSourceError> {
        for root in &self.config.roots {
            if cancel() {
                return Err(DataSourceError::Cancelled);
            }

            let abs_root = absolutize_lexical(root);
            let open_root = os_open_path(&abs_root);
            let sym_meta = match fs::symlink_metadata(open_root.as_ref()) {
                Ok(m) => m,
                Err(err) => {
                    let event = make_error_event(&abs_root, 0, &err);
                    if !emit_or_cancel(cancel, emit, event)? {
                        return Ok(());
                    }
                    continue;
                }
            };

            let meta = match resolve_entry_metadata(
                open_root.as_ref(),
                &abs_root,
                &sym_meta,
                self.config.follow_symlinks,
                cancel,
                emit,
            )? {
                ResolveOutcome::Ready(m) => m,
                ResolveOutcome::Skip => continue,
                ResolveOutcome::Stop => return Ok(()),
            };

            let root_dev = unix_device_id(&meta);
            if meta.is_file() {
                if !self.handle_file(&abs_root, open_root.as_ref(), None, &meta, cancel, emit)? {
                    return Ok(());
                }
                continue;
            }

            if !meta.is_dir() {
                if !emit_skipped_pre_scan(0, cancel, emit)? {
                    return Ok(());
                }
                continue;
            }

            let mut ancestors = HashSet::new();
            let dir_id =
                match acquire_dir_identity(open_root.as_ref(), &abs_root, &meta, cancel, emit)? {
                    ResolveOutcome::Ready(id) => id,
                    ResolveOutcome::Skip => continue,
                    ResolveOutcome::Stop => return Ok(()),
                };
            ancestors.insert(dir_id);

            let keep_going = self.walk_directory(
                &abs_root,
                &abs_root,
                open_root.as_ref(),
                root_dev,
                0,
                &mut ancestors,
                cancel,
                emit,
            )?;
            if !keep_going {
                return Ok(());
            }
        }

        Ok(())
    }

    fn open(&self, object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
        let raw_path = decode_opaque_key(&object.opaque_key)?;
        let reader = if self.config.follow_symlinks {
            FsFileReader::open_follow(&raw_path)?
        } else {
            FsFileReader::open_nofollow(&raw_path)?
        };
        Ok(OpenedObject::RandomAccess(Arc::new(reader)))
    }
}

impl FsDataSource {
    #[allow(clippy::too_many_arguments)]
    fn walk_directory(
        &self,
        root_abs: &Path,
        dir_abs: &Path,
        dir_open: &Path,
        root_dev: Option<u64>,
        depth: usize,
        ancestors: &mut HashSet<DirIdentity>,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<bool, DataSourceError> {
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }

        let Some(entries) = read_sorted_dir_entries(dir_abs, dir_open, cancel, emit)? else {
            return Ok(false);
        };

        for entry in entries {
            if !self.visit_dir_entry(
                root_abs, dir_abs, &entry, root_dev, depth, ancestors, cancel, emit,
            )? {
                return Ok(false);
            }
        }

        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_dir_entry(
        &self,
        root_abs: &Path,
        dir_abs: &Path,
        entry: &fs::DirEntry,
        root_dev: Option<u64>,
        depth: usize,
        ancestors: &mut HashSet<DirIdentity>,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<bool, DataSourceError> {
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }

        let child_name = entry.file_name();
        let child_abs = dir_abs.join(&child_name);
        let child_open = os_open_path(&child_abs);
        let rel = child_abs.strip_prefix(root_abs).ok();
        let name_lossy = child_name.to_string_lossy();

        let sym_meta = match fs::symlink_metadata(child_open.as_ref()) {
            Ok(m) => m,
            Err(err) => {
                return emit_or_cancel(cancel, emit, make_error_event(&child_abs, 0, &err));
            }
        };

        let meta = match resolve_entry_metadata(
            child_open.as_ref(),
            &child_abs,
            &sym_meta,
            self.config.follow_symlinks,
            cancel,
            emit,
        )? {
            ResolveOutcome::Ready(m) => m,
            ResolveOutcome::Skip => return Ok(true),
            ResolveOutcome::Stop => return Ok(false),
        };

        if meta.is_dir() {
            return self.handle_directory_entry(
                root_abs,
                &child_abs,
                child_open.as_ref(),
                rel,
                Some(name_lossy.as_ref()),
                &meta,
                root_dev,
                depth,
                ancestors,
                cancel,
                emit,
            );
        }

        if meta.is_file() {
            if self.is_cross_device(root_dev, &meta) {
                return emit_skipped_pre_scan(meta.len(), cancel, emit);
            }
            return self.handle_file(&child_abs, child_open.as_ref(), rel, &meta, cancel, emit);
        }

        emit_skipped_pre_scan(0, cancel, emit)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_directory_entry(
        &self,
        root_abs: &Path,
        child_abs: &Path,
        child_open: &Path,
        rel: Option<&Path>,
        name: Option<&str>,
        meta: &Metadata,
        root_dev: Option<u64>,
        depth: usize,
        ancestors: &mut HashSet<DirIdentity>,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<bool, DataSourceError> {
        let cross_device = self.is_cross_device(root_dev, meta);

        if self.is_dir_excluded(rel, child_abs, name) || cross_device || depth >= MAX_DIR_DEPTH {
            return emit_skipped_pre_scan(0, cancel, emit);
        }

        let dir_id = match acquire_dir_identity(child_open, child_abs, meta, cancel, emit)? {
            ResolveOutcome::Ready(id) => id,
            ResolveOutcome::Skip => return Ok(true),
            ResolveOutcome::Stop => return Ok(false),
        };

        if !ancestors.insert(dir_id.clone()) {
            // Symlink cycle detected — break cleanly without descending.
            return emit_skipped_pre_scan(0, cancel, emit);
        }

        let keep_going = self.walk_directory(
            root_abs,
            child_abs,
            child_open,
            root_dev,
            depth + 1,
            ancestors,
            cancel,
            emit,
        );
        ancestors.remove(&dir_id);
        keep_going
    }

    fn handle_file(
        &self,
        abs_path: &Path,
        open_path: &Path,
        rel: Option<&Path>,
        meta: &Metadata,
        cancel: &dyn Fn() -> bool,
        emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    ) -> Result<bool, DataSourceError> {
        let size = meta.len();
        let file_name = abs_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());

        let excluded = self.is_file_excluded(rel, abs_path, file_name.as_deref());
        let included = self.is_file_included(rel, abs_path, file_name.as_deref());
        let too_small = self.config.min_file_size.is_some_and(|min| size < min);
        let too_large = self.config.max_file_size.is_some_and(|max| size > max);

        if excluded || !included || too_small || too_large {
            return emit_or_cancel(
                cancel,
                emit,
                DiscoveryEvent::SkippedPreScan {
                    bytes: size,
                    reason: SkipReason::PreScanFiltered,
                },
            );
        }

        let extension = abs_path
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty())
            .map(str::to_ascii_lowercase);

        let object = DiscoveredObject {
            uri: path_to_file_uri(abs_path),
            source_id: String::from(FS_SOURCE_ID),
            file_name,
            extension,
            mime_hint: None,
            total_bytes: size,
            source_fingerprint: Some(build_source_fingerprint(meta)),
            opaque_key: encode_opaque_key(open_path),
        };

        emit_or_cancel(cancel, emit, DiscoveryEvent::Object(object))
    }
}

/// Thread-safe `&self` random-access file reader backed by [`std::fs::File`] (`pread` / `seek_read`, zero `mmap`, zero `unsafe`).
#[derive(Debug, Clone)]
pub struct FsFileReader {
    file: Arc<File>,
    len: u64,
}

impl FsFileReader {
    /// Safely opens a regular file at `path` for concurrent random-access reading, following symlinks.
    pub fn open(path: &Path) -> Result<Self, DataSourceError> {
        Self::open_follow(path)
    }

    /// Safely opens a regular file at `path` for concurrent random-access reading, following symlinks.
    pub fn open_follow(path: &Path) -> Result<Self, DataSourceError> {
        Self::open_with_follow(path, true)
    }

    /// Safely opens a regular file at `path` for concurrent random-access reading without following leaf symlinks.
    pub fn open_nofollow(path: &Path) -> Result<Self, DataSourceError> {
        Self::open_with_follow(path, false)
    }

    fn open_with_follow(path: &Path, follow_symlinks: bool) -> Result<Self, DataSourceError> {
        let open_path = os_open_path(path);
        let file = open_regular_file_atomic(open_path.as_ref(), path, follow_symlinks)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(DataSourceError::Io(format!(
                "opened filesystem entry is not a regular file: {}",
                path.display()
            )));
        }
        Ok(Self {
            file: Arc::new(file),
            len: meta.len(),
        })
    }

    /// Wraps an already-opened [`File`] and its byte length as an [`FsFileReader`].
    #[must_use]
    pub fn from_file(file: File, len: u64) -> Self {
        Self {
            file: Arc::new(file),
            len,
        }
    }
}

impl RandomAccessSource for FsFileReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            loop {
                match self.file.read_at(buf, offset) {
                    Ok(n) => return Ok(n),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            loop {
                match self.file.seek_read(buf, offset) {
                    Ok(n) => return Ok(n),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => return Err(err),
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (offset, buf);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "random-access file reads require Unix pread or Windows seek_read",
            ))
        }
    }
}

#[cfg(unix)]
fn open_regular_file_atomic(
    open_path: &Path,
    _display_path: &Path,
    follow_symlinks: bool,
) -> Result<File, DataSourceError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = libc::O_NONBLOCK;
    if !follow_symlinks {
        flags |= libc::O_NOFOLLOW;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(flags);
    Ok(opts.open(open_path)?)
}

#[cfg(not(unix))]
fn open_regular_file_atomic(
    open_path: &Path,
    display_path: &Path,
    follow_symlinks: bool,
) -> Result<File, DataSourceError> {
    let meta = if follow_symlinks {
        fs::metadata(open_path)?
    } else {
        let sym_meta = fs::symlink_metadata(open_path)?;
        if sym_meta.file_type().is_symlink() {
            return Err(DataSourceError::Io(format!(
                "refusing to open symlink when follow_symlinks is disabled: {}",
                display_path.display()
            )));
        }
        sym_meta
    };
    if !meta.is_file() {
        return Err(DataSourceError::Io(format!(
            "refusing to open non-regular filesystem entry: {}",
            display_path.display()
        )));
    }
    Ok(fs::OpenOptions::new().read(true).open(open_path)?)
}

fn os_open_path(path: &Path) -> Cow<'_, Path> {
    #[cfg(windows)]
    {
        Cow::Owned(normalize_windows_long_path(path))
    }
    #[cfg(not(windows))]
    {
        Cow::Borrowed(path)
    }
}

fn encode_opaque_key(open_path: &Path) -> String {
    if let Some(s) = open_path.to_str() {
        return s.to_owned();
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let bytes = open_path.as_os_str().as_bytes();
        let mut out = String::with_capacity(UNIX_HEX_OPAQUE_PREFIX.len() + bytes.len() * 2);
        out.push_str(UNIX_HEX_OPAQUE_PREFIX);
        for &b in bytes {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
        out
    }
    #[cfg(not(unix))]
    {
        open_path.to_string_lossy().into_owned()
    }
}

#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
fn decode_opaque_key(opaque_key: &str) -> Result<PathBuf, DataSourceError> {
    #[cfg(unix)]
    if let Some(hex) = opaque_key.strip_prefix(UNIX_HEX_OPAQUE_PREFIX) {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        if hex.len() % 2 != 0 {
            return Err(DataSourceError::CorruptFormat(String::from(
                "invalid odd-length unix-hex opaque_key",
            )));
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        for pair in hex.as_bytes().chunks_exact(2) {
            let hi = decode_hex_nibble(pair[0])?;
            let lo = decode_hex_nibble(pair[1])?;
            bytes.push((hi << 4) | lo);
        }
        return Ok(PathBuf::from(OsStr::from_bytes(&bytes)));
    }
    Ok(PathBuf::from(opaque_key))
}

#[cfg(unix)]
fn decode_hex_nibble(b: u8) -> Result<u8, DataSourceError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DataSourceError::CorruptFormat(String::from(
            "invalid hex digit in unix-hex opaque_key",
        ))),
    }
}

/// Normalizes Windows paths of length `>= 248` UTF-16 code units to extended-length `\\?\` or `\\?\UNC\` form.
///
/// Leaves already-prefixed `\\?\` / `\\.\` paths, shorter Windows paths, and POSIX paths unchanged.
#[must_use]
pub fn normalize_windows_long_path(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };

    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }

    if is_windows_unc_str(raw) {
        let normalized = normalize_win_unc(raw);
        if normalized.encode_utf16().count() >= WINDOWS_MAX_PATH_THRESHOLD {
            let without_prefix = normalized.trim_start_matches('\\');
            return PathBuf::from(format!(r"\\?\UNC\{without_prefix}"));
        }
        return if cfg!(windows) {
            PathBuf::from(normalized)
        } else {
            path.to_path_buf()
        };
    }

    if is_windows_drive_absolute_str(raw) {
        let normalized = normalize_win_drive(raw);
        if normalized.encode_utf16().count() >= WINDOWS_MAX_PATH_THRESHOLD {
            return PathBuf::from(format!(r"\\?\{normalized}"));
        }
        return if cfg!(windows) {
            PathBuf::from(normalized)
        } else {
            path.to_path_buf()
        };
    }

    #[cfg(windows)]
    {
        if let Ok(abs) = std::path::absolute(path)
            && let Some(abs_str) = abs.to_str()
            && abs_str != raw
        {
            return normalize_windows_long_path(&abs);
        }
    }

    path.to_path_buf()
}

fn is_windows_unc_str(raw: &str) -> bool {
    (raw.starts_with(r"\\") && !raw.starts_with(r"\\\"))
        || (raw.starts_with("//") && !raw.starts_with("///"))
}

fn is_windows_drive_absolute_str(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn normalize_win_segments(rest: &str) -> Vec<&str> {
    let mut stack = Vec::new();
    for seg in rest.split(['\\', '/']) {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack
}

fn normalize_win_drive(raw: &str) -> String {
    let drive = &raw[..2];
    let rest = &raw[3..];
    let segments = normalize_win_segments(rest);
    if segments.is_empty() {
        format!(r"{drive}\")
    } else {
        format!(r"{drive}\{}", segments.join(r"\"))
    }
}

fn normalize_win_unc(raw: &str) -> String {
    let trimmed = raw.trim_start_matches(['\\', '/']);
    let mut parts = trimmed.split(['\\', '/']).filter(|s| !s.is_empty());
    let Some(server) = parts.next() else {
        return raw.replace('/', r"\");
    };
    let Some(share) = parts.next() else {
        return format!(r"\\{server}");
    };
    let mut stack = Vec::new();
    for seg in parts {
        match seg {
            "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        format!(r"\\{server}\{share}")
    } else {
        format!(r"\\{server}\{share}\{}", stack.join(r"\"))
    }
}

impl CompiledGlobs {
    const fn is_empty(&self) -> bool {
        self.relative.is_none() && self.absolute.is_none()
    }

    fn matches(&self, rel: Option<&Path>, full: &Path, name: Option<&str>, is_dir: bool) -> bool {
        if let Some(rel_set) = &self.relative {
            if let Some(rel_path) = rel {
                let rel_slash = to_forward_slashes(rel_path);
                if matches_with_optional_dir_slash(rel_set, &rel_slash, is_dir) {
                    return true;
                }
            }
            if let Some(base) = name
                && matches_with_optional_dir_slash(rel_set, base, is_dir)
            {
                return true;
            }
        }

        if let Some(abs_set) = &self.absolute {
            let full_slash = to_forward_slashes(full);
            if matches_with_optional_dir_slash(abs_set, &full_slash, is_dir) {
                return true;
            }
        }

        false
    }
}

fn matches_with_optional_dir_slash(set: &GlobSet, candidate: &str, is_dir: bool) -> bool {
    if set.is_match(candidate) {
        return true;
    }
    if is_dir {
        let with_slash = format!("{candidate}/");
        if set.is_match(&with_slash) {
            return true;
        }
    }
    false
}

fn is_absolute_glob_pattern(normalized: &str) -> bool {
    normalized.starts_with('/') || is_windows_drive_absolute_str(normalized)
}

fn is_glob_metachar(ch: char) -> bool {
    matches!(ch, '[' | ']' | '{' | '}' | '*' | '?' | '\\')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClassState {
    Outside,
    /// Immediately after `[`: `!` or `^` is negation, `]` is a literal member.
    AfterOpen,
    /// Immediately after `[!` or `[^`: `]` is a literal member.
    AfterNegation,
    /// After at least one member char: `]` closes the class.
    InBody,
}

/// Normalizes path separators `\` -> `/` outside `[...]` while preserving POSIX glob escapes
/// (`\c`) before glob metacharacters (`[`, `]`, `{`, `}`, `*`, `?`, `\`) and `\,` inside `{...}`
/// brace alternations.
///
/// Inside `[...]` character classes, `\` is emitted verbatim as a literal character (matching
/// `globset`, where `\` does not escape `]`), and `]` immediately after `[` / `[!` / `[^` is
/// treated as a literal member rather than closing the class.
fn normalize_glob_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut char_class = CharClassState::Outside;
    let mut brace_depth: usize = 0;

    while let Some(ch) = chars.next() {
        match char_class {
            CharClassState::Outside => match ch {
                '\\' => match chars.peek().copied() {
                    Some(next) if is_glob_metachar(next) || (brace_depth > 0 && next == ',') => {
                        out.push('\\');
                        out.push(next);
                        let _ = chars.next();
                    }
                    Some(_) => {
                        out.push('/');
                    }
                    None => {
                        out.push('\\');
                    }
                },
                '[' => {
                    out.push('[');
                    char_class = CharClassState::AfterOpen;
                }
                '{' => {
                    out.push('{');
                    brace_depth = brace_depth.saturating_add(1);
                }
                '}' => {
                    out.push('}');
                    brace_depth = brace_depth.saturating_sub(1);
                }
                other => out.push(other),
            },
            CharClassState::AfterOpen => {
                out.push(ch);
                char_class = if matches!(ch, '!' | '^') {
                    CharClassState::AfterNegation
                } else {
                    CharClassState::InBody
                };
            }
            CharClassState::AfterNegation => {
                out.push(ch);
                char_class = CharClassState::InBody;
            }
            CharClassState::InBody => {
                out.push(ch);
                if ch == ']' {
                    char_class = CharClassState::Outside;
                }
            }
        }
    }

    out
}

fn build_glob(raw: &str, pattern: &str) -> Result<Glob, DataSourceError> {
    GlobBuilder::new(pattern)
        .backslash_escape(true)
        .build()
        .map_err(|e| DataSourceError::CorruptFormat(format!("invalid glob '{raw}': {e}")))
}

fn add_glob_pattern(
    builder: &mut GlobSetBuilder,
    raw: &str,
    normalized: &str,
    for_directories: bool,
) -> Result<(), DataSourceError> {
    if for_directories {
        if let Some(prefix) = normalized.strip_suffix("/**") {
            if !prefix.is_empty() {
                builder.add(build_glob(raw, prefix)?);
            }
        } else if let Some(prefix) = normalized.strip_suffix('/')
            && !prefix.is_empty()
        {
            builder.add(build_glob(raw, prefix)?);
        }
    }
    builder.add(build_glob(raw, normalized)?);
    Ok(())
}

fn compile_glob_set(
    patterns: &[String],
    for_directories: bool,
) -> Result<CompiledGlobs, DataSourceError> {
    if patterns.is_empty() {
        return Ok(CompiledGlobs::default());
    }

    let mut rel_builder = GlobSetBuilder::new();
    let mut abs_builder = GlobSetBuilder::new();
    let mut has_rel = false;
    let mut has_abs = false;

    for raw in patterns {
        let normalized = normalize_glob_pattern(raw);
        if is_absolute_glob_pattern(&normalized) {
            has_abs = true;
            add_glob_pattern(&mut abs_builder, raw, &normalized, for_directories)?;
        } else {
            has_rel = true;
            add_glob_pattern(&mut rel_builder, raw, &normalized, for_directories)?;
        }
    }

    let relative = if has_rel {
        Some(rel_builder.build().map_err(|e| {
            DataSourceError::CorruptFormat(format!("failed to build glob set: {e}"))
        })?)
    } else {
        None
    };

    let absolute = if has_abs {
        Some(abs_builder.build().map_err(|e| {
            DataSourceError::CorruptFormat(format!("failed to build glob set: {e}"))
        })?)
    } else {
        None
    };

    Ok(CompiledGlobs { relative, absolute })
}

fn to_forward_slashes(path: &Path) -> Cow<'_, str> {
    let s = path.to_string_lossy();
    #[cfg(windows)]
    {
        if s.contains('\\') {
            return Cow::Owned(s.replace('\\', "/"));
        }
    }
    s
}

fn absolutize_lexical(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn path_to_file_uri(abs_path: &Path) -> String {
    let raw = abs_path.to_string_lossy();
    let (stripped, convert_backslash) = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!("file://{}", unc.replace('\\', "/"));
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        (rest, true)
    } else {
        (raw.as_ref(), cfg!(windows))
    };

    let slash: Cow<'_, str> = if convert_backslash && stripped.contains('\\') {
        Cow::Owned(stripped.replace('\\', "/"))
    } else {
        Cow::Borrowed(stripped)
    };

    if let Some(unc) = slash.strip_prefix("//") {
        format!("file://{unc}")
    } else if slash.starts_with('/') {
        format!("file://{slash}")
    } else {
        format!("file:///{slash}")
    }
}

enum ResolveOutcome<T> {
    Ready(T),
    Skip,
    Stop,
}

fn resolve_entry_metadata(
    open_path: &Path,
    abs_path: &Path,
    sym_meta: &Metadata,
    follow_symlinks: bool,
    cancel: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
) -> Result<ResolveOutcome<Metadata>, DataSourceError> {
    if sym_meta.file_type().is_symlink() {
        if !follow_symlinks {
            return if emit_skipped_pre_scan(0, cancel, emit)? {
                Ok(ResolveOutcome::Skip)
            } else {
                Ok(ResolveOutcome::Stop)
            };
        }
        match fs::metadata(open_path) {
            Ok(target_meta) => {
                if !target_meta.is_file() && !target_meta.is_dir() {
                    return if emit_skipped_pre_scan(0, cancel, emit)? {
                        Ok(ResolveOutcome::Skip)
                    } else {
                        Ok(ResolveOutcome::Stop)
                    };
                }
                Ok(ResolveOutcome::Ready(target_meta))
            }
            Err(err) => {
                let event = make_error_event(abs_path, 0, &err);
                if emit_or_cancel(cancel, emit, event)? {
                    Ok(ResolveOutcome::Skip)
                } else {
                    Ok(ResolveOutcome::Stop)
                }
            }
        }
    } else if !sym_meta.is_file() && !sym_meta.is_dir() {
        // Strictly reject FIFO, sockets, char/block devices before any open().
        if emit_skipped_pre_scan(0, cancel, emit)? {
            Ok(ResolveOutcome::Skip)
        } else {
            Ok(ResolveOutcome::Stop)
        }
    } else {
        Ok(ResolveOutcome::Ready(sym_meta.clone()))
    }
}

fn make_error_event(path: &Path, bytes: u64, err: &io::Error) -> DiscoveryEvent {
    DiscoveryEvent::Error {
        uri: path_to_file_uri(path),
        source_id: String::from(FS_SOURCE_ID),
        bytes,
        error_kind: classify_io_error_kind(err),
        message: err.to_string(),
    }
}

fn emit_or_cancel(
    cancel: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
    event: DiscoveryEvent,
) -> Result<bool, DataSourceError> {
    if cancel() {
        return Err(DataSourceError::Cancelled);
    }
    let accepted = emit(event);
    if cancel() {
        return Err(DataSourceError::Cancelled);
    }
    Ok(accepted)
}

fn build_source_fingerprint(meta: &Metadata) -> SourceFingerprint {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| match t.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_nanos()).ok(),
            Err(e) => i64::try_from(e.duration().as_nanos())
                .ok()
                .and_then(i64::checked_neg),
        });

    #[cfg(unix)]
    let etag_or_inode = {
        use std::os::unix::fs::MetadataExt;
        Some(format!("{}:{}", meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let etag_or_inode = None;

    SourceFingerprint {
        size_bytes: meta.len(),
        mtime_ns,
        etag_or_inode,
        content_sha256: None,
    }
}

fn read_sorted_dir_entries(
    dir_abs: &Path,
    dir_open: &Path,
    cancel: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
) -> Result<Option<Vec<fs::DirEntry>>, DataSourceError> {
    let read_dir = match fs::read_dir(dir_open) {
        Ok(rd) => rd,
        Err(err) => {
            let keep_going = emit_or_cancel(cancel, emit, make_error_event(dir_abs, 0, &err))?;
            return Ok(keep_going.then(Vec::new));
        }
    };

    let mut entries = Vec::new();
    for entry_res in read_dir {
        if cancel() {
            return Err(DataSourceError::Cancelled);
        }
        match entry_res {
            Ok(entry) => entries.push(entry),
            Err(err) => {
                if !emit_or_cancel(cancel, emit, make_error_event(dir_abs, 0, &err))? {
                    return Ok(None);
                }
            }
        }
    }

    entries.sort_by_key(fs::DirEntry::file_name);
    Ok(Some(entries))
}

fn emit_skipped_pre_scan(
    bytes: u64,
    cancel: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
) -> Result<bool, DataSourceError> {
    emit_or_cancel(
        cancel,
        emit,
        DiscoveryEvent::SkippedPreScan {
            bytes,
            reason: SkipReason::PreScanFiltered,
        },
    )
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // Non-Unix fallback returns `None`.
fn unix_device_id(meta: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
const fn unix_device_id(_meta: &Metadata) -> Option<u64> {
    None
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DirIdentity {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(not(unix))]
    Canonical(PathBuf),
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // Non-Unix canonicalize fallback can return `Err` or `Stop`.
fn acquire_dir_identity(
    _open_path: &Path,
    _abs_path: &Path,
    meta: &Metadata,
    _cancel: &dyn Fn() -> bool,
    _emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
) -> Result<ResolveOutcome<DirIdentity>, DataSourceError> {
    use std::os::unix::fs::MetadataExt;
    Ok(ResolveOutcome::Ready(DirIdentity::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
    }))
}

#[cfg(not(unix))]
fn acquire_dir_identity(
    open_path: &Path,
    abs_path: &Path,
    _meta: &Metadata,
    cancel: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
) -> Result<ResolveOutcome<DirIdentity>, DataSourceError> {
    match fs::canonicalize(open_path) {
        Ok(canon) => Ok(ResolveOutcome::Ready(DirIdentity::Canonical(canon))),
        Err(err) => {
            if emit_or_cancel(cancel, emit, make_error_event(abs_path, 0, &err))? {
                Ok(ResolveOutcome::Skip)
            } else {
                Ok(ResolveOutcome::Stop)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_compile_preserves_posix_escapes_and_converts_path_separators() {
        assert_eq!(normalize_glob_pattern(r"foo\[bar.txt"), r"foo\[bar.txt");
        assert_eq!(normalize_glob_pattern(r"dir\{a,b\}.txt"), r"dir\{a,b\}.txt");
        assert_eq!(
            normalize_glob_pattern(r"dir\sub\file.txt"),
            "dir/sub/file.txt"
        );
        assert_eq!(normalize_glob_pattern(r"dir\sub\*.tmp"), r"dir/sub\*.tmp");
        assert_eq!(
            normalize_glob_pattern(r"dir/{a\,b,c}.txt"),
            r"dir/{a\,b,c}.txt"
        );

        let globs = compile_glob_set(
            &[
                String::from(r"foo\[bar.txt"),
                String::from(r"dir\{a,b\}.txt"),
                String::from(r"dir\sub\*.tmp"),
                String::from(r"dir\sub\file.txt"),
                String::from(r"dir/{a\,b,c}.txt"),
            ],
            false,
        )
        .expect("compile_glob_set must succeed for all validated patterns");

        assert!(globs.matches(
            Some(Path::new("foo[bar.txt")),
            Path::new("/foo[bar.txt"),
            Some("foo[bar.txt"),
            false
        ));
        assert!(globs.matches(
            Some(Path::new("dir{a,b}.txt")),
            Path::new("/dir{a,b}.txt"),
            Some("dir{a,b}.txt"),
            false
        ));
        assert!(!globs.matches(
            Some(Path::new("dir/a.txt")),
            Path::new("/dir/a.txt"),
            Some("a.txt"),
            false
        ));
        assert!(globs.matches(
            Some(Path::new("dir/sub/file.txt")),
            Path::new("/dir/sub/file.txt"),
            Some("file.txt"),
            false
        ));
        // `\*` is preserved as an escaped literal `*` (not a path separator before wildcard).
        assert!(!globs.matches(
            Some(Path::new("dir/sub/foo.tmp")),
            Path::new("/dir/sub/foo.tmp"),
            Some("foo.tmp"),
            false
        ));
        assert!(globs.matches(
            Some(Path::new("dir/sub*.tmp")),
            Path::new("/dir/sub*.tmp"),
            Some("sub*.tmp"),
            false
        ));
        // `\,` inside `{...}` is preserved as a literal comma rather than rewritten to `/,`.
        assert!(globs.matches(
            Some(Path::new("dir/a,b.txt")),
            Path::new("/dir/a,b.txt"),
            Some("a,b.txt"),
            false
        ));
        assert!(globs.matches(
            Some(Path::new("dir/c.txt")),
            Path::new("/dir/c.txt"),
            Some("c.txt"),
            false
        ));
        assert!(!globs.matches(
            Some(Path::new("dir/a/.txt")),
            Path::new("/dir/a/.txt"),
            Some(".txt"),
            false
        ));
        assert!(!globs.matches(
            Some(Path::new("dir/b.txt")),
            Path::new("/dir/b.txt"),
            Some("b.txt"),
            false
        ));
    }

    #[test]
    fn normalize_and_compile_character_classes_match_globset_semantics() {
        assert_eq!(normalize_glob_pattern("foo[-az].txt"), "foo[-az].txt");
        assert_eq!(normalize_glob_pattern("foo[az-].txt"), "foo[az-].txt");
        assert_eq!(normalize_glob_pattern("foo[]a].txt"), "foo[]a].txt");
        assert_eq!(
            normalize_glob_pattern(r"foo[\]\sub\file.txt"),
            r"foo[\]/sub/file.txt"
        );
        assert_eq!(
            normalize_glob_pattern(r"foo[]a]\sub\file.txt"),
            "foo[]a]/sub/file.txt"
        );
        assert_eq!(
            normalize_glob_pattern(r"foo[!]a]\sub\file.txt"),
            "foo[!]a]/sub/file.txt"
        );
        assert_eq!(
            normalize_glob_pattern(r"foo[^]a]\sub\file.txt"),
            "foo[^]a]/sub/file.txt"
        );

        let globs = compile_glob_set(
            &[
                String::from("foo[-az].txt"),
                String::from("foo[az-].txt"),
                String::from("foo[]a].txt"),
            ],
            false,
        )
        .expect("compile_glob_set must succeed for character classes");

        // `foo[-az].txt` / `foo[az-].txt` / `foo[]a].txt` match literal `-`, `a`, `z`, `]`, NOT `b`.
        assert!(globs.matches(
            Some(Path::new("foo-.txt")),
            Path::new("/foo-.txt"),
            Some("foo-.txt"),
            false
        ));
        assert!(globs.matches(
            Some(Path::new("fooa.txt")),
            Path::new("/fooa.txt"),
            Some("fooa.txt"),
            false
        ));
        assert!(globs.matches(
            Some(Path::new("foo].txt")),
            Path::new("/foo].txt"),
            Some("foo].txt"),
            false
        ));
        assert!(!globs.matches(
            Some(Path::new("foob.txt")),
            Path::new("/foob.txt"),
            Some("foob.txt"),
            false
        ));
    }
}

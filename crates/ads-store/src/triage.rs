//! Persistent per-scan triage state (`scans/<scan_ulid>/triage.json`) with `O_NOFOLLOW`,
//! `0600` permissions, `16 MiB` size cap, corrupt-file quarantine, and `scan.lock` coordination.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use ads_reveal::sync_dir;
use ads_types::{sanitize_connection_string, sanitize_uri};
use fs4::fs_std::FileExt;
use serde::{Deserialize, Serialize};
use tempfile::Builder as TempFileBuilder;

/// Current schema version for `scans/<scan_ulid>/triage.json`.
pub const TRIAGE_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted size in bytes for `triage.json` (`16 MiB`).
pub const MAX_TRIAGE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum permitted UTF-8 byte length for a triage note (`512` bytes).
pub const MAX_TRIAGE_NOTE_BYTES: usize = 512;

const TRIAGE_FILE_NAME: &str = "triage.json";
const TRIAGE_CORRUPT_FILE_NAME: &str = "triage.json.corrupt";
const TRIAGE_LOCK_FILE_NAME: &str = ".triage.lock";
const TRIAGE_TEMP_PREFIX: &str = ".tmp_triage_";
const SCAN_LOCK_FILE_NAME: &str = "scan.lock";
const REDACTED: &str = "[REDACTED]";

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "s390x",
        target_arch = "loongarch64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )
))]
const O_NOFOLLOW: i32 = 0o400_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    )
))]
const O_NOFOLLOW: i32 = 0o100_000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
compile_error!("O_NOFOLLOW constant is not defined for this Unix target");

/// Triage disposition assigned to a scanned object or distinct `value_hmac`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageStatus {
    /// Reviewed and acknowledged by an analyst.
    Reviewed,
    /// Marked as a false positive.
    FalsePositive,
    /// Queued for subsequent masking/remediation.
    QueuedForMask,
}

/// Persisted triage annotation for a single object or distinct value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageEntry {
    /// Triage status.
    pub status: TriageStatus,
    /// Optional sanitized analyst note (`<= 512` bytes, no NUL/control chars, no raw secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Last update timestamp in nanoseconds since Unix epoch.
    pub updated_at_ns: u64,
}

/// Top-level JSON document persisted in `scans/<scan_ulid>/triage.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanTriageData {
    /// Schema version (`TRIAGE_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Triage entries keyed by runtime `object_id`.
    #[serde(default)]
    pub object_states: BTreeMap<u64, TriageEntry>,
    /// Triage entries keyed by canonical lowercase 64-hex `value_hmac`.
    #[serde(default)]
    pub value_states: BTreeMap<String, TriageEntry>,
}

impl Default for ScanTriageData {
    fn default() -> Self {
        Self {
            schema_version: TRIAGE_SCHEMA_VERSION,
            object_states: BTreeMap::new(),
            value_states: BTreeMap::new(),
        }
    }
}

/// Non-fatal recovery warning emitted by [`ScanTriageStore::load`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriageLoadWarning {
    /// A syntactically or structurally corrupt `triage.json` was quarantined to `triage.json.corrupt`.
    CorruptFileQuarantined {
        /// Destination path of the quarantined file.
        corrupt_path: PathBuf,
        /// Human-readable reason for quarantine.
        reason: String,
    },
}

/// Result returned by [`ScanTriageStore::load`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageLoadResult {
    /// Loaded (or freshly reset) triage state.
    pub data: ScanTriageData,
    /// Optional recovery warning when a corrupt file was quarantined.
    pub warning: Option<TriageLoadWarning>,
}

/// Persistent per-scan triage store backed by `scans/<scan_ulid>/triage.json`.
#[derive(Debug, Clone)]
pub struct ScanTriageStore {
    scan_dir: PathBuf,
}

struct TriageLockGuard {
    triage_lock: File,
    scan_lock: File,
}

impl Drop for TriageLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.triage_lock);
        let _ = FileExt::unlock(&self.scan_lock);
    }
}

impl ScanTriageStore {
    /// Creates a [`ScanTriageStore`] bound to `scan_dir` (`scans/<scan_ulid>/`).
    #[must_use]
    pub fn new(scan_dir: impl AsRef<Path>) -> Self {
        Self {
            scan_dir: scan_dir.as_ref().to_path_buf(),
        }
    }

    /// Returns the scan directory path.
    #[must_use]
    pub fn scan_dir(&self) -> &Path {
        &self.scan_dir
    }

    /// Returns the path to `scans/<scan_ulid>/triage.json`.
    #[must_use]
    pub fn triage_path(&self) -> PathBuf {
        self.scan_dir.join(TRIAGE_FILE_NAME)
    }

    /// Loads `triage.json` without blocking on an active scan's exclusive `scan.lock`.
    ///
    /// If `triage.json` is syntactically or structurally corrupt, acquires shared `scan.lock`
    /// (non-blocking `try_lock_shared`) + exclusive `.triage.lock`, quarantines the corrupt file
    /// to `triage.json.corrupt`, and returns an empty [`ScanTriageData`] with
    /// [`TriageLoadWarning::CorruptFileQuarantined`].
    ///
    /// Returns an error if `scan_dir` / `meta.json` does not exist (`NotFound`), if `triage.json`
    /// is a symlink (`O_NOFOLLOW`), or if its size exceeds [`MAX_TRIAGE_FILE_BYTES`] (`16 MiB`).
    pub fn load(&self) -> io::Result<TriageLoadResult> {
        if !self.scan_dir.is_dir() || !self.scan_dir.join("meta.json").is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("scan directory not found: {}", self.scan_dir.display()),
            ));
        }

        let path = self.triage_path();
        let bytes = match read_triage_file_secure(&path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Ok(TriageLoadResult {
                    data: ScanTriageData::default(),
                    warning: None,
                });
            }
            Err(err) => return Err(err),
        };

        if let Ok(data) = serde_json::from_slice::<ScanTriageData>(&bytes)
            && validate_loaded_triage_data(&data).is_ok()
        {
            return Ok(TriageLoadResult {
                data,
                warning: None,
            });
        }

        // Corrupt file path: coordinate via shared `scan.lock` + exclusive `.triage.lock`
        // and re-read before quarantining so concurrent writers are never raced.
        let _locks = self.acquire_write_locks()?;
        self.load_unlocked()
    }

    /// Inserts or updates the triage entry for `object_id`.
    ///
    /// Coordinates with `delete_scan` via non-blocking shared `scan.lock` (`try_lock_shared`,
    /// returning `WouldBlock` while an exclusive `scan.lock` is held and `NotFound` if the scan
    /// directory was removed) plus exclusive `.triage.lock`. If an existing `triage.json` is
    /// corrupt, it is quarantined to `triage.json.corrupt` before applying this update (call
    /// [`Self::load`] first if the caller needs to surface [`TriageLoadWarning`]).
    pub fn set_object_state(
        &self,
        object_id: u64,
        status: TriageStatus,
        note: Option<String>,
        updated_at_ns: u64,
    ) -> io::Result<()> {
        let sanitized_note = sanitize_opt_note(note)?;
        let _locks = self.acquire_write_locks()?;
        let mut data = self.load_unlocked()?.data;
        data.object_states.insert(
            object_id,
            TriageEntry {
                status,
                note: sanitized_note,
                updated_at_ns,
            },
        );
        write_triage_atomic(&self.scan_dir, &data)
    }

    /// Removes the triage entry for `object_id`, returning `true` if an entry existed.
    ///
    /// Uses the same `scan.lock` + `.triage.lock` coordination and corrupt-file quarantine
    /// semantics as [`Self::set_object_state`].
    pub fn clear_object_state(&self, object_id: u64) -> io::Result<bool> {
        let _locks = self.acquire_write_locks()?;
        let mut data = self.load_unlocked()?.data;
        let removed = data.object_states.remove(&object_id).is_some();
        if removed {
            write_triage_atomic(&self.scan_dir, &data)?;
        }
        Ok(removed)
    }

    /// Inserts or updates the triage entry for `value_hmac_hex` (canonicalized to lowercase 64-hex).
    ///
    /// Uses the same `scan.lock` + `.triage.lock` coordination and corrupt-file quarantine
    /// semantics as [`Self::set_object_state`].
    pub fn set_value_state(
        &self,
        value_hmac_hex: &str,
        status: TriageStatus,
        note: Option<String>,
        updated_at_ns: u64,
    ) -> io::Result<()> {
        let canonical = canonicalize_value_hmac_hex(value_hmac_hex)?;
        let sanitized_note = sanitize_opt_note(note)?;
        let _locks = self.acquire_write_locks()?;
        let mut data = self.load_unlocked()?.data;
        data.value_states.insert(
            canonical,
            TriageEntry {
                status,
                note: sanitized_note,
                updated_at_ns,
            },
        );
        write_triage_atomic(&self.scan_dir, &data)
    }

    /// Removes the triage entry for `value_hmac_hex`, returning `true` if an entry existed.
    ///
    /// Uses the same `scan.lock` + `.triage.lock` coordination and corrupt-file quarantine
    /// semantics as [`Self::set_object_state`].
    pub fn clear_value_state(&self, value_hmac_hex: &str) -> io::Result<bool> {
        let canonical = canonicalize_value_hmac_hex(value_hmac_hex)?;
        let _locks = self.acquire_write_locks()?;
        let mut data = self.load_unlocked()?.data;
        let removed = data.value_states.remove(&canonical).is_some();
        if removed {
            write_triage_atomic(&self.scan_dir, &data)?;
        }
        Ok(removed)
    }

    fn acquire_write_locks(&self) -> io::Result<TriageLockGuard> {
        if !self.scan_dir.is_dir() || !self.scan_dir.join("meta.json").is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("scan directory not found: {}", self.scan_dir.display()),
            ));
        }

        let scan_lock_path = self.scan_dir.join(SCAN_LOCK_FILE_NAME);
        let scan_lock = OpenOptions::new().read(true).open(&scan_lock_path)?;
        match FileExt::try_lock_shared(&scan_lock) {
            Ok(true) => {}
            Ok(false) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "scan.lock is exclusively held for {}",
                        self.scan_dir.display()
                    ),
                ));
            }
            Err(err) => return Err(err),
        }

        // Re-verify scan_dir and meta.json after acquiring shared scan.lock to eliminate
        // races with concurrent `delete_scan`.
        if !self.scan_dir.is_dir() || !self.scan_dir.join("meta.json").is_file() {
            let _ = FileExt::unlock(&scan_lock);
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "scan directory was removed while acquiring lock: {}",
                    self.scan_dir.display()
                ),
            ));
        }

        let triage_lock_path = self.scan_dir.join(TRIAGE_LOCK_FILE_NAME);
        let triage_lock = match open_triage_lock_file(&triage_lock_path) {
            Ok(file) => file,
            Err(err) => {
                let _ = FileExt::unlock(&scan_lock);
                return Err(err);
            }
        };
        if let Err(err) = FileExt::lock_exclusive(&triage_lock) {
            let _ = FileExt::unlock(&scan_lock);
            return Err(err);
        }
        let guard = TriageLockGuard {
            triage_lock,
            scan_lock,
        };
        #[cfg(windows)]
        {
            ads_reveal::set_restricted_file_dacl(&triage_lock_path)
                .map_err(|err| io::Error::other(err.to_string()))?;
        }

        Ok(guard)
    }

    fn load_unlocked(&self) -> io::Result<TriageLoadResult> {
        let path = self.triage_path();
        let bytes = match read_triage_file_secure(&path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Ok(TriageLoadResult {
                    data: ScanTriageData::default(),
                    warning: None,
                });
            }
            Err(err) => return Err(err),
        };

        match serde_json::from_slice::<ScanTriageData>(&bytes) {
            Ok(data) => match validate_loaded_triage_data(&data) {
                Ok(()) => Ok(TriageLoadResult {
                    data,
                    warning: None,
                }),
                Err(reason) => {
                    let warning = quarantine_corrupt_file(&self.scan_dir, reason)?;
                    Ok(TriageLoadResult {
                        data: ScanTriageData::default(),
                        warning: Some(warning),
                    })
                }
            },
            Err(err) => {
                let warning = quarantine_corrupt_file(&self.scan_dir, err.to_string())?;
                Ok(TriageLoadResult {
                    data: ScanTriageData::default(),
                    warning: Some(warning),
                })
            }
        }
    }
}

fn open_triage_lock_file(lock_path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                ".triage.lock must not be a symlink",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    let file = opts.open(lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            ".triage.lock must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn read_triage_file_secure(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if sym_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "triage.json must not be a symlink",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "triage.json must be a regular file",
        ));
    }
    if meta.len() > MAX_TRIAGE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "triage.json size ({} bytes) exceeds maximum {} bytes",
                meta.len(),
                MAX_TRIAGE_FILE_BYTES
            ),
        ));
    }

    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_TRIAGE_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_TRIAGE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("triage.json exceeds maximum {MAX_TRIAGE_FILE_BYTES} bytes"),
        ));
    }
    Ok(Some(buf))
}

fn validate_loaded_triage_data(data: &ScanTriageData) -> Result<(), String> {
    if data.schema_version != TRIAGE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported triage schema_version {}, expected {TRIAGE_SCHEMA_VERSION}",
            data.schema_version
        ));
    }
    for (k, entry) in &data.value_states {
        if k.len() != 64 || !k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!(
                "invalid canonical lowercase 64-hex value_hmac key (len={})",
                k.len()
            ));
        }
        validate_note_constraints(entry.note.as_deref())?;
    }
    for entry in data.object_states.values() {
        validate_note_constraints(entry.note.as_deref())?;
    }
    Ok(())
}

fn validate_note_constraints(note: Option<&str>) -> Result<(), String> {
    let Some(text) = note else {
        return Ok(());
    };
    if text.len() > MAX_TRIAGE_NOTE_BYTES {
        return Err(format!(
            "triage note length {} exceeds maximum {MAX_TRIAGE_NOTE_BYTES} bytes",
            text.len()
        ));
    }
    if text.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(String::from(
            "triage note must not contain NUL or control characters",
        ));
    }
    Ok(())
}

fn quarantine_corrupt_file(scan_dir: &Path, reason: String) -> io::Result<TriageLoadWarning> {
    let src = scan_dir.join(TRIAGE_FILE_NAME);
    let corrupt_path = scan_dir.join(TRIAGE_CORRUPT_FILE_NAME);
    fs::rename(&src, &corrupt_path)?;
    sync_dir(scan_dir)?;
    Ok(TriageLoadWarning::CorruptFileQuarantined {
        corrupt_path,
        reason,
    })
}

fn write_triage_atomic(scan_dir: &Path, data: &ScanTriageData) -> io::Result<()> {
    write_triage_atomic_with_limit(scan_dir, data, MAX_TRIAGE_FILE_BYTES)
}

fn write_triage_atomic_with_limit(
    scan_dir: &Path,
    data: &ScanTriageData,
    max_bytes: u64,
) -> io::Result<()> {
    let json = serde_json::to_vec_pretty(data)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if json.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "serialized triage.json size ({} bytes) exceeds maximum {max_bytes} bytes",
                json.len()
            ),
        ));
    }
    let mut tmp = TempFileBuilder::new()
        .prefix(TRIAGE_TEMP_PREFIX)
        .tempfile_in(scan_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        ads_reveal::set_restricted_file_dacl(tmp.path())
            .map_err(|err| io::Error::other(err.to_string()))?;
    }
    tmp.write_all(&json)?;
    tmp.as_file().sync_all()?;
    tmp.persist(scan_dir.join(TRIAGE_FILE_NAME))
        .map_err(|err| err.error)?;
    sync_dir(scan_dir)?;
    Ok(())
}

fn canonicalize_value_hmac_hex(raw: &str) -> io::Result<String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "value_hmac_hex must be exactly 64 hexadecimal characters",
        ));
    }
    Ok(raw.to_ascii_lowercase())
}

fn sanitize_opt_note(note: Option<String>) -> io::Result<Option<String>> {
    let Some(raw) = note else {
        return Ok(None);
    };
    validate_note_constraints(Some(&raw))
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let sanitized = sanitize_triage_note_text(&raw);
    Ok(Some(sanitized))
}

fn sanitize_triage_note_text(input: &str) -> String {
    let (masked_uris, sanitized_uris) = extract_and_sanitize_uris(input);
    let pass2 = redact_bearer_tokens(&masked_uris);
    let pass3 = sanitize_connection_string(&pass2);
    let mut out = restore_sanitized_uris(&pass3, &sanitized_uris);
    truncate_preserving_redacted(&mut out, MAX_TRIAGE_NOTE_BYTES);
    out
}

fn is_uri_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_uri_end_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b')' | b']' | b'}' | b'"' | b'\'' | b'>' | b',' | b';')
}

/// Replaces every embedded `scheme://...` span with a non-colliding `\x01URI{i}\x01`
/// placeholder (safe because `validate_note_constraints` rejects control characters) and
/// returns `(masked_text, sanitized_uris)` so subsequent `sanitize_connection_string` always
/// runs its DSN parser even when the note starts with a URI.
fn extract_and_sanitize_uris(input: &str) -> (String, Vec<String>) {
    if !input.contains("://") {
        return (String::from(input), Vec::new());
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut uris = Vec::new();
    let mut copied_until = 0usize;
    let mut search = 0usize;

    while let Some(rel) = input[search..].find("://") {
        let sep_pos = search + rel;
        let mut scheme_start = sep_pos;
        while scheme_start > copied_until && is_uri_scheme_char(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        if scheme_start == sep_pos || !bytes[scheme_start].is_ascii_alphabetic() {
            search = sep_pos + 3;
            continue;
        }
        let mut uri_end = sep_pos + 3;
        while uri_end < bytes.len() && !is_uri_end_delimiter(bytes[uri_end]) {
            uri_end += 1;
        }
        out.push_str(&input[copied_until..scheme_start]);
        let idx = uris.len();
        uris.push(sanitize_uri(&input[scheme_start..uri_end]).into_owned());
        let _ = write!(out, "\x01URI{idx}\x01");
        copied_until = uri_end;
        search = uri_end;
    }

    out.push_str(&input[copied_until..]);
    (out, uris)
}

fn restore_sanitized_uris(masked: &str, uris: &[String]) -> String {
    if uris.is_empty() {
        return String::from(masked);
    }
    let mut out = String::from(masked);
    for (idx, uri) in uris.iter().enumerate() {
        let placeholder = format!("\x01URI{idx}\x01");
        out = out.replace(&placeholder, uri);
    }
    out
}

fn is_bearer_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b',' | b';' | b')' | b']' | b'}' | b'"' | b'\'' | b'>' | b'\r' | b'\n'
        )
}

fn redact_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut copied_until = 0usize;
    let mut i = 0usize;

    while i + 6 <= len {
        let at_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_boundary && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            let after_bearer = i + 6;
            if after_bearer < len && matches!(bytes[after_bearer], b' ' | b'\t' | b':' | b'=') {
                let mut val_start = after_bearer + 1;
                while val_start < len && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                let mut val_end = val_start;
                while val_end < len && !is_bearer_token_delimiter(bytes[val_end]) {
                    val_end += 1;
                }
                if val_end > val_start && &input[val_start..val_end] != REDACTED {
                    out.push_str(&input[copied_until..val_start]);
                    out.push_str(REDACTED);
                    copied_until = val_end;
                    i = val_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[copied_until..]);
    out
}

fn truncate_preserving_redacted(out: &mut String, max_bytes: usize) {
    if out.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    // Avoid cutting inside a `[REDACTED]` marker.
    let mut scan = end.saturating_sub(REDACTED.len() - 1);
    while scan < end && !out.is_char_boundary(scan) {
        scan += 1;
    }
    while let Some(rel) = out[scan..].find(REDACTED) {
        let pos = scan + rel;
        if pos >= end {
            break;
        }
        let marker_end = pos + REDACTED.len();
        if marker_end > end {
            end = pos;
            break;
        }
        scan = marker_end;
    }
    out.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn write_triage_atomic_rejects_oversized_payload_without_overwriting_existing() {
        let dir = TempDir::new().expect("temp dir");
        let existing = ScanTriageData::default();
        write_triage_atomic(dir.path(), &existing).expect("write initial triage");
        let before = fs::read(dir.path().join(TRIAGE_FILE_NAME)).expect("read initial");

        let mut oversized = ScanTriageData::default();
        oversized.object_states.insert(
            1,
            TriageEntry {
                status: TriageStatus::Reviewed,
                note: Some("a".repeat(200)),
                updated_at_ns: 1,
            },
        );
        let err = write_triage_atomic_with_limit(dir.path(), &oversized, 64)
            .expect_err("oversized triage write must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let after = fs::read(dir.path().join(TRIAGE_FILE_NAME)).expect("read after failed write");
        assert_eq!(before, after, "existing triage.json must remain intact");
        let leftover_temps: Vec<_> = fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(TRIAGE_TEMP_PREFIX))
            })
            .collect();
        assert!(leftover_temps.is_empty(), "no temp file should be created");
    }
}

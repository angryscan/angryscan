//! Transactional single and batch file masker with TOCTOU fingerprint guard and atomic commit.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ads_mask::{MaskConfig, mask_str, mask_str_with_label};
use ads_types::{FindingFlags, Hmac256, Locator, ObjectFlags, SourceFingerprint};
use ads_validate::CustomValidator;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::key::{KeyLookup, LedgerMasterKey};
use crate::verify::{
    DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog, ResolvedCatalogRule, SpanVerifyStatus,
    StreamTarget, TextCodec, WindowVerifyError, extract_flat_file_range,
    is_external_analyzer_locator, lookup_catalog_rule, resolve_bytes_codec, resolve_file_codec,
    stream_find_matching_spans_with_codec, verify_bytes_span_window, verify_file_span_window,
};

/// Default file size threshold in bytes above which [`TransactionalMasker::mask_batch`]
/// switches to bounded-memory streaming verification and commit (`4 MiB`).
pub const STREAMING_MASK_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

/// Backoff delays (in milliseconds) for the 3 Windows `persist()` retries upon
/// `ERROR_SHARING_VIOLATION (32)` or `ERROR_ACCESS_DENIED (5)`.
pub const WINDOWS_PERSIST_RETRY_DELAYS_MS: [u64; 3] = [25, 75, 150];

/// Windows `SE_DACL_PROTECTED` control flag (`0x1000`).
pub const WINDOWS_SE_DACL_PROTECTED: u16 = 0x1000;
/// Windows `DACL_SECURITY_INFORMATION` flag (`0x0000_0004`).
pub const WINDOWS_DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
/// Windows `PROTECTED_DACL_SECURITY_INFORMATION` flag (`0x8000_0000`).
pub const WINDOWS_PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
/// Windows `UNPROTECTED_DACL_SECURITY_INFORMATION` flag (`0x2000_0000`).
pub const WINDOWS_UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;

const WINDOWS_FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const WINDOWS_ERROR_ACCESS_DENIED: i32 = 5;
const WINDOWS_ERROR_SHARING_VIOLATION: i32 = 32;

/// Single masking target inside a [`TransactionalMasker`] batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskItem {
    /// Finding locator (must be flat `[FileByteRange]` in M0).
    pub locator: Locator,
    /// Canonical detector key.
    pub detector_key: String,
    /// Workspace key identifier associated with the finding.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` recorded at scan time.
    pub expected_value_hmac: Hmac256,
    /// Optional explicit mask configuration overriding `detector.mask_default`.
    pub mask_config: Option<MaskConfig>,
    /// Finding flags recorded at scan time (e.g. [`FindingFlags::EXTERNAL_ANALYZER`]).
    pub finding_flags: FindingFlags,
}

impl MaskItem {
    /// Constructs a [`MaskItem`] using the detector's default [`MaskConfig`].
    #[must_use]
    pub fn new(
        locator: Locator,
        detector_key: impl Into<String>,
        key_id: [u8; 32],
        expected_value_hmac: Hmac256,
    ) -> Self {
        Self {
            locator,
            detector_key: detector_key.into(),
            key_id,
            expected_value_hmac,
            mask_config: None,
            finding_flags: FindingFlags::EMPTY,
        }
    }

    /// Sets an explicit [`MaskConfig`] override for this item.
    #[must_use]
    pub const fn with_mask_config(mut self, mask_config: MaskConfig) -> Self {
        self.mask_config = Some(mask_config);
        self
    }

    /// Sets [`FindingFlags`] for this masking target.
    #[must_use]
    pub const fn with_finding_flags(mut self, finding_flags: FindingFlags) -> Self {
        self.finding_flags = finding_flags;
        self
    }
}

/// Target specification for streaming masking when `ObjectFlags::LOCATORS_TRUNCATED` is set
/// and no individual locators need to be supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TruncatedMaskTarget {
    /// Canonical detector key.
    pub detector_key: String,
    /// Workspace key identifier associated with the findings.
    pub key_id: [u8; 32],
    /// Expected injective `value_hmac` to search for and mask across the entire file.
    pub expected_value_hmac: Hmac256,
    /// Optional explicit mask configuration overriding `detector.mask_default`.
    pub mask_config: Option<MaskConfig>,
    /// Finding flags recorded at scan time (e.g. [`FindingFlags::EXTERNAL_ANALYZER`]).
    pub finding_flags: FindingFlags,
}

impl TruncatedMaskTarget {
    /// Constructs a [`TruncatedMaskTarget`] using the detector's default [`MaskConfig`].
    #[must_use]
    pub fn new(
        detector_key: impl Into<String>,
        key_id: [u8; 32],
        expected_value_hmac: Hmac256,
    ) -> Self {
        Self {
            detector_key: detector_key.into(),
            key_id,
            expected_value_hmac,
            mask_config: None,
            finding_flags: FindingFlags::EMPTY,
        }
    }

    /// Sets an explicit [`MaskConfig`] override.
    #[must_use]
    pub const fn with_mask_config(mut self, mask_config: MaskConfig) -> Self {
        self.mask_config = Some(mask_config);
        self
    }

    /// Sets [`FindingFlags`] for this truncated target.
    #[must_use]
    pub const fn with_finding_flags(mut self, finding_flags: FindingFlags) -> Self {
        self.finding_flags = finding_flags;
        self
    }
}

/// Non-fatal warning emitted alongside [`MaskOutcome::Masked`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum MaskWarning {
    /// `--backup-ext` created a backup copy (local file or remote backup URI) that still contains unmasked raw PII.
    BackupContainsRawPii {
        /// Local backup file path or remote backup URI (`backup_uri`).
        backup_path: PathBuf,
    },
    /// Remote `--in-place` masking fell back to writing the masked copy locally (`--fallback-out`).
    FallbackWrittenLocally {
        /// Local destination path where the masked output was written.
        output_path: PathBuf,
    },
    /// In XLSX masking, the shared string slot remained referenced by other cells and was kept intact.
    SharedStringStillReferenced {
        /// Zero-based index in `xl/sharedStrings.xml`.
        shared_string_index: usize,
        /// Number of remaining references to that shared string.
        remaining_refs: usize,
    },
    /// In XLSX masking, a pivot cache part was modified in place (`refreshOnLoad="1"`).
    PivotCacheModified {
        /// Archive entry path of the modified pivot cache part.
        part_path: String,
    },
    /// In DOCX/XLSX masking, tracked changes or revisions were modified in place.
    TrackedChangesModified {
        /// Archive entry path of the modified revision/tracked-changes part.
        part_path: String,
    },
    /// Existing OOXML digital signatures were stripped because `strip_digital_signatures` was enabled.
    DigitalSignatureStripped,
    /// In DOCX masking, a shared hyperlink relationship was cloned and rewritten with a new `rId`.
    SharedHyperlinkRewritten {
        /// Archive entry path of the `.rels` part.
        part_path: String,
        /// Original relationship ID.
        old_rel_id: String,
        /// Newly allocated relationship ID.
        new_rel_id: String,
    },
}

/// Execution options for [`TransactionalMasker`].
#[derive(Default)]
pub struct MaskOptions<'a> {
    /// Object flags (when `LOCATORS_TRUNCATED` is set, triggers targeted streaming scan).
    pub object_flags: ObjectFlags,
    /// Optional external plugin validator host.
    pub custom_validator: Option<&'a dyn CustomValidator>,
    /// Optional hook invoked between step (d) and step (e) fingerprint re-check (for TOCTOU tests).
    pub before_commit: Option<&'a dyn Fn(&Path)>,
    /// Optional chunk size override for `LOCATORS_TRUNCATED` streaming passes.
    pub streaming_chunk_bytes: Option<usize>,
    /// Optional file size threshold override (in bytes) above which [`TransactionalMasker::mask_batch`]
    /// switches to bounded-memory streaming verification and commit (`None` uses
    /// [`STREAMING_MASK_THRESHOLD_BYTES`]).
    pub streaming_mask_threshold_bytes: Option<u64>,
    /// Optional explicit text encoding label (`None` auto-detects BOM or defaults to UTF-8).
    pub encoding: Option<String>,
    /// Optional destination path (`--out <dst>`): writes masked output without modifying source.
    pub output_path: Option<PathBuf>,
    /// Optional backup extension (`--backup-ext <ext>`), valid only in `--in-place` mode (`output_path.is_none()`).
    pub backup_ext: Option<OsString>,
    /// Explicit opt-in allowing OOXML rewriters to strip digital signatures (`false` by default).
    pub strip_digital_signatures: bool,
    /// Allows overwriting an existing `output_path` in `--out` mode (`false` uses `persist_noclobber`).
    pub overwrite_output: bool,
    /// Dry-run verification mode: runs all verification/safety checks and counts without writing to disk.
    pub dry_run: bool,
}

impl fmt::Debug for MaskOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaskOptions")
            .field("object_flags", &self.object_flags)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_before_commit_hook", &self.before_commit.is_some())
            .field("streaming_chunk_bytes", &self.streaming_chunk_bytes)
            .field(
                "streaming_mask_threshold_bytes",
                &self.streaming_mask_threshold_bytes,
            )
            .field("encoding", &self.encoding)
            .field("output_path", &self.output_path)
            .field("backup_ext", &self.backup_ext)
            .field("strip_digital_signatures", &self.strip_digital_signatures)
            .field("overwrite_output", &self.overwrite_output)
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

/// Outcome of an atomic [`TransactionalMasker`] operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum MaskOutcome {
    /// All items passed verification and were atomically masked and committed.
    Masked {
        /// Canonical resolved target file path (follows symlinks).
        resolved_path: PathBuf,
        /// Number of spans replaced in the file.
        replaced_count: usize,
        /// `true` when `ObjectFlags::LOCATORS_TRUNCATED` executed a streaming detector pass.
        used_streaming_pass: bool,
        /// Snapshot fingerprint of the newly committed masked file.
        new_fingerprint: SourceFingerprint,
        /// Non-fatal warnings generated during masking (e.g. backup contains raw PII).
        warnings: Vec<MaskWarning>,
    },
    /// At least one locator is not a flat `[FileByteRange]`.
    UnsupportedLocator,
    /// At least one detector uses `pcre2` (no linear L0 matcher); entire batch aborted.
    UnsupportedDetector,
    /// At least one detector key was missing from the catalog; entire batch aborted.
    DetectorNotFound,
    /// Key for `key_id` is unavailable (e.g. deleted ephemeral key); entire batch aborted.
    AbortedKeyUnavailable,
    /// Target inode has hard-link count `nlink > 1`; aborted to avoid silent unmasked links.
    AbortedMultiplyLinked,
    /// Two or more locators in the batch overlap; entire batch aborted.
    AbortedOverlappingLocators,
    /// Source bytes/boundaries/`value_hmac` failed live verification or changed before commit.
    AbortedSourceModified,
    /// A `CustomValidator` returned `Verdict::Unknown`; destructive masking aborted safely.
    AbortedUnverifiedPlugin,
    /// An `EXTERNAL_ANALYZER` target lacked an exact verifiable span (or `LOCATORS_TRUNCATED` /
    /// invalid UTF-8 offset); destructive masking aborted safely without modifying the file.
    AbortedUnverifiable,
    /// Target is read-only or permission-denied in `--in-place` mode (e.g. local read-only file
    /// or remote storage without `--fallback-out`).
    AbortedReadOnly,
    /// Target remained locked or encountered a sharing violation during commit (local retries
    /// exhausted or remote object locked).
    AbortedFileLocked,
    /// Masked text contains a character unrepresentable in the target single-byte encoding.
    AbortedEncodingUnmappable {
        /// Canonical target encoding name.
        encoding: String,
        /// Unmappable mask character from [`MaskConfig`].
        mask_char: char,
    },
    /// Backup target constructed via `--backup-ext` (local file path or remote `backup_uri`)
    /// already exists; aborted without overwriting.
    AbortedBackupExists {
        /// Existing local backup file path or remote backup URI.
        backup_path: PathBuf,
    },
    /// Output path in `--out` mode already exists and `overwrite_output` is `false`.
    AbortedOutputExists {
        /// Existing output file path.
        output_path: PathBuf,
    },
    /// Invalid combination or value of [`MaskOptions`].
    AbortedInvalidOptions(String),
    /// Masking an unquoted CSV cell would inject a delimiter, quote, or newline.
    AbortedCsvDelimiterInjection,
    /// OOXML container is digitally signed and `strip_digital_signatures` is `false`.
    AbortedDigitallySigned,
    /// OOXML cached data (e.g. pivot cache) could not be safely rewritten.
    AbortedUnsupportedCachedData(String),
    /// Tracked changes or revisions could not be safely rewritten.
    AbortedTrackedChanges(String),
    /// `<mc:AlternateContent>` fallback could not be safely rewritten.
    AbortedUnsupportedAlternateContent(String),
    /// Container is encrypted (e.g. OLE2 `EncryptedPackage`).
    UnsupportedEncryptedContainer,
    /// Target spreadsheet cell contains a formula (`<f>`).
    UnsupportedFormulaCell,
    /// Object has [`ObjectFlags::LOCATORS_TRUNCATED`] and HMAC-based masking (`value_hmacs`)
    /// was requested; aborted fail-closed because incomplete locators cannot guarantee
    /// complete masking across the object.
    AbortedTruncatedForHmac,
    /// Filesystem I/O failure.
    IoError(String),
}

/// Compact internal error type for helper functions (keeps `Result<_, MaskAbort>` small
/// and guarantees internal helpers never return `MaskOutcome::Masked` as an error).
enum MaskAbort {
    UnsupportedDetector,
    DetectorNotFound,
    AbortedKeyUnavailable,
    AbortedMultiplyLinked,
    AbortedSourceModified,
    AbortedUnverifiedPlugin,
    AbortedUnverifiable,
    AbortedReadOnly,
    AbortedEncodingUnmappable { encoding: String, mask_char: char },
    AbortedBackupExists { backup_path: PathBuf },
    AbortedOutputExists { output_path: PathBuf },
    AbortedInvalidOptions(String),
    IoError(String),
}

impl From<MaskAbort> for MaskOutcome {
    fn from(abort: MaskAbort) -> Self {
        match abort {
            MaskAbort::UnsupportedDetector => Self::UnsupportedDetector,
            MaskAbort::DetectorNotFound => Self::DetectorNotFound,
            MaskAbort::AbortedKeyUnavailable => Self::AbortedKeyUnavailable,
            MaskAbort::AbortedMultiplyLinked => Self::AbortedMultiplyLinked,
            MaskAbort::AbortedSourceModified => Self::AbortedSourceModified,
            MaskAbort::AbortedUnverifiedPlugin => Self::AbortedUnverifiedPlugin,
            MaskAbort::AbortedUnverifiable => Self::AbortedUnverifiable,
            MaskAbort::AbortedReadOnly => Self::AbortedReadOnly,
            MaskAbort::AbortedEncodingUnmappable {
                encoding,
                mask_char,
            } => Self::AbortedEncodingUnmappable {
                encoding,
                mask_char,
            },
            MaskAbort::AbortedBackupExists { backup_path } => {
                Self::AbortedBackupExists { backup_path }
            }
            MaskAbort::AbortedOutputExists { output_path } => {
                Self::AbortedOutputExists { output_path }
            }
            MaskAbort::AbortedInvalidOptions(msg) => Self::AbortedInvalidOptions(msg),
            MaskAbort::IoError(msg) => Self::IoError(msg),
        }
    }
}

struct PreparedItem<'a> {
    rule: ResolvedCatalogRule<'a>,
    master_key: LedgerMasterKey,
    expected_value_hmac: Hmac256,
    mask_config: MaskConfig,
    is_external_analyzer: bool,
    start: u64,
    end: u64,
}

struct ResolvedTruncatedTarget<'a> {
    rule: ResolvedCatalogRule<'a>,
    master_key: LedgerMasterKey,
    expected_value_hmac: Hmac256,
    mask_config: MaskConfig,
}

struct PlannedReplacement {
    start: usize,
    end: usize,
    replacement: Vec<u8>,
}

struct TruncatedReplacement {
    start: u64,
    end: u64,
    replacement: Vec<u8>,
}

struct SourceSnapshot {
    resolved_path: PathBuf,
    meta: fs::Metadata,
    fingerprint: SourceFingerprint,
    bytes: Zeroizing<Vec<u8>>,
}

struct StreamingSourceSnapshot {
    resolved_path: PathBuf,
    meta: fs::Metadata,
    fingerprint: SourceFingerprint,
    file: File,
}

struct CommitSummary {
    replaced_count: usize,
    used_streaming_pass: bool,
    new_size: u64,
    new_digest: [u8; 32],
    warnings: Vec<MaskWarning>,
}

/// Applies `mask_config` to `value`, returning a zeroized masked UTF-8 string.
#[must_use]
pub fn apply_mask(value: &str, mask_config: &MaskConfig) -> Zeroizing<String> {
    Zeroizing::new(mask_str(value, mask_config))
}

/// Applies `mask_config` to `value` using `detector_key` when `mask_config.strategy`
/// is [`ads_mask::MaskStrategy::RedactLabel`], returning a zeroized masked UTF-8 string.
#[must_use]
pub fn apply_mask_for_detector(
    value: &str,
    mask_config: &MaskConfig,
    detector_key: &str,
) -> Zeroizing<String> {
    Zeroizing::new(mask_str_with_label(value, mask_config, detector_key))
}

/// Atomic single and batch transactional file masker.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransactionalMasker;

impl TransactionalMasker {
    /// Masks a single finding in `file_path` atomically with full 4-step live verification.
    #[must_use]
    pub fn mask_single(
        file_path: &Path,
        item: &MaskItem,
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        Self::mask_batch(
            file_path,
            std::slice::from_ref(item),
            catalog,
            keys,
            options,
        )
    }

    /// Masks a batch of findings in `file_path` atomically (all-or-nothing).
    ///
    /// When `options.object_flags.contains(ObjectFlags::LOCATORS_TRUNCATED)`, switches to a
    /// targeted streaming pass over the file using the unique `(detector_key, key_id, value_hmac)`
    /// targets extracted from `items`.
    #[must_use]
    pub fn mask_batch(
        file_path: &Path,
        items: &[MaskItem],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        let explicit_codec = match validate_mask_options(options) {
            Ok(c) => c,
            Err(abort) => return abort.into(),
        };

        let mut raw_ranges = Vec::with_capacity(items.len());
        for item in items {
            let Some(range) = extract_flat_file_range(&item.locator) else {
                return MaskOutcome::UnsupportedLocator;
            };
            raw_ranges.push(range);
        }

        if options
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED)
        {
            let targets = collect_unique_truncated_targets(items);
            return Self::mask_truncated(file_path, &targets, catalog, keys, options);
        }

        if has_overlapping_u64_ranges(raw_ranges.iter().copied()) {
            return MaskOutcome::AbortedOverlappingLocators;
        }

        let prepared = match prepare_batch_items(items, &raw_ranges, catalog, keys) {
            Ok(p) => p,
            Err(abort) => return abort.into(),
        };

        let is_in_place = options.output_path.is_none() && !options.dry_run;

        // Step (a): Resolve symlinks, enforce in-place guards (nlink == 1, Windows READONLY), inspect metadata.
        let (resolved_path, meta, file) = match resolve_and_open_source(file_path, is_in_place) {
            Ok(opened) => opened,
            Err(abort) => return abort.into(),
        };
        if let Err(abort) =
            check_overwrite_output_not_same_as_source(&resolved_path, &meta, &file, options)
        {
            return abort.into();
        }

        let threshold = options
            .streaming_mask_threshold_bytes
            .unwrap_or(STREAMING_MASK_THRESHOLD_BYTES);

        if meta.len() > threshold {
            mask_batch_streaming(
                resolved_path,
                meta,
                file,
                explicit_codec,
                &prepared,
                options,
            )
        } else {
            mask_batch_in_memory(
                resolved_path,
                meta,
                file,
                explicit_codec,
                &prepared,
                options,
            )
        }
    }

    /// Masks all occurrences matching `targets` in `file_path` via a targeted streaming pass
    /// (for objects with [`ObjectFlags::LOCATORS_TRUNCATED`]).
    #[must_use]
    pub fn mask_truncated(
        file_path: &Path,
        targets: &[TruncatedMaskTarget],
        catalog: &dyn DetectorCatalog,
        keys: &dyn KeyLookup,
        options: &MaskOptions<'_>,
    ) -> MaskOutcome {
        let explicit_codec = match validate_mask_options(options) {
            Ok(c) => c,
            Err(abort) => return abort.into(),
        };

        let resolved_targets = match resolve_truncated_targets(targets, catalog, keys) {
            Ok(t) => t,
            Err(abort) => return abort.into(),
        };

        let is_in_place = options.output_path.is_none() && !options.dry_run;
        let mut snapshot = match resolve_and_snapshot_streaming(file_path, is_in_place) {
            Ok(s) => s,
            Err(abort) => return abort.into(),
        };
        if let Err(abort) = check_overwrite_output_not_same_as_source(
            &snapshot.resolved_path,
            &snapshot.meta,
            &snapshot.file,
            options,
        ) {
            return abort.into();
        }

        if resolved_targets.is_empty() {
            return finish_empty_target_streaming(snapshot, is_in_place, true, options);
        }

        let codec = match explicit_codec {
            Some(c) => c,
            None => match resolve_file_codec(None, &mut snapshot.file) {
                Ok(Ok(c)) => c,
                Ok(Err(msg)) => return MaskOutcome::AbortedInvalidOptions(msg),
                Err(e) => return MaskOutcome::IoError(e.to_string()),
            },
        };

        if let Err(e) = snapshot.file.seek(SeekFrom::Start(0)) {
            return MaskOutcome::IoError(e.to_string());
        }

        let replacements = match find_truncated_replacements(
            &mut snapshot.file,
            snapshot.fingerprint.size_bytes,
            codec,
            &resolved_targets,
            options,
        ) {
            Ok(r) => r,
            Err(abort) => return abort.into(),
        };
        drop(snapshot.file);

        if options.dry_run {
            return finish_dry_run(
                snapshot.resolved_path,
                snapshot.fingerprint,
                is_in_place,
                replacements.len(),
                true,
                Vec::new(),
                options.before_commit,
            );
        }

        if replacements.is_empty() && is_in_place {
            return MaskOutcome::Masked {
                resolved_path: snapshot.resolved_path,
                replaced_count: 0,
                used_streaming_pass: true,
                new_fingerprint: snapshot.fingerprint,
                warnings: Vec::new(),
            };
        }

        commit_streaming(
            &snapshot.resolved_path,
            &snapshot.meta,
            &snapshot.fingerprint,
            &replacements,
            true,
            options,
        )
    }

    /// Executes a format-aware rewrite closure inside [`TransactionalMasker`]'s full
    /// cross-platform transactional guard (options validation, `nlink == 1`, Windows `READONLY`,
    /// pre/post `SourceFingerprint` TOCTOU verification, `before_commit` hook, `NamedTempFile`
    /// and Windows DACL, `--backup-ext` hard-link/copy, `--out` noclobber/overwrite, 3x retry on
    /// Windows lock, parent directory `fsync`).
    ///
    /// In `--out` mode, `rewrite_fn` must write the complete output to `temp_file` even when
    /// `replaced_count == 0`. In `--in-place` mode, returning `Ok((0, vec![]))` skips overwriting
    /// the source file while still validating TOCTOU.
    pub fn run_transactional_rewrite<F>(
        file_path: &Path,
        options: &MaskOptions<'_>,
        rewrite_fn: F,
    ) -> MaskOutcome
    where
        F: FnOnce(&Path, Option<&mut File>) -> Result<(usize, Vec<MaskWarning>), Box<MaskOutcome>>,
    {
        if let Err(abort) = validate_mask_options(options) {
            return abort.into();
        }

        let is_in_place = options.output_path.is_none() && !options.dry_run;
        let (resolved_path, meta, file) = match resolve_and_open_source(file_path, is_in_place) {
            Ok(opened) => opened,
            Err(abort) => return abort.into(),
        };
        if let Err(abort) =
            check_overwrite_output_not_same_as_source(&resolved_path, &meta, &file, options)
        {
            return abort.into();
        }

        let snapshot = match snapshot_streaming(resolved_path, meta, file) {
            Ok(s) => s,
            Err(abort) => return abort.into(),
        };

        let used_streaming_pass = options
            .object_flags
            .contains(ObjectFlags::LOCATORS_TRUNCATED);

        if options.dry_run {
            drop(snapshot.file);
            let (replaced_count, warnings) = match rewrite_fn(&snapshot.resolved_path, None) {
                Ok(res) => res,
                Err(outcome) => return *outcome,
            };
            return finish_dry_run(
                snapshot.resolved_path,
                snapshot.fingerprint,
                is_in_place,
                replaced_count,
                used_streaming_pass,
                warnings,
                options.before_commit,
            );
        }

        execute_and_commit_rewrite(snapshot, options, used_streaming_pass, rewrite_fn)
    }
}

fn execute_and_commit_rewrite<F>(
    snapshot: StreamingSourceSnapshot,
    options: &MaskOptions<'_>,
    used_streaming_pass: bool,
    rewrite_fn: F,
) -> MaskOutcome
where
    F: FnOnce(&Path, Option<&mut File>) -> Result<(usize, Vec<MaskWarning>), Box<MaskOutcome>>,
{
    let is_in_place = options.output_path.is_none();
    let (dest_path, parent_dir) = match preflight_commit_paths(
        &snapshot.resolved_path,
        &snapshot.meta,
        &snapshot.file,
        options,
    ) {
        Ok(pair) => pair,
        Err(abort) => return abort.into(),
    };
    drop(snapshot.file);

    let mut temp = match create_prepared_temp_file(&snapshot.resolved_path, parent_dir, is_in_place)
    {
        Ok(t) => t,
        Err(abort) => return abort.into(),
    };

    let (replaced_count, warnings) =
        match rewrite_fn(&snapshot.resolved_path, Some(temp.as_file_mut())) {
            Ok(res) => res,
            Err(outcome) => return *outcome,
        };

    if is_in_place && replaced_count == 0 && warnings.is_empty() {
        drop(temp);
        return finish_dry_run(
            snapshot.resolved_path,
            snapshot.fingerprint,
            is_in_place,
            0,
            used_streaming_pass,
            Vec::new(),
            options.before_commit,
        );
    }

    let (new_size, new_digest) = match hash_written_temp_file(temp.as_file_mut()) {
        Ok(v) => v,
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };

    let current_file = match verify_current_source_before_commit(
        &snapshot.resolved_path,
        &snapshot.fingerprint,
        is_in_place,
        options.before_commit,
    ) {
        Ok(f) => f,
        Err(abort) => return abort.into(),
    };
    if let Err(abort) = preflight_commit_paths(
        &snapshot.resolved_path,
        &snapshot.meta,
        &current_file,
        options,
    ) {
        return abort.into();
    }
    drop(current_file);

    finalize_temp_commit(
        temp,
        parent_dir,
        &snapshot.resolved_path,
        dest_path,
        &snapshot.meta,
        options,
        CommitSummary {
            replaced_count,
            used_streaming_pass,
            new_size,
            new_digest,
            warnings,
        },
    )
}

fn mask_batch_streaming(
    resolved_path: PathBuf,
    meta: fs::Metadata,
    file: File,
    explicit_codec: Option<TextCodec>,
    prepared: &[PreparedItem<'_>],
    options: &MaskOptions<'_>,
) -> MaskOutcome {
    let is_in_place = options.output_path.is_none() && !options.dry_run;
    let mut snapshot = match snapshot_streaming(resolved_path, meta, file) {
        Ok(s) => s,
        Err(abort) => return abort.into(),
    };

    if prepared.is_empty() {
        return finish_empty_target_streaming(snapshot, is_in_place, false, options);
    }

    let codec = match explicit_codec {
        Some(c) => c,
        None => match resolve_file_codec(None, &mut snapshot.file) {
            Ok(Ok(c)) => c,
            Ok(Err(msg)) => return MaskOutcome::AbortedInvalidOptions(msg),
            Err(e) => return MaskOutcome::IoError(e.to_string()),
        },
    };

    // Step (c)-(d): Windowed 4-step verification and replacement planning without read_to_end.
    let mut replacements = match verify_and_build_streaming_replacements(
        &mut snapshot.file,
        snapshot.fingerprint.size_bytes,
        codec,
        prepared,
        options.custom_validator,
    ) {
        Ok(r) => r,
        Err(abort) => return abort.into(),
    };
    drop(snapshot.file);

    replacements.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));

    if options.dry_run {
        return finish_dry_run(
            snapshot.resolved_path,
            snapshot.fingerprint,
            is_in_place,
            replacements.len(),
            false,
            Vec::new(),
            options.before_commit,
        );
    }

    // Step (e): Optional test hook + re-verify SourceFingerprint + atomic streaming commit.
    commit_streaming(
        &snapshot.resolved_path,
        &snapshot.meta,
        &snapshot.fingerprint,
        &replacements,
        false,
        options,
    )
}

fn mask_batch_in_memory(
    resolved_path: PathBuf,
    meta: fs::Metadata,
    file: File,
    explicit_codec: Option<TextCodec>,
    prepared: &[PreparedItem<'_>],
    options: &MaskOptions<'_>,
) -> MaskOutcome {
    let is_in_place = options.output_path.is_none() && !options.dry_run;
    let mut snapshot = match snapshot_in_memory(resolved_path, meta, file) {
        Ok(s) => s,
        Err(abort) => return abort.into(),
    };

    if prepared.is_empty() {
        if options.dry_run {
            return finish_dry_run(
                snapshot.resolved_path,
                snapshot.fingerprint,
                is_in_place,
                0,
                false,
                Vec::new(),
                options.before_commit,
            );
        }
        if is_in_place {
            return MaskOutcome::Masked {
                resolved_path: snapshot.resolved_path,
                replaced_count: 0,
                used_streaming_pass: false,
                new_fingerprint: snapshot.fingerprint,
                warnings: Vec::new(),
            };
        }
        return commit_masked_bytes(
            &snapshot.resolved_path,
            &snapshot.meta,
            &snapshot.fingerprint,
            &snapshot.bytes,
            0,
            false,
            options,
        );
    }

    let codec = match explicit_codec {
        Some(c) => c,
        None => match resolve_bytes_codec(None, &snapshot.bytes) {
            Ok(c) => c,
            Err(msg) => return MaskOutcome::AbortedInvalidOptions(msg),
        },
    };

    // Step (c)-(d): Live 4-step verification and encoding-safe replacement planning (all-or-nothing).
    let mut replacements = match verify_and_build_in_memory_replacements(
        &snapshot.bytes,
        codec,
        prepared,
        options.custom_validator,
    ) {
        Ok(r) => r,
        Err(abort) => return abort.into(),
    };
    if options.dry_run {
        return finish_dry_run(
            snapshot.resolved_path,
            snapshot.fingerprint,
            is_in_place,
            replacements.len(),
            false,
            Vec::new(),
            options.before_commit,
        );
    }
    apply_replacements_reverse(&mut snapshot.bytes, &mut replacements);

    // Step (e): Optional test hook + re-verify SourceFingerprint + atomic temp-file commit.
    commit_masked_bytes(
        &snapshot.resolved_path,
        &snapshot.meta,
        &snapshot.fingerprint,
        &snapshot.bytes,
        replacements.len(),
        false,
        options,
    )
}

fn collect_unique_truncated_targets(items: &[MaskItem]) -> Vec<TruncatedMaskTarget> {
    let mut targets: Vec<TruncatedMaskTarget> = Vec::new();
    for item in items {
        let already_present = targets.iter().any(|t| {
            t.detector_key == item.detector_key
                && t.key_id == item.key_id
                && t.expected_value_hmac == item.expected_value_hmac
        });
        let is_ext = crate::verify::is_external_analyzer_locator(item.finding_flags, &item.locator);
        let effective_flags = if is_ext {
            item.finding_flags | FindingFlags::EXTERNAL_ANALYZER
        } else {
            item.finding_flags
        };
        if !already_present {
            targets.push(TruncatedMaskTarget {
                detector_key: item.detector_key.clone(),
                key_id: item.key_id,
                expected_value_hmac: item.expected_value_hmac,
                mask_config: item.mask_config,
                finding_flags: effective_flags,
            });
        } else if is_ext
            && let Some(existing) = targets.iter_mut().find(|t| {
                t.detector_key == item.detector_key
                    && t.key_id == item.key_id
                    && t.expected_value_hmac == item.expected_value_hmac
            })
        {
            existing.finding_flags |= FindingFlags::EXTERNAL_ANALYZER;
        }
    }
    targets
}

fn prepare_batch_items<'a>(
    items: &[MaskItem],
    raw_ranges: &[(u64, u64)],
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> Result<Vec<PreparedItem<'a>>, MaskAbort> {
    let mut prepared = Vec::with_capacity(items.len());
    for (item, &(raw_start, raw_end)) in items.iter().zip(raw_ranges) {
        let Some(rule) = lookup_catalog_rule(catalog, &item.detector_key) else {
            return Err(MaskAbort::DetectorNotFound);
        };
        if rule.is_pcre2() {
            return Err(MaskAbort::UnsupportedDetector);
        }
        let Some(master_key) = keys.lookup_key(&item.key_id) else {
            return Err(MaskAbort::AbortedKeyUnavailable);
        };
        prepared.push(PreparedItem {
            rule,
            master_key,
            expected_value_hmac: item.expected_value_hmac,
            mask_config: item.mask_config.unwrap_or_else(|| rule.mask_default()),
            is_external_analyzer: is_external_analyzer_locator(item.finding_flags, &item.locator),
            start: raw_start,
            end: raw_end,
        });
    }
    Ok(prepared)
}

/// Returns `true` if `err` from Unix parent-directory `fsync` (`sync_all`) is benign on
/// virtual/network/read-only filesystems (`EINVAL`, `ENOSYS`, `EOPNOTSUPP`, `EROFS`).
#[must_use]
pub fn is_ignorable_dir_sync_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput
            | io::ErrorKind::Unsupported
            | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Returns `true` if `raw_os_error` matches Windows `ERROR_ACCESS_DENIED (5)` or
/// `ERROR_SHARING_VIOLATION (32)`.
#[must_use]
pub const fn is_windows_file_locked_os_error(raw_os_error: Option<i32>) -> bool {
    matches!(
        raw_os_error,
        Some(WINDOWS_ERROR_ACCESS_DENIED | WINDOWS_ERROR_SHARING_VIOLATION)
    )
}

/// Selects the Windows `OBJECT_SECURITY_INFORMATION` bitmask for `SetNamedSecurityInfoW`
/// preserving whether `SE_DACL_PROTECTED` is set on the source security descriptor.
#[must_use]
pub const fn windows_dacl_security_info(dacl_protected: bool) -> u32 {
    if dacl_protected {
        WINDOWS_DACL_SECURITY_INFORMATION | WINDOWS_PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        WINDOWS_DACL_SECURITY_INFORMATION | WINDOWS_UNPROTECTED_DACL_SECURITY_INFORMATION
    }
}

/// Extracts `SE_DACL_PROTECTED` from a Win32 `SECURITY_DESCRIPTOR_CONTROL` bitmask and
/// selects the matching `OBJECT_SECURITY_INFORMATION` bitmask.
#[must_use]
pub const fn select_dacl_security_info(sd_control: u16) -> u32 {
    windows_dacl_security_info((sd_control & WINDOWS_SE_DACL_PROTECTED) != 0)
}

/// Returns `true` if Win32 `file_attributes` has `FILE_ATTRIBUTE_READONLY` (`0x1`) set.
#[must_use]
pub const fn has_windows_readonly_attribute(file_attributes: u32) -> bool {
    (file_attributes & WINDOWS_FILE_ATTRIBUTE_READONLY) != 0
}

/// Retries a consuming `persist`-like operation up to 3 times (`25ms`, `75ms`, `150ms`)
/// when `is_retryable(&err)` returns `true`.
pub fn persist_with_retry<T, E, F, IsRetryable, Sleep>(
    mut item: T,
    mut attempt: F,
    is_retryable: IsRetryable,
    mut sleep: Sleep,
) -> Result<(), (T, E)>
where
    F: FnMut(T) -> Result<(), (T, E)>,
    IsRetryable: Fn(&E) -> bool,
    Sleep: FnMut(Duration),
{
    let mut delays = WINDOWS_PERSIST_RETRY_DELAYS_MS.iter().copied();
    loop {
        match attempt(item) {
            Ok(()) => return Ok(()),
            Err((returned_item, err)) => {
                if is_retryable(&err)
                    && let Some(delay_ms) = delays.next()
                {
                    sleep(Duration::from_millis(delay_ms));
                    item = returned_item;
                    continue;
                }
                return Err((returned_item, err));
            }
        }
    }
}

fn validate_mask_options(options: &MaskOptions<'_>) -> Result<Option<TextCodec>, MaskAbort> {
    if options.dry_run && (options.output_path.is_some() || options.backup_ext.is_some()) {
        return Err(MaskAbort::AbortedInvalidOptions(String::from(
            "dry_run cannot be used together with output_path or backup_ext",
        )));
    }
    if options.backup_ext.is_some() && options.output_path.is_some() {
        return Err(MaskAbort::AbortedInvalidOptions(String::from(
            "backup_ext cannot be used together with output_path",
        )));
    }
    if let Some(ext) = &options.backup_ext {
        if ext.is_empty() {
            return Err(MaskAbort::AbortedInvalidOptions(String::from(
                "backup_ext must not be empty",
            )));
        }
        if ext
            .as_encoded_bytes()
            .iter()
            .any(|&b| b == b'/' || b == b'\\' || b == b':' || b == 0)
        {
            return Err(MaskAbort::AbortedInvalidOptions(String::from(
                "backup_ext must not contain path separators, ':', or NUL",
            )));
        }
    }
    if let Some(label) = &options.encoding {
        let codec = TextCodec::from_label(label).ok_or_else(|| {
            MaskAbort::AbortedInvalidOptions(format!("unsupported encoding: {label}"))
        })?;
        Ok(Some(codec))
    } else {
        Ok(None)
    }
}

fn encode_masked_replacement(
    live_str: &str,
    mask_config: &MaskConfig,
    detector_key: &str,
    codec: TextCodec,
) -> Result<Vec<u8>, MaskAbort> {
    let masked = apply_mask_for_detector(live_str, mask_config, detector_key);
    codec
        .encode_str(&masked)
        .ok_or_else(|| MaskAbort::AbortedEncodingUnmappable {
            encoding: codec.canonical_name().to_string(),
            mask_char: mask_config.mask_char,
        })
}

fn verify_and_build_in_memory_replacements(
    file_bytes: &[u8],
    codec: TextCodec,
    prepared: &[PreparedItem<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<Vec<PlannedReplacement>, MaskAbort> {
    let mut saw_unverified_plugin = false;
    let mut live_values = Vec::with_capacity(prepared.len());
    for item in prepared {
        match verify_bytes_span_window(
            file_bytes,
            item.start,
            item.end,
            codec,
            item.rule,
            item.is_external_analyzer,
            custom_validator,
            &item.master_key,
            item.expected_value_hmac,
        ) {
            Ok((live_str, SpanVerifyStatus::Verified)) => {
                live_values.push(live_str);
            }
            Ok((_, SpanVerifyStatus::UnverifiedPluginError)) => {
                saw_unverified_plugin = true;
            }
            Ok((_, SpanVerifyStatus::Unverifiable)) => {
                return Err(MaskAbort::AbortedUnverifiable);
            }
            Ok((
                _,
                SpanVerifyStatus::NotAMatch
                | SpanVerifyStatus::BoundaryBroken
                | SpanVerifyStatus::ValueChanged,
            )) => return Err(MaskAbort::AbortedSourceModified),
            Err(WindowVerifyError::UnsupportedDetector) => {
                return Err(MaskAbort::UnsupportedDetector);
            }
            Err(WindowVerifyError::Io(e)) => return Err(MaskAbort::IoError(e.to_string())),
        }
    }
    if saw_unverified_plugin {
        return Err(MaskAbort::AbortedUnverifiedPlugin);
    }

    let mut replacements = Vec::with_capacity(prepared.len());
    for (item, live_str) in prepared.iter().zip(live_values) {
        let (Ok(start), Ok(end)) = (usize::try_from(item.start), usize::try_from(item.end)) else {
            return Err(MaskAbort::AbortedSourceModified);
        };
        let encoded = encode_masked_replacement(
            &live_str,
            &item.mask_config,
            item.rule.detector_key(),
            codec,
        )?;
        replacements.push(PlannedReplacement {
            start,
            end,
            replacement: encoded,
        });
    }
    Ok(replacements)
}

fn verify_and_build_streaming_replacements(
    file: &mut File,
    file_len: u64,
    codec: TextCodec,
    prepared: &[PreparedItem<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<Vec<TruncatedReplacement>, MaskAbort> {
    let mut saw_unverified_plugin = false;
    let mut live_values = Vec::with_capacity(prepared.len());
    for item in prepared {
        match verify_file_span_window(
            file,
            file_len,
            item.start,
            item.end,
            codec,
            item.rule,
            item.is_external_analyzer,
            custom_validator,
            &item.master_key,
            item.expected_value_hmac,
        ) {
            Ok((live_str, SpanVerifyStatus::Verified)) => {
                live_values.push(live_str);
            }
            Ok((_, SpanVerifyStatus::UnverifiedPluginError)) => {
                saw_unverified_plugin = true;
            }
            Ok((_, SpanVerifyStatus::Unverifiable)) => {
                return Err(MaskAbort::AbortedUnverifiable);
            }
            Ok((
                _,
                SpanVerifyStatus::NotAMatch
                | SpanVerifyStatus::BoundaryBroken
                | SpanVerifyStatus::ValueChanged,
            )) => return Err(MaskAbort::AbortedSourceModified),
            Err(WindowVerifyError::UnsupportedDetector) => {
                return Err(MaskAbort::UnsupportedDetector);
            }
            Err(WindowVerifyError::Io(e)) => return Err(MaskAbort::IoError(e.to_string())),
        }
    }
    if saw_unverified_plugin {
        return Err(MaskAbort::AbortedUnverifiedPlugin);
    }

    let mut replacements = Vec::with_capacity(prepared.len());
    for (item, live_str) in prepared.iter().zip(live_values) {
        let encoded = encode_masked_replacement(
            &live_str,
            &item.mask_config,
            item.rule.detector_key(),
            codec,
        )?;
        replacements.push(TruncatedReplacement {
            start: item.start,
            end: item.end,
            replacement: encoded,
        });
    }
    Ok(replacements)
}

fn resolve_truncated_targets<'a>(
    targets: &[TruncatedMaskTarget],
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> Result<Vec<ResolvedTruncatedTarget<'a>>, MaskAbort> {
    let mut resolved = Vec::with_capacity(targets.len());
    for t in targets {
        if t.finding_flags.contains(FindingFlags::EXTERNAL_ANALYZER) {
            return Err(MaskAbort::AbortedUnverifiable);
        }
        let Some(rule) = lookup_catalog_rule(catalog, &t.detector_key) else {
            return Err(MaskAbort::DetectorNotFound);
        };
        if rule.is_pcre2() {
            return Err(MaskAbort::UnsupportedDetector);
        }
        let Some(master_key) = keys.lookup_key(&t.key_id) else {
            return Err(MaskAbort::AbortedKeyUnavailable);
        };
        resolved.push(ResolvedTruncatedTarget {
            rule,
            master_key,
            expected_value_hmac: t.expected_value_hmac,
            mask_config: t.mask_config.unwrap_or_else(|| rule.mask_default()),
        });
    }
    Ok(resolved)
}

fn find_truncated_replacements<R: Read>(
    reader: &mut R,
    file_size: u64,
    codec: TextCodec,
    resolved_targets: &[ResolvedTruncatedTarget<'_>],
    options: &MaskOptions<'_>,
) -> Result<Vec<TruncatedReplacement>, MaskAbort> {
    let stream_targets: Vec<StreamTarget<'_>> = resolved_targets
        .iter()
        .enumerate()
        .map(|(idx, rt)| StreamTarget {
            target_index: idx,
            rule: rt.rule,
            master_key: &rt.master_key,
            expected_value_hmac: rt.expected_value_hmac,
        })
        .collect();

    let chunk_bytes = options
        .streaming_chunk_bytes
        .unwrap_or(DEFAULT_STREAMING_CHUNK_BYTES);
    let matched = stream_find_matching_spans_with_codec(
        reader,
        codec,
        &stream_targets,
        options.custom_validator,
        chunk_bytes,
    )
    .map_err(|e| MaskAbort::IoError(e.to_string()))?;

    if matched
        .iter()
        .any(|m| m.status == SpanVerifyStatus::UnverifiedPluginError)
    {
        return Err(MaskAbort::AbortedUnverifiedPlugin);
    }

    let mut replacements = Vec::with_capacity(matched.len());
    for m in matched {
        if m.start > m.end || m.end > file_size {
            return Err(MaskAbort::AbortedSourceModified);
        }
        let target = &resolved_targets[m.target_index];
        let encoded = encode_masked_replacement(
            &m.value,
            &target.mask_config,
            target.rule.detector_key(),
            codec,
        )?;
        replacements.push(TruncatedReplacement {
            start: m.start,
            end: m.end,
            replacement: encoded,
        });
    }

    Ok(replacements)
}

fn has_overlapping_u64_ranges<I>(ranges: I) -> bool
where
    I: Iterator<Item = (u64, u64)>,
{
    let mut sorted: Vec<(u64, u64)> = ranges.collect();
    if sorted.len() < 2 {
        return false;
    }
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for pair in sorted.windows(2) {
        let (s1, e1) = pair[0];
        let (s2, e2) = pair[1];
        if (s1 == e1 && s2 == e2 && s1 == s2) || (s1 < e2 && s2 < e1) {
            return true;
        }
    }
    false
}

fn apply_replacements_reverse(
    file_bytes: &mut Zeroizing<Vec<u8>>,
    replacements: &mut [PlannedReplacement],
) {
    if replacements.is_empty() {
        return;
    }
    replacements.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
    let mut out = Zeroizing::new(Vec::with_capacity(file_bytes.len()));
    let mut cursor = 0usize;
    for rep in replacements.iter() {
        out.extend_from_slice(&file_bytes[cursor..rep.start]);
        out.extend_from_slice(&rep.replacement);
        cursor = rep.end;
    }
    out.extend_from_slice(&file_bytes[cursor..]);
    *file_bytes = out;
}

fn resolve_and_open_source(
    file_path: &Path,
    is_in_place: bool,
) -> Result<(PathBuf, fs::Metadata, File), MaskAbort> {
    let resolved_path =
        fs::canonicalize(file_path).map_err(|e| MaskAbort::IoError(e.to_string()))?;

    let meta =
        fs::symlink_metadata(&resolved_path).map_err(|e| MaskAbort::IoError(e.to_string()))?;

    if !meta.is_file() {
        return Err(MaskAbort::IoError(format!(
            "target path {} is not a regular file",
            resolved_path.display()
        )));
    }

    if is_in_place {
        if is_multiply_linked_meta(&meta) {
            return Err(MaskAbort::AbortedMultiplyLinked);
        }
        if is_windows_readonly_meta(&meta) {
            return Err(MaskAbort::AbortedReadOnly);
        }
    }

    let file = File::open(&resolved_path).map_err(|e| MaskAbort::IoError(e.to_string()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;
    if !opened_meta.is_file() {
        return Err(MaskAbort::IoError(format!(
            "target path {} is not a regular file",
            resolved_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(MaskAbort::AbortedSourceModified);
        }
    }
    if is_in_place {
        match is_multiply_linked_file(&opened_meta, &file) {
            Ok(true) => return Err(MaskAbort::AbortedMultiplyLinked),
            Ok(false) => {}
            Err(e) => return Err(MaskAbort::IoError(e.to_string())),
        }
        if is_windows_readonly_meta(&opened_meta) {
            return Err(MaskAbort::AbortedReadOnly);
        }
    }

    Ok((resolved_path, opened_meta, file))
}

fn snapshot_in_memory(
    resolved_path: PathBuf,
    meta: fs::Metadata,
    mut file: File,
) -> Result<SourceSnapshot, MaskAbort> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    file.read_to_end(&mut bytes)
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;

    let fingerprint = compute_fingerprint_bytes(&meta, Some(&file), &bytes);
    drop(file);
    Ok(SourceSnapshot {
        resolved_path,
        meta,
        fingerprint,
        bytes,
    })
}

fn snapshot_streaming(
    resolved_path: PathBuf,
    meta: fs::Metadata,
    mut file: File,
) -> Result<StreamingSourceSnapshot, MaskAbort> {
    let fingerprint = compute_fingerprint_streaming(&meta, &mut file)
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;
    Ok(StreamingSourceSnapshot {
        resolved_path,
        meta,
        fingerprint,
        file,
    })
}

fn resolve_and_snapshot_streaming(
    file_path: &Path,
    is_in_place: bool,
) -> Result<StreamingSourceSnapshot, MaskAbort> {
    let (resolved_path, meta, file) = resolve_and_open_source(file_path, is_in_place)?;
    snapshot_streaming(resolved_path, meta, file)
}

fn finish_empty_target_streaming(
    snapshot: StreamingSourceSnapshot,
    is_in_place: bool,
    used_streaming_pass: bool,
    options: &MaskOptions<'_>,
) -> MaskOutcome {
    drop(snapshot.file);
    if options.dry_run {
        return finish_dry_run(
            snapshot.resolved_path,
            snapshot.fingerprint,
            is_in_place,
            0,
            used_streaming_pass,
            Vec::new(),
            options.before_commit,
        );
    }
    if is_in_place {
        return MaskOutcome::Masked {
            resolved_path: snapshot.resolved_path,
            replaced_count: 0,
            used_streaming_pass,
            new_fingerprint: snapshot.fingerprint,
            warnings: Vec::new(),
        };
    }
    commit_streaming(
        &snapshot.resolved_path,
        &snapshot.meta,
        &snapshot.fingerprint,
        &[],
        used_streaming_pass,
        options,
    )
}

fn finish_dry_run(
    resolved_path: PathBuf,
    fingerprint: SourceFingerprint,
    is_in_place: bool,
    replaced_count: usize,
    used_streaming_pass: bool,
    warnings: Vec<MaskWarning>,
    before_commit: Option<&dyn Fn(&Path)>,
) -> MaskOutcome {
    if let Err(abort) = verify_current_source_before_commit(
        &resolved_path,
        &fingerprint,
        is_in_place,
        before_commit,
    ) {
        return abort.into();
    }
    MaskOutcome::Masked {
        resolved_path,
        replaced_count,
        used_streaming_pass,
        new_fingerprint: fingerprint,
        warnings,
    }
}

fn verify_current_source_before_commit(
    resolved_path: &Path,
    snapshot_fp: &SourceFingerprint,
    is_in_place: bool,
    before_commit: Option<&dyn Fn(&Path)>,
) -> Result<File, MaskAbort> {
    if let Some(hook) = before_commit {
        hook(resolved_path);
    }

    let current_meta = match fs::symlink_metadata(resolved_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(MaskAbort::AbortedSourceModified);
        }
        Err(e) => return Err(MaskAbort::IoError(e.to_string())),
    };
    if !current_meta.is_file() {
        return Err(MaskAbort::AbortedSourceModified);
    }
    if is_in_place {
        if is_multiply_linked_meta(&current_meta) {
            return Err(MaskAbort::AbortedMultiplyLinked);
        }
        if is_windows_readonly_meta(&current_meta) {
            return Err(MaskAbort::AbortedReadOnly);
        }
    }

    let mut current_file = match File::open(resolved_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(MaskAbort::AbortedSourceModified);
        }
        Err(e) => return Err(MaskAbort::IoError(e.to_string())),
    };
    let opened_meta = current_file
        .metadata()
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;
    if !opened_meta.is_file() {
        return Err(MaskAbort::AbortedSourceModified);
    }
    if is_in_place {
        match is_multiply_linked_file(&opened_meta, &current_file) {
            Ok(true) => return Err(MaskAbort::AbortedMultiplyLinked),
            Ok(false) => {}
            Err(e) => return Err(MaskAbort::IoError(e.to_string())),
        }
        if is_windows_readonly_meta(&opened_meta) {
            return Err(MaskAbort::AbortedReadOnly);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (current_meta.dev(), current_meta.ino()) {
            return Err(MaskAbort::AbortedSourceModified);
        }
    }

    let current_fp = compute_fingerprint_streaming(&opened_meta, &mut current_file)
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;
    if current_fp != *snapshot_fp {
        return Err(MaskAbort::AbortedSourceModified);
    }

    Ok(current_file)
}

fn canonicalize_dest_path(dest_path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(dest_path) {
        return Some(canon);
    }
    let file_name = dest_path.file_name()?;
    let parent = match dest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::canonicalize(parent).ok().map(|p| p.join(file_name))
}

fn is_same_file_as_source(
    resolved_source: &Path,
    source_meta: &fs::Metadata,
    source_file: &File,
    dest_path: &Path,
) -> bool {
    if let Some(canon_dest) = canonicalize_dest_path(dest_path)
        && canon_dest == resolved_source
    {
        return true;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = source_file;
        let src_id = (source_meta.dev(), source_meta.ino());
        if let Ok(dest_meta) = fs::symlink_metadata(dest_path)
            && (dest_meta.dev(), dest_meta.ino()) == src_id
        {
            return true;
        }
        if let Ok(dest_meta) = fs::metadata(dest_path)
            && (dest_meta.dev(), dest_meta.ino()) == src_id
        {
            return true;
        }
    }

    #[cfg(windows)]
    {
        let _ = source_meta;
        if let Ok(src_info) = crate::windows_acl::get_file_information_by_handle(source_file)
            && let Ok(dest_file) = File::open(dest_path)
            && let Ok(dest_info) = crate::windows_acl::get_file_information_by_handle(&dest_file)
            && (
                src_info.volume_serial_number,
                src_info.file_index_high,
                src_info.file_index_low,
            ) == (
                dest_info.volume_serial_number,
                dest_info.file_index_high,
                dest_info.file_index_low,
            )
        {
            return true;
        }
    }

    #[cfg(not(any(unix, windows)))]
    let _ = (source_meta, source_file);

    false
}

fn check_overwrite_output_not_same_as_source(
    resolved_source: &Path,
    source_meta: &fs::Metadata,
    source_file: &File,
    options: &MaskOptions<'_>,
) -> Result<(), MaskAbort> {
    if options.overwrite_output
        && let Some(dest_path) = options.output_path.as_deref()
        && is_same_file_as_source(resolved_source, source_meta, source_file, dest_path)
    {
        return Err(MaskAbort::AbortedInvalidOptions(String::from(
            "output_path must not refer to the same file as source when overwrite_output is true",
        )));
    }
    Ok(())
}

fn preflight_commit_paths<'a>(
    resolved_source: &'a Path,
    source_meta: &fs::Metadata,
    current_file: &File,
    options: &'a MaskOptions<'_>,
) -> Result<(&'a Path, &'a Path), MaskAbort> {
    check_overwrite_output_not_same_as_source(resolved_source, source_meta, current_file, options)?;
    let (dest_path, parent_dir) =
        target_dest_and_parent(resolved_source, options.output_path.as_deref())?;
    let is_in_place = options.output_path.is_none();
    if !is_in_place && !options.overwrite_output && fs::symlink_metadata(dest_path).is_ok() {
        return Err(MaskAbort::AbortedOutputExists {
            output_path: dest_path.to_path_buf(),
        });
    }
    if is_in_place && let Some(ext) = options.backup_ext.as_deref() {
        let backup_path = build_backup_path(resolved_source, ext);
        if fs::symlink_metadata(&backup_path).is_ok() {
            return Err(MaskAbort::AbortedBackupExists { backup_path });
        }
    }
    Ok((dest_path, parent_dir))
}

fn target_dest_and_parent<'a>(
    resolved_source: &'a Path,
    output_path: Option<&'a Path>,
) -> Result<(&'a Path, &'a Path), MaskAbort> {
    if let Some(out_path) = output_path {
        let parent = match out_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        Ok((out_path, parent))
    } else {
        let Some(parent) = resolved_source.parent() else {
            return Err(MaskAbort::IoError(format!(
                "resolved path {} has no parent directory",
                resolved_source.display()
            )));
        };
        Ok((resolved_source, parent))
    }
}

fn create_prepared_temp_file(
    resolved_source: &Path,
    target_parent_dir: &Path,
    copy_dacl: bool,
) -> Result<NamedTempFile, MaskAbort> {
    let temp =
        NamedTempFile::new_in(target_parent_dir).map_err(|e| MaskAbort::IoError(e.to_string()))?;

    #[cfg(windows)]
    if copy_dacl && let Err(e) = crate::windows_acl::copy_file_dacl(resolved_source, temp.path()) {
        return Err(MaskAbort::IoError(e.to_string()));
    }
    #[cfg(not(windows))]
    let _ = (resolved_source, copy_dacl);

    Ok(temp)
}

fn build_backup_path(resolved_path: &Path, ext: &OsStr) -> PathBuf {
    let mut os = resolved_path.as_os_str().to_os_string();
    os.push(ext);
    PathBuf::from(os)
}

fn is_hard_link_unsupported_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Unsupported
            | io::ErrorKind::CrossesDevices
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
    )
}

fn create_backup_file(
    resolved_source: &Path,
    parent_dir: &Path,
    source_meta: &fs::Metadata,
    backup_ext: &OsStr,
) -> Result<PathBuf, MaskAbort> {
    let backup_path = build_backup_path(resolved_source, backup_ext);
    match fs::hard_link(resolved_source, &backup_path) {
        Ok(()) => return Ok(backup_path),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(MaskAbort::AbortedBackupExists { backup_path });
        }
        Err(e) if is_hard_link_unsupported_error(&e) => {}
        Err(e) => return Err(MaskAbort::IoError(e.to_string())),
    }

    let mut src_file =
        File::open(resolved_source).map_err(|e| MaskAbort::IoError(e.to_string()))?;
    let mut bak_temp = create_prepared_temp_file(resolved_source, parent_dir, true)?;
    io::copy(&mut src_file, bak_temp.as_file_mut())
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;
    bak_temp
        .as_file()
        .sync_all()
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;
    bak_temp
        .as_file()
        .set_permissions(source_meta.permissions())
        .map_err(|e| MaskAbort::IoError(e.to_string()))?;

    match bak_temp.persist_noclobber(&backup_path) {
        Ok(_) => Ok(backup_path),
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
            Err(MaskAbort::AbortedBackupExists { backup_path })
        }
        Err(e) => Err(MaskAbort::IoError(e.error.to_string())),
    }
}

fn is_retryable_persist_error(err: &io::Error) -> bool {
    cfg!(windows) && is_windows_file_locked_os_error(err.raw_os_error())
}

fn persist_temp_file(
    temp: NamedTempFile,
    dest_path: &Path,
    noclobber: bool,
) -> Result<(), (NamedTempFile, io::Error)> {
    if noclobber {
        temp.persist_noclobber(dest_path)
            .map(|_| ())
            .map_err(|e| (e.file, e.error))
    } else {
        temp.persist(dest_path)
            .map(|_| ())
            .map_err(|e| (e.file, e.error))
    }
}

fn apply_output_permissions(
    temp: &NamedTempFile,
    source_meta: &fs::Metadata,
    is_in_place: bool,
) -> Result<(), MaskAbort> {
    let perms = source_meta.permissions();
    #[cfg(windows)]
    if !is_in_place && perms.readonly() {
        return Ok(());
    }
    #[cfg(not(windows))]
    let _ = is_in_place;
    temp.as_file()
        .set_permissions(perms)
        .map_err(|e| MaskAbort::IoError(e.to_string()))
}

fn finalize_temp_commit(
    temp: NamedTempFile,
    parent_dir: &Path,
    resolved_source: &Path,
    dest_path: &Path,
    source_meta: &fs::Metadata,
    options: &MaskOptions<'_>,
    summary: CommitSummary,
) -> MaskOutcome {
    let is_in_place = options.output_path.is_none();
    let noclobber = !is_in_place && !options.overwrite_output;

    if let Err(e) = temp.as_file().sync_all() {
        return MaskOutcome::IoError(e.to_string());
    }

    if let Err(abort) = apply_output_permissions(&temp, source_meta, is_in_place) {
        return abort.into();
    }

    let created_backup = if is_in_place && let Some(ext) = options.backup_ext.as_deref() {
        match create_backup_file(resolved_source, parent_dir, source_meta, ext) {
            Ok(bak) => Some(bak),
            Err(abort) => return abort.into(),
        }
    } else {
        None
    };

    if let Err((returned_temp, err)) = persist_with_retry(
        temp,
        |t| persist_temp_file(t, dest_path, noclobber),
        is_retryable_persist_error,
        std::thread::sleep,
    ) {
        drop(returned_temp);
        if let Some(bak) = created_backup.as_deref() {
            let _ = fs::remove_file(bak);
        }
        if noclobber && err.kind() == io::ErrorKind::AlreadyExists {
            return MaskOutcome::AbortedOutputExists {
                output_path: dest_path.to_path_buf(),
            };
        }
        if is_retryable_persist_error(&err) {
            return MaskOutcome::AbortedFileLocked;
        }
        return MaskOutcome::IoError(err.to_string());
    }

    if let Err(e) = crate::fs_util::sync_dir(parent_dir) {
        return MaskOutcome::IoError(e.to_string());
    }

    let new_meta = match fs::symlink_metadata(dest_path) {
        Ok(m) => m,
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };

    #[cfg(windows)]
    let opened_new = File::open(dest_path).ok();
    #[cfg(not(windows))]
    let opened_new: Option<File> = None;

    let new_fingerprint = build_fingerprint(
        &new_meta,
        opened_new.as_ref(),
        summary.new_size,
        summary.new_digest,
    );

    let out_resolved_path = if is_in_place {
        dest_path.to_path_buf()
    } else {
        fs::canonicalize(dest_path).unwrap_or_else(|_| dest_path.to_path_buf())
    };
    let mut warnings = summary.warnings;
    if let Some(backup_path) = created_backup {
        warnings.push(MaskWarning::BackupContainsRawPii { backup_path });
    }

    MaskOutcome::Masked {
        resolved_path: out_resolved_path,
        replaced_count: summary.replaced_count,
        used_streaming_pass: summary.used_streaming_pass,
        new_fingerprint,
        warnings,
    }
}

fn commit_masked_bytes(
    resolved_source: &Path,
    source_meta: &fs::Metadata,
    snapshot_fp: &SourceFingerprint,
    masked_bytes: &[u8],
    replaced_count: usize,
    used_streaming_pass: bool,
    options: &MaskOptions<'_>,
) -> MaskOutcome {
    let is_in_place = options.output_path.is_none();
    let current_file = match verify_current_source_before_commit(
        resolved_source,
        snapshot_fp,
        is_in_place,
        options.before_commit,
    ) {
        Ok(f) => f,
        Err(abort) => return abort.into(),
    };
    let (dest_path, parent_dir) =
        match preflight_commit_paths(resolved_source, source_meta, &current_file, options) {
            Ok(pair) => pair,
            Err(abort) => return abort.into(),
        };
    drop(current_file);

    let mut temp = match create_prepared_temp_file(resolved_source, parent_dir, is_in_place) {
        Ok(t) => t,
        Err(abort) => return abort.into(),
    };

    if let Err(e) = temp.as_file_mut().write_all(masked_bytes) {
        return MaskOutcome::IoError(e.to_string());
    }

    let new_digest: [u8; 32] = Sha256::digest(masked_bytes).into();
    finalize_temp_commit(
        temp,
        parent_dir,
        resolved_source,
        dest_path,
        source_meta,
        options,
        CommitSummary {
            replaced_count,
            used_streaming_pass,
            new_size: masked_bytes.len() as u64,
            new_digest,
            warnings: Vec::new(),
        },
    )
}

fn commit_streaming(
    resolved_source: &Path,
    source_meta: &fs::Metadata,
    snapshot_fp: &SourceFingerprint,
    replacements: &[TruncatedReplacement],
    used_streaming_pass: bool,
    options: &MaskOptions<'_>,
) -> MaskOutcome {
    let is_in_place = options.output_path.is_none();
    let mut current_file = match verify_current_source_before_commit(
        resolved_source,
        snapshot_fp,
        is_in_place,
        options.before_commit,
    ) {
        Ok(f) => f,
        Err(abort) => return abort.into(),
    };
    if let Err(e) = current_file.seek(SeekFrom::Start(0)) {
        return MaskOutcome::IoError(e.to_string());
    }

    let (dest_path, parent_dir) =
        match preflight_commit_paths(resolved_source, source_meta, &current_file, options) {
            Ok(pair) => pair,
            Err(abort) => return abort.into(),
        };

    let mut temp = match create_prepared_temp_file(resolved_source, parent_dir, is_in_place) {
        Ok(t) => t,
        Err(abort) => return abort.into(),
    };

    let mut out_hasher = Sha256::new();
    let mut out_size = 0u64;
    let mut copy_buf = Zeroizing::new(vec![0u8; DEFAULT_STREAMING_CHUNK_BYTES]);
    let mut cursor = 0u64;
    let source_size = snapshot_fp.size_bytes;

    for rep in replacements {
        if rep.start < cursor || rep.end < rep.start || rep.end > source_size {
            return MaskOutcome::AbortedSourceModified;
        }
        let gap = rep.start - cursor;
        if gap > 0
            && let Err(abort) = copy_exact_streaming(
                &mut current_file,
                temp.as_file_mut(),
                &mut out_hasher,
                &mut copy_buf,
                gap,
                &mut out_size,
            )
        {
            return abort.into();
        }

        let rep_bytes = &rep.replacement;
        if let Err(e) = temp.as_file_mut().write_all(rep_bytes) {
            return MaskOutcome::IoError(e.to_string());
        }
        out_hasher.update(rep_bytes);
        out_size = out_size.saturating_add(rep_bytes.len() as u64);

        if rep.end > rep.start
            && let Err(e) = current_file.seek(SeekFrom::Start(rep.end))
        {
            return MaskOutcome::IoError(e.to_string());
        }
        cursor = rep.end;
    }

    if cursor < source_size
        && let Err(abort) = copy_exact_streaming(
            &mut current_file,
            temp.as_file_mut(),
            &mut out_hasher,
            &mut copy_buf,
            source_size - cursor,
            &mut out_size,
        )
    {
        return abort.into();
    }

    drop(current_file);

    let new_digest: [u8; 32] = out_hasher.finalize().into();
    finalize_temp_commit(
        temp,
        parent_dir,
        resolved_source,
        dest_path,
        source_meta,
        options,
        CommitSummary {
            replaced_count: replacements.len(),
            used_streaming_pass,
            new_size: out_size,
            new_digest,
            warnings: Vec::new(),
        },
    )
}

fn copy_exact_streaming<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    hasher: &mut Sha256,
    buf: &mut [u8],
    mut remaining: u64,
    out_bytes_written: &mut u64,
) -> Result<(), MaskAbort> {
    while remaining > 0 {
        let want = usize::try_from(remaining)
            .unwrap_or(buf.len())
            .min(buf.len());
        match reader.read(&mut buf[..want]) {
            Ok(0) => return Err(MaskAbort::AbortedSourceModified),
            Ok(n) => {
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| MaskAbort::IoError(e.to_string()))?;
                hasher.update(&buf[..n]);
                let n_u64 = n as u64;
                remaining -= n_u64;
                *out_bytes_written = out_bytes_written.saturating_add(n_u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(MaskAbort::IoError(e.to_string())),
        }
    }
    Ok(())
}

fn hash_written_temp_file(file: &mut File) -> io::Result<(u64, [u8; 32])> {
    file.flush()?;
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; DEFAULT_STREAMING_CHUNK_BYTES]);
    let mut total = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((total, hasher.finalize().into()))
}

fn compute_fingerprint_bytes(
    meta: &fs::Metadata,
    file: Option<&File>,
    bytes: &[u8],
) -> SourceFingerprint {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    build_fingerprint(meta, file, bytes.len() as u64, digest)
}

fn compute_fingerprint_streaming(
    meta: &fs::Metadata,
    file: &mut File,
) -> io::Result<SourceFingerprint> {
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; DEFAULT_STREAMING_CHUNK_BYTES]);
    let mut size_bytes = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                size_bytes = size_bytes.saturating_add(n as u64);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(build_fingerprint(meta, Some(file), size_bytes, digest))
}

fn build_fingerprint(
    meta: &fs::Metadata,
    file: Option<&File>,
    size_bytes: u64,
    digest: [u8; 32],
) -> SourceFingerprint {
    let mtime_ns =
        meta.modified()
            .ok()
            .and_then(|t| match t.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => i64::try_from(d.as_nanos()).ok(),
                Err(e) => i64::try_from(e.duration().as_nanos()).ok().map(|v| -v),
            });

    #[cfg(unix)]
    let etag_or_inode = {
        use std::os::unix::fs::MetadataExt;
        let _ = file;
        Some(format!("{}:{}", meta.dev(), meta.ino()))
    };
    #[cfg(windows)]
    let etag_or_inode = {
        let _ = meta;
        file.and_then(|f| crate::windows_acl::get_file_information_by_handle(f).ok())
            .map(|info| {
                let file_id =
                    (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
                format!("{}:{file_id}", info.volume_serial_number)
            })
    };
    #[cfg(not(any(unix, windows)))]
    let etag_or_inode = {
        let _ = (meta, file);
        None
    };

    SourceFingerprint {
        size_bytes,
        mtime_ns,
        etag_or_inode,
        content_sha256: Some(digest),
    }
}

#[cfg(unix)]
fn is_multiply_linked_meta(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() > 1
}

#[cfg(not(unix))]
fn is_multiply_linked_meta(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn is_multiply_linked_file(meta: &fs::Metadata, _file: &File) -> io::Result<bool> {
    Ok(is_multiply_linked_meta(meta))
}

#[cfg(windows)]
fn is_multiply_linked_file(_meta: &fs::Metadata, file: &File) -> io::Result<bool> {
    Ok(crate::windows_acl::get_file_information_by_handle(file)?.n_number_of_links > 1)
}

#[cfg(not(any(unix, windows)))]
fn is_multiply_linked_file(_meta: &fs::Metadata, _file: &File) -> io::Result<bool> {
    Ok(false)
}

#[cfg(windows)]
fn is_windows_readonly_meta(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    has_windows_readonly_attribute(meta.file_attributes())
}

#[cfg(not(windows))]
const fn is_windows_readonly_meta(_meta: &fs::Metadata) -> bool {
    false
}

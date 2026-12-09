//! Transactional single and batch file masker with TOCTOU fingerprint guard and atomic commit.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use ads_mask::{MaskConfig, mask_str};
use ads_pack::Detector;
use ads_types::{Hmac256, Locator, ObjectFlags, SourceFingerprint};
use ads_validate::{CustomValidator, DictionaryProvider};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::key::{KeyLookup, LedgerMasterKey};
use crate::verify::{
    DEFAULT_STREAMING_CHUNK_BYTES, DetectorCatalog, SpanVerifyStatus, StreamTarget,
    extract_flat_file_range, stream_find_matching_spans, verify_live_span,
};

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
        }
    }

    /// Sets an explicit [`MaskConfig`] override for this item.
    #[must_use]
    pub const fn with_mask_config(mut self, mask_config: MaskConfig) -> Self {
        self.mask_config = Some(mask_config);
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
        }
    }

    /// Sets an explicit [`MaskConfig`] override.
    #[must_use]
    pub const fn with_mask_config(mut self, mask_config: MaskConfig) -> Self {
        self.mask_config = Some(mask_config);
        self
    }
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
}

impl fmt::Debug for MaskOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaskOptions")
            .field("object_flags", &self.object_flags)
            .field("has_custom_validator", &self.custom_validator.is_some())
            .field("has_before_commit_hook", &self.before_commit.is_some())
            .field("streaming_chunk_bytes", &self.streaming_chunk_bytes)
            .finish()
    }
}

/// Outcome of an atomic [`TransactionalMasker`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Filesystem I/O failure.
    IoError(String),
}

struct PreparedItem<'a> {
    detector: &'a Detector,
    dictionaries: Option<&'a dyn DictionaryProvider>,
    master_key: LedgerMasterKey,
    expected_value_hmac: Hmac256,
    mask_config: MaskConfig,
    start: usize,
    end: usize,
}

struct ResolvedTruncatedTarget<'a> {
    detector: &'a Detector,
    dictionaries: Option<&'a dyn DictionaryProvider>,
    master_key: LedgerMasterKey,
    expected_value_hmac: Hmac256,
    mask_config: MaskConfig,
}

struct PlannedReplacement {
    start: usize,
    end: usize,
    replacement: String,
}

struct SourceSnapshot {
    resolved_path: PathBuf,
    meta: fs::Metadata,
    fingerprint: SourceFingerprint,
    bytes: Zeroizing<Vec<u8>>,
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
            Err(outcome) => return outcome,
        };

        // Step (a): Resolve symlinks, enforce nlink == 1, read bytes and snapshot SourceFingerprint.
        let mut snapshot = match resolve_and_snapshot_source(file_path) {
            Ok(s) => s,
            Err(outcome) => return outcome,
        };

        if prepared.is_empty() {
            return MaskOutcome::Masked {
                resolved_path: snapshot.resolved_path,
                replaced_count: 0,
                used_streaming_pass: false,
                new_fingerprint: snapshot.fingerprint,
            };
        }

        // Step (c): Live 4-step verification on all items (all-or-nothing).
        if let Err(outcome) =
            verify_batch_items(&snapshot.bytes, &prepared, options.custom_validator)
        {
            return outcome;
        }

        // Step (d): Build masked replacements from live bytes and apply in reverse byte offset order.
        let mut replacements = match build_batch_replacements(&snapshot.bytes, &prepared) {
            Ok(r) => r,
            Err(outcome) => return outcome,
        };
        apply_replacements_reverse(&mut snapshot.bytes, &mut replacements);

        // Step (e): Optional test hook + re-verify SourceFingerprint + atomic temp-file commit.
        commit_masked_bytes(
            &snapshot.resolved_path,
            &snapshot.meta,
            &snapshot.fingerprint,
            &snapshot.bytes,
            replacements.len(),
            false,
            options.before_commit,
        )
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
        let resolved_targets = match resolve_truncated_targets(targets, catalog, keys) {
            Ok(t) => t,
            Err(outcome) => return outcome,
        };

        let mut snapshot = match resolve_and_snapshot_source(file_path) {
            Ok(s) => s,
            Err(outcome) => return outcome,
        };

        if resolved_targets.is_empty() {
            return MaskOutcome::Masked {
                resolved_path: snapshot.resolved_path,
                replaced_count: 0,
                used_streaming_pass: true,
                new_fingerprint: snapshot.fingerprint,
            };
        }

        let mut replacements =
            match find_truncated_replacements(&snapshot.bytes, &resolved_targets, options) {
                Ok(r) => r,
                Err(outcome) => return outcome,
            };

        if replacements.is_empty() {
            return MaskOutcome::Masked {
                resolved_path: snapshot.resolved_path,
                replaced_count: 0,
                used_streaming_pass: true,
                new_fingerprint: snapshot.fingerprint,
            };
        }

        apply_replacements_reverse(&mut snapshot.bytes, &mut replacements);

        commit_masked_bytes(
            &snapshot.resolved_path,
            &snapshot.meta,
            &snapshot.fingerprint,
            &snapshot.bytes,
            replacements.len(),
            true,
            options.before_commit,
        )
    }
}

fn collect_unique_truncated_targets(items: &[MaskItem]) -> Vec<TruncatedMaskTarget> {
    let mut targets: Vec<TruncatedMaskTarget> = Vec::new();
    for item in items {
        let already_present = targets.iter().any(|t| {
            t.detector_key == item.detector_key
                && t.key_id == item.key_id
                && t.expected_value_hmac == item.expected_value_hmac
        });
        if !already_present {
            targets.push(TruncatedMaskTarget {
                detector_key: item.detector_key.clone(),
                key_id: item.key_id,
                expected_value_hmac: item.expected_value_hmac,
                mask_config: item.mask_config,
            });
        }
    }
    targets
}

fn prepare_batch_items<'a>(
    items: &[MaskItem],
    raw_ranges: &[(u64, u64)],
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> Result<Vec<PreparedItem<'a>>, MaskOutcome> {
    let mut prepared = Vec::with_capacity(items.len());
    for (item, &(raw_start, raw_end)) in items.iter().zip(raw_ranges) {
        let Some((detector, dictionaries)) = catalog.get_detector(&item.detector_key) else {
            return Err(MaskOutcome::DetectorNotFound);
        };
        if detector.pattern.is_pcre2() {
            return Err(MaskOutcome::UnsupportedDetector);
        }
        let Some(master_key) = keys.lookup_key(&item.key_id) else {
            return Err(MaskOutcome::AbortedKeyUnavailable);
        };
        let (Ok(start), Ok(end)) = (usize::try_from(raw_start), usize::try_from(raw_end)) else {
            return Err(MaskOutcome::AbortedSourceModified);
        };
        prepared.push(PreparedItem {
            detector,
            dictionaries,
            master_key,
            expected_value_hmac: item.expected_value_hmac,
            mask_config: item.mask_config.unwrap_or(detector.mask_default),
            start,
            end,
        });
    }
    Ok(prepared)
}

fn verify_batch_items(
    file_bytes: &[u8],
    prepared: &[PreparedItem<'_>],
    custom_validator: Option<&dyn CustomValidator>,
) -> Result<(), MaskOutcome> {
    let mut saw_unverified_plugin = false;
    for item in prepared {
        match verify_live_span(
            file_bytes,
            item.start..item.end,
            item.detector,
            item.dictionaries,
            custom_validator,
            &item.master_key,
            item.expected_value_hmac,
        ) {
            Ok(SpanVerifyStatus::Verified) => {}
            Ok(SpanVerifyStatus::UnverifiedPluginError) => {
                saw_unverified_plugin = true;
            }
            Ok(
                SpanVerifyStatus::NotAMatch
                | SpanVerifyStatus::BoundaryBroken
                | SpanVerifyStatus::ValueChanged,
            ) => return Err(MaskOutcome::AbortedSourceModified),
            Err(_) => return Err(MaskOutcome::UnsupportedDetector),
        }
    }
    if saw_unverified_plugin {
        return Err(MaskOutcome::AbortedUnverifiedPlugin);
    }
    Ok(())
}

fn build_batch_replacements(
    file_bytes: &[u8],
    prepared: &[PreparedItem<'_>],
) -> Result<Vec<PlannedReplacement>, MaskOutcome> {
    let mut replacements = Vec::with_capacity(prepared.len());
    for item in prepared {
        let Ok(live_str) = std::str::from_utf8(&file_bytes[item.start..item.end]) else {
            return Err(MaskOutcome::AbortedSourceModified);
        };
        replacements.push(PlannedReplacement {
            start: item.start,
            end: item.end,
            replacement: mask_str(live_str, &item.mask_config),
        });
    }
    Ok(replacements)
}

fn resolve_truncated_targets<'a>(
    targets: &[TruncatedMaskTarget],
    catalog: &'a dyn DetectorCatalog,
    keys: &dyn KeyLookup,
) -> Result<Vec<ResolvedTruncatedTarget<'a>>, MaskOutcome> {
    let mut resolved = Vec::with_capacity(targets.len());
    for t in targets {
        let Some((detector, dictionaries)) = catalog.get_detector(&t.detector_key) else {
            return Err(MaskOutcome::DetectorNotFound);
        };
        if detector.pattern.is_pcre2() {
            return Err(MaskOutcome::UnsupportedDetector);
        }
        let Some(master_key) = keys.lookup_key(&t.key_id) else {
            return Err(MaskOutcome::AbortedKeyUnavailable);
        };
        resolved.push(ResolvedTruncatedTarget {
            detector,
            dictionaries,
            master_key,
            expected_value_hmac: t.expected_value_hmac,
            mask_config: t.mask_config.unwrap_or(detector.mask_default),
        });
    }
    Ok(resolved)
}

fn find_truncated_replacements(
    snapshot_bytes: &[u8],
    resolved_targets: &[ResolvedTruncatedTarget<'_>],
    options: &MaskOptions<'_>,
) -> Result<Vec<PlannedReplacement>, MaskOutcome> {
    let stream_targets: Vec<StreamTarget<'_>> = resolved_targets
        .iter()
        .enumerate()
        .filter_map(|(idx, rt)| {
            rt.detector.pattern.as_linear().map(|linear| StreamTarget {
                target_index: idx,
                detector: rt.detector,
                linear,
                dictionaries: rt.dictionaries,
                master_key: &rt.master_key,
                expected_value_hmac: rt.expected_value_hmac,
            })
        })
        .collect();

    let mut cursor = io::Cursor::new(snapshot_bytes);
    let chunk_bytes = options
        .streaming_chunk_bytes
        .unwrap_or(DEFAULT_STREAMING_CHUNK_BYTES);
    let matched = stream_find_matching_spans(
        &mut cursor,
        &stream_targets,
        options.custom_validator,
        chunk_bytes,
    )
    .map_err(|e| MaskOutcome::IoError(e.to_string()))?;

    if matched
        .iter()
        .any(|m| m.status == SpanVerifyStatus::UnverifiedPluginError)
    {
        return Err(MaskOutcome::AbortedUnverifiedPlugin);
    }

    let mut replacements = Vec::with_capacity(matched.len());
    for m in matched {
        let (Ok(start), Ok(end)) = (usize::try_from(m.start), usize::try_from(m.end)) else {
            return Err(MaskOutcome::AbortedSourceModified);
        };
        if start > end || end > snapshot_bytes.len() {
            return Err(MaskOutcome::AbortedSourceModified);
        }
        let mask_cfg = resolved_targets[m.target_index].mask_config;
        replacements.push(PlannedReplacement {
            start,
            end,
            replacement: mask_str(&m.value, &mask_cfg),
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
        out.extend_from_slice(rep.replacement.as_bytes());
        cursor = rep.end;
    }
    out.extend_from_slice(&file_bytes[cursor..]);
    *file_bytes = out;
}

fn resolve_and_snapshot_source(file_path: &Path) -> Result<SourceSnapshot, MaskOutcome> {
    let resolved_path =
        fs::canonicalize(file_path).map_err(|e| MaskOutcome::IoError(e.to_string()))?;

    let meta =
        fs::symlink_metadata(&resolved_path).map_err(|e| MaskOutcome::IoError(e.to_string()))?;

    if !meta.is_file() {
        return Err(MaskOutcome::IoError(format!(
            "target path {} is not a regular file",
            resolved_path.display()
        )));
    }

    if is_multiply_linked(&meta) {
        return Err(MaskOutcome::AbortedMultiplyLinked);
    }

    let mut file = File::open(&resolved_path).map_err(|e| MaskOutcome::IoError(e.to_string()))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    file.read_to_end(&mut bytes)
        .map_err(|e| MaskOutcome::IoError(e.to_string()))?;

    let fingerprint = compute_fingerprint(&meta, &bytes);
    Ok(SourceSnapshot {
        resolved_path,
        meta,
        fingerprint,
        bytes,
    })
}

fn commit_masked_bytes(
    resolved_path: &Path,
    source_meta: &fs::Metadata,
    snapshot_fp: &SourceFingerprint,
    masked_bytes: &[u8],
    replaced_count: usize,
    used_streaming_pass: bool,
    before_commit: Option<&dyn Fn(&Path)>,
) -> MaskOutcome {
    if let Some(hook) = before_commit {
        hook(resolved_path);
    }

    let current_meta = match fs::symlink_metadata(resolved_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return MaskOutcome::AbortedSourceModified;
        }
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };
    if !current_meta.is_file() {
        return MaskOutcome::AbortedSourceModified;
    }
    if is_multiply_linked(&current_meta) {
        return MaskOutcome::AbortedMultiplyLinked;
    }

    let mut current_file = match File::open(resolved_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return MaskOutcome::AbortedSourceModified;
        }
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };
    let opened_meta = match current_file.metadata() {
        Ok(m) => m,
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };
    if !opened_meta.is_file() {
        return MaskOutcome::AbortedSourceModified;
    }
    if is_multiply_linked(&opened_meta) {
        return MaskOutcome::AbortedMultiplyLinked;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (current_meta.dev(), current_meta.ino()) {
            return MaskOutcome::AbortedSourceModified;
        }
    }

    let mut current_bytes = Zeroizing::new(Vec::new());
    if let Err(e) = current_file.read_to_end(&mut current_bytes) {
        return MaskOutcome::IoError(e.to_string());
    }
    let current_fp = compute_fingerprint(&opened_meta, &current_bytes);
    if current_fp != *snapshot_fp {
        return MaskOutcome::AbortedSourceModified;
    }

    let Some(parent_dir) = resolved_path.parent() else {
        return MaskOutcome::IoError(format!(
            "resolved path {} has no parent directory",
            resolved_path.display()
        ));
    };

    let mut temp = match NamedTempFile::new_in(parent_dir) {
        Ok(t) => t,
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };

    if let Err(e) = temp.as_file_mut().write_all(masked_bytes) {
        return MaskOutcome::IoError(e.to_string());
    }

    if let Err(e) = temp.as_file().set_permissions(source_meta.permissions()) {
        return MaskOutcome::IoError(e.to_string());
    }

    #[cfg(windows)]
    if let Err(e) = crate::windows_acl::copy_file_dacl(resolved_path, temp.path()) {
        return MaskOutcome::IoError(e.to_string());
    }

    if let Err(e) = temp.as_file().sync_all() {
        return MaskOutcome::IoError(e.to_string());
    }

    if let Err(e) = temp.persist(resolved_path) {
        return MaskOutcome::IoError(e.error.to_string());
    }

    #[cfg(unix)]
    if let Err(e) = File::open(parent_dir).and_then(|dir| dir.sync_all()) {
        return MaskOutcome::IoError(e.to_string());
    }

    let new_meta = match fs::symlink_metadata(resolved_path) {
        Ok(m) => m,
        Err(e) => return MaskOutcome::IoError(e.to_string()),
    };
    let new_fingerprint = compute_fingerprint(&new_meta, masked_bytes);

    MaskOutcome::Masked {
        resolved_path: resolved_path.to_path_buf(),
        replaced_count,
        used_streaming_pass,
        new_fingerprint,
    }
}

fn compute_fingerprint(meta: &fs::Metadata, bytes: &[u8]) -> SourceFingerprint {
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
        Some(format!("{}:{}", meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let etag_or_inode = None;

    let digest: [u8; 32] = Sha256::digest(bytes).into();
    SourceFingerprint {
        size_bytes: bytes.len() as u64,
        mtime_ns,
        etag_or_inode,
        content_sha256: Some(digest),
    }
}

#[cfg(unix)]
fn is_multiply_linked(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() > 1
}

#[cfg(not(unix))]
fn is_multiply_linked(_meta: &fs::Metadata) -> bool {
    false
}

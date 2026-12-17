//! Pure-Rust streaming `7z` container extractor (`builtin.sevenz`) backed by `sevenz-rust2`,
//! with strict pre-commit encryption preflight, `Sequential` -> `RandomAccess` promotion,
//! `QuotaLimitedReader` anti-bomb protection (including solid blocks), and `UnsafeArchivePath` rejection.

use std::borrow::Cow;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_sink::{SkipReason, StructuralUnit};
use ads_types::LocatorSegment;
use sevenz_rust2::{
    Archive, ArchiveReader, BlockDecoder, EncoderMethod, Error as SevenzError, Password,
};

use crate::archive::{
    CONTAINER_PROBE_PRIORITY, ContainerQuotaState, QuotaLimitedReader, QuotaTripwire,
    acquire_root_admission_if_needed, materialize_child_stream, materialize_zip_source,
    validate_safe_archive_entry_path,
};
use crate::context::{CancelToken, ExtractContext};
use crate::contracts::{
    ChildStreamData, ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities,
    ExtractorTier, FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, RandomAccessSource};
use crate::structured::{ext_matches, mime_matches};

const SEVENZ_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const SEVENZ_EXTENSIONS: &[&str] = &["7z"];
const SEVENZ_MIMES: &[&str] = &["application/x-7z-compressed"];

/// Returns `true` if `head` starts with the 6-byte 7z signature (`37 7A BC AF 27 1C`).
#[inline]
#[must_use]
pub(crate) fn is_7z_magic(head: &[u8]) -> bool {
    head.starts_with(&SEVENZ_MAGIC)
}

/// Pure-Rust `7z` container extractor (`builtin.sevenz`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SevenzExtractor;

impl SevenzExtractor {
    /// Creates a new [`SevenzExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for SevenzExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.sevenz", "7z", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_requires_random_access(true)
            .with_extensions(SEVENZ_EXTENSIONS.iter().copied())
            .with_mime_types(SEVENZ_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if is_7z_magic(info.head) {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), SEVENZ_EXTENSIONS)
            || mime_matches(info.mime_hint, SEVENZ_MIMES)
        {
            return ProbeMatch::ExtensionOnly;
        }
        ProbeMatch::None
    }

    #[allow(clippy::too_many_lines)]
    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        ctx.check_cancelled()?;
        let _admission_permit = acquire_root_admission_if_needed(ctx)?;
        let quota = ContainerQuotaState::from_context(ctx)?;

        let source = materialize_zip_source(input, ctx)?;
        let counting = SeekableCountingSource::new(
            Arc::clone(&source),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
        );
        let counter = counting.counter();
        let io_error = counting.io_error();

        let mut reader = match ArchiveReader::new(counting, Password::empty()) {
            Ok(r) => r,
            Err(SevenzError::PasswordRequired | SevenzError::MaybeBadPassword(_)) => {
                return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
            }
            Err(err) => {
                return Err(classify_sevenz_error(err, ctx, &quota.tripwire, &io_error));
            }
        };

        // Strict pre-commit encryption preflight: if ANY block/entry uses AES256, skip as Encrypted
        // BEFORE `emitter.mark_committed()` so no partial findings are ever committed.
        if archive_has_encrypted_entries(reader.archive()) {
            return Ok(ExtractOutcome::Skipped(SkipReason::Encrypted));
        }

        // Preflight entry path safety before committing: reject traversal, absolute, or drive paths.
        for entry in &reader.archive().files {
            if entry.is_directory() {
                continue;
            }
            if let Err(msg) = validate_safe_archive_entry_path(entry.name()) {
                return Err(ExtractError::Corrupt(format!("UnsafeArchivePath: {msg}")));
            }
        }

        let total_files = u64::try_from(
            reader
                .archive()
                .files
                .iter()
                .filter(|e| !e.is_directory())
                .count(),
        )
        .unwrap_or(u64::MAX);

        emitter.mark_committed()?;
        emitter.emit(ExtractEvent::Progress {
            scanned_bytes_delta: 0,
            structural: Some((StructuralUnit::Entries, 0, Some(total_files))),
        })?;

        let mut processed = 0u64;
        let mut last_reported_compressed = counter.load(Ordering::Relaxed);
        let mut callback_err: Option<ExtractError> = None;

        let res = reader.for_each_entries(|entry, entry_reader| {
            if callback_err.is_some() {
                return Err(SevenzError::Other(Cow::Borrowed("aborted")));
            }
            if let Err(err) = ctx.check_cancelled() {
                callback_err = Some(err);
                return Err(SevenzError::Other(Cow::Borrowed("aborted")));
            }
            if let Err(err) = quota.tripwire.check() {
                callback_err = Some(err);
                return Err(SevenzError::Other(Cow::Borrowed("aborted")));
            }
            if entry.is_directory() {
                return Ok(true);
            }

            let entry_name = entry.name().to_owned();
            if let Err(msg) = validate_safe_archive_entry_path(&entry_name) {
                callback_err = Some(ExtractError::Corrupt(format!("UnsafeArchivePath: {msg}")));
                return Err(SevenzError::Other(Cow::Borrowed("aborted")));
            }

            let init_compressed = counter.load(Ordering::Relaxed);
            let mut guarded = QuotaLimitedReader::new(
                entry_reader,
                Arc::clone(&counter),
                init_compressed,
                ctx.depth,
                Arc::clone(&quota.session),
                quota.local_session(),
                Arc::clone(&quota.tripwire),
                ctx.cancel,
                Some(Arc::clone(&io_error)),
            );

            let child_data = match materialize_child_stream(&mut guarded, Some(entry.size), ctx) {
                Ok(d) => d,
                Err(err) => {
                    callback_err = Some(err);
                    return Err(SevenzError::Other(Cow::Borrowed("aborted")));
                }
            };

            processed = processed.saturating_add(1);
            let cur_compressed = counter.load(Ordering::Relaxed);
            let delta = cur_compressed.saturating_sub(last_reported_compressed);
            last_reported_compressed = cur_compressed;

            if let Err(err) = emitter.emit(ExtractEvent::ChildStream {
                entry_path: entry_name.clone(),
                data: child_data,
                known_len: Some(entry.size),
                locator_segment: LocatorSegment::ArchiveEntry { path: entry_name },
            }) {
                callback_err = Some(err);
                return Err(SevenzError::Other(Cow::Borrowed("aborted")));
            }
            if let Err(err) = emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: delta,
                structural: Some((StructuralUnit::Entries, processed, Some(total_files))),
            }) {
                callback_err = Some(err);
                return Err(SevenzError::Other(Cow::Borrowed("aborted")));
            }
            Ok(true)
        });

        if let Some(err) = callback_err {
            return Err(err);
        }
        if let Err(err) = res {
            return Err(classify_sevenz_error(err, ctx, &quota.tripwire, &io_error));
        }

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

/// Extracts a single entry by path from a `.7z` [`RandomAccessSource`] for read-only Reveal,
/// enforcing `validate_safe_archive_entry_path`, encryption checks, and `ContainerQuotaState`.
#[allow(clippy::too_many_lines)]
pub(crate) fn extract_7z_entry_by_name(
    source: &Arc<dyn RandomAccessSource>,
    target_entry: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    if let Err(msg) = validate_safe_archive_entry_path(target_entry) {
        return Err(ExtractError::Corrupt(format!("UnsafeArchivePath: {msg}")));
    }

    let mut counting =
        SeekableCountingSource::new(Arc::clone(source), Arc::clone(&quota.tripwire), ctx.cancel);
    let counter = counting.counter();
    let io_error = counting.io_error();
    let password = Password::empty();

    let archive = Archive::read(&mut counting, &password)
        .map_err(|err| classify_sevenz_error(err, ctx, &quota.tripwire, &io_error))?;

    if archive_has_encrypted_entries(&archive) {
        return Err(ExtractError::Corrupt(String::from(
            "7z archive is encrypted",
        )));
    }

    let Some(file_index) = archive
        .files
        .iter()
        .position(|entry| !entry.is_directory() && entry.name() == target_entry)
    else {
        return Err(ExtractError::Corrupt(format!(
            "7z archive entry not found: {target_entry}"
        )));
    };

    let Some(block_index) = archive
        .stream_map
        .file_block_index
        .get(file_index)
        .copied()
        .flatten()
    else {
        return Ok(Arc::new(Vec::<u8>::new()));
    };

    let target_file_ptr = std::ptr::from_ref(&archive.files[file_index]);
    let mut found: Option<Arc<dyn RandomAccessSource>> = None;
    let mut callback_err: Option<ExtractError> = None;

    let decoder = BlockDecoder::new(1, block_index, &archive, &password, &mut counting);
    let res = decoder.for_each_entries(&mut |entry, entry_reader| {
        if found.is_some() || callback_err.is_some() {
            return Err(SevenzError::Other(Cow::Borrowed("stop")));
        }
        if let Err(err) = ctx.check_cancelled() {
            callback_err = Some(err);
            return Err(SevenzError::Other(Cow::Borrowed("stop")));
        }
        if let Err(err) = quota.tripwire.check() {
            callback_err = Some(err);
            return Err(SevenzError::Other(Cow::Borrowed("stop")));
        }
        if entry.is_directory() {
            return Ok(true);
        }

        let init_compressed = counter.load(Ordering::Relaxed);
        let mut guarded = QuotaLimitedReader::new(
            entry_reader,
            Arc::clone(&counter),
            init_compressed,
            ctx.depth,
            Arc::clone(&quota.session),
            quota.local_session(),
            Arc::clone(&quota.tripwire),
            ctx.cancel,
            Some(Arc::clone(&io_error)),
        );

        if std::ptr::eq(entry, target_file_ptr) {
            match materialize_child_stream(&mut guarded, Some(entry.size), ctx) {
                Ok(data) => {
                    found = Some(match data {
                        ChildStreamData::RandomAccess(ra) => ra,
                        ChildStreamData::Bytes(b) => Arc::new(b),
                        ChildStreamData::Reader(_) => unreachable!(),
                    });
                }
                Err(err) => {
                    callback_err = Some(err);
                }
            }
            return Err(SevenzError::Other(Cow::Borrowed("stop")));
        }

        // Drain non-target entries in solid blocks under quota so solid decompression stays aligned.
        let mut drain_buf = [0u8; 16 * 1024];
        loop {
            match guarded.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    callback_err = Some(guarded.classify_error(&err));
                    return Err(SevenzError::Other(Cow::Borrowed("stop")));
                }
            }
        }
        Ok(true)
    });

    if let Some(err) = callback_err {
        return Err(err);
    }
    if let Some(src) = found {
        return Ok(src);
    }
    if let Err(err) = res {
        return Err(classify_sevenz_error(err, ctx, &quota.tripwire, &io_error));
    }

    Err(ExtractError::Corrupt(format!(
        "7z archive entry not found: {target_entry}"
    )))
}

fn archive_has_encrypted_entries(archive: &sevenz_rust2::Archive) -> bool {
    let aes_id = EncoderMethod::AES256_SHA256.id();
    archive.blocks.iter().any(|block| {
        block
            .coders
            .iter()
            .any(|coder| coder.encoder_method_id() == aes_id)
    })
}

fn classify_sevenz_error(
    err: SevenzError,
    ctx: &ExtractContext<'_>,
    tripwire: &QuotaTripwire,
    io_error: &Mutex<Option<ExtractError>>,
) -> ExtractError {
    if ctx.is_cancelled() {
        return ExtractError::Cancelled;
    }
    if let Err(quota_err) = tripwire.check() {
        return quota_err;
    }
    if let Some(recorded) = io_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        return recorded;
    }
    match err {
        SevenzError::Io(io_err, _) => ExtractError::Corrupt(io_err.to_string()),
        other => ExtractError::Corrupt(other.to_string()),
    }
}

struct SeekableCountingSource<'a> {
    source: Arc<dyn RandomAccessSource>,
    pos: u64,
    len: u64,
    counter: Arc<AtomicU64>,
    tripwire: Arc<QuotaTripwire>,
    cancel: Option<CancelToken<'a>>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
}

impl<'a> SeekableCountingSource<'a> {
    fn new(
        source: Arc<dyn RandomAccessSource>,
        tripwire: Arc<QuotaTripwire>,
        cancel: Option<CancelToken<'a>>,
    ) -> Self {
        let len = source.len();
        Self {
            source,
            pos: 0,
            len,
            counter: Arc::new(AtomicU64::new(0)),
            tripwire,
            cancel,
            io_error: Arc::new(Mutex::new(None)),
        }
    }

    fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.counter)
    }

    fn io_error(&self) -> Arc<Mutex<Option<ExtractError>>> {
        Arc::clone(&self.io_error)
    }
}

impl Read for SeekableCountingSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(io::Error::other("extraction cancelled"));
        }
        if self.tripwire.is_triggered() {
            return Err(io::Error::other("archive quota exceeded"));
        }
        if buf.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        match self.source.read_at(self.pos, buf) {
            Ok(n) => {
                let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                self.pos = self.pos.saturating_add(n_u64);
                if n > 0 {
                    self.counter.fetch_add(n_u64, Ordering::Relaxed);
                }
                Ok(n)
            }
            Err(err) => {
                if err.kind() != io::ErrorKind::Interrupted {
                    let mut guard = self.io_error.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(ExtractError::from(io::Error::new(
                            err.kind(),
                            err.to_string(),
                        )));
                    }
                }
                Err(err)
            }
        }
    }
}

impl Seek for SeekableCountingSource<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        self.pos = u64::try_from(target).unwrap_or(u64::MAX);
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ads_mem::{AntiBombLimits, MemoryGovernor, MemoryProfile, QuotaError};
    use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderConfiguration};

    use super::*;
    use crate::emitter::ExtractSink;

    #[derive(Default)]
    struct Capture7zSink {
        children: Vec<(String, Vec<u8>)>,
    }

    impl ExtractSink for Capture7zSink {
        fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
            if let ExtractEvent::ChildStream {
                entry_path, data, ..
            } = event
            {
                let bytes = match data {
                    ChildStreamData::Bytes(b) => b,
                    ChildStreamData::RandomAccess(ra) => {
                        let mut v = vec![0u8; usize::try_from(ra.len()).unwrap()];
                        ra.read_exact_at(0, &mut v).unwrap();
                        v
                    }
                    ChildStreamData::Reader(mut r) => {
                        let mut v = Vec::new();
                        r.read_to_end(&mut v).unwrap();
                        v
                    }
                };
                self.children.push((entry_path, bytes));
            }
            Ok(())
        }
    }

    fn gov() -> Arc<MemoryGovernor> {
        Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            32 * 1024 * 1024,
            None,
            1,
        ))
    }

    fn build_7z_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        let mut writer = ArchiveWriter::new(&mut cursor).unwrap();
        for &(name, data) in entries {
            let entry = ArchiveEntry::new_file(name);
            writer
                .push_archive_entry(entry, Some(Cursor::new(data)))
                .unwrap();
        }
        writer.finish().unwrap();
        cursor.into_inner()
    }

    #[test]
    fn sevenz_normal_and_sequential_stdin_promotion() {
        let data = build_7z_archive(&[
            ("hello.txt", b"secret-4111-1111"),
            ("dir/b.csv", b"a,b\n1,2\n"),
        ]);
        let ext = SevenzExtractor::new();
        assert_eq!(ext.probe(&ProbeInfo::new(&data)), ProbeMatch::Magic);

        // Sequential input (simulating stdin://-)
        let mut seq_cursor = Cursor::new(data);
        let mut input = ExtractInput::from_sequential(&mut seq_cursor, None);
        let ctx = ExtractContext::new(gov());
        let mut sink = Capture7zSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext.extract(&mut input, &ctx, &mut emitter).unwrap();
        assert!(matches!(outcome, ExtractOutcome::Completed { .. }));
        assert_eq!(sink.children.len(), 2);
        assert_eq!(sink.children[0].0, "hello.txt");
        assert_eq!(sink.children[0].1, b"secret-4111-1111");
        assert_eq!(sink.children[1].0, "dir/b.csv");
    }

    #[test]
    fn sevenz_partially_encrypted_skips_before_mark_committed() {
        let mut cursor = Cursor::new(Vec::new());
        let mut writer = ArchiveWriter::new(&mut cursor).unwrap();
        // First entry: plaintext (unencrypted)
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("plain.txt"),
                Some(Cursor::new(b"plaintext-before-encrypted".as_slice())),
            )
            .unwrap();
        // Second entry: encrypted with AES256 (header itself stays unencrypted)
        writer.set_content_methods(vec![
            EncoderConfiguration::new(EncoderMethod::AES256_SHA256)
                .with_options(AesEncoderOptions::new(Password::from("secret")).into()),
            EncoderConfiguration::new(EncoderMethod::LZMA2)
                .with_options(Lzma2Options::from_level(1).into()),
        ]);
        writer
            .push_archive_entry(
                ArchiveEntry::new_file("locked.txt"),
                Some(Cursor::new(b"locked-secret".as_slice())),
            )
            .unwrap();
        writer.finish().unwrap();
        let archive_bytes = cursor.into_inner();

        let ext = SevenzExtractor::new();
        let ctx = ExtractContext::new(gov());
        let mut sink = Capture7zSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let outcome = ext
            .extract(
                &mut ExtractInput::from_slice(&archive_bytes),
                &ctx,
                &mut emitter,
            )
            .unwrap();
        assert_eq!(outcome, ExtractOutcome::Skipped(SkipReason::Encrypted));
        assert!(!emitter.is_committed());
        assert_eq!(sink.children.len(), 0);
    }

    #[test]
    fn sevenz_bomb_triggers_archive_bomb_suspected() {
        // 2 MiB of zeros compresses to ~100 bytes in LZMA2 (ratio > 10,000x)
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let archive_bytes = build_7z_archive(&[("bomb.txt", &zeros)]);

        let limits = AntiBombLimits {
            max_expansion_ratio: 100,
            min_ratio_check_bytes: 64 * 1024,
            max_expanded_bytes: 16 * 1024 * 1024,
            ..AntiBombLimits::default()
        };
        let ext = SevenzExtractor::new();
        let ctx = ExtractContext::new(gov()).with_container_limits(limits);
        let mut sink = Capture7zSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&archive_bytes),
                &ctx,
                &mut emitter,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. })
            ),
            "expected ArchiveBombSuspected, got: {err:?}"
        );
    }

    #[test]
    fn sevenz_path_traversal_rejected() {
        let archive_bytes = build_7z_archive(&[("../evil.txt", b"boom")]);
        let ext = SevenzExtractor::new();
        let ctx = ExtractContext::new(gov());
        let mut sink = Capture7zSink::default();
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&archive_bytes),
                &ctx,
                &mut emitter,
            )
            .unwrap_err();
        assert!(
            matches!(err, ExtractError::Corrupt(ref msg) if msg.contains("UnsafeArchivePath")),
            "expected UnsafeArchivePath rejection, got: {err:?}"
        );
        assert_eq!(sink.children.len(), 0);
    }

    #[test]
    fn sevenz_multiblock_reveal_does_not_decode_subsequent_blocks_and_extract_aborts_early() {
        struct FailOnFirstSink {
            calls: usize,
        }
        impl ExtractSink for FailOnFirstSink {
            fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
                if matches!(event, ExtractEvent::ChildStream { .. }) {
                    self.calls += 1;
                    return Err(ExtractError::Cancelled);
                }
                Ok(())
            }
        }

        // Multi-block (non-solid) 7z:
        // Block 0: "first.txt" (small)
        // Block 1: duplicate "first.txt" (or huge bomb exceeding max_expanded_bytes)
        let zeros = vec![0u8; 256 * 1024];
        let archive_bytes = build_7z_archive(&[
            ("first.txt", b"Card 4276-3800-1234-5679"),
            ("first.txt", &zeros),
        ]);

        let limits = AntiBombLimits {
            max_expanded_bytes: 4096,
            ..AntiBombLimits::default()
        };
        let ctx = ExtractContext::new(gov()).with_container_limits(limits);
        let quota = ContainerQuotaState::from_context(&ctx).unwrap();
        let src: Arc<dyn RandomAccessSource> = Arc::new(archive_bytes.clone());

        // Reveal of "first.txt" must decode only block 0 and not touch block 1 (which would
        // overwrite `found` or blow `max_expanded_bytes`).
        let entry = extract_7z_entry_by_name(&src, "first.txt", &quota, &ctx).unwrap();
        let mut out = vec![0u8; usize::try_from(entry.len()).unwrap()];
        entry.read_exact_at(0, &mut out).unwrap();
        assert_eq!(out, b"Card 4276-3800-1234-5679");

        // Extract must abort immediately on first callback error without decoding block 1.
        let ext = SevenzExtractor::new();
        let ctx_abort = ExtractContext::new(gov()).with_container_limits(limits);
        let mut sink = FailOnFirstSink { calls: 0 };
        let mut emitter = AttemptEmitter::new(&mut sink, None);
        let err = ext
            .extract(
                &mut ExtractInput::from_slice(&archive_bytes),
                &ctx_abort,
                &mut emitter,
            )
            .unwrap_err();
        assert!(matches!(err, ExtractError::Cancelled), "got: {err:?}");
        assert_eq!(sink.calls, 1);
    }

    #[test]
    fn sequential_sevenz_bomb_150x_at_depth_zero_triggers_archive_bomb_suspected() {
        // Build a ~150:1 payload: 4 KiB pseudorandom prefix (incompressible) + 600 KiB zeros.
        // Compressed size is ~4.3 KiB, expanded size is ~618 KiB => ratio ~145:1..155:1.
        // Without isolated spill accounting, 2x compressed would halve the ratio to ~75:1 (< 100).
        let mut payload = Vec::with_capacity(4 * 1024 + 600 * 1024);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..(4 * 1024) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            payload.push((state & 0xFF) as u8);
        }
        payload.resize(payload.len() + 600 * 1024, 0u8);

        let archive_bytes = build_7z_archive(&[("bomb.txt", &payload)]);
        let ratio = payload.len() / archive_bytes.len();
        assert!(
            (110..=190).contains(&ratio),
            "expected ~150:1 compression ratio, got {ratio}:1 (compressed={}, expanded={})",
            archive_bytes.len(),
            payload.len()
        );

        let limits = AntiBombLimits {
            max_expansion_ratio: 100,
            min_ratio_check_bytes: 64 * 1024,
            max_expanded_bytes: 16 * 1024 * 1024,
            ..AntiBombLimits::default()
        };
        let registry = crate::registry::ExtractorRegistry::with_builtin_extractors();
        let probe = ProbeInfo::new(&archive_bytes[..archive_bytes.len().min(4096)])
            .with_file_name("bomb.7z")
            .with_total_len(u64::try_from(archive_bytes.len()).unwrap());
        let mut reader = Cursor::new(&archive_bytes);
        let mut input = ExtractInput::from_sequential(
            &mut reader,
            Some(u64::try_from(archive_bytes.len()).unwrap()),
        );
        let ctx = ExtractContext::new(gov()).with_container_limits(limits);
        let mut sink = Capture7zSink::default();

        let err = registry
            .extract_recursive(&probe, &mut input, &ctx, &mut sink)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. })
            ),
            "expected ArchiveBombSuspected for ~150:1 streaming 7z bomb at depth 0, got: {err:?}"
        );
    }
}

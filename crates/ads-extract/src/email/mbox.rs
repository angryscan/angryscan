//! Pure-Rust streaming `MBOX` container extractor (`builtin.mbox`) with shared
//! splitter logic for both extraction and Reveal.

use std::io::{self, BufRead, BufReader, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_sink::StructuralUnit;
use ads_types::LocatorSegment;

use crate::archive::{
    CONTAINER_PROBE_PRIORITY, ContainerQuotaState, QuotaLimitedReader, QuotaTripwire,
    acquire_root_admission_if_needed, materialize_child_stream,
};
use crate::context::{CancelToken, ExtractContext};
use crate::contracts::{
    ChildStreamData, ExtractError, ExtractEvent, ExtractOutcome, ExtractorCapabilities,
    ExtractorTier, FormatExtractor, ProbeMatch,
};
use crate::emitter::AttemptEmitter;
use crate::source::{ExtractInput, ProbeInfo, RandomAccessSource};
use crate::structured::{ext_matches, mime_matches};

use super::{MAX_LINE_BYTES, read_bounded_line, strip_crlf};

const MBOX_EXTENSIONS: &[&str] = &["mbox"];
const MBOX_MIMES: &[&str] = &["application/mbox"];

const CTIME_DAYS: &[&str] = &["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const CTIME_MONTHS: &[&str] = &[
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Returns `true` if `line` (without trailing `\r`/`\n`) is a valid MBOX `From ` message
/// separator line (`From - <date>`, `From MAILER-DAEMON <date>`, or `From <sender> <ctime-date>`).
#[must_use]
pub(crate) fn is_valid_mbox_from_line(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"From ") else {
        return false;
    };
    let Ok(rest_str) = std::str::from_utf8(rest) else {
        return false;
    };
    let tokens: Vec<&str> = rest_str.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let sender = tokens[0];
    let date_tokens = &tokens[1..];

    if sender == "-" || sender.eq_ignore_ascii_case("MAILER-DAEMON") {
        return is_ctime_date(date_tokens) || is_loose_mbox_date(date_tokens);
    }

    let valid_sender = !sender.is_empty()
        && sender
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"'));
    valid_sender && is_ctime_date(date_tokens)
}

fn is_ctime_date(tokens: &[&str]) -> bool {
    if tokens.len() < 5 {
        return false;
    }
    let day_ok = CTIME_DAYS.iter().any(|d| d.eq_ignore_ascii_case(tokens[0]));
    let mon_ok = CTIME_MONTHS
        .iter()
        .any(|m| m.eq_ignore_ascii_case(tokens[1]));
    let mday_ok = tokens[2]
        .parse::<u8>()
        .is_ok_and(|d| (1..=31).contains(&d));
    let time_ok = is_hhmmss(tokens[3]);
    if !(day_ok && mon_ok && mday_ok && time_ok) {
        return false;
    }
    is_four_digit_year(tokens[4])
        || (tokens.len() >= 6 && is_four_digit_year(tokens[5]))
}

fn is_loose_mbox_date(tokens: &[&str]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let first = tokens[0];
    if first.len() >= 10
        && first.as_bytes()[4] == b'-'
        && first.as_bytes()[7] == b'-'
        && is_four_digit_year(&first[..4])
    {
        return true;
    }
    let stripped = first.trim_end_matches(',');
    tokens.len() >= 4
        && CTIME_DAYS.iter().any(|d| d.eq_ignore_ascii_case(stripped))
        && tokens.iter().any(|t| is_four_digit_year(t))
}

fn is_hhmmss(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 8
        && bytes[2] == b':'
        && bytes[5] == b':'
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[3].is_ascii_digit()
        && bytes[4].is_ascii_digit()
        && bytes[6].is_ascii_digit()
        && bytes[7].is_ascii_digit()
}

fn is_four_digit_year(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` if `head` begins with a valid MBOX `From ` separator line.
#[must_use]
pub(crate) fn is_mbox_magic(head: &[u8]) -> bool {
    let first_line = head
        .split(|&b| b == b'\n')
        .next()
        .map_or(&[][..], |l| l.strip_suffix(b"\r").unwrap_or(l));
    is_valid_mbox_from_line(first_line)
}

fn unescape_mbox_from_line(line: &[u8]) -> &[u8] {
    let mut gt_count = 0usize;
    while gt_count < line.len() && line[gt_count] == b'>' {
        gt_count += 1;
    }
    if gt_count > 0 && line[gt_count..].starts_with(b"From ") {
        &line[1..]
    } else {
        line
    }
}

/// Streaming MBOX splitter shared between `MboxExtractor` and Reveal (`extract_mbox_message_by_name`).
///
/// Consecutive `From ` separator lines (empty messages) are skipped before incrementing
/// `msg_index`, guaranteeing identical 1-based `msg-NNNNNN.eml` numbering in both paths.
struct MboxSplitter<'a, R: BufRead> {
    reader: R,
    raw_counter: Arc<AtomicU64>,
    tripwire: Arc<QuotaTripwire>,
    cancel: Option<CancelToken<'a>>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
    msg_index: usize,
    eof: bool,
    at_line_start: bool,
    scratch: Vec<u8>,
}

impl<'a, R: BufRead> MboxSplitter<'a, R> {
    fn new(
        reader: R,
        tripwire: Arc<QuotaTripwire>,
        cancel: Option<CancelToken<'a>>,
    ) -> Self {
        Self {
            reader,
            raw_counter: Arc::new(AtomicU64::new(0)),
            tripwire,
            cancel,
            io_error: Arc::new(Mutex::new(None)),
            msg_index: 0,
            eof: false,
            at_line_start: true,
            scratch: Vec::with_capacity(1024),
        }
    }

    fn raw_bytes_read(&self) -> u64 {
        self.raw_counter.load(Ordering::Relaxed)
    }

    /// Advances to the next non-empty message and returns
    /// `(msg_index, first_line_raw_len, streaming_reader)`.
    fn next_message(
        &mut self,
        ctx: &ExtractContext<'_>,
    ) -> Result<Option<(usize, u64, MboxMessageReader<'_, 'a, R>)>, ExtractError> {
        if self.eof {
            return Ok(None);
        }
        loop {
            ctx.check_cancelled()?;
            self.tripwire.check()?;
            self.scratch.clear();
            let n = match read_bounded_line(&mut self.reader, &mut self.scratch, MAX_LINE_BYTES) {
                Ok(n) => n,
                Err(err) => {
                    let mapped = ExtractError::from(io::Error::new(err.kind(), err.to_string()));
                    let mut guard = self.io_error.lock().unwrap_or_else(PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(mapped.clone());
                    }
                    return Err(mapped);
                }
            };
            if n == 0 {
                self.eof = true;
                return Ok(None);
            }
            let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
            self.raw_counter.fetch_add(n_u64, Ordering::Relaxed);
            let was_at_line_start = self.at_line_start;
            self.at_line_start = self.scratch.ends_with(b"\n");
            if was_at_line_start && is_valid_mbox_from_line(strip_crlf(&self.scratch)) {
                // Skip empty messages (consecutive `From ` lines) without incrementing msg_index.
                continue;
            }
            self.msg_index += 1;
            let idx = self.msg_index;
            let first_line = if was_at_line_start {
                unescape_mbox_from_line(&self.scratch).to_vec()
            } else {
                self.scratch.clone()
            };
            return Ok(Some((
                idx,
                n_u64,
                MboxMessageReader {
                    splitter: self,
                    line_buf: first_line,
                    line_pos: 0,
                    done: false,
                },
            )));
        }
    }
}

struct MboxMessageReader<'s, 'a, R: BufRead> {
    splitter: &'s mut MboxSplitter<'a, R>,
    line_buf: Vec<u8>,
    line_pos: usize,
    done: bool,
}

impl<R: BufRead> Read for MboxMessageReader<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.done {
            return Ok(0);
        }
        if self.splitter.cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(io::Error::other("extraction cancelled"));
        }
        if self.splitter.tripwire.is_triggered() {
            return Err(io::Error::other("archive quota exceeded"));
        }
        if self.line_pos >= self.line_buf.len() {
            self.line_buf.clear();
            self.line_pos = 0;
            self.splitter.scratch.clear();
            let n = match read_bounded_line(
                &mut self.splitter.reader,
                &mut self.splitter.scratch,
                MAX_LINE_BYTES,
            ) {
                Ok(n) => n,
                Err(err) => {
                    let mut guard = self
                        .splitter
                        .io_error
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(ExtractError::from(io::Error::new(
                            err.kind(),
                            err.to_string(),
                        )));
                    }
                    return Err(err);
                }
            };
            if n == 0 {
                self.splitter.eof = true;
                self.done = true;
                return Ok(0);
            }
            self.splitter
                .raw_counter
                .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
            let was_at_line_start = self.splitter.at_line_start;
            self.splitter.at_line_start = self.splitter.scratch.ends_with(b"\n");
            if was_at_line_start && is_valid_mbox_from_line(strip_crlf(&self.splitter.scratch)) {
                self.done = true;
                return Ok(0);
            }
            let slice = if was_at_line_start {
                unescape_mbox_from_line(&self.splitter.scratch)
            } else {
                &self.splitter.scratch
            };
            self.line_buf.extend_from_slice(slice);
        }
        let avail = &self.line_buf[self.line_pos..];
        let take = avail.len().min(buf.len());
        buf[..take].copy_from_slice(&avail[..take]);
        self.line_pos += take;
        Ok(take)
    }
}

/// Pure-Rust streaming `MBOX` container extractor (`builtin.mbox`).
#[derive(Debug, Default, Clone, Copy)]
pub struct MboxExtractor;

impl MboxExtractor {
    /// Creates a new [`MboxExtractor`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FormatExtractor for MboxExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("builtin.mbox", "mbox", ExtractorTier::BuiltinStandard)
            .with_priority(CONTAINER_PROBE_PRIORITY)
            .with_container(true)
            .with_extensions(MBOX_EXTENSIONS.iter().copied())
            .with_mime_types(MBOX_MIMES.iter().copied())
    }

    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if is_mbox_magic(info.head) {
            return ProbeMatch::Magic;
        }
        if ext_matches(info.effective_extension(), MBOX_EXTENSIONS)
            || mime_matches(info.mime_hint, MBOX_MIMES)
        {
            return ProbeMatch::ExtensionOnly;
        }
        ProbeMatch::None
    }

    fn extract(
        &self,
        input: &mut ExtractInput<'_>,
        ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        ctx.check_cancelled()?;
        let _admission_permit = acquire_root_admission_if_needed(ctx)?;
        let quota = ContainerQuotaState::from_context(ctx)?;

        emitter.mark_committed()?;

        let reader = BufReader::with_capacity(64 * 1024, input);
        let mut splitter = MboxSplitter::new(reader, Arc::clone(&quota.tripwire), ctx.cancel);
        let counter = Arc::clone(&splitter.raw_counter);
        let io_error = Arc::clone(&splitter.io_error);
        let mut last_reported_raw = 0u64;
        let mut emitted_count = 0u64;

        while let Some((msg_index, first_line_raw_len, msg_reader)) = splitter.next_message(ctx)? {
            let init_raw = counter
                .load(Ordering::Relaxed)
                .saturating_sub(first_line_raw_len);
            let mut guarded = QuotaLimitedReader::new(
                msg_reader,
                Arc::clone(&counter),
                init_raw,
                ctx.depth,
                Arc::clone(&quota.session),
                quota.local_session(),
                Arc::clone(&quota.tripwire),
                ctx.cancel,
                Some(Arc::clone(&io_error)),
            );
            let child_data = materialize_child_stream(&mut guarded, None, ctx)?;
            let known_len = match &child_data {
                ChildStreamData::Bytes(b) => Some(u64::try_from(b.len()).unwrap_or(u64::MAX)),
                ChildStreamData::RandomAccess(ra) => Some(ra.len()),
                ChildStreamData::Reader(_) => None,
            };

            let entry_path = format!("msg-{msg_index:06}.eml");
            emitted_count = u64::try_from(msg_index).unwrap_or(u64::MAX);
            let cur_raw = counter.load(Ordering::Relaxed);
            let raw_delta = cur_raw.saturating_sub(last_reported_raw);
            last_reported_raw = cur_raw;

            emitter.emit(ExtractEvent::ChildStream {
                entry_path: entry_path.clone(),
                data: child_data,
                known_len,
                locator_segment: LocatorSegment::ArchiveEntry { path: entry_path },
            })?;
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: raw_delta,
                structural: Some((StructuralUnit::Entries, emitted_count, None)),
            })?;
        }

        let final_raw = splitter.raw_bytes_read();
        let rem_delta = final_raw.saturating_sub(last_reported_raw);
        if rem_delta > 0 {
            emitter.emit(ExtractEvent::Progress {
                scanned_bytes_delta: rem_delta,
                structural: Some((StructuralUnit::Entries, emitted_count, Some(emitted_count))),
            })?;
        }

        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

/// Extracts a single `msg-NNNNNN.eml` message from an MBOX [`RandomAccessSource`] for Reveal,
/// using the exact same [`MboxSplitter`] and streaming `materialize_child_stream` as extraction.
pub(crate) fn extract_mbox_message_by_name(
    source: &dyn RandomAccessSource,
    target_entry: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Arc<dyn RandomAccessSource>, ExtractError> {
    let target_idx: usize = target_entry
        .strip_prefix("msg-")
        .and_then(|s| s.strip_suffix(".eml"))
        .and_then(|num| num.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .ok_or_else(|| ExtractError::Corrupt(format!("invalid mbox entry name: {target_entry}")))?;

    let reader = BufReader::with_capacity(64 * 1024, crate::resolver::SourceReader::new(source));
    let mut splitter = MboxSplitter::new(reader, Arc::clone(&quota.tripwire), ctx.cancel);
    let counter = Arc::clone(&splitter.raw_counter);
    let io_error = Arc::clone(&splitter.io_error);

    while let Some((msg_index, first_line_raw_len, mut msg_reader)) = splitter.next_message(ctx)? {
        if msg_index == target_idx {
            let init_raw = counter
                .load(Ordering::Relaxed)
                .saturating_sub(first_line_raw_len);
            let mut guarded = QuotaLimitedReader::new(
                msg_reader,
                Arc::clone(&counter),
                init_raw,
                ctx.depth,
                Arc::clone(&quota.session),
                quota.local_session(),
                Arc::clone(&quota.tripwire),
                ctx.cancel,
                Some(Arc::clone(&io_error)),
            );
            let data = materialize_child_stream(&mut guarded, None, ctx)?;
            return Ok(match data {
                ChildStreamData::RandomAccess(ra) => ra,
                ChildStreamData::Bytes(b) => Arc::new(b),
                ChildStreamData::Reader(_) => unreachable!(),
            });
        }

        // Drain non-target message without buffering in RAM.
        let mut drain_buf = [0u8; 16 * 1024];
        loop {
            ctx.check_cancelled()?;
            match msg_reader.read(&mut drain_buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    return Err(ExtractError::from(io::Error::new(
                        err.kind(),
                        err.to_string(),
                    )));
                }
            }
        }
    }

    Err(ExtractError::Corrupt(format!(
        "MBOX message entry not found: {target_entry}"
    )))
}

//! I/O and CPU worker loops, Pool A scratch acquisition, and Pool B slab preparation.

use std::sync::Arc;

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, DetectionPlan, DetectionScratch,
    ScratchBudget,
};
use ads_extract::{CandidateMatch, PROBE_HEAD_MAX_BYTES, RandomAccessSource};
use ads_mem::{
    BufferLease, MemoryGovernor, MemoryProfile, PoolError, PoolKind, SlabBuffer,
    apply_quiet_worker_thread_hint,
};
use ads_sink::{ErrorKind, GiantFileCheckpoint, SourceCheckpoint};
use ads_types::SourceFingerprint;
use crossbeam_channel::{RecvTimeoutError, SendTimeoutError, TryRecvError};

use crate::source::{
    DataSource, DataSourceError, DiscoveredObject, OpenObjectOptions, OpenedObject,
    RecordBatchReader, classify_io_error_kind,
};
use crate::stdin::ReplaySequentialReader;

use super::config::{IoSlabLease, POLL_INTERVAL, PipelineError, PipelineShared};
use super::extract_sink::process_cpu_task;
use super::striping::{StripedObjectState, process_stripe, should_stripe_random_access};

/// Fixed slab size classes (`4 KiB`, `16 KiB`, `64 KiB`, `256 KiB`) ensuring high `ChunkSlabPool` cache reuse.
const SLAB_BUCKET_CLASSES: [usize; 4] = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];

/// Maximum size (`256 KiB`) of a small non-container `RandomAccess` object buffered wholesale into Pool B.
const DEFAULT_SMALL_FILE_SLAB_MAX_BYTES: usize = 256 * 1024;

pub(crate) enum DiscoveredItem {
    Object {
        object_id: u64,
        object: Box<DiscoveredObject>,
        resume_giant: Option<GiantFileCheckpoint>,
        resume_source: Option<Box<SourceCheckpoint>>,
    },
    DiscoveryError {
        object_id: u64,
        uri: String,
        source_id: String,
        bytes: u64,
        error_kind: ErrorKind,
        message: String,
    },
}

pub(crate) enum PreparedInput {
    Slab {
        buffer: SlabBuffer,
        len: usize,
        io_lease: IoSlabLease,
        chain: Vec<CandidateMatch>,
    },
    RandomAccess {
        source: Arc<dyn RandomAccessSource>,
        head: Vec<u8>,
        tail: Option<Vec<u8>>,
        chain: Vec<CandidateMatch>,
    },
    Sequential {
        reader: ReplaySequentialReader,
    },
    RecordStream {
        reader: Box<dyn RecordBatchReader>,
    },
}

pub(crate) enum CpuTask {
    Scan {
        object_id: u64,
        object: DiscoveredObject,
        input: PreparedInput,
        resume_source: Option<Box<SourceCheckpoint>>,
        cursor_invalid_retried: bool,
    },
    Errored {
        object_id: u64,
        uri: String,
        source_id: String,
        total_bytes: u64,
        source_fingerprint: Option<SourceFingerprint>,
        error_kind: ErrorKind,
        message: String,
    },
    Stripe(Arc<StripedObjectState>),
}

pub(crate) struct PendingStripedObject {
    object_id: u64,
    object: DiscoveredObject,
    source: Arc<dyn RandomAccessSource>,
    total_len: u64,
    bom_len: u64,
    tokens: usize,
    resume_checkpoint: Option<GiantFileCheckpoint>,
}

pub(crate) enum PreparedTaskBatch {
    Single(Box<CpuTask>),
    Striped(Box<PendingStripedObject>),
}

pub(crate) fn send_with_stop<T>(
    tx: &crossbeam_channel::Sender<T>,
    mut item: T,
    shared: &PipelineShared<'_>,
) -> bool {
    loop {
        if shared.is_stopping() {
            return false;
        }
        match tx.send_timeout(item, POLL_INTERVAL) {
            Ok(()) => return true,
            Err(SendTimeoutError::Timeout(returned)) => {
                item = returned;
            }
            Err(SendTimeoutError::Disconnected(_)) => return false,
        }
    }
}

struct WorkerPanicGuard<'a> {
    shared: &'a PipelineShared<'a>,
    worker_kind: &'static str,
    completed: bool,
}

impl<'a> WorkerPanicGuard<'a> {
    const fn new(shared: &'a PipelineShared<'a>, worker_kind: &'static str) -> Self {
        Self {
            shared,
            worker_kind,
            completed: false,
        }
    }

    fn disarm(mut self) {
        self.completed = true;
    }
}

impl Drop for WorkerPanicGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.shared
                .record_fatal_error(PipelineError::WorkerPanicked(format!(
                    "{} worker thread panicked",
                    self.worker_kind
                )));
        }
    }
}

pub(crate) fn io_worker_loop(
    rx: crossbeam_channel::Receiver<DiscoveredItem>,
    tx: crossbeam_channel::Sender<CpuTask>,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    cpu_threads: usize,
) {
    let panic_guard = WorkerPanicGuard::new(shared, "I/O");
    if matches!(shared.config.memory_profile, MemoryProfile::Quiet) {
        let _ = apply_quiet_worker_thread_hint();
    }

    if let Err(err) = io_worker_inner(&rx, &tx, source, shared, cpu_threads) {
        shared.record_fatal_error(err);
    }
    drop(rx);
    drop(tx);
    panic_guard.disarm();
}

fn io_worker_inner(
    rx: &crossbeam_channel::Receiver<DiscoveredItem>,
    tx: &crossbeam_channel::Sender<CpuTask>,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    cpu_threads: usize,
) -> Result<(), PipelineError> {
    let allow_striping = cpu_threads > 1;
    let mut io_scratch = Vec::new();
    loop {
        if shared.is_stopping() {
            break;
        }
        let item = match rx.recv_timeout(POLL_INTERVAL) {
            Ok(item) => item,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if shared.is_stopping() {
            break;
        }

        let prepared = match item {
            DiscoveredItem::DiscoveryError {
                object_id,
                uri,
                source_id,
                bytes,
                error_kind,
                message,
            } => PreparedTaskBatch::Single(Box::new(CpuTask::Errored {
                object_id,
                uri,
                source_id,
                total_bytes: bytes,
                source_fingerprint: None,
                error_kind,
                message,
            })),
            DiscoveredItem::Object {
                object_id,
                object,
                resume_giant,
                resume_source,
            } => {
                match prepare_object(
                    object_id,
                    *object,
                    resume_giant,
                    resume_source.map(|cp| *cp),
                    source,
                    shared,
                    allow_striping,
                    cpu_threads,
                    &mut io_scratch,
                )? {
                    Some(batch) => batch,
                    None => break,
                }
            }
        };

        match prepared {
            PreparedTaskBatch::Single(task) => {
                if !send_with_stop(tx, *task, shared) {
                    break;
                }
            }
            PreparedTaskBatch::Striped(pending) => {
                // Acquire the active-giant slot strictly BEFORE creating StripedObjectState or
                // registering it, and strictly BEFORE holding any Pool B or Pool D resources.
                let Some(slot_guard) = shared.active_stripes.acquire_slot(shared) else {
                    break;
                };
                let state = StripedObjectState::new(
                    pending.object_id,
                    pending.object,
                    pending.source,
                    pending.total_len,
                    pending.bom_len,
                    shared.config.stripe_size_bytes,
                    Arc::clone(&shared.telemetry),
                    slot_guard,
                    pending.resume_checkpoint.as_ref(),
                    shared.make_object_watchdog(),
                );
                shared.active_stripes.register(Arc::clone(&state));
                for _ in 0..pending.tokens {
                    if !send_with_stop(tx, CpuTask::Stripe(Arc::clone(&state)), shared) {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn cpu_worker_loop(
    tid: usize,
    rx: crossbeam_channel::Receiver<CpuTask>,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    cpu_threads: usize,
) -> (u64, u64, u64) {
    let panic_guard = WorkerPanicGuard::new(shared, "CPU");
    if matches!(shared.config.memory_profile, MemoryProfile::Quiet) {
        let _ = apply_quiet_worker_thread_hint();
    }

    let res = cpu_worker_inner(tid, &rx, source, shared, cpu_threads);
    drop(rx);
    let counts = match res {
        Ok(counts) => counts,
        Err(err) => {
            shared.record_fatal_error(err);
            (0, 0, 0)
        }
    };
    panic_guard.disarm();
    counts
}

fn run_cpu_task(
    task: CpuTask,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn ads_sink::WorkerResultWriter,
    objects_processed: &mut u64,
    findings_emitted: &mut u64,
) -> Result<(), PipelineError> {
    match task {
        CpuTask::Stripe(state) => {
            if let Some(stripe_idx) = state.claim_next_stripe(Some(shared)) {
                let (objs, finds) = process_stripe(&state, stripe_idx, shared, scratch, writer)?;
                *objects_processed = objects_processed.saturating_add(objs);
                *findings_emitted = findings_emitted.saturating_add(finds);
            }
        }
        other => {
            let (objs, sent_count) = process_cpu_task(other, source, shared, scratch, writer)?;
            *objects_processed = objects_processed.saturating_add(objs);
            *findings_emitted = findings_emitted.saturating_add(sent_count);
        }
    }
    Ok(())
}

fn cpu_worker_inner(
    tid: usize,
    rx: &crossbeam_channel::Receiver<CpuTask>,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    cpu_threads: usize,
) -> Result<(u64, u64, u64), PipelineError> {
    let (mut scratch, _scratch_lease) = open_worker_scratch(
        &shared.plan,
        &shared.governor,
        cpu_threads,
        shared.config.custom_validator.is_some(),
    )?;
    let mut writer = shared.sink.open_worker_writer(tid)?;

    let mut objects_processed = 0u64;
    let mut findings_emitted = 0u64;
    let mut rx_disconnected = false;

    loop {
        if shared.is_stopping() {
            break;
        }

        let mut did_work = false;
        if !rx_disconnected {
            match rx.try_recv() {
                Ok(task) => {
                    let was_non_stripe = !matches!(task, CpuTask::Stripe(_));
                    run_cpu_task(
                        task,
                        source,
                        shared,
                        &mut scratch,
                        writer.as_mut(),
                        &mut objects_processed,
                        &mut findings_emitted,
                    )?;
                    did_work = true;
                    if was_non_stripe
                        && !shared.is_stopping()
                        && let Some((state, stripe_idx)) =
                            shared.active_stripes.claim_next_stripe(shared)
                    {
                        let (objs, finds) = process_stripe(
                            &state,
                            stripe_idx,
                            shared,
                            &mut scratch,
                            writer.as_mut(),
                        )?;
                        objects_processed = objects_processed.saturating_add(objs);
                        findings_emitted = findings_emitted.saturating_add(finds);
                    }
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    rx_disconnected = true;
                }
            }
        }

        if shared.is_stopping() {
            break;
        }

        if !did_work {
            if let Some((state, stripe_idx)) = shared.active_stripes.claim_next_stripe(shared) {
                let (objs, finds) =
                    process_stripe(&state, stripe_idx, shared, &mut scratch, writer.as_mut())?;
                objects_processed = objects_processed.saturating_add(objs);
                findings_emitted = findings_emitted.saturating_add(finds);
                continue;
            }
            if rx_disconnected {
                break;
            }
            match rx.recv_timeout(POLL_INTERVAL) {
                Ok(task) => {
                    run_cpu_task(
                        task,
                        source,
                        shared,
                        &mut scratch,
                        writer.as_mut(),
                        &mut objects_processed,
                        &mut findings_emitted,
                    )?;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    rx_disconnected = true;
                }
            }
        }
    }

    let mut hybrid_gave_up_count = 0u64;
    if !shared.is_cancelling() {
        writer.flush()?;
        let gave_up = scratch.hybrid_gave_up_count();
        if gave_up > 0 {
            shared.sink.report_hybrid_gave_up(gave_up)?;
            hybrid_gave_up_count = gave_up;
        }
    }

    Ok((objects_processed, findings_emitted, hybrid_gave_up_count))
}

pub(crate) fn open_worker_scratch(
    plan: &DetectionPlan,
    governor: &MemoryGovernor,
    worker_count: usize,
    has_custom_validator: bool,
) -> Result<(DetectionScratch, BufferLease), PipelineError> {
    let cap = governor.pool_stats(PoolKind::ComputeScratch).capacity_bytes;
    let workers = u64::try_from(worker_count.max(1)).unwrap_or(u64::MAX);
    let raw_per_worker = cap / workers;
    let max_budget = u64::try_from(DEFAULT_SCRATCH_MAX_BYTES).unwrap_or(u64::MAX);
    let min_budget = u64::try_from(ADS_SCRATCH_MIN_BYTES).unwrap_or(4096);

    if raw_per_worker < min_budget {
        return Err(PipelineError::Detect(DetectError::ScratchLimitExceeded {
            used_or_requested: ADS_SCRATCH_MIN_BYTES,
            limit: usize::try_from(raw_per_worker).unwrap_or(0),
        }));
    }

    let per_worker = if has_custom_validator {
        let effective_cap = cap.saturating_mul(3) / 4;
        (effective_cap / workers).max(min_budget)
    } else {
        raw_per_worker
    };

    let lease_bytes = per_worker.min(max_budget);
    let budget_bytes = usize::try_from(lease_bytes).unwrap_or(DEFAULT_SCRATCH_MAX_BYTES);
    let lease = governor.acquire_lease(PoolKind::ComputeScratch, lease_bytes)?;
    let scratch = DetectionScratch::new(plan, ScratchBudget::new(budget_bytes)?)?;
    Ok((scratch, lease))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_object(
    object_id: u64,
    object: DiscoveredObject,
    resume_giant: Option<GiantFileCheckpoint>,
    mut resume_source: Option<SourceCheckpoint>,
    source: &dyn DataSource,
    shared: &PipelineShared<'_>,
    allow_striping: bool,
    cpu_threads: usize,
    io_scratch: &mut Vec<u8>,
) -> Result<Option<PreparedTaskBatch>, PipelineError> {
    if shared.is_stopping() {
        return Ok(None);
    }

    let effective_id = |resumed: bool| {
        if resumed || resume_giant.is_none() {
            object_id
        } else {
            shared.alloc_object_id()
        }
    };

    let mut open_opts = OpenObjectOptions {
        resume_cursor: resume_source.as_ref().map(|cp| cp.cursor.clone()),
        read_plan: shared.config.read_plan,
        cancel: Some(shared.make_stop_predicate()),
    };

    let mut opened_res = source.open_with_options(&object, &open_opts);
    let mut cursor_invalid_retried = false;
    if matches!(opened_res, Err(DataSourceError::CursorInvalid(_))) && resume_source.is_some() {
        shared.sink.discard_staged_object(object_id)?;
        resume_source = None;
        cursor_invalid_retried = true;
        open_opts.resume_cursor = None;
        opened_res = source.open_with_options(&object, &open_opts);
    }

    let opened = match opened_res {
        Ok(opened) => opened,
        Err(DataSourceError::Cancelled) if shared.is_pausing() && !shared.is_cancelling() => {
            return Ok(None);
        }
        Err(DataSourceError::Cancelled) => return Err(PipelineError::Cancelled),
        Err(err) => {
            if resume_source.is_some() {
                shared.sink.discard_staged_object(object_id)?;
            }
            return Ok(Some(PreparedTaskBatch::Single(Box::new(
                CpuTask::Errored {
                    object_id: effective_id(false),
                    uri: object.uri,
                    source_id: object.source_id,
                    total_bytes: object.total_bytes,
                    source_fingerprint: object.source_fingerprint,
                    error_kind: err.to_error_kind().unwrap_or(ErrorKind::Io),
                    message: err.to_string(),
                },
            ))));
        }
    };

    match opened {
        OpenedObject::RandomAccess(ra) => {
            if resume_source.is_some() {
                shared.sink.discard_staged_object(object_id)?;
            }
            prepare_random_access(
                object_id,
                object,
                resume_giant,
                ra,
                shared,
                allow_striping,
                cpu_threads,
                io_scratch,
            )
        }
        OpenedObject::Sequential(seq_reader) => {
            if resume_source.is_some() {
                shared.sink.discard_staged_object(object_id)?;
            }
            let id = effective_id(false);
            match ReplaySequentialReader::probe(seq_reader, PROBE_HEAD_MAX_BYTES) {
                Ok(replay) => Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
                    object_id: id,
                    object,
                    input: PreparedInput::Sequential { reader: replay },
                    resume_source: None,
                    cursor_invalid_retried: false,
                })))),
                Err(err) => Ok(Some(PreparedTaskBatch::Single(Box::new(
                    CpuTask::Errored {
                        object_id: id,
                        uri: object.uri,
                        source_id: object.source_id,
                        total_bytes: object.total_bytes,
                        source_fingerprint: object.source_fingerprint,
                        error_kind: classify_io_error_kind(&err),
                        message: err.to_string(),
                    },
                )))),
            }
        }
        OpenedObject::RecordStream(reader) => {
            Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
                object_id: effective_id(false),
                object,
                input: PreparedInput::RecordStream { reader },
                resume_source: resume_source.map(Box::new),
                cursor_invalid_retried,
            }))))
        }
    }
}

fn slab_class_for(len: usize, small_cap: u64) -> Option<usize> {
    SLAB_BUCKET_CLASSES
        .iter()
        .copied()
        .find(|&class| class >= len && u64::try_from(class).unwrap_or(u64::MAX) <= small_cap)
}

fn read_probe_head_and_tail(
    ra: &dyn RandomAccessSource,
    total_len: u64,
) -> Result<(Vec<u8>, Option<Vec<u8>>), std::io::Error> {
    let probe_max_u64 = u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX);
    let head_len = usize::try_from(total_len.min(probe_max_u64)).unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        ra.read_exact_at(0, &mut head)?;
    }

    let tail = if total_len > probe_max_u64 {
        let tail_start = total_len.saturating_sub(probe_max_u64);
        let tail_len = usize::try_from(total_len - tail_start).unwrap_or(PROBE_HEAD_MAX_BYTES);
        let mut tail_buf = vec![0u8; tail_len];
        ra.read_exact_at(tail_start, &mut tail_buf)?;
        Some(tail_buf)
    } else {
        None
    };

    Ok((head, tail))
}

fn try_acquire_small_slab(
    len: usize,
    arena_cap: u64,
    small_cap: u64,
    shared: &PipelineShared<'_>,
) -> Result<Option<(SlabBuffer, IoSlabLease)>, PipelineError> {
    if len == 0 {
        return Ok(None);
    }
    let Some(slab_size) = slab_class_for(len, small_cap) else {
        return Ok(None);
    };
    let Some(io_lease) =
        shared.try_reserve_io_slab(u64::try_from(slab_size).unwrap_or(u64::MAX), arena_cap)
    else {
        return Ok(None);
    };

    match shared.slab_pool.try_acquire(slab_size, 8) {
        Ok(buffer) => Ok(Some((buffer, io_lease))),
        Err(PoolError::PoolExhausted { .. } | PoolError::ExceedsPoolCapacity { .. }) => {
            drop(io_lease);
            Ok(None)
        }
        Err(PoolError::Closed) => {
            drop(io_lease);
            Err(PipelineError::Pool(PoolError::Closed))
        }
        Err(err) => {
            drop(io_lease);
            Err(PipelineError::Pool(err))
        }
    }
}

fn validate_giant_resume_checkpoint(
    cp: GiantFileCheckpoint,
    total_len: u64,
    bom_len: u64,
    stripe_step: u64,
    total_stripes: u64,
) -> Option<GiantFileCheckpoint> {
    if total_len != cp.total_bytes {
        return None;
    }
    let rel_wm = cp.watermark_byte.checked_sub(bom_len)?;
    if rel_wm == 0 {
        return None;
    }
    if stripe_step <= 3 {
        return None;
    }
    let stripe_idx = rel_wm / stripe_step;
    let shift = rel_wm % stripe_step;
    (stripe_idx >= 1 && stripe_idx < total_stripes && shift <= 3).then_some(cp)
}

#[inline]
fn slice_head_and_tail(file_bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    let len = file_bytes.len();
    let head = &file_bytes[..len.min(PROBE_HEAD_MAX_BYTES)];
    let tail = (len > PROBE_HEAD_MAX_BYTES).then(|| &file_bytes[len - PROBE_HEAD_MAX_BYTES..]);
    (head, tail)
}

fn io_error_task_batch(
    object_id: u64,
    object: DiscoveredObject,
    err: &std::io::Error,
) -> PreparedTaskBatch {
    PreparedTaskBatch::Single(Box::new(CpuTask::Errored {
        object_id,
        uri: object.uri,
        source_id: object.source_id,
        total_bytes: object.total_bytes,
        source_fingerprint: object.source_fingerprint,
        error_kind: classify_io_error_kind(err),
        message: err.to_string(),
    }))
}

#[allow(clippy::too_many_arguments)]
fn try_select_text_striping(
    object_id: u64,
    total_len: u64,
    head: &[u8],
    chain: &[CandidateMatch],
    resume_giant: Option<GiantFileCheckpoint>,
    had_resume_giant: bool,
    shared: &PipelineShared<'_>,
    allow_striping: bool,
    cpu_threads: usize,
) -> Option<(u64, u64, usize, Option<GiantFileCheckpoint>)> {
    let allow_single_thread = had_resume_giant && cpu_threads >= 1;
    let bom_len = should_stripe_random_access(
        total_len,
        head,
        chain,
        shared,
        allow_striping || allow_single_thread,
        allow_single_thread,
    )?;
    let content_len = total_len.saturating_sub(bom_len);
    let stripe_step = shared.config.stripe_size_bytes.max(1);
    let total_stripes = content_len.div_ceil(stripe_step).max(1);
    let validated_resume = resume_giant.and_then(|cp| {
        validate_giant_resume_checkpoint(cp, total_len, bom_len, stripe_step, total_stripes)
    });
    if validated_resume.is_none() && !allow_striping {
        return None;
    }
    let effective_id = if had_resume_giant && validated_resume.is_none() {
        shared.alloc_object_id()
    } else {
        object_id
    };
    let start_stripe = validated_resume
        .as_ref()
        .map_or(0, |cp| {
            cp.watermark_byte.saturating_sub(bom_len) / stripe_step
        })
        .min(total_stripes.saturating_sub(1));
    let stripes_remaining = total_stripes.saturating_sub(start_stripe).max(1);
    let tokens = usize::try_from(
        stripes_remaining.min(u64::try_from(cpu_threads.max(1)).unwrap_or(u64::MAX)),
    )
    .unwrap_or(cpu_threads.max(1));
    Some((effective_id, bom_len, tokens, validated_resume))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn prepare_random_access(
    object_id: u64,
    object: DiscoveredObject,
    resume_giant: Option<GiantFileCheckpoint>,
    ra: Arc<dyn RandomAccessSource>,
    shared: &PipelineShared<'_>,
    allow_striping: bool,
    cpu_threads: usize,
    io_scratch: &mut Vec<u8>,
) -> Result<Option<PreparedTaskBatch>, PipelineError> {
    let total_len = ra.len();
    let had_resume_giant = resume_giant.is_some();
    let non_striped_id = || {
        if had_resume_giant {
            shared.alloc_object_id()
        } else {
            object_id
        }
    };

    if total_len == 0 {
        let probe = object.probe_info(&[], None);
        let chain = shared.registry.escalation_chain(&probe);
        return Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
            object_id: non_striped_id(),
            object,
            input: PreparedInput::RandomAccess {
                source: ra,
                head: Vec::new(),
                tail: None,
                chain,
            },
            resume_source: None,
            cursor_invalid_retried: false,
        }))));
    }

    let arena_cap = shared
        .slab_pool
        .governor()
        .pool_stats(PoolKind::ChunkSlabArena)
        .capacity_bytes;
    let small_cap =
        arena_cap.min(u64::try_from(DEFAULT_SMALL_FILE_SLAB_MAX_BYTES).unwrap_or(u64::MAX));

    // Single-read fast path for files `<= small_cap` (up to 256 KiB):
    // 1. When no external OOP/WASM extractors are registered (`!shared.has_external_extractors`),
    //    `escalation_chain` runs purely in-process with zero IPC or pool locks, so we can read
    //    once directly into a Pool B `SlabBuffer` and immediately release it if `is_container`
    //    or parallel striping is selected.
    // 2. When external OOP/WASM extractors are active, we NEVER hold a Pool B `SlabBuffer` across
    //    `probe()` IPC: we read once into the per-worker `io_scratch` buffer, compute `probe` +
    //    `chain`, and copy into Pool B ONLY for non-container, non-striped files.
    if total_len <= small_cap
        && let Ok(len) = usize::try_from(total_len)
    {
        if !shared.has_external_extractors
            && let Some((mut buffer, io_lease)) =
                try_acquire_small_slab(len, arena_cap, small_cap, shared)?
        {
            if let Err(err) = ra.read_exact_at(0, &mut buffer.as_mut_slice()[..len]) {
                drop(buffer);
                drop(io_lease);
                return Ok(Some(io_error_task_batch(non_striped_id(), object, &err)));
            }
            buffer.mark_written(len);
            let file_bytes = &buffer.as_slice()[..len];
            let (head_slice, tail_slice) = slice_head_and_tail(file_bytes);
            let probe = object.probe_info(head_slice, tail_slice);
            let chain = shared.registry.escalation_chain(&probe);

            if let Some((effective_id, bom_len, tokens, validated_resume)) =
                try_select_text_striping(
                    object_id,
                    total_len,
                    head_slice,
                    &chain,
                    resume_giant,
                    had_resume_giant,
                    shared,
                    allow_striping,
                    cpu_threads,
                )
            {
                drop(buffer);
                drop(io_lease);
                return Ok(Some(PreparedTaskBatch::Striped(Box::new(
                    PendingStripedObject {
                        object_id: effective_id,
                        object,
                        source: ra,
                        total_len,
                        bom_len,
                        tokens,
                        resume_checkpoint: validated_resume,
                    },
                ))));
            }

            let fallback_id = non_striped_id();
            let is_container = chain.first().is_some_and(|c| c.capabilities.is_container);
            if is_container {
                let head = head_slice.to_vec();
                let tail = tail_slice.map(<[u8]>::to_vec);
                drop(buffer);
                drop(io_lease);
                return Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
                    object_id: fallback_id,
                    object,
                    input: PreparedInput::RandomAccess {
                        source: ra,
                        head,
                        tail,
                        chain,
                    },
                    resume_source: None,
                    cursor_invalid_retried: false,
                }))));
            }

            return Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
                object_id: fallback_id,
                object,
                input: PreparedInput::Slab {
                    buffer,
                    len,
                    io_lease,
                    chain,
                },
                resume_source: None,
                cursor_invalid_retried: false,
            }))));
        }

        if io_scratch.len() < len {
            io_scratch.resize(len, 0);
        }
        if let Err(err) = ra.read_exact_at(0, &mut io_scratch[..len]) {
            return Ok(Some(io_error_task_batch(non_striped_id(), object, &err)));
        }
        let file_bytes = &io_scratch[..len];
        let (head_slice, tail_slice) = slice_head_and_tail(file_bytes);
        let probe = object.probe_info(head_slice, tail_slice);
        let chain = shared.registry.escalation_chain(&probe);

        if let Some((effective_id, bom_len, tokens, validated_resume)) = try_select_text_striping(
            object_id,
            total_len,
            head_slice,
            &chain,
            resume_giant,
            had_resume_giant,
            shared,
            allow_striping,
            cpu_threads,
        ) {
            return Ok(Some(PreparedTaskBatch::Striped(Box::new(
                PendingStripedObject {
                    object_id: effective_id,
                    object,
                    source: ra,
                    total_len,
                    bom_len,
                    tokens,
                    resume_checkpoint: validated_resume,
                },
            ))));
        }

        let fallback_id = non_striped_id();
        let is_container = chain.first().is_some_and(|c| c.capabilities.is_container);
        if shared.has_external_extractors
            && !is_container
            && let Some((mut buffer, io_lease)) =
                try_acquire_small_slab(len, arena_cap, small_cap, shared)?
        {
            buffer.as_mut_slice()[..len].copy_from_slice(file_bytes);
            buffer.mark_written(len);
            return Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
                object_id: fallback_id,
                object,
                input: PreparedInput::Slab {
                    buffer,
                    len,
                    io_lease,
                    chain,
                },
                resume_source: None,
                cursor_invalid_retried: false,
            }))));
        }

        return Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
            object_id: fallback_id,
            object,
            input: PreparedInput::RandomAccess {
                source: ra,
                head: head_slice.to_vec(),
                tail: tail_slice.map(<[u8]>::to_vec),
                chain,
            },
            resume_source: None,
            cursor_invalid_retried: false,
        }))));
    }

    let (head, tail) = match read_probe_head_and_tail(ra.as_ref(), total_len) {
        Ok(pair) => pair,
        Err(err) => {
            return Ok(Some(io_error_task_batch(non_striped_id(), object, &err)));
        }
    };

    let probe = object.probe_info(&head, tail.as_deref());
    let chain = shared.registry.escalation_chain(&probe);
    if let Some((effective_id, bom_len, tokens, validated_resume)) = try_select_text_striping(
        object_id,
        total_len,
        &head,
        &chain,
        resume_giant,
        had_resume_giant,
        shared,
        allow_striping,
        cpu_threads,
    ) {
        return Ok(Some(PreparedTaskBatch::Striped(Box::new(
            PendingStripedObject {
                object_id: effective_id,
                object,
                source: ra,
                total_len,
                bom_len,
                tokens,
                resume_checkpoint: validated_resume,
            },
        ))));
    }

    Ok(Some(PreparedTaskBatch::Single(Box::new(CpuTask::Scan {
        object_id: non_striped_id(),
        object,
        input: PreparedInput::RandomAccess {
            source: ra,
            head,
            tail,
            chain,
        },
        resume_source: None,
        cursor_invalid_retried: false,
    }))))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ads_detect::{ADS_SCRATCH_MIN_BYTES, DetectionPlan, PlanOptions};
    use ads_mem::{MemoryGovernor, MemoryProfile, PoolKind};
    use ads_sink::GiantFileCheckpoint;

    use super::{open_worker_scratch, validate_giant_resume_checkpoint};

    #[test]
    fn validate_giant_resume_checkpoint_rejects_stripe_step_le_3() {
        let cp = GiantFileCheckpoint {
            object_id: 1,
            source_uri: String::from("mem://tiny_stripe.txt"),
            source_fingerprint: None,
            watermark_byte: 4,
            total_bytes: 12,
            findings_count: 0,
            epoch: 0,
            has_unverified_findings: false,
        };
        assert!(validate_giant_resume_checkpoint(cp.clone(), 12, 0, 3, 4).is_none());
        assert!(validate_giant_resume_checkpoint(cp, 12, 0, 4, 3).is_some());
    }

    #[test]
    fn open_worker_scratch_reserves_quarter_for_custom_validator_and_preserves_min_budget() {
        let plan = DetectionPlan::from_sources_with_options(
            Vec::new(),
            &BTreeSet::new(),
            &PlanOptions::default(),
        )
        .expect("empty plan");

        // 1. EmbeddedUdf default (16 MiB): ComputeScratch capacity is 4 MiB (<= DEFAULT_SCRATCH_MAX_BYTES).
        //    With 1 worker and custom_validator=true, worker lease is capped at cap * 3 / 4,
        //    leaving cap / 4 headroom in ComputeScratch for WasmSandbox / AdsHostApi::alloc.
        let gov = MemoryGovernor::from_system(MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: None,
        });
        let cap = gov.pool_stats(PoolKind::ComputeScratch).capacity_bytes;
        let (_sc_no_val, lease_no_val) =
            open_worker_scratch(&plan, &gov, 1, false).expect("open scratch without validator");
        let used_without = gov.pool_stats(PoolKind::ComputeScratch).used_bytes;
        drop(lease_no_val);

        let (_sc_val, lease_val) =
            open_worker_scratch(&plan, &gov, 1, true).expect("open scratch with validator");
        let used_with = gov.pool_stats(PoolKind::ComputeScratch).used_bytes;
        drop(lease_val);

        let expected_reserved = cap.saturating_mul(3) / 4;
        assert_eq!(used_with, expected_reserved);
        assert!(
            used_with < used_without,
            "custom_validator must reserve 1/4 of ComputeScratch (used_with={used_with}, used_without={used_without})"
        );
        assert_eq!(cap - used_with, cap - expected_reserved);

        // 2. Floor check: when (cap * 3 / 4) / workers < ADS_SCRATCH_MIN_BYTES <= cap / workers,
        //    per-worker lease must stay at ADS_SCRATCH_MIN_BYTES instead of failing.
        let min_u64 = u64::try_from(ADS_SCRATCH_MIN_BYTES).unwrap_or(4096);
        let workers = usize::try_from(cap / min_u64).expect("worker count fits usize");
        assert!(workers >= 1);
        assert!(cap / (workers as u64) >= min_u64);
        assert!((cap.saturating_mul(3) / 4) / (workers as u64) < min_u64);

        let (_sc_floor, lease_floor) = open_worker_scratch(&plan, &gov, workers, true)
            .expect("must preserve ADS_SCRATCH_MIN_BYTES floor");
        assert_eq!(gov.pool_stats(PoolKind::ComputeScratch).used_bytes, min_u64);
        drop(lease_floor);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn small_random_access_file_reads_once_and_never_holds_pool_b_during_external_probe() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        use ads_extract::{
            AttemptEmitter, ExtractContext, ExtractError, ExtractInput, ExtractOutcome,
            ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, ProbeInfo,
            ProbeMatch, RandomAccessSource,
        };
        use ads_sink::{MemoryBackedResultSink, ResultSink, TelemetryTracker};

        use crate::pipeline::{PipelineConfig, ScanPipeline};
        use crate::source::{
            DataSource, DataSourceError, DiscoveredObject, DiscoveryEvent, OpenedObject,
        };

        struct CountingRa {
            bytes: Vec<u8>,
            reads: Arc<AtomicUsize>,
        }

        impl RandomAccessSource for CountingRa {
            fn len(&self) -> u64 {
                u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
            }

            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads.fetch_add(1, Ordering::AcqRel);
                self.bytes.read_at(offset, buf)
            }
        }

        struct SingleFileSource {
            bytes: Vec<u8>,
            reads: Arc<AtomicUsize>,
        }

        impl DataSource for SingleFileSource {
            fn source_id(&self) -> &'static str {
                "mem"
            }

            fn discover(
                &self,
                _cancel: &dyn Fn() -> bool,
                emit: &mut dyn FnMut(DiscoveryEvent) -> bool,
            ) -> Result<(), DataSourceError> {
                let _ = emit(DiscoveryEvent::Object(DiscoveredObject {
                    uri: String::from("mem://24k.txt"),
                    source_id: String::from("mem"),
                    file_name: Some(String::from("24k.txt")),
                    extension: Some(String::from("txt")),
                    mime_hint: Some(String::from("text/plain")),
                    total_bytes: u64::try_from(self.bytes.len()).unwrap_or(0),
                    source_fingerprint: None,
                    opaque_key: String::from("24k"),
                }));
                Ok(())
            }

            fn open(&self, _object: &DiscoveredObject) -> Result<OpenedObject, DataSourceError> {
                Ok(OpenedObject::RandomAccess(Arc::new(CountingRa {
                    bytes: self.bytes.clone(),
                    reads: Arc::clone(&self.reads),
                })))
            }
        }

        struct ExternalProbeInspector {
            gov: Arc<MemoryGovernor>,
            probe_calls: Arc<AtomicUsize>,
            saw_pool_b_during_probe: Arc<AtomicBool>,
        }

        impl FormatExtractor for ExternalProbeInspector {
            fn capabilities(&self) -> ExtractorCapabilities {
                ExtractorCapabilities::new("plugin.inspector", "custom", ExtractorTier::PluginWasm)
            }

            fn probe(&self, _info: &ProbeInfo<'_>) -> ProbeMatch {
                self.probe_calls.fetch_add(1, Ordering::AcqRel);
                if self.gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes > 0 {
                    self.saw_pool_b_during_probe.store(true, Ordering::Release);
                }
                ProbeMatch::None
            }

            fn extract(
                &self,
                _input: &mut ExtractInput<'_>,
                _ctx: &ExtractContext<'_>,
                _emitter: &mut AttemptEmitter<'_>,
            ) -> Result<ExtractOutcome, ExtractError> {
                unreachable!("ProbeMatch::None never runs extract")
            }
        }

        let plan = Arc::new(
            DetectionPlan::from_sources_with_options(
                Vec::new(),
                &BTreeSet::new(),
                &PlanOptions::default(),
            )
            .expect("empty plan"),
        );
        let payload = vec![b'a'; 24 * 1024];

        // 1. Built-in registry: 24 KiB file performs exactly 1 read_at call.
        let reads_builtin = Arc::new(AtomicUsize::new(0));
        let src_builtin = SingleFileSource {
            bytes: payload.clone(),
            reads: Arc::clone(&reads_builtin),
        };
        let gov1 = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let tel1 = Arc::new(TelemetryTracker::new());
        let sink1 = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov1),
            Arc::clone(&tel1),
        ));
        let builtin_report = ScanPipeline::new(PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            ..PipelineConfig::default()
        })
        .run(
            &src_builtin,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            gov1,
            sink1 as Arc<dyn ResultSink>,
            tel1,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(builtin_report.objects_processed, 1);
        assert_eq!(
            reads_builtin.load(Ordering::Acquire),
            1,
            "24 KiB non-container file must be read exactly once"
        );

        // 2. External plugin registered: 24 KiB file still performs 1 read_at, probes exactly
        //    once, and NEVER holds a Pool B SlabBuffer during external probe().
        let reads_ext = Arc::new(AtomicUsize::new(0));
        let src_ext = SingleFileSource {
            bytes: payload,
            reads: Arc::clone(&reads_ext),
        };
        let gov2 = Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ));
        let probe_calls = Arc::new(AtomicUsize::new(0));
        let saw_pool_b = Arc::new(AtomicBool::new(false));
        let mut plugin_registry = ExtractorRegistry::with_builtin_extractors();
        plugin_registry.register(Arc::new(ExternalProbeInspector {
            gov: Arc::clone(&gov2),
            probe_calls: Arc::clone(&probe_calls),
            saw_pool_b_during_probe: Arc::clone(&saw_pool_b),
        }));
        let tel2 = Arc::new(TelemetryTracker::new());
        let sink2 = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov2),
            Arc::clone(&tel2),
        ));
        let plugin_report = ScanPipeline::new(PipelineConfig {
            io_threads: 1,
            cpu_threads: 2,
            ..PipelineConfig::default()
        })
        .run(
            &src_ext,
            plan,
            Arc::new(plugin_registry),
            gov2,
            sink2 as Arc<dyn ResultSink>,
            tel2,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        assert_eq!(plugin_report.objects_processed, 1);
        assert_eq!(reads_ext.load(Ordering::Acquire), 1);
        assert_eq!(
            probe_calls.load(Ordering::Acquire),
            1,
            "escalation_chain must run once per top-level file instead of 3-4x"
        );
        assert!(
            !saw_pool_b.load(Ordering::Acquire),
            "Pool B SlabBuffer must NEVER be held while invoking external plugin probe()"
        );
    }
}

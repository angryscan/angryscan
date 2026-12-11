//! I/O and CPU worker loops, Pool A scratch acquisition, and Pool B slab preparation.

use std::sync::Arc;

use ads_detect::{
    ADS_SCRATCH_MIN_BYTES, DEFAULT_SCRATCH_MAX_BYTES, DetectError, DetectionPlan, DetectionScratch,
    ScratchBudget,
};
use ads_extract::{PROBE_HEAD_MAX_BYTES, RandomAccessSource};
use ads_mem::{
    BufferLease, ChunkSlabPool, MemoryGovernor, MemoryProfile, PoolError, PoolKind, SlabBuffer,
    apply_quiet_worker_thread_hint,
};
use ads_sink::ErrorKind;
use ads_types::SourceFingerprint;
use crossbeam_channel::{RecvTimeoutError, SendTimeoutError};

use crate::source::{
    DataSource, DataSourceError, DiscoveredObject, OpenedObject, RecordBatchReader,
    classify_io_error_kind,
};
use crate::stdin::ReplaySequentialReader;

use super::config::{POLL_INTERVAL, PipelineError, PipelineShared};
use super::extract_sink::process_cpu_task;

/// Fixed slab size classes (`4 KiB`, `16 KiB`, `64 KiB`, `256 KiB`) ensuring high `ChunkSlabPool` cache reuse.
const SLAB_BUCKET_CLASSES: [usize; 4] = [4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024];

/// Maximum size (`256 KiB`) of a small non-container `RandomAccess` object buffered wholesale into Pool B.
const DEFAULT_SMALL_FILE_SLAB_MAX_BYTES: usize = 256 * 1024;

pub(crate) enum DiscoveredItem {
    Object {
        object_id: u64,
        object: DiscoveredObject,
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
    },
    RandomAccess {
        source: Arc<dyn RandomAccessSource>,
        head: Vec<u8>,
        tail: Option<Vec<u8>>,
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
    slab_pool: &ChunkSlabPool,
    shared: &PipelineShared<'_>,
) {
    let panic_guard = WorkerPanicGuard::new(shared, "I/O");
    if matches!(shared.config.memory_profile, MemoryProfile::Quiet) {
        let _ = apply_quiet_worker_thread_hint();
    }

    if let Err(err) = io_worker_inner(&rx, &tx, source, slab_pool, shared) {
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
    slab_pool: &ChunkSlabPool,
    shared: &PipelineShared<'_>,
) -> Result<(), PipelineError> {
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

        let task = match item {
            DiscoveredItem::DiscoveryError {
                object_id,
                uri,
                source_id,
                bytes,
                error_kind,
                message,
            } => CpuTask::Errored {
                object_id,
                uri,
                source_id,
                total_bytes: bytes,
                source_fingerprint: None,
                error_kind,
                message,
            },
            DiscoveredItem::Object { object_id, object } => {
                match prepare_object(object_id, object, source, slab_pool, shared)? {
                    Some(task) => task,
                    None => break,
                }
            }
        };

        if !send_with_stop(tx, task, shared) {
            break;
        }
    }
    Ok(())
}

pub(crate) fn cpu_worker_loop(
    tid: usize,
    rx: crossbeam_channel::Receiver<CpuTask>,
    shared: &PipelineShared<'_>,
    cpu_threads: usize,
) -> (u64, u64) {
    let panic_guard = WorkerPanicGuard::new(shared, "CPU");
    if matches!(shared.config.memory_profile, MemoryProfile::Quiet) {
        let _ = apply_quiet_worker_thread_hint();
    }

    let res = cpu_worker_inner(tid, &rx, shared, cpu_threads);
    drop(rx);
    let counts = match res {
        Ok(counts) => counts,
        Err(err) => {
            shared.record_fatal_error(err);
            (0, 0)
        }
    };
    panic_guard.disarm();
    counts
}

fn cpu_worker_inner(
    tid: usize,
    rx: &crossbeam_channel::Receiver<CpuTask>,
    shared: &PipelineShared<'_>,
    cpu_threads: usize,
) -> Result<(u64, u64), PipelineError> {
    let (mut scratch, _scratch_lease) =
        open_worker_scratch(&shared.plan, &shared.governor, cpu_threads)?;
    let mut writer = shared.sink.open_worker_writer(tid)?;

    let mut objects_processed = 0u64;
    let mut findings_emitted = 0u64;

    loop {
        if shared.is_stopping() {
            break;
        }
        let task = match rx.recv_timeout(POLL_INTERVAL) {
            Ok(task) => task,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if shared.is_stopping() {
            break;
        }

        let sent_count = process_cpu_task(task, shared, &mut scratch, writer.as_mut())?;
        objects_processed = objects_processed.saturating_add(1);
        findings_emitted = findings_emitted.saturating_add(sent_count);
    }

    if !shared.is_stopping() {
        writer.flush()?;
    }

    Ok((objects_processed, findings_emitted))
}

pub(crate) fn open_worker_scratch(
    plan: &DetectionPlan,
    governor: &MemoryGovernor,
    worker_count: usize,
) -> Result<(DetectionScratch, BufferLease), PipelineError> {
    let cap = governor.pool_stats(PoolKind::ComputeScratch).capacity_bytes;
    let workers = u64::try_from(worker_count.max(1)).unwrap_or(u64::MAX);
    let per_worker = cap / workers;
    let max_budget = u64::try_from(DEFAULT_SCRATCH_MAX_BYTES).unwrap_or(u64::MAX);
    let min_budget = u64::try_from(ADS_SCRATCH_MIN_BYTES).unwrap_or(4096);

    if per_worker < min_budget {
        return Err(PipelineError::Detect(DetectError::ScratchLimitExceeded {
            used_or_requested: ADS_SCRATCH_MIN_BYTES,
            limit: usize::try_from(per_worker).unwrap_or(0),
        }));
    }

    let lease_bytes = per_worker.min(max_budget);
    let budget_bytes = usize::try_from(lease_bytes).unwrap_or(DEFAULT_SCRATCH_MAX_BYTES);
    let lease = governor.acquire_lease(PoolKind::ComputeScratch, lease_bytes)?;
    let scratch = DetectionScratch::new(plan, ScratchBudget::new(budget_bytes)?)?;
    Ok((scratch, lease))
}

pub(crate) fn prepare_object(
    object_id: u64,
    object: DiscoveredObject,
    source: &dyn DataSource,
    slab_pool: &ChunkSlabPool,
    shared: &PipelineShared<'_>,
) -> Result<Option<CpuTask>, PipelineError> {
    if shared.is_stopping() {
        return Ok(None);
    }

    let opened = match source.open(&object) {
        Ok(opened) => opened,
        Err(DataSourceError::Cancelled) => return Err(PipelineError::Cancelled),
        Err(err) => {
            return Ok(Some(CpuTask::Errored {
                object_id,
                uri: object.uri,
                source_id: object.source_id,
                total_bytes: object.total_bytes,
                source_fingerprint: object.source_fingerprint,
                error_kind: err.to_error_kind().unwrap_or(ErrorKind::Io),
                message: err.to_string(),
            }));
        }
    };

    match opened {
        OpenedObject::RandomAccess(ra) => {
            prepare_random_access(object_id, object, ra, slab_pool, shared)
        }
        OpenedObject::Sequential(seq_reader) => {
            match ReplaySequentialReader::probe(seq_reader, PROBE_HEAD_MAX_BYTES) {
                Ok(replay) => Ok(Some(CpuTask::Scan {
                    object_id,
                    object,
                    input: PreparedInput::Sequential { reader: replay },
                })),
                Err(err) => Ok(Some(CpuTask::Errored {
                    object_id,
                    uri: object.uri,
                    source_id: object.source_id,
                    total_bytes: object.total_bytes,
                    source_fingerprint: object.source_fingerprint,
                    error_kind: classify_io_error_kind(&err),
                    message: err.to_string(),
                })),
            }
        }
        OpenedObject::RecordStream(reader) => Ok(Some(CpuTask::Scan {
            object_id,
            object,
            input: PreparedInput::RecordStream { reader },
        })),
    }
}

fn slab_class_for(len: usize, small_cap: u64) -> Option<usize> {
    SLAB_BUCKET_CLASSES
        .iter()
        .copied()
        .find(|&class| class >= len && u64::try_from(class).unwrap_or(u64::MAX) <= small_cap)
}

fn prepare_random_access(
    object_id: u64,
    object: DiscoveredObject,
    ra: Arc<dyn RandomAccessSource>,
    slab_pool: &ChunkSlabPool,
    shared: &PipelineShared<'_>,
) -> Result<Option<CpuTask>, PipelineError> {
    let total_len = ra.len();
    let head_len = usize::try_from(
        total_len.min(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX)),
    )
    .unwrap_or(PROBE_HEAD_MAX_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0
        && let Err(err) = ra.read_exact_at(0, &mut head)
    {
        return Ok(Some(CpuTask::Errored {
            object_id,
            uri: object.uri,
            source_id: object.source_id,
            total_bytes: object.total_bytes,
            source_fingerprint: object.source_fingerprint,
            error_kind: classify_io_error_kind(&err),
            message: err.to_string(),
        }));
    }

    let tail = if total_len > u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX) {
        let tail_start =
            total_len.saturating_sub(u64::try_from(PROBE_HEAD_MAX_BYTES).unwrap_or(u64::MAX));
        let tail_len = usize::try_from(total_len - tail_start).unwrap_or(PROBE_HEAD_MAX_BYTES);
        let mut tail_buf = vec![0u8; tail_len];
        if let Err(err) = ra.read_exact_at(tail_start, &mut tail_buf) {
            return Ok(Some(CpuTask::Errored {
                object_id,
                uri: object.uri,
                source_id: object.source_id,
                total_bytes: object.total_bytes,
                source_fingerprint: object.source_fingerprint,
                error_kind: classify_io_error_kind(&err),
                message: err.to_string(),
            }));
        }
        Some(tail_buf)
    } else {
        None
    };

    let probe = object.probe_info(&head, tail.as_deref());
    let is_container = shared
        .registry
        .escalation_chain(&probe)
        .first()
        .is_some_and(|c| c.capabilities.is_container);

    let arena_cap = slab_pool
        .governor()
        .pool_stats(PoolKind::ChunkSlabArena)
        .capacity_bytes;
    let small_cap =
        arena_cap.min(u64::try_from(DEFAULT_SMALL_FILE_SLAB_MAX_BYTES).unwrap_or(u64::MAX));

    // Only buffer small flat (non-container) files into Pool B so compressed archives stream
    // with `allow_midstream_flush = true` under Pool D backpressure.
    if !is_container
        && let Ok(len) = usize::try_from(total_len)
        && len > 0
        && let Some(slab_size) = slab_class_for(len, small_cap)
    {
        match acquire_slab_cancellable(slab_pool, slab_size, shared)? {
            SlabAcquireOutcome::Acquired(mut buffer) => {
                if len <= head.len() {
                    buffer.as_mut_slice()[..len].copy_from_slice(&head[..len]);
                } else if let Err(err) = ra.read_exact_at(0, &mut buffer.as_mut_slice()[..len]) {
                    drop(buffer);
                    return Ok(Some(CpuTask::Errored {
                        object_id,
                        uri: object.uri,
                        source_id: object.source_id,
                        total_bytes: object.total_bytes,
                        source_fingerprint: object.source_fingerprint,
                        error_kind: classify_io_error_kind(&err),
                        message: err.to_string(),
                    }));
                }
                buffer.mark_written(len);
                return Ok(Some(CpuTask::Scan {
                    object_id,
                    object,
                    input: PreparedInput::Slab { buffer, len },
                }));
            }
            SlabAcquireOutcome::Stopped => return Ok(None),
            SlabAcquireOutcome::FallbackRandomAccess => {}
        }
    }

    Ok(Some(CpuTask::Scan {
        object_id,
        object,
        input: PreparedInput::RandomAccess {
            source: ra,
            head,
            tail,
        },
    }))
}

enum SlabAcquireOutcome {
    Acquired(SlabBuffer),
    FallbackRandomAccess,
    Stopped,
}

fn acquire_slab_cancellable(
    slab_pool: &ChunkSlabPool,
    size: usize,
    shared: &PipelineShared<'_>,
) -> Result<SlabAcquireOutcome, PipelineError> {
    loop {
        if shared.is_stopping() {
            return Ok(SlabAcquireOutcome::Stopped);
        }
        match slab_pool.acquire_timeout(size, 8, POLL_INTERVAL) {
            Ok(buf) => return Ok(SlabAcquireOutcome::Acquired(buf)),
            Err(PoolError::TimedOut { .. }) => {}
            Err(PoolError::ExceedsPoolCapacity { .. }) => {
                return Ok(SlabAcquireOutcome::FallbackRandomAccess);
            }
            Err(PoolError::Closed) => return Err(PipelineError::Pool(PoolError::Closed)),
            Err(err) => return Err(PipelineError::Pool(err)),
        }
    }
}

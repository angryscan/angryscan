//! Adaptive lock-free parallel striping of large UTF-8 `RandomAccess` text files.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use ads_detect::{
    DetectError, DetectionScratch, StreamCandidate, StreamFinding, WindowSlice,
    resolve_closed_stream_components_before, scan_window_candidates,
};
use ads_extract::{
    DetectedSample, ProbeInfo, RandomAccessSource, TextEncoding, detect_text_encoding,
    sanitize_utf8_with_sub,
};
use ads_mem::{MemoryProfile, PoolError, PoolKind, SlabBuffer};
use ads_sink::{
    ActiveObjectHandle, ErrorKind, FindingRecord, GiantFileCheckpoint, ObjectStatus,
    TelemetryTracker, WorkerResultWriter,
};
use ads_types::{
    LocatorSegment, PluginFaultSummary, ReadPlan, StreamOverlapWindow, align_stream_stripe_window,
};

use crate::source::{DiscoveredObject, classify_io_error_kind};
use crate::watchdog::ObjectStallWatchdog;

use super::config::{POLL_INTERVAL, PipelineConfig, PipelineError, PipelineShared};
use super::emitter::{BatchEmitter, max_batch_target};
use super::extract_sink::{
    ObjectScanAccum, build_completed_summary, build_errored_summary, build_finding_record,
    update_accum,
};

/// No abort active on [`StripedObjectState`].
pub(crate) const ABORT_NONE: u8 = 0;
/// Per-object non-fatal error (e.g. I/O or scratch quota) aborted further stripe claims.
pub(crate) const ABORT_ERROR: u8 = 1;
/// Cooperative graceful pause stopped further stripe claims.
pub(crate) const ABORT_PAUSE: u8 = 2;
/// Cooperative stall watchdog aborted further stripe claims.
pub(crate) const ABORT_STALL: u8 = 3;

/// Extra left read padding (beyond `left_ctx.max(1)`) so `sanitize_utf8_with_sub` never alters
/// bytes inside `[window_start, window_end)`.
const LEFT_READ_PAD_EXTRA: usize = 8;
/// Extra right read padding (beyond `max_match_bytes + right_ctx`) covering two `+3` UTF-8 shifts
/// plus trailing partial UTF-8 sequence isolation.
const RIGHT_READ_PAD_EXTRA: usize = 12;
/// Granularity (`64 KiB`) for `ChunkSlabPool` stripe buffer size classes.
pub(crate) const STRIPE_SLAB_ALIGN_BYTES: usize = 64 * 1024;

/// Computes the aligned Pool B slab size reserved for a single stripe read window.
pub(crate) fn stripe_slab_size_for(stripe_size_bytes: u64, plan: &ads_detect::DetectionPlan) -> u64 {
    let pad_bytes = u64::try_from(
        plan.max_left_ctx()
            .max(1)
            .saturating_add(LEFT_READ_PAD_EXTRA)
            .saturating_add(plan.max_match_bytes())
            .saturating_add(plan.max_right_ctx())
            .saturating_add(RIGHT_READ_PAD_EXTRA),
    )
    .unwrap_or(u64::MAX);
    let raw = stripe_size_bytes.saturating_add(pad_bytes).max(1);
    let align = u64::try_from(STRIPE_SLAB_ALIGN_BYTES).unwrap_or(u64::MAX);
    raw.checked_next_multiple_of(align).unwrap_or(raw)
}

struct ActiveStripeSlots {
    max_active: usize,
    active: Mutex<usize>,
    cvar: Condvar,
}

impl ActiveStripeSlots {
    fn new(max_active: usize) -> Self {
        Self {
            max_active: max_active.max(2),
            active: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn release(&self) {
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        *active = active.saturating_sub(1);
        self.cvar.notify_one();
    }
}

/// RAII slot permit bounding simultaneously active giant files in [`ActiveStripeRegistry`].
pub(crate) struct ActiveStripeSlotGuard {
    slots: Arc<ActiveStripeSlots>,
}

impl Drop for ActiveStripeSlotGuard {
    fn drop(&mut self) {
        self.slots.release();
    }
}

/// Shared fair round-robin registry of active [`StripedObjectState`] giant files.
pub(crate) struct ActiveStripeRegistry {
    count: AtomicUsize,
    queue: Mutex<VecDeque<Arc<StripedObjectState>>>,
    all_registered: Mutex<Vec<Arc<StripedObjectState>>>,
    slots: Arc<ActiveStripeSlots>,
}

impl ActiveStripeRegistry {
    pub(crate) fn new(cpu_threads: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            queue: Mutex::new(VecDeque::new()),
            all_registered: Mutex::new(Vec::new()),
            slots: Arc::new(ActiveStripeSlots::new(cpu_threads.max(2))),
        }
    }

    pub(crate) fn acquire_slot(&self, shared: &PipelineShared<'_>) -> Option<ActiveStripeSlotGuard> {
        let mut active = self
            .slots
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if shared.is_stopping() {
                return None;
            }
            if *active < self.slots.max_active {
                *active += 1;
                return Some(ActiveStripeSlotGuard {
                    slots: Arc::clone(&self.slots),
                });
            }
            let (next_guard, _) = self
                .slots
                .cvar
                .wait_timeout(active, POLL_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner);
            active = next_guard;
        }
    }

    pub(crate) fn register(&self, state: Arc<StripedObjectState>) {
        {
            let mut all = self
                .all_registered
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            all.retain(|s| s.remaining_stripes.load(Ordering::Acquire) > 0);
            all.push(Arc::clone(&state));
        }
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.push_back(state);
        self.count.store(queue.len(), Ordering::Release);
    }

    pub(crate) fn claim_next_stripe(
        &self,
        shared: &PipelineShared<'_>,
    ) -> Option<(Arc<StripedObjectState>, u64)> {
        if self.count.load(Ordering::Acquire) == 0 || shared.is_stopping() {
            return None;
        }
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(state) = queue.pop_front() {
            if let Some(stripe_idx) = state.claim_next_stripe(Some(shared)) {
                if stripe_idx.saturating_add(1) < state.total_stripes
                    && !state.is_aborted()
                    && !shared.is_stopping()
                {
                    queue.push_back(Arc::clone(&state));
                }
                self.count.store(queue.len(), Ordering::Release);
                return Some((state, stripe_idx));
            }
        }
        self.count.store(0, Ordering::Release);
        None
    }

    pub(crate) fn unregister(&self, state: &Arc<StripedObjectState>) {
        {
            let mut all = self
                .all_registered
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            all.retain(|s| !Arc::ptr_eq(s, state));
        }
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.retain(|s| !Arc::ptr_eq(s, state));
        self.count.store(queue.len(), Ordering::Release);
    }

    pub(crate) fn drain_unfinished(&self) -> Vec<Arc<StripedObjectState>> {
        let drained: Vec<Arc<StripedObjectState>> = {
            let mut all = self
                .all_registered
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            all.drain(..)
                .filter(|s| s.remaining_stripes.load(Ordering::Acquire) > 0)
                .collect()
        };
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.clear();
        self.count.store(0, Ordering::Release);
        drained
    }
}

/// Returns `Some(slab_size)` when adaptive parallel striping is enabled by config and a single
/// stripe slab fits within Pool B's `arena_cap`.
pub(crate) fn striping_slab_size_for_mode(
    config: &PipelineConfig,
    plan: &ads_detect::DetectionPlan,
    arena_cap: u64,
    allow_single_thread: bool,
) -> Option<u64> {
    let min_threads = if allow_single_thread { 1 } else { 2 };
    if config.cpu_threads < min_threads
        || matches!(config.memory_profile, MemoryProfile::EmbeddedUdf { .. })
        || !matches!(config.read_plan, ReadPlan::Full)
    {
        return None;
    }
    let slab_size = stripe_slab_size_for(config.stripe_size_bytes, plan);
    (slab_size <= arena_cap).then_some(slab_size)
}

/// Checks whether a `RandomAccess` object qualifies for adaptive parallel striping and returns
/// `Some(bom_len)` if activated.
pub(crate) fn should_stripe_random_access(
    ra_len: u64,
    head: &[u8],
    probe: &ProbeInfo<'_>,
    shared: &PipelineShared<'_>,
    allow_striping: bool,
    allow_single_thread: bool,
) -> Option<u64> {
    if !allow_striping {
        return None;
    }

    let arena_cap = shared
        .slab_pool
        .governor()
        .pool_stats(PoolKind::ChunkSlabArena)
        .capacity_bytes;
    striping_slab_size_for_mode(shared.config, &shared.plan, arena_cap, allow_single_thread)?;

    if ra_len == 0 || ra_len < shared.config.stripe_split_threshold_bytes {
        return None;
    }

    let chain = shared.registry.escalation_chain(probe);
    let first = chain.first()?;
    if first.capabilities.id != "builtin.text" {
        return None;
    }

    let has_more = ra_len > u64::try_from(head.len()).unwrap_or(u64::MAX);
    let DetectedSample::Text {
        encoding: TextEncoding::Utf8,
        bom_len,
    } = detect_text_encoding(head, has_more)
    else {
        return None;
    };

    let bom_len_u64 = u64::try_from(bom_len).unwrap_or(u64::MAX);
    (ra_len > bom_len_u64).then_some(bom_len_u64)
}

struct BoundaryMergeState {
    boundary_candidates: Vec<StreamCandidate>,
    raw_slices: BTreeMap<(u64, u64), String>,
    pending_stripe_ends: BTreeMap<u64, u64>,
    completed_watermark_idx: u64,
    watermark_byte: u64,
    flushed_stripe_ends: BTreeMap<u64, (u64, u64)>,
    flushed_watermark_idx: u64,
    flushed_watermark_byte: u64,
    flushed_findings_count: u64,
    accum: ObjectScanAccum,
    first_error: Option<(ErrorKind, String)>,
}

impl BoundaryMergeState {
    fn new(bom_len: u64, resume_checkpoint: Option<&GiantFileCheckpoint>, start_stripe: u64) -> Self {
        let start_watermark = resume_checkpoint.map_or(bom_len, |cp| cp.watermark_byte);
        let prior_findings = resume_checkpoint.map_or(0, |cp| cp.findings_count);
        let accum = ObjectScanAccum {
            scanned_bytes: start_watermark,
            occurrence_count: prior_findings,
            ..Default::default()
        };
        Self {
            boundary_candidates: Vec::new(),
            raw_slices: BTreeMap::new(),
            pending_stripe_ends: BTreeMap::new(),
            completed_watermark_idx: start_stripe,
            watermark_byte: start_watermark,
            flushed_stripe_ends: BTreeMap::new(),
            flushed_watermark_idx: start_stripe,
            flushed_watermark_byte: start_watermark,
            flushed_findings_count: prior_findings,
            accum,
            first_error: None,
        }
    }

    fn apply_interior_records(&mut self, core_len: u64, records: &[FindingRecord]) {
        self.accum.scanned_bytes = self.accum.scanned_bytes.saturating_add(core_len);
        for rec in records {
            update_accum(&mut self.accum, rec);
        }
    }

    fn advance_watermark(&mut self, stripe_idx: u64, core_end_abs: u64) -> bool {
        let prev = self.watermark_byte;
        if stripe_idx >= self.completed_watermark_idx {
            self.pending_stripe_ends.insert(stripe_idx, core_end_abs);
            while let Some(end_byte) = self
                .pending_stripe_ends
                .remove(&self.completed_watermark_idx)
            {
                self.completed_watermark_idx = self.completed_watermark_idx.saturating_add(1);
                self.watermark_byte = self.watermark_byte.max(end_byte);
            }
        }
        self.watermark_byte > prev
    }

    fn record_flushed_stripe(
        &mut self,
        stripe_idx: u64,
        core_end_abs: u64,
        emitted_findings: u64,
    ) -> (u64, u64) {
        if stripe_idx >= self.flushed_watermark_idx {
            self.flushed_stripe_ends
                .insert(stripe_idx, (core_end_abs, emitted_findings));
            while let Some((end_byte, count)) =
                self.flushed_stripe_ends.remove(&self.flushed_watermark_idx)
            {
                self.flushed_watermark_idx = self.flushed_watermark_idx.saturating_add(1);
                self.flushed_watermark_byte = self.flushed_watermark_byte.max(end_byte);
                self.flushed_findings_count = self.flushed_findings_count.saturating_add(count);
            }
        }
        (self.flushed_watermark_byte, self.flushed_findings_count)
    }

    fn take_raw_for_findings(&mut self, findings: &[StreamFinding]) -> Vec<(StreamFinding, String)> {
        let mut out = Vec::with_capacity(findings.len());
        for f in findings {
            let text = self
                .raw_slices
                .get(&(f.start, f.end))
                .cloned()
                .unwrap_or_default();
            out.push((f.clone(), text));
        }
        let still_needed: BTreeSet<(u64, u64)> = self
            .boundary_candidates
            .iter()
            .map(|c| (c.start, c.end))
            .collect();
        self.raw_slices
            .retain(|key, _| still_needed.contains(key));
        out
    }
}

/// Shared lazy-cursor state for a single giant UTF-8 file scanned across multiple CPU workers.
pub(crate) struct StripedObjectState {
    pub(crate) object_id: u64,
    pub(crate) object: DiscoveredObject,
    pub(crate) source: Arc<dyn RandomAccessSource>,
    pub(crate) total_len: u64,
    pub(crate) bom_len: u64,
    pub(crate) stripe_size: u64,
    pub(crate) total_stripes: u64,
    pub(crate) start_stripe: u64,
    next_stripe: AtomicU64,
    remaining_stripes: AtomicU64,
    abort_state: AtomicU8,
    watermark_byte: AtomicU64,
    last_checkpoint_watermark: Mutex<u64>,
    finished_telemetry: AtomicBool,
    telemetry: Arc<TelemetryTracker>,
    pub(crate) active_handle: ActiveObjectHandle,
    watchdog: Option<ObjectStallWatchdog>,
    boundary_merge: Mutex<BoundaryMergeState>,
    // Declared after `source` so the underlying file handle closes before releasing the slot.
    _slot_guard: ActiveStripeSlotGuard,
}

impl Drop for StripedObjectState {
    fn drop(&mut self) {
        self.finish_telemetry_once(&self.telemetry, ObjectStatus::Errored);
    }
}

impl StripedObjectState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        object_id: u64,
        object: DiscoveredObject,
        source: Arc<dyn RandomAccessSource>,
        total_len: u64,
        bom_len: u64,
        stripe_size: u64,
        telemetry: Arc<TelemetryTracker>,
        slot_guard: ActiveStripeSlotGuard,
        resume_checkpoint: Option<&GiantFileCheckpoint>,
        watchdog: Option<ObjectStallWatchdog>,
    ) -> Arc<Self> {
        let content_len = total_len.saturating_sub(bom_len);
        let stripe_step = stripe_size.max(1);
        let total_stripes = content_len.div_ceil(stripe_step).max(1);
        let start_stripe = resume_checkpoint
            .map_or(0, |cp| cp.watermark_byte.saturating_sub(bom_len) / stripe_step)
            .min(total_stripes.saturating_sub(1));
        let stripes_remaining = total_stripes.saturating_sub(start_stripe);
        let start_watermark = resume_checkpoint.map_or(bom_len, |cp| cp.watermark_byte);
        let active_handle =
            telemetry.start_active_object_handle(object_id, &object.uri, object.total_bytes, 0);
        if start_watermark > 0 {
            active_handle.add_scanned_bytes(start_watermark);
        }
        if let Some(cp) = resume_checkpoint
            && cp.findings_count > 0
        {
            active_handle.add_preliminary_hits(cp.findings_count);
        }

        Arc::new(Self {
            object_id,
            object,
            source,
            total_len,
            bom_len,
            stripe_size: stripe_step,
            total_stripes,
            start_stripe,
            next_stripe: AtomicU64::new(start_stripe),
            remaining_stripes: AtomicU64::new(stripes_remaining),
            abort_state: AtomicU8::new(ABORT_NONE),
            watermark_byte: AtomicU64::new(start_watermark),
            last_checkpoint_watermark: Mutex::new(start_watermark),
            finished_telemetry: AtomicBool::new(false),
            telemetry,
            active_handle,
            watchdog,
            boundary_merge: Mutex::new(BoundaryMergeState::new(
                bom_len,
                resume_checkpoint,
                start_stripe,
            )),
            _slot_guard: slot_guard,
        })
    }

    pub(crate) fn is_aborted(&self) -> bool {
        self.abort_state.load(Ordering::Acquire) != ABORT_NONE
    }

    pub(crate) fn abort_code(&self) -> u8 {
        self.abort_state.load(Ordering::Acquire)
    }

    pub(crate) fn is_stalled(&self) -> bool {
        self.watchdog
            .as_ref()
            .is_some_and(ObjectStallWatchdog::is_stalled)
    }

    pub(crate) fn touch_watchdog(&self) {
        if let Some(wd) = &self.watchdog {
            wd.touch();
        }
    }

    pub(crate) fn stall_error(&self) -> (ErrorKind, String) {
        (
            ErrorKind::StallTimeout,
            format!("object {} stalled without progress", self.object.uri),
        )
    }

    #[allow(dead_code)]
    pub(crate) fn watermark_byte(&self) -> u64 {
        self.watermark_byte.load(Ordering::Acquire)
    }

    pub(crate) fn claim_next_stripe(&self, shared: Option<&PipelineShared<'_>>) -> Option<u64> {
        if self.is_aborted()
            || shared.is_some_and(PipelineShared::is_stopping)
            || self.next_stripe.load(Ordering::Acquire) >= self.total_stripes
        {
            return None;
        }
        let idx = self.next_stripe.fetch_add(1, Ordering::AcqRel);
        (idx < self.total_stripes).then_some(idx)
    }

    fn abort_and_drain_unclaimed(&self, code: u8, error: Option<(ErrorKind, String)>) -> u64 {
        if let Some((kind, msg)) = error {
            let mut merge = self
                .boundary_merge
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if merge.first_error.is_none() {
                merge.first_error = Some((kind, msg));
            }
        }
        let _ = self.abort_state.compare_exchange(
            ABORT_NONE,
            code,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let prev_next = self
            .next_stripe
            .fetch_max(self.total_stripes, Ordering::AcqRel);
        self.total_stripes.saturating_sub(prev_next)
    }

    pub(crate) fn finish_telemetry_once(&self, telemetry: &TelemetryTracker, status: ObjectStatus) {
        if !self.finished_telemetry.swap(true, Ordering::AcqRel) {
            telemetry.finish_object(self.object_id, status, self.object.total_bytes);
        }
    }
}

enum BufferAcquire {
    Acquired(SlabBuffer),
    Aborted(Option<(ErrorKind, String)>),
}

fn acquire_stripe_buffer(
    read_len: usize,
    state: &StripedObjectState,
    shared: &PipelineShared<'_>,
) -> Result<BufferAcquire, PipelineError> {
    let slab_size = read_len
        .max(1)
        .checked_next_multiple_of(STRIPE_SLAB_ALIGN_BYTES)
        .unwrap_or(read_len);
    loop {
        if shared.is_cancelling() {
            return Err(PipelineError::Cancelled);
        }
        if state.is_stalled() {
            return Ok(BufferAcquire::Aborted(Some(state.stall_error())));
        }
        if matches!(state.abort_code(), ABORT_ERROR | ABORT_STALL) {
            return Ok(BufferAcquire::Aborted(None));
        }
        let wait_timeout = if let Some(wd) = &state.watchdog {
            let rem = wd.remaining_timeout();
            if rem.is_zero() {
                return Ok(BufferAcquire::Aborted(Some(state.stall_error())));
            }
            POLL_INTERVAL.min(rem).max(Duration::from_millis(1))
        } else {
            POLL_INTERVAL
        };
        match shared.slab_pool.acquire_timeout(slab_size, 8, wait_timeout) {
            Ok(buf) => return Ok(BufferAcquire::Acquired(buf)),
            Err(PoolError::TimedOut { .. }) => {}
            Err(PoolError::Closed) => return Err(PipelineError::Pool(PoolError::Closed)),
            Err(err) => return Err(PipelineError::Pool(err)),
        }
    }
}

fn partition_interior_and_boundary(
    mut candidates: Vec<StreamCandidate>,
    core_start_abs: u64,
    core_end_abs: u64,
    max_match_bytes: u64,
    is_first_stripe: bool,
    is_last_stripe: bool,
) -> (Vec<StreamCandidate>, Vec<StreamCandidate>) {
    if candidates.is_empty() {
        return (Vec::new(), Vec::new());
    }
    candidates.sort_by(|a, b| {
        a.field_index
            .cmp(&b.field_index)
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
    });

    let mut interior = Vec::new();
    let mut boundary = Vec::new();
    let mut pos = 0usize;
    while pos < candidates.len() {
        let first = &candidates[pos];
        let comp_field = first.field_index;
        let comp_min_start = first.start;
        let mut comp_max_end = first.end;
        let mut comp_end = pos + 1;

        while comp_end < candidates.len() {
            let cand = &candidates[comp_end];
            if cand.field_index != comp_field || cand.start >= comp_max_end {
                break;
            }
            if cand.start < cand.end && cand.end > comp_max_end {
                comp_max_end = cand.end;
            }
            comp_end += 1;
        }

        let left_closed =
            is_first_stripe || comp_min_start >= core_start_abs.saturating_add(max_match_bytes);
        let right_closed = is_last_stripe || comp_max_end <= core_end_abs;
        if left_closed && right_closed {
            interior.extend_from_slice(&candidates[pos..comp_end]);
        } else {
            boundary.extend_from_slice(&candidates[pos..comp_end]);
        }

        pos = comp_end;
    }

    (interior, boundary)
}

fn build_record_from_stream_finding(
    state: &StripedObjectState,
    finding: &StreamFinding,
    matched_raw: &str,
    shared: &PipelineShared<'_>,
) -> FindingRecord {
    build_finding_record(
        state.object_id,
        &state.object.uri,
        vec![LocatorSegment::FileByteRange {
            start: finding.start,
            end: finding.end,
        }],
        matched_raw,
        finding.detector_id,
        &finding.detector_key,
        finding.severity,
        finding.flags,
        finding.confidence_bp,
        shared,
    )
}

fn emit_and_flush_stripe_batches(
    records: Vec<FindingRecord>,
    faults: Vec<PluginFaultSummary>,
    writer: &mut dyn WorkerResultWriter,
    max_batch: u64,
) -> Result<u64, PipelineError> {
    if records.is_empty() && faults.is_empty() {
        return Ok(0);
    }
    let mut emitter = BatchEmitter::new(writer, max_batch);
    emitter.push_faults(faults);
    for rec in records {
        emitter.push_finding(rec, true)?;
    }
    emitter.flush_pending_batches()?;
    let sent_count = emitter.findings_emitted;
    drop(emitter);
    // Barrier invariant: flush this worker's batches BEFORE decrementing `remaining_stripes`.
    writer.flush()?;
    Ok(sent_count)
}

fn abort_stripe_and_maybe_finalize(
    state: &Arc<StripedObjectState>,
    error: Option<(ErrorKind, String)>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
) -> Result<(u64, u64), PipelineError> {
    let code = match &error {
        Some((ErrorKind::StallTimeout, _)) => ABORT_STALL,
        Some(_) => ABORT_ERROR,
        None => state.abort_code(),
    };
    let skipped = state.abort_and_drain_unclaimed(code, error);
    let dec = skipped.saturating_add(1);
    if state.remaining_stripes.fetch_sub(dec, Ordering::AcqRel) == dec {
        finalize_striped_object(state, shared, writer, 0)
    } else {
        Ok((0, 0))
    }
}

fn abort_stripe_and_maybe_finalize_paused(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
    already_emitted: u64,
) -> Result<(u64, u64), PipelineError> {
    let skipped = state.abort_and_drain_unclaimed(ABORT_PAUSE, None);
    let dec = skipped.saturating_add(1);
    if state.remaining_stripes.fetch_sub(dec, Ordering::AcqRel) == dec {
        finalize_paused_striped_object(state, shared, writer, already_emitted)
    } else {
        Ok((0, already_emitted))
    }
}

struct ScannedStripe {
    records: Vec<FindingRecord>,
    boundary: Vec<StreamCandidate>,
    boundary_raws: Vec<((u64, u64), String)>,
    plugin_faults: Vec<PluginFaultSummary>,
    core_len: u64,
    core_end_abs: u64,
}

enum StripeScanStep {
    Scanned(ScannedStripe),
    Aborted(Option<(ErrorKind, String)>),
}

enum BufferLoad {
    Loaded {
        buffer: SlabBuffer,
        read_len: usize,
        read_start_rel: u64,
        raw_core_start_rel: u64,
        raw_core_end_rel: u64,
    },
    Aborted(Option<(ErrorKind, String)>),
}

fn load_stripe_buffer(
    state: &StripedObjectState,
    stripe_idx: u64,
    shared: &PipelineShared<'_>,
) -> Result<BufferLoad, PipelineError> {
    let content_len = state.total_len.saturating_sub(state.bom_len);
    let raw_core_start_rel = stripe_idx.saturating_mul(state.stripe_size);
    let raw_core_end_rel = raw_core_start_rel
        .saturating_add(state.stripe_size)
        .min(content_len);

    let left_pad = u64::try_from(
        shared
            .plan
            .max_left_ctx()
            .max(1)
            .saturating_add(LEFT_READ_PAD_EXTRA),
    )
    .unwrap_or(u64::MAX);
    let right_pad = u64::try_from(
        shared
            .plan
            .max_match_bytes()
            .saturating_add(shared.plan.max_right_ctx())
            .saturating_add(RIGHT_READ_PAD_EXTRA),
    )
    .unwrap_or(u64::MAX);

    let read_start_rel = raw_core_start_rel.saturating_sub(left_pad);
    let read_end_rel = raw_core_end_rel.saturating_add(right_pad).min(content_len);
    let read_len = usize::try_from(read_end_rel.saturating_sub(read_start_rel)).map_err(|_| {
        PipelineError::InvalidConfig(String::from("stripe read window exceeds usize::MAX"))
    })?;

    let mut buffer = match acquire_stripe_buffer(read_len, state, shared)? {
        BufferAcquire::Acquired(buf) => buf,
        BufferAcquire::Aborted(err) => return Ok(BufferLoad::Aborted(err)),
    };

    if read_len > 0
        && let Err(io_err) = state
            .source
            .read_exact_at(state.bom_len + read_start_rel, &mut buffer.as_mut_slice()[..read_len])
    {
        drop(buffer);
        let err_kind = classify_io_error_kind(&io_err);
        return Ok(BufferLoad::Aborted(Some((err_kind, io_err.to_string()))));
    }
    if state.is_stalled() {
        drop(buffer);
        return Ok(BufferLoad::Aborted(Some(state.stall_error())));
    }
    state.touch_watchdog();
    buffer.mark_written(read_len);

    Ok(BufferLoad::Loaded {
        buffer,
        read_len,
        read_start_rel,
        raw_core_start_rel,
        raw_core_end_rel,
    })
}

struct ResolvedStripeParts {
    records: Vec<FindingRecord>,
    boundary: Vec<StreamCandidate>,
    boundary_raws: Vec<((u64, u64), String)>,
}

fn resolve_interior_and_collect_boundary(
    state: &StripedObjectState,
    stripe_idx: u64,
    abs_win: StreamOverlapWindow,
    window_text: &str,
    candidates: Vec<StreamCandidate>,
    shared: &PipelineShared<'_>,
) -> ResolvedStripeParts {
    let max_match_u64 = u64::try_from(shared.plan.max_match_bytes()).unwrap_or(u64::MAX);
    let (mut interior, boundary) = partition_interior_and_boundary(
        candidates,
        abs_win.core_start,
        abs_win.core_end,
        max_match_u64,
        stripe_idx == 0,
        stripe_idx.saturating_add(1) == state.total_stripes,
    );

    let flushed_interior = resolve_closed_stream_components_before(&mut interior, None, |id| {
        shared.plan.detector_key(id)
    });

    let mut records = Vec::with_capacity(flushed_interior.findings.len());
    for f in &flushed_interior.findings {
        let rel_s = usize::try_from(f.start - abs_win.window_start).unwrap_or(0);
        let rel_e = usize::try_from(f.end - abs_win.window_start).unwrap_or(rel_s);
        let matched_raw = &window_text[rel_s..rel_e];
        records.push(build_record_from_stream_finding(state, f, matched_raw, shared));
    }

    let mut boundary_raws = Vec::with_capacity(boundary.len());
    for c in &boundary {
        let rel_s = usize::try_from(c.start - abs_win.window_start).unwrap_or(0);
        let rel_e = usize::try_from(c.end - abs_win.window_start).unwrap_or(rel_s);
        boundary_raws.push(((c.start, c.end), String::from(&window_text[rel_s..rel_e])));
    }

    ResolvedStripeParts {
        records,
        boundary,
        boundary_raws,
    }
}

fn read_and_scan_stripe(
    state: &Arc<StripedObjectState>,
    stripe_idx: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
) -> Result<StripeScanStep, PipelineError> {
    let (buffer, read_len, read_start_rel, raw_core_start_rel, raw_core_end_rel) =
        match load_stripe_buffer(state, stripe_idx, shared)? {
            BufferLoad::Loaded {
                buffer,
                read_len,
                read_start_rel,
                raw_core_start_rel,
                raw_core_end_rel,
            } => (
                buffer,
                read_len,
                read_start_rel,
                raw_core_start_rel,
                raw_core_end_rel,
            ),
            BufferLoad::Aborted(err) => return Ok(StripeScanStep::Aborted(err)),
        };

    let content_len = state.total_len.saturating_sub(state.bom_len);
    let sanitized = sanitize_utf8_with_sub(&buffer.as_slice()[..read_len]);
    let local_win = align_stream_stripe_window(
        sanitized.as_bytes(),
        read_start_rel,
        content_len,
        raw_core_start_rel,
        raw_core_end_rel,
        shared.plan.max_left_ctx(),
        shared.plan.max_match_bytes(),
        shared.plan.max_right_ctx(),
    );

    let abs_win = StreamOverlapWindow {
        core_start: state.bom_len + local_win.core_start,
        core_end: state.bom_len + local_win.core_end,
        window_start: state.bom_len + local_win.window_start,
        window_end: state.bom_len + local_win.window_end,
        is_bof: local_win.is_bof,
        is_eof: local_win.is_eof,
    };

    let win_rel_start = usize::try_from(local_win.window_start - read_start_rel).unwrap_or(0);
    let win_rel_end = usize::try_from(local_win.window_end - read_start_rel).unwrap_or(0);
    let window_text = &sanitized[win_rel_start..win_rel_end];

    if state.is_stalled() {
        drop(sanitized);
        drop(buffer);
        return Ok(StripeScanStep::Aborted(Some(state.stall_error())));
    }

    let window_out = match scan_window_candidates(
        &shared.plan,
        scratch,
        WindowSlice {
            bytes: window_text,
            window: abs_win,
        },
        shared.config.scan_profile,
        None,
    ) {
        Ok(out) => out,
        Err(err @ DetectError::PlanMismatch { .. }) => {
            drop(sanitized);
            drop(buffer);
            let _ = state.abort_and_drain_unclaimed(ABORT_ERROR, None);
            shared.active_stripes.unregister(state);
            state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
            return Err(PipelineError::Detect(err));
        }
        Err(err) => {
            drop(sanitized);
            drop(buffer);
            return Ok(StripeScanStep::Aborted(Some((
                ErrorKind::QuotaExceeded,
                err.to_string(),
            ))));
        }
    };

    let parts = resolve_interior_and_collect_boundary(
        state,
        stripe_idx,
        abs_win,
        window_text,
        window_out.candidates,
        shared,
    );

    // CRITICAL DEADLOCK RULE: drop Pool B `SlabBuffer` BEFORE acquiring Pool D (`emit_batch`).
    drop(sanitized);
    drop(buffer);

    if state.is_stalled() {
        return Ok(StripeScanStep::Aborted(Some(state.stall_error())));
    }
    state.touch_watchdog();

    Ok(StripeScanStep::Scanned(ScannedStripe {
        records: parts.records,
        boundary: parts.boundary,
        boundary_raws: parts.boundary_raws,
        plugin_faults: window_out.plugin_faults,
        core_len: abs_win.core_end.saturating_sub(abs_win.core_start),
        core_end_abs: abs_win.core_end,
    }))
}

fn merge_scanned_stripe(
    state: &Arc<StripedObjectState>,
    stripe_idx: u64,
    scanned: ScannedStripe,
    shared: &PipelineShared<'_>,
) -> (Vec<FindingRecord>, Vec<PluginFaultSummary>, u64, u64) {
    let mut records = scanned.records;
    let (flushed_boundary_pairs, new_watermark) = {
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        merge.apply_interior_records(scanned.core_len, &records);

        for (span_key, slice_text) in scanned.boundary_raws {
            merge.raw_slices.entry(span_key).or_insert(slice_text);
        }
        merge.boundary_candidates.extend(scanned.boundary);

        let watermark_advanced = merge.advance_watermark(stripe_idx, scanned.core_end_abs);
        let watermark = merge.watermark_byte;
        let flushed = if watermark_advanced && merge.completed_watermark_idx < state.total_stripes {
            let resolved = resolve_closed_stream_components_before(
                &mut merge.boundary_candidates,
                Some(watermark),
                |id| shared.plan.detector_key(id),
            );
            merge.take_raw_for_findings(&resolved.findings)
        } else {
            Vec::new()
        };
        (flushed, watermark)
    };
    state
        .watermark_byte
        .fetch_max(new_watermark, Ordering::Release);

    if !flushed_boundary_pairs.is_empty() {
        let mut boundary_records = Vec::with_capacity(flushed_boundary_pairs.len());
        for (f, matched_raw) in &flushed_boundary_pairs {
            boundary_records.push(build_record_from_stream_finding(
                state,
                f,
                matched_raw,
                shared,
            ));
        }
        {
            let mut merge = state
                .boundary_merge
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for rec in &boundary_records {
                update_accum(&mut merge.accum, rec);
            }
        }
        records.extend(boundary_records);
    }

    (
        records,
        scanned.plugin_faults,
        scanned.core_len,
        scanned.core_end_abs,
    )
}

fn maybe_record_periodic_checkpoint(
    state: &Arc<StripedObjectState>,
    flushed_watermark: u64,
    flushed_findings: u64,
    shared: &PipelineShared<'_>,
) -> Result<(), PipelineError> {
    let Some(interval) = shared
        .config
        .giant_checkpoint_interval_bytes
        .filter(|&v| v > 0)
    else {
        return Ok(());
    };
    if flushed_watermark >= state.total_len {
        return Ok(());
    }
    let mut prev_ckpt = state
        .last_checkpoint_watermark
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if flushed_watermark <= *prev_ckpt || flushed_watermark / interval <= *prev_ckpt / interval {
        return Ok(());
    }
    shared.sink.record_giant_file_checkpoint(&GiantFileCheckpoint {
        object_id: state.object_id,
        source_uri: state.object.uri.clone(),
        source_fingerprint: state.object.source_fingerprint.clone(),
        watermark_byte: flushed_watermark,
        total_bytes: state.total_len,
        findings_count: flushed_findings,
        epoch: shared.active_epoch,
    })?;
    *prev_ckpt = flushed_watermark;
    Ok(())
}

/// Processes a single claimed stripe `stripe_idx` of `state` on the calling CPU worker.
///
/// Returns `(objects_completed_delta, findings_emitted_delta)`.
pub(crate) fn process_stripe(
    state: &Arc<StripedObjectState>,
    stripe_idx: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
) -> Result<(u64, u64), PipelineError> {
    if shared.is_cancelling() {
        return Err(PipelineError::Cancelled);
    }
    if state.is_stalled() {
        return abort_stripe_and_maybe_finalize(state, Some(state.stall_error()), shared, writer);
    }
    if matches!(state.abort_code(), ABORT_ERROR | ABORT_STALL) {
        return abort_stripe_and_maybe_finalize(state, None, shared, writer);
    }

    let scanned = match read_and_scan_stripe(state, stripe_idx, shared, scratch)? {
        StripeScanStep::Scanned(scanned) => scanned,
        StripeScanStep::Aborted(err) => {
            return abort_stripe_and_maybe_finalize(state, err, shared, writer);
        }
    };

    let (records, plugin_faults, core_len, core_end_abs) =
        merge_scanned_stripe(state, stripe_idx, scanned, shared);

    state.active_handle.add_scanned_bytes(core_len);
    let hits = u64::try_from(records.len()).unwrap_or(u64::MAX);
    if hits > 0 {
        state.active_handle.add_preliminary_hits(hits);
    }

    let max_batch = max_batch_target(&shared.governor);
    let sent_count = match emit_and_flush_stripe_batches(records, plugin_faults, writer, max_batch) {
        Ok(n) => n,
        Err(err) => {
            let _ = state.abort_and_drain_unclaimed(ABORT_ERROR, None);
            shared.active_stripes.unregister(state);
            state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
            return Err(err);
        }
    };

    let (flushed_watermark, flushed_findings) = {
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        merge.record_flushed_stripe(stripe_idx, core_end_abs, sent_count)
    };

    if !state.is_stalled() {
        state.touch_watchdog();
    }

    maybe_record_periodic_checkpoint(state, flushed_watermark, flushed_findings, shared)?;

    if shared.is_pausing() && !shared.is_cancelling() {
        return abort_stripe_and_maybe_finalize_paused(state, shared, writer, sent_count);
    }

    if state.remaining_stripes.fetch_sub(1, Ordering::AcqRel) == 1 {
        if state.abort_code() == ABORT_PAUSE {
            finalize_paused_striped_object(state, shared, writer, sent_count)
        } else {
            finalize_striped_object(state, shared, writer, sent_count)
        }
    } else {
        Ok((0, sent_count))
    }
}

enum PauseFinalizePlan {
    DelegateToTerminal,
    Checkpoint {
        final_records: Vec<FindingRecord>,
        watermark_byte: u64,
        findings_count: u64,
        has_completed_stripes: bool,
    },
}

fn finalize_paused_striped_object(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
    already_emitted: u64,
) -> Result<(u64, u64), PipelineError> {
    shared.active_stripes.unregister(state);
    let max_batch = max_batch_target(&shared.governor);
    let mut total_emitted = already_emitted;

    let plan = {
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if merge.first_error.is_some()
            || matches!(state.abort_code(), ABORT_ERROR | ABORT_STALL)
            || merge.flushed_watermark_idx >= state.total_stripes
        {
            PauseFinalizePlan::DelegateToTerminal
        } else {
            let wm = merge.flushed_watermark_byte;
            merge.boundary_candidates.retain(|c| c.start < wm);
            let resolved = resolve_closed_stream_components_before(
                &mut merge.boundary_candidates,
                None,
                |id| shared.plan.detector_key(id),
            );
            let pairs = merge.take_raw_for_findings(&resolved.findings);
            let mut final_recs = Vec::with_capacity(pairs.len());
            for (f, matched_raw) in &pairs {
                let rec = build_record_from_stream_finding(state, f, matched_raw, shared);
                update_accum(&mut merge.accum, &rec);
                final_recs.push(rec);
            }
            let total_flushed_findings = merge
                .flushed_findings_count
                .saturating_add(u64::try_from(final_recs.len()).unwrap_or(u64::MAX));
            PauseFinalizePlan::Checkpoint {
                final_records: final_recs,
                watermark_byte: wm,
                findings_count: total_flushed_findings,
                has_completed_stripes: merge.flushed_watermark_idx > state.start_stripe,
            }
        }
    };

    let (final_records, watermark_byte, findings_count, has_completed_stripes) = match plan {
        PauseFinalizePlan::DelegateToTerminal => {
            return finalize_striped_object(state, shared, writer, already_emitted);
        }
        PauseFinalizePlan::Checkpoint {
            final_records,
            watermark_byte,
            findings_count,
            has_completed_stripes,
        } => (
            final_records,
            watermark_byte,
            findings_count,
            has_completed_stripes,
        ),
    };

    if final_records.is_empty() {
        writer.flush()?;
    } else {
        state
            .active_handle
            .add_preliminary_hits(u64::try_from(final_records.len()).unwrap_or(u64::MAX));
        match emit_and_flush_stripe_batches(final_records, Vec::new(), writer, max_batch) {
            Ok(n) => total_emitted = total_emitted.saturating_add(n),
            Err(err) => {
                state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
                return Err(err);
            }
        }
    }

    if has_completed_stripes && watermark_byte > 0 {
        shared.sink.record_giant_file_checkpoint(&GiantFileCheckpoint {
            object_id: state.object_id,
            source_uri: state.object.uri.clone(),
            source_fingerprint: state.object.source_fingerprint.clone(),
            watermark_byte,
            total_bytes: state.total_len,
            findings_count,
            epoch: shared.active_epoch,
        })?;
    }

    // Prevent Drop from marking a cleanly paused giant object as ObjectStatus::Errored.
    state.finished_telemetry.store(true, Ordering::Release);
    Ok((0, total_emitted))
}

pub(crate) fn finalize_paused_from_drain(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
) -> Result<(u64, u64), PipelineError> {
    let skipped = state.abort_and_drain_unclaimed(ABORT_PAUSE, None);
    if skipped > 0 && state.remaining_stripes.fetch_sub(skipped, Ordering::AcqRel) == skipped {
        finalize_paused_striped_object(state, shared, writer, 0)
    } else {
        Ok((0, 0))
    }
}

fn finalize_striped_object(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
    already_emitted: u64,
) -> Result<(u64, u64), PipelineError> {
    shared.active_stripes.unregister(state);
    let max_batch = max_batch_target(&shared.governor);
    let mut total_emitted = already_emitted;

    let (final_records, pending_error) = {
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((err_kind, err_msg)) = merge.first_error.take() {
            (Vec::new(), Some((err_kind, err_msg)))
        } else {
            let resolved = resolve_closed_stream_components_before(
                &mut merge.boundary_candidates,
                None,
                |id| shared.plan.detector_key(id),
            );
            let pairs = merge.take_raw_for_findings(&resolved.findings);
            let mut final_recs = Vec::with_capacity(pairs.len());
            for (f, matched_raw) in &pairs {
                let rec = build_record_from_stream_finding(state, f, matched_raw, shared);
                update_accum(&mut merge.accum, &rec);
                final_recs.push(rec);
            }
            merge.watermark_byte = state.total_len;
            (final_recs, None)
        }
    };

    if !final_records.is_empty() {
        state
            .active_handle
            .add_preliminary_hits(u64::try_from(final_records.len()).unwrap_or(u64::MAX));
        match emit_and_flush_stripe_batches(final_records, Vec::new(), writer, max_batch) {
            Ok(n) => total_emitted = total_emitted.saturating_add(n),
            Err(err) => {
                state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
                return Err(err);
            }
        }
    }

    if pending_error.is_none() {
        state
            .watermark_byte
            .fetch_max(state.total_len, Ordering::Release);
    }

    let (final_status, summary) = {
        let merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((err_kind, err_msg)) = pending_error {
            (
                ObjectStatus::Errored,
                build_errored_summary(
                    state.object_id,
                    state.object.clone(),
                    &merge.accum,
                    err_kind,
                    err_msg,
                ),
            )
        } else {
            build_completed_summary(
                state.object_id,
                state.object.clone(),
                &merge.accum,
                String::from("text"),
                false,
                Some(String::from(TextEncoding::Utf8.name())),
            )
        }
    };

    if let Err(err) = BatchEmitter::new(writer, max_batch).emit_summary(summary) {
        state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
        return Err(PipelineError::Sink(err));
    }

    state.finish_telemetry_once(&shared.telemetry, final_status);
    Ok((1, total_emitted))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io;

    use ads_detect::{DetectionPlan, DetectionScratch, ScratchBudget};
    use ads_extract::ExtractorRegistry;
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities};
    use ads_sink::{
        FindingBatch, MemoryBackedResultSink, ObjectScanSummary, ResultSink, ScanLifecycleState,
        ScanProgressSnapshot, ScanSummary, SinkError, WorkerResultWriter,
    };

    use super::*;

    struct DummyRaSource(u64);

    impl RandomAccessSource for DummyRaSource {
        fn len(&self) -> u64 {
            self.0
        }

        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    struct FilledRaSource(Vec<u8>);

    impl RandomAccessSource for FilledRaSource {
        fn len(&self) -> u64 {
            u64::try_from(self.0.len()).unwrap_or(u64::MAX)
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let Ok(start) = usize::try_from(offset) else {
                return Ok(0);
            };
            if start >= self.0.len() || buf.is_empty() {
                return Ok(0);
            }
            let n = (self.0.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }

    struct CaptureWriter {
        inner: Box<dyn WorkerResultWriter>,
        summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
    }

    impl WorkerResultWriter for CaptureWriter {
        fn try_emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            if !batch.object_summaries.is_empty() {
                self.summaries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(batch.object_summaries.iter().cloned());
            }
            self.inner.try_emit_batch(batch)
        }

        fn emit_batch(&mut self, batch: FindingBatch) -> Result<(), SinkError> {
            if !batch.object_summaries.is_empty() {
                self.summaries
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(batch.object_summaries.iter().cloned());
            }
            self.inner.emit_batch(batch)
        }

        fn flush(&mut self) -> Result<(), SinkError> {
            self.inner.flush()
        }
    }

    struct CaptureSinkShared {
        inner: MemoryBackedResultSink,
        checkpoints: Arc<Mutex<Vec<GiantFileCheckpoint>>>,
        summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
    }

    impl ResultSink for CaptureSinkShared {
        fn open_worker_writer(
            &self,
            worker_id: usize,
        ) -> Result<Box<dyn WorkerResultWriter>, SinkError> {
            Ok(Box::new(CaptureWriter {
                inner: self.inner.open_worker_writer(worker_id)?,
                summaries: Arc::clone(&self.summaries),
            }))
        }

        fn report_plugin_fault(&self, fault: PluginFaultSummary) -> Result<(), SinkError> {
            self.inner.report_plugin_fault(fault)
        }

        fn progress_snapshot(&self) -> ScanProgressSnapshot {
            self.inner.progress_snapshot()
        }

        fn finalize(&self) -> Result<ScanSummary, SinkError> {
            self.inner.finalize()
        }

        fn close(&self) {
            self.inner.close();
        }

        fn record_giant_file_checkpoint(
            &self,
            checkpoint: &GiantFileCheckpoint,
        ) -> Result<(), SinkError> {
            self.checkpoints
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(checkpoint.clone());
            self.inner.record_giant_file_checkpoint(checkpoint)
        }

        fn discard_staged_object(&self, object_id: u64) -> Result<(), SinkError> {
            self.inner.discard_staged_object(object_id)
        }

        fn record_state_transition(&self, state: ScanLifecycleState) -> Result<(), SinkError> {
            self.inner.record_state_transition(state)
        }
    }

    struct PauseRaceTestEnv {
        governor: Arc<MemoryGovernor>,
        telemetry: Arc<TelemetryTracker>,
        checkpoints: Arc<Mutex<Vec<GiantFileCheckpoint>>>,
        summaries: Arc<Mutex<Vec<ObjectScanSummary>>>,
        sink: Arc<dyn ResultSink>,
        plan: Arc<DetectionPlan>,
        registry: Arc<ExtractorRegistry>,
        state: Arc<StripedObjectState>,
    }

    fn make_pause_race_test_env(total_len: u64, stripe_size: u64) -> PauseRaceTestEnv {
        let caps = PoolCapacities {
            compute_scratch: 8 * 1024 * 1024,
            chunk_slab_arena: 8 * 1024 * 1024,
            container_state: 4 * 1024 * 1024,
            findings_stream: 4 * 1024 * 1024,
        };
        let total = caps.compute_scratch
            + caps.chunk_slab_arena
            + caps.container_state
            + caps.findings_stream;
        let governor = Arc::new(MemoryGovernor::from_plan(MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 64 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 64 * 1024 * 1024,
            total_budget_bytes: total,
            pools: caps,
            container_admission_slots: 2,
            cpu_threads: 2,
            io_threads: 1,
        }));
        let telemetry = Arc::new(TelemetryTracker::new());
        let checkpoints = Arc::new(Mutex::new(Vec::new()));
        let summaries = Arc::new(Mutex::new(Vec::new()));
        let sink: Arc<dyn ResultSink> = Arc::new(CaptureSinkShared {
            inner: MemoryBackedResultSink::with_telemetry(
                Arc::clone(&governor),
                Arc::clone(&telemetry),
            ),
            checkpoints: Arc::clone(&checkpoints),
            summaries: Arc::clone(&summaries),
        });
        let plan = Arc::new(
            DetectionPlan::from_sources(std::iter::empty(), &BTreeSet::new()).expect("empty plan"),
        );
        let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());

        let data = vec![b' '; usize::try_from(total_len).unwrap()];
        let obj = DiscoveredObject {
            uri: String::from("mem://pause_race.txt"),
            source_id: String::from("mem"),
            file_name: Some(String::from("pause_race.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: total_len,
            source_fingerprint: None,
            opaque_key: String::from("pause_race"),
        };
        telemetry.record_discovered(total_len);
        telemetry.record_selected(total_len);

        let slots = Arc::new(ActiveStripeSlots::new(2));
        {
            let mut active = slots.active.lock().unwrap_or_else(PoisonError::into_inner);
            *active += 1;
        }
        let guard = ActiveStripeSlotGuard {
            slots: Arc::clone(&slots),
        };
        let state = StripedObjectState::new(
            1,
            obj,
            Arc::new(FilledRaSource(data)),
            total_len,
            0,
            stripe_size,
            Arc::clone(&telemetry),
            guard,
            None,
            None,
        );

        PauseRaceTestEnv {
            governor,
            telemetry,
            checkpoints,
            summaries,
            sink,
            plan,
            registry,
            state,
        }
    }

    #[test]
    fn process_stripe_last_stripe_under_abort_pause_records_checkpoint_instead_of_terminal_summary()
    {
        let stripe_size = 512 * 1024u64;
        let total_len = 6 * stripe_size;
        let env = make_pause_race_test_env(total_len, stripe_size);

        let cfg_pausing = PipelineConfig {
            cpu_threads: 2,
            io_threads: 1,
            stripe_size_bytes: stripe_size,
            pause_signal: Some(Arc::new(AtomicBool::new(true))),
            ..PipelineConfig::default()
        };
        let shared_pausing = PipelineShared::new(
            &cfg_pausing,
            Arc::clone(&env.plan),
            Arc::clone(&env.registry),
            Arc::clone(&env.governor),
            Arc::clone(&env.sink),
            Arc::clone(&env.telemetry),
            Arc::new(AtomicBool::new(false)),
            false,
        );
        shared_pausing
            .active_stripes
            .register(Arc::clone(&env.state));

        let cfg_not_pausing = PipelineConfig {
            cpu_threads: 2,
            io_threads: 1,
            stripe_size_bytes: stripe_size,
            pause_signal: Some(Arc::new(AtomicBool::new(false))),
            ..PipelineConfig::default()
        };
        let shared_not_pausing = PipelineShared::new(
            &cfg_not_pausing,
            Arc::clone(&env.plan),
            Arc::clone(&env.registry),
            Arc::clone(&env.governor),
            Arc::clone(&env.sink),
            Arc::clone(&env.telemetry),
            Arc::new(AtomicBool::new(false)),
            false,
        );

        assert_eq!(env.state.claim_next_stripe(None), Some(0));
        assert_eq!(env.state.claim_next_stripe(None), Some(1));

        let mut scratch_b = DetectionScratch::new(&env.plan, ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch b");
        let mut writer_b = env.sink.open_worker_writer(1).expect("writer b");
        let (objs_b, _) = process_stripe(
            &env.state,
            1,
            &shared_pausing,
            &mut scratch_b,
            writer_b.as_mut(),
        )
        .expect("worker b");
        assert_eq!(objs_b, 0);

        let mut scratch_a = DetectionScratch::new(&env.plan, ScratchBudget::new(1024 * 1024).unwrap())
            .expect("scratch a");
        let mut writer_a = env.sink.open_worker_writer(0).expect("writer a");
        let (objs_a, _) = process_stripe(
            &env.state,
            0,
            &shared_not_pausing,
            &mut scratch_a,
            writer_a.as_mut(),
        )
        .expect("worker a");
        assert_eq!(objs_a, 0);

        let emitted = env
            .summaries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert!(
            emitted.is_empty(),
            "raced paused giant file must NOT emit terminal ObjectScanSummary, got {emitted:?}"
        );
        let recorded = env
            .checkpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(recorded.len(), 1, "expected GiantFileCheckpoint, got {recorded:?}");
        assert!(recorded[0].watermark_byte > 0 && recorded[0].watermark_byte < total_len);
    }

    #[test]
    fn striped_object_state_drop_finishes_active_telemetry_and_releases_slot() {
        let telemetry = Arc::new(TelemetryTracker::new());
        telemetry.record_discovered(2 * 1024 * 1024);
        telemetry.record_selected(2 * 1024 * 1024);

        let slots = Arc::new(ActiveStripeSlots::new(2));
        {
            let mut active = slots.active.lock().unwrap_or_else(PoisonError::into_inner);
            *active += 1;
        }
        let guard = ActiveStripeSlotGuard {
            slots: Arc::clone(&slots),
        };

        let obj = DiscoveredObject {
            uri: String::from("mem://giant.txt"),
            source_id: String::from("mem"),
            file_name: Some(String::from("giant.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: 2 * 1024 * 1024,
            source_fingerprint: None,
            opaque_key: String::from("k1"),
        };

        let state = StripedObjectState::new(
            1,
            obj,
            Arc::new(DummyRaSource(2 * 1024 * 1024)),
            2 * 1024 * 1024,
            0,
            512 * 1024,
            Arc::clone(&telemetry),
            guard,
            None,
            None,
        );
        assert_eq!(telemetry.snapshot().active_objects.len(), 1);
        assert_eq!(*slots.active.lock().unwrap_or_else(PoisonError::into_inner), 1);

        drop(state);
        let snap = telemetry.snapshot();
        assert_eq!(snap.active_objects, Vec::new());
        assert_eq!(snap.stats.errored_during_scan.count, 1);
        assert_eq!(*slots.active.lock().unwrap_or_else(PoisonError::into_inner), 0);
    }

    #[test]
    fn active_stripe_registry_unregister_releases_slot_without_waiting_for_next_register() {
        let telemetry = Arc::new(TelemetryTracker::new());
        let registry = ActiveStripeRegistry::new(2);

        let acquire = || {
            let mut active = registry
                .slots
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            assert!(*active < registry.slots.max_active);
            *active += 1;
            ActiveStripeSlotGuard {
                slots: Arc::clone(&registry.slots),
            }
        };

        let make_state = |id: u64, guard: ActiveStripeSlotGuard| {
            let obj = DiscoveredObject {
                uri: format!("mem://giant_{id}.txt"),
                source_id: String::from("mem"),
                file_name: Some(format!("giant_{id}.txt")),
                extension: Some(String::from("txt")),
                mime_hint: None,
                total_bytes: 2 * 1024 * 1024,
                source_fingerprint: None,
                opaque_key: format!("k{id}"),
            };
            StripedObjectState::new(
                id,
                obj,
                Arc::new(DummyRaSource(2 * 1024 * 1024)),
                2 * 1024 * 1024,
                0,
                512 * 1024,
                Arc::clone(&telemetry),
                guard,
                None,
                None,
            )
        };

        let s1 = make_state(1, acquire());
        let s2 = make_state(2, acquire());
        registry.register(Arc::clone(&s1));
        registry.register(Arc::clone(&s2));
        assert_eq!(
            *registry
                .slots
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            2
        );

        registry.unregister(&s1);
        drop(s1);
        assert_eq!(
            *registry
                .slots
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            1
        );

        let s3 = make_state(3, acquire());
        registry.register(Arc::clone(&s3));
        registry.unregister(&s2);
        registry.unregister(&s3);
        drop(s2);
        drop(s3);
        assert_eq!(
            *registry
                .slots
                .active
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            0
        );
    }
}

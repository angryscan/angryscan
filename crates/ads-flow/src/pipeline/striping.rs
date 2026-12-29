//! Adaptive lock-free parallel striping of large UTF-8 `RandomAccess` text files.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use ads_detect::{
    DetectError, DetectionScratch, StreamCandidate, StreamFinding, WindowSlice,
    resolve_closed_stream_components_before, scan_text_with_analyzers,
    scan_window_candidates_with_analyzers,
};
use ads_extract::{
    CandidateMatch, DetectedSample, RandomAccessSource, TextEncoding, detect_text_encoding,
    sanitize_utf8_with_sub,
};
use ads_mem::{MemoryProfile, PoolError, PoolKind, SlabBuffer};
use ads_sink::{
    ActiveObjectHandle, ErrorKind, FindingRecord, GiantFileCheckpoint, ObjectStatus,
    TelemetryTracker, WorkerResultWriter,
};
use ads_types::{
    FindingFlags, LocatorSegment, PluginFaultSummary, ReadPlan, StreamOverlapWindow,
    align_stream_stripe_window,
};

use crate::source::{DiscoveredObject, classify_io_error_kind};
use crate::watchdog::ObjectStallWatchdog;

use super::config::{
    ContextStorePolicy, MAX_STORED_CONTEXT_BYTES, POLL_INTERVAL, PipelineConfig, PipelineError,
    PipelineShared,
};
use super::context::{
    ContextSpan, ContextSpanIndex, build_sanitized_context, build_sanitized_context_with_index,
    compute_char_window,
};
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
/// Minimum left padding for external analyzers (aligned with `ads_detect` and `PendingTailState`).
const ANALYZER_MIN_LEFT_PAD_BYTES: usize = 128;
/// Minimum right padding for external analyzers (aligned with `ads_detect` and `PendingTailState`).
const ANALYZER_MIN_RIGHT_PAD_BYTES: usize = 128;
/// Maximum word-alignment extension applied by `ads_detect::compute_analyzer_slice_bounds`.
const ANALYZER_WORD_ALIGN_MAX_BYTES: usize = 64;

fn effective_stripe_padding(
    plan: &ads_detect::DetectionPlan,
    has_analyzers: bool,
) -> (usize, usize, usize) {
    if !has_analyzers {
        return (
            plan.max_left_ctx(),
            plan.max_match_bytes(),
            plan.max_right_ctx(),
        );
    }
    let left_ctx = plan.max_left_ctx().max(ANALYZER_MIN_LEFT_PAD_BYTES);
    let min_right = ANALYZER_MIN_RIGHT_PAD_BYTES.max(plan.max_standalone_match_bytes());
    let match_bytes = plan.max_match_bytes().max(min_right);
    (left_ctx, match_bytes, plan.max_right_ctx())
}

/// Upper bound on how far a candidate starting in stripe `i` can extend past `core_end`
/// into stripe `i + 1` (used for boundary partitioning, interior context safety, and resume lookback).
fn effective_boundary_max_match_bytes(
    plan: &ads_detect::DetectionPlan,
    has_analyzers: bool,
) -> usize {
    if !has_analyzers {
        return plan.max_match_bytes();
    }
    let (_, match_bytes, right_ctx) = effective_stripe_padding(plan, true);
    match_bytes
        .saturating_add(right_ctx.min(ANALYZER_WORD_ALIGN_MAX_BYTES))
        .saturating_add(4)
}

/// Computes the aligned Pool B slab size reserved for a single stripe read window.
pub(crate) fn stripe_slab_size_for(
    stripe_size_bytes: u64,
    plan: &ads_detect::DetectionPlan,
    has_analyzers: bool,
) -> u64 {
    let (left_ctx, match_bytes, right_ctx) = effective_stripe_padding(plan, has_analyzers);
    let pad_bytes = u64::try_from(
        left_ctx
            .max(1)
            .saturating_add(LEFT_READ_PAD_EXTRA)
            .saturating_add(match_bytes)
            .saturating_add(right_ctx)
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

    pub(crate) fn acquire_slot(
        &self,
        shared: &PipelineShared<'_>,
    ) -> Option<ActiveStripeSlotGuard> {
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
    let slab_size = stripe_slab_size_for(
        config.stripe_size_bytes,
        plan,
        !config.analyzer_backends.is_empty(),
    );
    (slab_size <= arena_cap).then_some(slab_size)
}

/// Checks whether a `RandomAccess` object qualifies for adaptive parallel striping using its
/// precomputed `chain` and returns `Some(bom_len)` if activated.
pub(crate) fn should_stripe_random_access(
    ra_len: u64,
    head: &[u8],
    chain: &[CandidateMatch],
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
    flushed_stripe_ends: BTreeMap<u64, (u64, u64, bool)>,
    flushed_watermark_idx: u64,
    flushed_watermark_byte: u64,
    flushed_findings_count: u64,
    flushed_has_unverified_findings: bool,
    accum: ObjectScanAccum,
    first_error: Option<(ErrorKind, String)>,
}

impl BoundaryMergeState {
    fn new(
        bom_len: u64,
        resume_checkpoint: Option<&GiantFileCheckpoint>,
        start_stripe: u64,
    ) -> Self {
        let start_watermark = resume_checkpoint.map_or(bom_len, |cp| cp.watermark_byte);
        let prior_findings = resume_checkpoint.map_or(0, |cp| cp.findings_count);
        let prior_unverified = resume_checkpoint.is_some_and(|cp| cp.has_unverified_findings);
        let accum = ObjectScanAccum {
            scanned_bytes: start_watermark,
            occurrence_count: prior_findings,
            has_unverified_findings: prior_unverified,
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
            flushed_has_unverified_findings: prior_unverified,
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
        has_unverified: bool,
    ) -> (u64, u64, bool) {
        if stripe_idx >= self.flushed_watermark_idx {
            self.flushed_stripe_ends
                .insert(stripe_idx, (core_end_abs, emitted_findings, has_unverified));
            while let Some((end_byte, count, stripe_unverified)) =
                self.flushed_stripe_ends.remove(&self.flushed_watermark_idx)
            {
                self.flushed_watermark_idx = self.flushed_watermark_idx.saturating_add(1);
                self.flushed_watermark_byte = self.flushed_watermark_byte.max(end_byte);
                self.flushed_findings_count = self.flushed_findings_count.saturating_add(count);
                self.flushed_has_unverified_findings |= stripe_unverified;
            }
        }
        (
            self.flushed_watermark_byte,
            self.flushed_findings_count,
            self.flushed_has_unverified_findings,
        )
    }

    fn take_raw_for_findings(
        &mut self,
        findings: &[StreamFinding],
    ) -> Vec<(StreamFinding, String)> {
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
        self.raw_slices.retain(|key, _| still_needed.contains(key));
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
    #[cfg(test)]
    pub(crate) fn seed_paused_boundary_for_test(
        &self,
        flushed_watermark_byte: u64,
        candidates: Vec<(StreamCandidate, String)>,
    ) {
        // Simulate stripe 0 already claimed & flushed while stripe 1+ remain unclaimed.
        self.next_stripe.store(1, Ordering::Release);
        self.remaining_stripes
            .store(self.total_stripes.saturating_sub(1), Ordering::Release);
        let mut merge = self
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = merge.record_flushed_stripe(0, flushed_watermark_byte, 0, false);
        for (cand, raw) in candidates {
            merge.raw_slices.insert((cand.start, cand.end), raw);
            merge.boundary_candidates.push(cand);
        }
    }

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
            .map_or(0, |cp| {
                cp.watermark_byte.saturating_sub(bom_len) / stripe_step
            })
            .min(total_stripes.saturating_sub(1));
        let stripes_remaining = total_stripes.saturating_sub(start_stripe);
        let start_watermark = resume_checkpoint.map_or(bom_len, |cp| cp.watermark_byte);
        let prior_epoch_bytes = resume_checkpoint.map_or(0, |cp| {
            if object.total_bytes > 0 {
                cp.watermark_byte.min(object.total_bytes)
            } else {
                cp.watermark_byte
            }
        });
        let active_handle = telemetry.start_resumed_active_object_handle(
            object_id,
            &object.uri,
            object.total_bytes,
            0,
            start_watermark,
            prior_epoch_bytes,
        );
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

    pub(crate) fn is_resumed_first_stripe(&self, stripe_idx: u64) -> bool {
        stripe_idx == self.start_stripe && self.start_stripe > 0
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

fn for_each_candidate_component(
    candidates: &mut [StreamCandidate],
    mut on_component: impl FnMut(&[StreamCandidate], u64, u64),
) {
    if candidates.is_empty() {
        return;
    }
    candidates.sort_by(|a, b| {
        a.field_index
            .cmp(&b.field_index)
            .then_with(|| a.start.cmp(&b.start))
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
    });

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

        on_component(&candidates[pos..comp_end], comp_min_start, comp_max_end);
        pos = comp_end;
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
    let mut interior = Vec::new();
    let mut boundary = Vec::new();
    for_each_candidate_component(&mut candidates, |comp, comp_min_start, comp_max_end| {
        let left_closed =
            is_first_stripe || comp_min_start >= core_start_abs.saturating_add(max_match_bytes);
        let right_closed = is_last_stripe || comp_max_end <= core_end_abs;
        if left_closed && right_closed {
            interior.extend_from_slice(comp);
        } else {
            boundary.extend_from_slice(comp);
        }
    });
    (interior, boundary)
}

fn build_record_from_stream_finding(
    state: &StripedObjectState,
    finding: &StreamFinding,
    matched_raw: &str,
    sanitized_context: Option<String>,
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
        sanitized_context,
        shared,
    )
}

fn mask_target_only(
    matched_raw: &str,
    detector_id: ads_types::DetectorId,
    plan: &ads_detect::DetectionPlan,
) -> String {
    build_sanitized_context(matched_raw, 0, matched_raw.len(), detector_id, &[], 0, plan)
}

#[allow(clippy::too_many_arguments)]
fn build_sanitized_context_from_source(
    state: &StripedObjectState,
    finding_start: u64,
    finding_end: u64,
    detector_id: ads_types::DetectorId,
    matched_raw: &str,
    radius_chars: usize,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
) -> String {
    let bounded_radius = radius_chars.min(MAX_STORED_CONTEXT_BYTES);
    let left_ctx_bytes = u64::try_from(bounded_radius.saturating_mul(4)).unwrap_or(u64::MAX);
    let (left_ctx, match_bytes, right_ctx) =
        effective_stripe_padding(&shared.plan, !shared.config.analyzer_backends.is_empty());
    let detect_left_pad = u64::try_from(
        match_bytes
            .saturating_add(left_ctx)
            .saturating_add(LEFT_READ_PAD_EXTRA),
    )
    .unwrap_or(u64::MAX);
    let detect_right_pad = u64::try_from(
        match_bytes
            .saturating_add(right_ctx)
            .saturating_add(RIGHT_READ_PAD_EXTRA),
    )
    .unwrap_or(u64::MAX);

    let read_start = finding_start
        .saturating_sub(left_ctx_bytes.saturating_add(detect_left_pad))
        .max(state.bom_len);
    let read_end = finding_end
        .saturating_add(left_ctx_bytes.saturating_add(detect_right_pad))
        .min(state.total_len);

    let Ok(read_len) = usize::try_from(read_end.saturating_sub(read_start)) else {
        return mask_target_only(matched_raw, detector_id, &shared.plan);
    };
    if read_len == 0 || finding_start < read_start || finding_end > read_end {
        return mask_target_only(matched_raw, detector_id, &shared.plan);
    }

    let mut buf = vec![0u8; read_len];
    if state.source.read_exact_at(read_start, &mut buf).is_err() {
        return mask_target_only(matched_raw, detector_id, &shared.plan);
    }

    let sanitized = sanitize_utf8_with_sub(&buf);
    let Ok(target_start) = usize::try_from(finding_start - read_start) else {
        return mask_target_only(matched_raw, detector_id, &shared.plan);
    };
    let Ok(target_end) = usize::try_from(finding_end - read_start) else {
        return mask_target_only(matched_raw, detector_id, &shared.plan);
    };

    let Ok(out) = scan_text_with_analyzers(
        &shared.plan,
        scratch,
        sanitized.as_ref(),
        shared.config.scan_profile,
        shared.config.custom_validator_ref(),
        &shared.config.analyzer_backends,
    ) else {
        return mask_target_only(matched_raw, detector_id, &shared.plan);
    };

    let spans: Vec<ContextSpan> = out
        .findings
        .into_iter()
        .filter(|other| {
            !(other.start == target_start
                && other.end == target_end
                && other.detector_id == detector_id)
        })
        .map(|other| ContextSpan {
            start: other.start,
            end: other.end,
            detector_id: other.detector_id,
        })
        .collect();

    build_sanitized_context(
        sanitized.as_ref(),
        target_start,
        target_end,
        detector_id,
        &spans,
        radius_chars,
        &shared.plan,
    )
}

fn build_records_for_resolved_findings(
    state: &StripedObjectState,
    pairs: &[(StreamFinding, String)],
    shared: &PipelineShared<'_>,
    mut scratch: Option<&mut DetectionScratch>,
) -> Vec<FindingRecord> {
    let mut records = Vec::with_capacity(pairs.len());
    for (f, matched_raw) in pairs {
        let sanitized_context = match (shared.config.context_store_policy, scratch.as_deref_mut()) {
            (ContextStorePolicy::SanitizedAllFindings { radius_chars }, Some(sc)) => {
                Some(build_sanitized_context_from_source(
                    state,
                    f.start,
                    f.end,
                    f.detector_id,
                    matched_raw,
                    radius_chars,
                    shared,
                    sc,
                ))
            }
            (ContextStorePolicy::SanitizedAllFindings { .. }, None) => {
                Some(mask_target_only(matched_raw, f.detector_id, &shared.plan))
            }
            (ContextStorePolicy::Off, _) => None,
        };
        records.push(build_record_from_stream_finding(
            state,
            f,
            matched_raw,
            sanitized_context,
            shared,
        ));
    }
    records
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
    scratch: &mut DetectionScratch,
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
        finalize_striped_object(state, shared, Some(scratch), writer, 0)
    } else {
        Ok((0, 0))
    }
}

fn abort_stripe_and_maybe_finalize_paused(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    writer: &mut dyn WorkerResultWriter,
    already_emitted: u64,
) -> Result<(u64, u64), PipelineError> {
    let skipped = state.abort_and_drain_unclaimed(ABORT_PAUSE, None);
    let dec = skipped.saturating_add(1);
    if state.remaining_stripes.fetch_sub(dec, Ordering::AcqRel) == dec {
        finalize_paused_striped_object(state, shared, Some(scratch), writer, already_emitted)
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

fn load_window_buffer(
    state: &StripedObjectState,
    raw_core_start_rel: u64,
    raw_core_end_rel: u64,
    shared: &PipelineShared<'_>,
) -> Result<BufferLoad, PipelineError> {
    let content_len = state.total_len.saturating_sub(state.bom_len);
    let (left_ctx, match_bytes, right_ctx) =
        effective_stripe_padding(&shared.plan, !shared.config.analyzer_backends.is_empty());
    let left_pad =
        u64::try_from(left_ctx.max(1).saturating_add(LEFT_READ_PAD_EXTRA)).unwrap_or(u64::MAX);
    let right_pad = u64::try_from(
        match_bytes
            .saturating_add(right_ctx)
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
        && let Err(io_err) = state.source.read_exact_at(
            state.bom_len + read_start_rel,
            &mut buffer.as_mut_slice()[..read_len],
        )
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
    load_window_buffer(state, raw_core_start_rel, raw_core_end_rel, shared)
}

struct ResolvedStripeParts {
    records: Vec<FindingRecord>,
    boundary: Vec<StreamCandidate>,
    boundary_raws: Vec<((u64, u64), String)>,
}

#[derive(Clone, Copy)]
enum RawSliceSource<'a> {
    Window(&'a str),
    Map(&'a BTreeMap<(u64, u64), String>),
}

fn lookup_candidate_raw(
    start: u64,
    end: u64,
    abs_win: StreamOverlapWindow,
    raw_source: RawSliceSource<'_>,
) -> String {
    match raw_source {
        RawSliceSource::Map(extra) => extra.get(&(start, end)).cloned().unwrap_or_default(),
        RawSliceSource::Window(window_text) => {
            if start >= abs_win.window_start && end <= abs_win.window_end {
                let rel_s = usize::try_from(start - abs_win.window_start).unwrap_or(0);
                let rel_e = usize::try_from(end - abs_win.window_start).unwrap_or(rel_s);
                window_text
                    .get(rel_s..rel_e)
                    .map(String::from)
                    .unwrap_or_default()
            } else {
                String::new()
            }
        }
    }
}

fn collect_window_context_spans(
    abs_win: StreamOverlapWindow,
    window_text: &str,
    interior_findings: &[StreamFinding],
    boundary: &[StreamCandidate],
) -> ContextSpanIndex {
    let mut spans = Vec::with_capacity(interior_findings.len() + boundary.len());
    let mut push_span = |start: u64, end: u64, detector_id| {
        if start >= abs_win.window_start && end <= abs_win.window_end {
            let s = usize::try_from(start - abs_win.window_start).unwrap_or(0);
            let e = usize::try_from(end - abs_win.window_start).unwrap_or(s);
            if s < e && e <= window_text.len() {
                spans.push(ContextSpan {
                    start: s,
                    end: e,
                    detector_id,
                });
            }
        }
    };
    for f in interior_findings {
        push_span(f.start, f.end, f.detector_id);
    }
    for c in boundary {
        push_span(c.start, c.end, c.detector_id);
    }
    ContextSpanIndex::new(spans)
}

#[allow(clippy::too_many_arguments)]
fn build_interior_sanitized_context(
    state: &StripedObjectState,
    finding: &StreamFinding,
    matched_raw: &str,
    abs_win: StreamOverlapWindow,
    raw_source: RawSliceSource<'_>,
    window_spans: &ContextSpanIndex,
    is_first_stripe: bool,
    is_last_stripe: bool,
    max_match_u64: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
) -> Option<String> {
    let ContextStorePolicy::SanitizedAllFindings { radius_chars } =
        shared.config.context_store_policy
    else {
        return None;
    };

    if let RawSliceSource::Window(window_text) = raw_source
        && finding.start >= abs_win.window_start
        && finding.end <= abs_win.window_end
    {
        let rel_s = usize::try_from(finding.start - abs_win.window_start).unwrap_or(0);
        let rel_e = usize::try_from(finding.end - abs_win.window_start).unwrap_or(rel_s);
        let (win_rel_s, win_rel_e) = compute_char_window(window_text, rel_s, rel_e, radius_chars);
        let win_abs_s = abs_win
            .window_start
            .saturating_add(u64::try_from(win_rel_s).unwrap_or(u64::MAX));
        let win_abs_e = abs_win
            .window_start
            .saturating_add(u64::try_from(win_rel_e).unwrap_or(u64::MAX));

        let left_safe = (is_first_stripe && abs_win.is_bof)
            || (win_abs_s > abs_win.window_start
                && win_abs_s >= abs_win.core_start.saturating_add(max_match_u64));
        let right_safe = (is_last_stripe && abs_win.is_eof)
            || (win_abs_e < abs_win.window_end && win_abs_e <= abs_win.core_end);

        if left_safe && right_safe {
            return Some(build_sanitized_context_with_index(
                window_text,
                rel_s,
                rel_e,
                finding.detector_id,
                window_spans,
                radius_chars,
                &shared.plan,
            ));
        }
    }

    Some(build_sanitized_context_from_source(
        state,
        finding.start,
        finding.end,
        finding.detector_id,
        matched_raw,
        radius_chars,
        shared,
        scratch,
    ))
}

#[allow(clippy::too_many_arguments)]
fn resolve_interior_and_collect_boundary(
    state: &StripedObjectState,
    stripe_idx: u64,
    abs_win: StreamOverlapWindow,
    raw_source: RawSliceSource<'_>,
    candidates: Vec<StreamCandidate>,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
) -> ResolvedStripeParts {
    let max_match_u64 = u64::try_from(effective_boundary_max_match_bytes(
        &shared.plan,
        !shared.config.analyzer_backends.is_empty(),
    ))
    .unwrap_or(u64::MAX);
    let is_first_stripe = stripe_idx == 0 || state.is_resumed_first_stripe(stripe_idx);
    let is_last_stripe = stripe_idx.saturating_add(1) == state.total_stripes;
    let (mut interior, boundary) = partition_interior_and_boundary(
        candidates,
        abs_win.core_start,
        abs_win.core_end,
        max_match_u64,
        is_first_stripe,
        is_last_stripe,
    );

    let flushed_interior = resolve_closed_stream_components_before(&mut interior, None, |id| {
        shared.plan.detector_key(id)
    });

    let window_spans = match (shared.config.context_store_policy, raw_source) {
        (ContextStorePolicy::SanitizedAllFindings { .. }, RawSliceSource::Window(window_text)) => {
            collect_window_context_spans(
                abs_win,
                window_text,
                &flushed_interior.findings,
                &boundary,
            )
        }
        _ => ContextSpanIndex::default(),
    };

    let mut records = Vec::with_capacity(flushed_interior.findings.len());
    for f in &flushed_interior.findings {
        let matched_raw = lookup_candidate_raw(f.start, f.end, abs_win, raw_source);
        let sanitized_context = build_interior_sanitized_context(
            state,
            f,
            &matched_raw,
            abs_win,
            raw_source,
            &window_spans,
            is_first_stripe,
            is_last_stripe,
            max_match_u64,
            shared,
            scratch,
        );
        records.push(build_record_from_stream_finding(
            state,
            f,
            &matched_raw,
            sanitized_context,
            shared,
        ));
    }

    let mut boundary_raws = Vec::with_capacity(boundary.len());
    for c in &boundary {
        let raw = lookup_candidate_raw(c.start, c.end, abs_win, raw_source);
        boundary_raws.push(((c.start, c.end), raw));
    }

    ResolvedStripeParts {
        records,
        boundary,
        boundary_raws,
    }
}

fn retain_candidates_crossing_or_after(candidates: &mut Vec<StreamCandidate>, boundary_abs: u64) {
    let mut kept = Vec::with_capacity(candidates.len());
    for_each_candidate_component(candidates, |comp, comp_min_start, comp_max_end| {
        if comp_min_start >= boundary_abs || comp_max_end > boundary_abs {
            kept.extend_from_slice(comp);
        }
    });
    *candidates = kept;
}

fn needs_left_prefix_extension(
    candidates: &mut [StreamCandidate],
    resume_wm_abs: u64,
    prefix_core_start_abs: u64,
    max_match_bytes: u64,
) -> bool {
    let cutoff = prefix_core_start_abs.saturating_add(max_match_bytes);
    let mut needs_more = false;
    for_each_candidate_component(candidates, |_, comp_min_start, comp_max_end| {
        if comp_max_end > resume_wm_abs && comp_min_start < cutoff {
            needs_more = true;
        }
    });
    needs_more
}

#[allow(clippy::too_many_arguments)]
fn align_abs_stripe_window(
    sanitized_bytes: &[u8],
    bom_len: u64,
    read_start_rel: u64,
    content_len: u64,
    raw_core_start_rel: u64,
    raw_core_end_rel: u64,
    plan: &ads_detect::DetectionPlan,
    has_analyzers: bool,
) -> StreamOverlapWindow {
    let (left_ctx, match_bytes, right_ctx) = effective_stripe_padding(plan, has_analyzers);
    let local_win = align_stream_stripe_window(
        sanitized_bytes,
        read_start_rel,
        content_len,
        raw_core_start_rel,
        raw_core_end_rel,
        left_ctx,
        match_bytes,
        right_ctx,
    );
    StreamOverlapWindow {
        core_start: bom_len + local_win.core_start,
        core_end: bom_len + local_win.core_end,
        window_start: bom_len + local_win.window_start,
        window_end: bom_len + local_win.window_end,
        is_bof: local_win.is_bof,
        is_eof: local_win.is_eof,
    }
}

fn record_candidate_raw_slices(
    candidates: &[StreamCandidate],
    abs_win: StreamOverlapWindow,
    window_text: &str,
    raw_slices: &mut BTreeMap<(u64, u64), String>,
) {
    for c in candidates {
        raw_slices.entry((c.start, c.end)).or_insert_with(|| {
            let rel_s = usize::try_from(c.start - abs_win.window_start).unwrap_or(0);
            let rel_e = usize::try_from(c.end - abs_win.window_start).unwrap_or(rel_s);
            String::from(&window_text[rel_s..rel_e])
        });
    }
}

enum WindowScanOutcome {
    Ok {
        abs_win: StreamOverlapWindow,
        candidates: Vec<StreamCandidate>,
        plugin_faults: Vec<PluginFaultSummary>,
    },
    Aborted(Option<(ErrorKind, String)>),
}

fn scan_window_from_range(
    state: &Arc<StripedObjectState>,
    raw_core_start_rel: u64,
    raw_core_end_rel: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    raw_slices: &mut BTreeMap<(u64, u64), String>,
) -> Result<WindowScanOutcome, PipelineError> {
    let (buffer, read_len, read_start_rel, raw_core_start_rel, raw_core_end_rel) =
        match load_window_buffer(state, raw_core_start_rel, raw_core_end_rel, shared)? {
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
            BufferLoad::Aborted(err) => return Ok(WindowScanOutcome::Aborted(err)),
        };

    let content_len = state.total_len.saturating_sub(state.bom_len);
    let sanitized = sanitize_utf8_with_sub(&buffer.as_slice()[..read_len]);
    let abs_win = align_abs_stripe_window(
        sanitized.as_bytes(),
        state.bom_len,
        read_start_rel,
        content_len,
        raw_core_start_rel,
        raw_core_end_rel,
        &shared.plan,
        !shared.config.analyzer_backends.is_empty(),
    );
    let base_rel = state.bom_len + read_start_rel;
    let win_rel_start = usize::try_from(abs_win.window_start.saturating_sub(base_rel)).unwrap_or(0);
    let win_rel_end = usize::try_from(abs_win.window_end.saturating_sub(base_rel)).unwrap_or(0);
    let window_text = &sanitized[win_rel_start..win_rel_end];

    if state.is_stalled() {
        drop(sanitized);
        drop(buffer);
        return Ok(WindowScanOutcome::Aborted(Some(state.stall_error())));
    }

    let window_out = match scan_window_candidates_with_analyzers(
        &shared.plan,
        scratch,
        WindowSlice {
            bytes: window_text,
            window: abs_win,
        },
        shared.config.scan_profile,
        shared.config.custom_validator_ref(),
        &shared.config.analyzer_backends,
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
            return Ok(WindowScanOutcome::Aborted(Some((
                ErrorKind::QuotaExceeded,
                err.to_string(),
            ))));
        }
    };

    record_candidate_raw_slices(&window_out.candidates, abs_win, window_text, raw_slices);
    drop(sanitized);
    drop(buffer);

    Ok(WindowScanOutcome::Ok {
        abs_win,
        candidates: window_out.candidates,
        plugin_faults: window_out.plugin_faults,
    })
}

enum PrefixExtendOutcome {
    Complete,
    Aborted(Option<(ErrorKind, String)>),
}

fn extend_resumed_prefix_candidates(
    state: &Arc<StripedObjectState>,
    resume_wm_abs: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
    candidates: &mut Vec<StreamCandidate>,
    plugin_faults: &mut Vec<PluginFaultSummary>,
    raw_slices: &mut BTreeMap<(u64, u64), String>,
) -> Result<PrefixExtendOutcome, PipelineError> {
    let max_match_bytes = effective_boundary_max_match_bytes(
        &shared.plan,
        !shared.config.analyzer_backends.is_empty(),
    );
    if max_match_bytes == 0 {
        return Ok(PrefixExtendOutcome::Complete);
    }
    let max_match_u64 = u64::try_from(max_match_bytes).unwrap_or(u64::MAX);
    // Step size `<= stripe_size` ensures every prefix read fits within `stripe_slab_size_for`.
    let step_bytes = max_match_u64.max(4).min(state.stripe_size.max(1));
    let mut cur_core_end_rel = resume_wm_abs.saturating_sub(state.bom_len);
    let min_direct_start_rel = cur_core_end_rel.saturating_sub(max_match_u64);

    while cur_core_end_rel > 0 {
        let raw_start_rel = cur_core_end_rel.saturating_sub(step_bytes);
        let outcome = scan_window_from_range(
            state,
            raw_start_rel,
            cur_core_end_rel,
            shared,
            scratch,
            raw_slices,
        )?;
        let (prefix_win, prefix_cands, prefix_faults) = match outcome {
            WindowScanOutcome::Ok {
                abs_win,
                candidates,
                plugin_faults,
            } => (abs_win, candidates, plugin_faults),
            WindowScanOutcome::Aborted(err) => return Ok(PrefixExtendOutcome::Aborted(err)),
        };

        candidates.extend(prefix_cands);
        plugin_faults.extend(prefix_faults);

        let next_end_rel = prefix_win.core_start.saturating_sub(state.bom_len);
        let direct_window_covered = raw_start_rel <= min_direct_start_rel;
        if next_end_rel == 0
            || next_end_rel >= cur_core_end_rel
            || (direct_window_covered
                && !needs_left_prefix_extension(
                    candidates,
                    resume_wm_abs,
                    prefix_win.core_start,
                    max_match_u64,
                ))
        {
            break;
        }
        cur_core_end_rel = next_end_rel;
    }

    Ok(PrefixExtendOutcome::Complete)
}

fn read_and_scan_resumed_first_stripe(
    state: &Arc<StripedObjectState>,
    stripe_idx: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
) -> Result<StripeScanStep, PipelineError> {
    let content_len = state.total_len.saturating_sub(state.bom_len);
    let raw_core_start_rel = stripe_idx.saturating_mul(state.stripe_size);
    let raw_core_end_rel = raw_core_start_rel
        .saturating_add(state.stripe_size)
        .min(content_len);
    let mut raw_slices = BTreeMap::new();
    let (abs_core_win, mut candidates, mut plugin_faults) = match scan_window_from_range(
        state,
        raw_core_start_rel,
        raw_core_end_rel,
        shared,
        scratch,
        &mut raw_slices,
    )? {
        WindowScanOutcome::Ok {
            abs_win,
            candidates,
            plugin_faults,
        } => (abs_win, candidates, plugin_faults),
        WindowScanOutcome::Aborted(err) => return Ok(StripeScanStep::Aborted(err)),
    };

    if let PrefixExtendOutcome::Aborted(abort_err) = extend_resumed_prefix_candidates(
        state,
        abs_core_win.core_start,
        shared,
        scratch,
        &mut candidates,
        &mut plugin_faults,
        &mut raw_slices,
    )? {
        return Ok(StripeScanStep::Aborted(abort_err));
    }

    retain_candidates_crossing_or_after(&mut candidates, abs_core_win.core_start);
    let parts = resolve_interior_and_collect_boundary(
        state,
        stripe_idx,
        abs_core_win,
        RawSliceSource::Map(&raw_slices),
        candidates,
        shared,
        scratch,
    );
    if state.is_stalled() {
        return Ok(StripeScanStep::Aborted(Some(state.stall_error())));
    }
    state.touch_watchdog();
    Ok(StripeScanStep::Scanned(ScannedStripe {
        records: parts.records,
        boundary: parts.boundary,
        boundary_raws: parts.boundary_raws,
        plugin_faults,
        core_len: abs_core_win
            .core_end
            .saturating_sub(abs_core_win.core_start),
        core_end_abs: abs_core_win.core_end,
    }))
}

fn read_and_scan_stripe(
    state: &Arc<StripedObjectState>,
    stripe_idx: u64,
    shared: &PipelineShared<'_>,
    scratch: &mut DetectionScratch,
) -> Result<StripeScanStep, PipelineError> {
    if state.is_resumed_first_stripe(stripe_idx) {
        return read_and_scan_resumed_first_stripe(state, stripe_idx, shared, scratch);
    }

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
    let abs_win = align_abs_stripe_window(
        sanitized.as_bytes(),
        state.bom_len,
        read_start_rel,
        content_len,
        raw_core_start_rel,
        raw_core_end_rel,
        &shared.plan,
        !shared.config.analyzer_backends.is_empty(),
    );
    let base_rel = state.bom_len + read_start_rel;
    let win_rel_start = usize::try_from(abs_win.window_start.saturating_sub(base_rel)).unwrap_or(0);
    let win_rel_end = usize::try_from(abs_win.window_end.saturating_sub(base_rel)).unwrap_or(0);
    let window_text = &sanitized[win_rel_start..win_rel_end];

    if state.is_stalled() {
        drop(sanitized);
        drop(buffer);
        return Ok(StripeScanStep::Aborted(Some(state.stall_error())));
    }

    let window_out = match scan_window_candidates_with_analyzers(
        &shared.plan,
        scratch,
        WindowSlice {
            bytes: window_text,
            window: abs_win,
        },
        shared.config.scan_profile,
        shared.config.custom_validator_ref(),
        &shared.config.analyzer_backends,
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
        RawSliceSource::Window(window_text),
        window_out.candidates,
        shared,
        scratch,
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
    scratch: &mut DetectionScratch,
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
        let boundary_records = build_records_for_resolved_findings(
            state,
            &flushed_boundary_pairs,
            shared,
            Some(scratch),
        );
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
    flushed_has_unverified: bool,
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
    shared
        .sink
        .record_giant_file_checkpoint(&GiantFileCheckpoint {
            object_id: state.object_id,
            source_uri: state.object.uri.clone(),
            source_fingerprint: state.object.source_fingerprint.clone(),
            watermark_byte: flushed_watermark,
            total_bytes: state.total_len,
            findings_count: flushed_findings,
            epoch: shared.active_epoch,
            has_unverified_findings: flushed_has_unverified,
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
        return abort_stripe_and_maybe_finalize(
            state,
            Some(state.stall_error()),
            shared,
            scratch,
            writer,
        );
    }
    if matches!(state.abort_code(), ABORT_ERROR | ABORT_STALL) {
        return abort_stripe_and_maybe_finalize(state, None, shared, scratch, writer);
    }

    let scanned = match read_and_scan_stripe(state, stripe_idx, shared, scratch)? {
        StripeScanStep::Scanned(scanned) => scanned,
        StripeScanStep::Aborted(err) => {
            return abort_stripe_and_maybe_finalize(state, err, shared, scratch, writer);
        }
    };

    let (records, plugin_faults, core_len, core_end_abs) =
        merge_scanned_stripe(state, stripe_idx, scanned, shared, scratch);

    state.active_handle.add_scanned_bytes(core_len);
    let hits = u64::try_from(records.len()).unwrap_or(u64::MAX);
    if hits > 0 {
        state.active_handle.add_preliminary_hits(hits);
    }

    let stripe_has_unverified = records
        .iter()
        .any(|r| r.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
    let max_batch = max_batch_target(&shared.governor);
    let sent_count = match emit_and_flush_stripe_batches(records, plugin_faults, writer, max_batch)
    {
        Ok(n) => n,
        Err(err) => {
            let _ = state.abort_and_drain_unclaimed(ABORT_ERROR, None);
            shared.active_stripes.unregister(state);
            state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
            return Err(err);
        }
    };

    let (flushed_watermark, flushed_findings, flushed_has_unverified) = {
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        merge.record_flushed_stripe(stripe_idx, core_end_abs, sent_count, stripe_has_unverified)
    };

    if !state.is_stalled() {
        state.touch_watchdog();
    }

    maybe_record_periodic_checkpoint(
        state,
        flushed_watermark,
        flushed_findings,
        flushed_has_unverified,
        shared,
    )?;

    if shared.is_pausing() && !shared.is_cancelling() {
        return abort_stripe_and_maybe_finalize_paused(state, shared, scratch, writer, sent_count);
    }

    if state.remaining_stripes.fetch_sub(1, Ordering::AcqRel) == 1 {
        if state.abort_code() == ABORT_PAUSE {
            finalize_paused_striped_object(state, shared, Some(scratch), writer, sent_count)
        } else {
            finalize_striped_object(state, shared, Some(scratch), writer, sent_count)
        }
    } else {
        Ok((0, sent_count))
    }
}

enum PauseFinalizePlan {
    DelegateToTerminal,
    Checkpoint {
        pairs: Vec<(StreamFinding, String)>,
        watermark_byte: u64,
        prior_flushed_findings: u64,
        prior_flushed_unverified: bool,
        has_completed_stripes: bool,
    },
}

fn finalize_paused_striped_object(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    scratch: Option<&mut DetectionScratch>,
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
                Some(wm),
                |id| shared.plan.detector_key(id),
            );
            let pairs = merge.take_raw_for_findings(&resolved.findings);
            PauseFinalizePlan::Checkpoint {
                pairs,
                watermark_byte: wm,
                prior_flushed_findings: merge.flushed_findings_count,
                prior_flushed_unverified: merge.flushed_has_unverified_findings,
                has_completed_stripes: merge.flushed_watermark_idx > state.start_stripe,
            }
        }
    };

    let PauseFinalizePlan::Checkpoint {
        pairs,
        watermark_byte,
        prior_flushed_findings,
        prior_flushed_unverified,
        has_completed_stripes,
    } = plan
    else {
        return finalize_striped_object(state, shared, scratch, writer, already_emitted);
    };

    let final_records = if pairs.is_empty() {
        Vec::new()
    } else {
        let recs = build_records_for_resolved_findings(state, &pairs, shared, scratch);
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for rec in &recs {
            update_accum(&mut merge.accum, rec);
        }
        recs
    };
    let findings_count = prior_flushed_findings
        .saturating_add(u64::try_from(final_records.len()).unwrap_or(u64::MAX));
    let has_unverified_findings = prior_flushed_unverified
        || final_records
            .iter()
            .any(|r| r.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));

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
        shared
            .sink
            .record_giant_file_checkpoint(&GiantFileCheckpoint {
                object_id: state.object_id,
                source_uri: state.object.uri.clone(),
                source_fingerprint: state.object.source_fingerprint.clone(),
                watermark_byte,
                total_bytes: state.total_len,
                findings_count,
                epoch: shared.active_epoch,
                has_unverified_findings,
            })?;
    }

    // Prevent Drop from marking a cleanly paused giant object as ObjectStatus::Errored.
    state.finished_telemetry.store(true, Ordering::Release);
    Ok((0, total_emitted))
}

pub(crate) fn finalize_paused_from_drain(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    scratch: Option<&mut DetectionScratch>,
    writer: &mut dyn WorkerResultWriter,
) -> Result<(u64, u64), PipelineError> {
    let skipped = state.abort_and_drain_unclaimed(ABORT_PAUSE, None);
    if skipped > 0 && state.remaining_stripes.fetch_sub(skipped, Ordering::AcqRel) == skipped {
        finalize_paused_striped_object(state, shared, scratch, writer, 0)
    } else {
        Ok((0, 0))
    }
}

fn finalize_striped_object(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    scratch: Option<&mut DetectionScratch>,
    writer: &mut dyn WorkerResultWriter,
    already_emitted: u64,
) -> Result<(u64, u64), PipelineError> {
    shared.active_stripes.unregister(state);
    let max_batch = max_batch_target(&shared.governor);
    let mut total_emitted = already_emitted;

    let (pairs, pending_error) = {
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
            merge.watermark_byte = state.total_len;
            (pairs, None)
        }
    };

    let final_records = if pairs.is_empty() {
        Vec::new()
    } else {
        let recs = build_records_for_resolved_findings(state, &pairs, shared, scratch);
        let mut merge = state
            .boundary_merge
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for rec in &recs {
            update_accum(&mut merge.accum, rec);
        }
        recs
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

    if let Err(err) =
        BatchEmitter::new(writer, max_batch).emit_summary(summary, shared.object_telemetry_ref())
    {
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

        let mut scratch_b =
            DetectionScratch::new(&env.plan, ScratchBudget::new(1024 * 1024).unwrap())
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

        let mut scratch_a =
            DetectionScratch::new(&env.plan, ScratchBudget::new(1024 * 1024).unwrap())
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
        assert_eq!(
            recorded.len(),
            1,
            "expected GiantFileCheckpoint, got {recorded:?}"
        );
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
        assert_eq!(
            *slots.active.lock().unwrap_or_else(PoisonError::into_inner),
            1
        );

        drop(state);
        let snap = telemetry.snapshot();
        assert_eq!(snap.active_objects, Vec::new());
        assert_eq!(snap.stats.errored_during_scan.count, 1);
        assert_eq!(
            *slots.active.lock().unwrap_or_else(PoisonError::into_inner),
            0
        );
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

    fn build_chain_pause_test_plan() -> Arc<DetectionPlan> {
        use ads_detect::DetectionPlan;
        use ads_mask::MaskConfig;
        use ads_pack::{
            ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
            compute_pack_key_id,
        };
        use ads_pattern::{BoundaryRule, BoundarySpec};
        use ads_types::Normalizer;
        use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
        use ciborium::cbor;
        use ed25519_dalek::{Signer, SigningKey};
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};

        let make_det = |key: &str, pat: &str, llr: f64| {
            let scoring = ScoringConfig {
                prior: -1.0,
                report_threshold: 0.5,
                pattern_llr: llr,
                field_weights: BTreeMap::new(),
                context_weights: BTreeMap::new(),
                left_ctx: 0,
                right_ctx: 0,
                full_cell_llr: 0.0,
                field_token_weights: BTreeMap::new(),
                peer_detector_weights: BTreeMap::new(),
                high_recall_threshold: None,
                external_llr_weight: 1.0,
            };
            cbor!({
                "key" => key,
                "version" => "1.0.0",
                "severity" => "medium",
                "category" => "pii",
                "jurisdiction" => "global",
                "pattern" => pat,
                "capabilities_required" => [],
                "boundary" => ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::None)).unwrap(),
                "normalizer" => ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
                "normalizer_version" => 1u64,
                "validators" => ciborium::Value::serialized(&Vec::<ValidatorSpec>::new()).unwrap(),
                "recognizer" => ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
                "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
                "mask_default" => ciborium::Value::serialized(&MaskConfig::redact('*')).unwrap()
            })
            .unwrap()
        };

        let dets = [
            make_det("test.chain_a", r"AAAA-[0-9]{4}", 2.0),
            make_det("test.chain_b", r"[0-9]{4}-BBBB-[0-9]{4}", 3.0),
            make_det("test.chain_c", r"[0-9]{4}-Я-[0-9]{4}", 4.0),
            make_det("test.chain_d", r"[0-9]{4}-DDDD", 5.0),
        ];

        let sk = SigningKey::from_bytes(&[55u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        let payload = cbor!({
            "pack_id" => "ads.test.striping.unit",
            "pack_version" => "1.0.0",
            "min_engine_abi" => 1u64,
            "detectors" => dets,
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&u64::try_from(cbor_bytes.len()).unwrap().to_le_bytes());
        header.extend_from_slice(&u64::try_from(compressed.len()).unwrap().to_le_bytes());

        let mut sign_input = Vec::with_capacity(header.len() + compressed.len());
        sign_input.extend_from_slice(&header);
        sign_input.extend_from_slice(&compressed);
        let sig = sk.sign(&sign_input);

        let mut pack_bytes = Vec::with_capacity(sign_input.len() + 64);
        pack_bytes.extend_from_slice(&header);
        pack_bytes.extend_from_slice(&sig.to_bytes());
        pack_bytes.extend_from_slice(&compressed);

        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&pack_bytes, &trust, &PackLoadLimits::default()).unwrap());
        Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap())
    }

    fn make_exact_slab_gov(exact_slab_cap: u64) -> Arc<MemoryGovernor> {
        let caps = PoolCapacities {
            compute_scratch: 8 * 1024 * 1024,
            chunk_slab_arena: exact_slab_cap,
            container_state: 1024 * 1024,
            findings_stream: 4 * 1024 * 1024,
        };
        let total = caps.compute_scratch
            + caps.chunk_slab_arena
            + caps.container_state
            + caps.findings_stream;
        Arc::new(MemoryGovernor::from_plan(MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 64 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 64 * 1024 * 1024,
            total_budget_bytes: total,
            pools: caps,
            container_admission_slots: 2,
            cpu_threads: 2,
            io_threads: 1,
        }))
    }

    fn make_chain_test_state(
        raw: Vec<u8>,
        stripe_size: u64,
        tel: &Arc<TelemetryTracker>,
        cp: Option<&GiantFileCheckpoint>,
    ) -> Arc<StripedObjectState> {
        let total_len = u64::try_from(raw.len()).unwrap();
        let obj = DiscoveredObject {
            uri: String::from("mem://chain_pause.txt"),
            source_id: String::from("mem"),
            file_name: Some(String::from("chain_pause.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: total_len,
            source_fingerprint: None,
            opaque_key: String::from("chain_pause"),
        };
        let slots = Arc::new(ActiveStripeSlots::new(2));
        {
            let mut active = slots.active.lock().unwrap_or_else(PoisonError::into_inner);
            *active += 1;
        }
        StripedObjectState::new(
            1,
            obj,
            Arc::new(FilledRaSource(raw)),
            total_len,
            0,
            stripe_size,
            Arc::clone(tel),
            ActiveStripeSlotGuard { slots },
            cp,
            None,
        )
    }

    fn run_chain_pause_epoch0(
        plan: &Arc<DetectionPlan>,
        raw: &[u8],
        stripe_size: u64,
        exact_slab_cap: u64,
        pause_after_stripe: u64,
    ) -> GiantFileCheckpoint {
        let total_len = u64::try_from(raw.len()).unwrap();
        let gov0 = make_exact_slab_gov(exact_slab_cap);
        let tel0 = Arc::new(TelemetryTracker::new());
        tel0.record_discovered(total_len);
        tel0.record_selected(total_len);
        let checkpoints = Arc::new(Mutex::new(Vec::new()));
        let summaries0 = Arc::new(Mutex::new(Vec::new()));
        let sink0: Arc<dyn ResultSink> = Arc::new(CaptureSinkShared {
            inner: MemoryBackedResultSink::with_telemetry(Arc::clone(&gov0), Arc::clone(&tel0)),
            checkpoints: Arc::clone(&checkpoints),
            summaries: Arc::clone(&summaries0),
        });
        let pause_flag = Arc::new(AtomicBool::new(false));
        let cfg0 = PipelineConfig {
            cpu_threads: 2,
            io_threads: 1,
            stripe_size_bytes: stripe_size,
            pause_signal: Some(Arc::clone(&pause_flag)),
            ..PipelineConfig::default()
        };
        let shared0 = PipelineShared::new(
            &cfg0,
            Arc::clone(plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            Arc::clone(&gov0),
            Arc::clone(&sink0),
            Arc::clone(&tel0),
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let state0 = make_chain_test_state(raw.to_vec(), stripe_size, &tel0, None);
        shared0.active_stripes.register(Arc::clone(&state0));

        let mut scratch0 =
            DetectionScratch::new(plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();
        let mut writer0 = sink0.open_worker_writer(0).unwrap();
        for idx in 0..=pause_after_stripe {
            assert_eq!(state0.claim_next_stripe(None), Some(idx));
            if idx == pause_after_stripe {
                pause_flag.store(true, Ordering::Release);
            }
            process_stripe(&state0, idx, &shared0, &mut scratch0, writer0.as_mut()).unwrap();
        }
        writer0.flush().unwrap();
        drop(writer0);
        let sum0 = sink0.finalize().unwrap();
        assert_eq!(
            sum0.total_occurrences, 1,
            "epoch 0 must emit only the closed finding"
        );

        let recorded_cps = checkpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(recorded_cps.len(), 1);
        recorded_cps[0].clone()
    }

    fn run_chain_resume_epoch1(
        plan: &Arc<DetectionPlan>,
        raw: Vec<u8>,
        stripe_size: u64,
        exact_slab_cap: u64,
        cp: &GiantFileCheckpoint,
        expected_first_stripe: u64,
    ) -> Vec<(String, u64, u64)> {
        let total_len = u64::try_from(raw.len()).unwrap();
        let gov1 = make_exact_slab_gov(exact_slab_cap);
        let tel1 = Arc::new(TelemetryTracker::new());
        tel1.record_discovered(total_len);
        tel1.record_selected(total_len);
        let mem1 = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov1),
            Arc::clone(&tel1),
        ));
        let sink1: Arc<dyn ResultSink> = Arc::clone(&mem1) as Arc<dyn ResultSink>;
        let cfg1 = PipelineConfig {
            cpu_threads: 1,
            io_threads: 1,
            stripe_size_bytes: stripe_size,
            ..PipelineConfig::default()
        };
        let shared1 = PipelineShared::new(
            &cfg1,
            Arc::clone(plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            Arc::clone(&gov1),
            Arc::clone(&sink1),
            Arc::clone(&tel1),
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let state1 = make_chain_test_state(raw, stripe_size, &tel1, Some(cp));
        assert!(state1.is_resumed_first_stripe(expected_first_stripe));
        shared1.active_stripes.register(Arc::clone(&state1));

        let mut scratch1 =
            DetectionScratch::new(plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();
        let mut writer1 = sink1.open_worker_writer(0).unwrap();
        while let Some(idx) = state1.claim_next_stripe(None) {
            process_stripe(&state1, idx, &shared1, &mut scratch1, writer1.as_mut()).unwrap();
        }
        writer1.flush().unwrap();
        drop(writer1);
        sink1.finalize().unwrap();

        let mut actual: Vec<(String, u64, u64)> = mem1
            .indexed_findings()
            .into_iter()
            .map(|r| {
                let [LocatorSegment::FileByteRange { start, end }] = r.locator.segments.as_slice()
                else {
                    panic!("expected FileByteRange");
                };
                (r.detector_key, *start, *end)
            })
            .collect();
        actual.sort();
        actual
    }

    #[test]
    fn pause_and_resume_resolves_long_left_chain_and_utf8_shifted_watermark_under_exact_slab_cap() {
        use ads_detect::{ScanProfile, scan_text_with_profile};

        let plan = build_chain_pause_test_plan();
        assert_eq!(plan.max_match_bytes(), 14);

        let stripe_size = 512 * 1024u64;
        let total_len = 2 * stripe_size;
        let exact_slab_cap = stripe_slab_size_for(stripe_size, &plan, false);
        assert_eq!(exact_slab_cap, 576 * 1024);

        let mut raw = vec![b' '; usize::try_from(total_len).unwrap()];
        let closed_pos = usize::try_from(stripe_size - 60).unwrap();
        raw[closed_pos..closed_pos + 9].copy_from_slice(b"AAAA-9999");

        // `Я` is at offset 20..22 within `chain`; straddles `stripe_size - 1 .. stripe_size + 1` -> `wm = stripe_size + 1`.
        let chain = "AAAA-1111-BBBB-2222-Я-3333-DDDD";
        let chain_start = usize::try_from(stripe_size - 21).unwrap();
        raw[chain_start..chain_start + chain.len()].copy_from_slice(chain.as_bytes());
        let full_text = std::str::from_utf8(&raw).expect("valid UTF-8").to_owned();

        let cp = run_chain_pause_epoch0(&plan, &raw, stripe_size, exact_slab_cap, 0);
        assert_eq!(
            cp.watermark_byte,
            stripe_size + 1,
            "UTF-8 boundary shift must match wm"
        );

        // Epoch 1: resume under exact single-slab Pool B capacity (`arena_cap == stripe_slab_size_for`).
        let actual_epoch1 =
            run_chain_resume_epoch1(&plan, raw, stripe_size, exact_slab_cap, &cp, 1);

        let mut oracle_scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let oracle_out = scan_text_with_profile(
            &plan,
            &mut oracle_scratch,
            &full_text,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        let closed_end = u64::try_from(closed_pos + 9).unwrap();
        let mut oracle_after_closed: Vec<(String, u64, u64)> = oracle_out
            .findings
            .into_iter()
            .filter(|f| u64::try_from(f.start).unwrap() >= closed_end)
            .map(|f| {
                (
                    f.detector_key,
                    u64::try_from(f.start).unwrap(),
                    u64::try_from(f.end).unwrap(),
                )
            })
            .collect();
        oracle_after_closed.sort();
        assert_eq!(actual_epoch1, oracle_after_closed);
        assert_eq!(actual_epoch1[0].0, "test.chain_b");
        assert_eq!(actual_epoch1[1].0, "test.chain_d");
    }

    #[test]
    fn pause_and_resume_preserves_single_finding_longer_than_stripe_crossing_watermark() {
        use ads_detect::{ScanProfile, scan_text_with_profile};

        let plan = build_chain_pause_test_plan();
        assert_eq!(plan.max_match_bytes(), 14);

        // `stripe_size < max_match_bytes` so a single match can start before `resume_wm_abs - stripe_size`
        // and still cross `resume_wm_abs`.
        let stripe_size = 8u64;
        let total_len = 64u64;
        let slab_cap = stripe_slab_size_for(stripe_size, &plan, false);

        let mut raw = vec![b' '; usize::try_from(total_len).unwrap()];
        raw[1..10].copy_from_slice(b"AAAA-9999");
        raw[20..34].copy_from_slice(b"1234-BBBB-5678");
        raw[48..57].copy_from_slice(b"AAAA-7777");
        let full_text = std::str::from_utf8(&raw).expect("valid UTF-8").to_owned();

        let cp = run_chain_pause_epoch0(&plan, &raw, stripe_size, slab_cap, 3);
        assert_eq!(cp.watermark_byte, 32);

        let actual_epoch1 = run_chain_resume_epoch1(&plan, raw, stripe_size, slab_cap, &cp, 4);

        let mut oracle_scratch = DetectionScratch::new(&plan, ScratchBudget::default()).unwrap();
        let oracle_out = scan_text_with_profile(
            &plan,
            &mut oracle_scratch,
            &full_text,
            ScanProfile::Balanced,
            None,
        )
        .unwrap();
        let mut oracle_after_epoch0: Vec<(String, u64, u64)> = oracle_out
            .findings
            .into_iter()
            .filter(|f| u64::try_from(f.start).unwrap() >= 10)
            .map(|f| {
                (
                    f.detector_key,
                    u64::try_from(f.start).unwrap(),
                    u64::try_from(f.end).unwrap(),
                )
            })
            .collect();
        oracle_after_epoch0.sort();
        assert_eq!(actual_epoch1, oracle_after_epoch0);
        assert_eq!(actual_epoch1.len(), 2);
        assert_eq!(actual_epoch1[0], (String::from("test.chain_a"), 48, 57));
        assert_eq!(
            actual_epoch1[1],
            (String::from("test.chain_b"), 20, 34),
            "crossing finding must neither be lost nor duplicated"
        );
    }

    #[test]
    fn build_sanitized_context_from_source_fails_closed_on_scan_error() {
        let plan = build_chain_pause_test_plan();
        let det_a = plan.find_detector("test.chain_a").unwrap();

        // Data contains a target and an adjacent secret within ±64 chars.
        let payload = b"prefix AAAA-1111 middle AAAA-2222 suffix".to_vec();
        let target_start = payload.windows(9).position(|w| w == b"AAAA-1111").unwrap() as u64;
        let target_end = target_start + 9;

        let tel = Arc::new(TelemetryTracker::new());
        let state = make_chain_test_state(payload, 512 * 1024, &tel, None);
        let cfg = PipelineConfig {
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 64 },
            ..PipelineConfig::default()
        };
        let gov = make_exact_slab_gov(4 * 1024 * 1024);
        let sink: Arc<dyn ResultSink> = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov),
            Arc::clone(&tel),
        ));
        let shared = PipelineShared::new(
            &cfg,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            gov,
            sink,
            tel,
            Arc::new(AtomicBool::new(false)),
            false,
        );

        // Bind scratch to a *different* plan so scan_text_with_profile returns DetectError::PlanMismatch.
        let other_plan = Arc::new(
            DetectionPlan::from_sources(std::iter::empty(), &BTreeSet::new()).expect("empty plan"),
        );
        let mut wrong_scratch =
            DetectionScratch::new(&other_plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();

        let out = build_sanitized_context_from_source(
            &state,
            target_start,
            target_end,
            det_a,
            "AAAA-1111",
            64,
            &shared,
            &mut wrong_scratch,
        );
        assert_eq!(out, "*********");
        assert!(!out.contains("AAAA-2222"));
        assert!(!out.contains("middle"));
    }

    #[test]
    fn build_sanitized_context_from_source_masks_wider_overlapping_match() {
        let plan = build_chain_pause_test_plan();
        // Suppose resolved target was only [start+5 .. end] with det_d, while local scan
        // finds the wider 14-byte match "1234-BBBB-5678" starting 5 bytes earlier.
        let det_b = plan.find_detector("test.chain_b").unwrap();
        let det_d = plan.find_detector("test.chain_d").unwrap();

        let payload = b"ok 1234-BBBB-5678 end".to_vec();
        let full_start = payload
            .windows(14)
            .position(|w| w == b"1234-BBBB-5678")
            .unwrap() as u64;
        // Narrower sub-span inside "1234-BBBB-5678"
        let sub_start = full_start + 5;
        let sub_end = full_start + 14;

        let tel = Arc::new(TelemetryTracker::new());
        let state = make_chain_test_state(payload, 512 * 1024, &tel, None);
        let cfg = PipelineConfig {
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 16 },
            ..PipelineConfig::default()
        };
        let gov = make_exact_slab_gov(4 * 1024 * 1024);
        let sink: Arc<dyn ResultSink> = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov),
            Arc::clone(&tel),
        ));
        let shared = PipelineShared::new(
            &cfg,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            gov,
            sink,
            tel,
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let mut scratch =
            DetectionScratch::new(&plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();

        let out = build_sanitized_context_from_source(
            &state,
            sub_start,
            sub_end,
            det_d,
            "BBBB-5678",
            16,
            &shared,
            &mut scratch,
        );
        assert_ne!(det_b, det_d);
        assert_eq!(out, "ok ************** end");
        assert!(!out.contains("1234"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resolve_interior_fast_path_masks_boundary_candidate_without_source_reread() {
        let plan = build_chain_pause_test_plan();
        let det_a = plan.find_detector("test.chain_a").unwrap();
        let det_b = plan.find_detector("test.chain_b").unwrap();

        // Construct stripe 0 window [0..114) with core [0..100).
        // Interior finding "AAAA-1111" at [70..79), boundary candidate "1234-BBBB-5678" at [92..106)
        // crossing core_end = 100. With radius_chars = 16, right edge is 79 + 16 = 95 <= 100,
        // so left_safe && right_safe is true and DummyRaSource (which returns 0 bytes) is never called!
        let mut buf = vec![b'x'; 114];
        buf[70..79].copy_from_slice(b"AAAA-1111");
        buf[92..106].copy_from_slice(b"1234-BBBB-5678");
        let window_text = std::str::from_utf8(&buf).unwrap();

        let tel = Arc::new(TelemetryTracker::new());
        let slots = Arc::new(ActiveStripeSlots::new(2));
        {
            let mut active = slots.active.lock().unwrap_or_else(PoisonError::into_inner);
            *active += 1;
        }
        let obj = DiscoveredObject {
            uri: String::from("mem://dummy_fast_path.txt"),
            source_id: String::from("mem"),
            file_name: Some(String::from("dummy_fast_path.txt")),
            extension: Some(String::from("txt")),
            mime_hint: None,
            total_bytes: 200,
            source_fingerprint: None,
            opaque_key: String::from("dummy_fast"),
        };
        let state = StripedObjectState::new(
            1,
            obj,
            Arc::new(DummyRaSource(200)),
            200,
            0,
            100,
            Arc::clone(&tel),
            ActiveStripeSlotGuard { slots },
            None,
            None,
        );
        let cfg = PipelineConfig {
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 16 },
            ..PipelineConfig::default()
        };
        let gov = make_exact_slab_gov(4 * 1024 * 1024);
        let sink: Arc<dyn ResultSink> = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov),
            Arc::clone(&tel),
        ));
        let shared = PipelineShared::new(
            &cfg,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            gov,
            sink,
            tel,
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let mut scratch =
            DetectionScratch::new(&plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();

        let abs_win = StreamOverlapWindow {
            core_start: 0,
            core_end: 100,
            window_start: 0,
            window_end: 114,
            is_bof: true,
            is_eof: false,
        };
        let candidates = vec![
            StreamCandidate {
                detector_id: det_a,
                severity: ads_types::Severity::Medium,
                field_index: None,
                flags: ads_types::FindingFlags::EMPTY,
                validator_strength: ads_validate::ValidatorStrength::None,
                start: 70,
                end: 79,
                confidence: 1.0,
                confidence_bp: 10_000,
            },
            StreamCandidate {
                detector_id: det_b,
                severity: ads_types::Severity::Medium,
                field_index: None,
                flags: ads_types::FindingFlags::EMPTY,
                validator_strength: ads_validate::ValidatorStrength::None,
                start: 92,
                end: 106,
                confidence: 1.0,
                confidence_bp: 10_000,
            },
        ];

        let parts = resolve_interior_and_collect_boundary(
            &state,
            0,
            abs_win,
            RawSliceSource::Window(window_text),
            candidates,
            &shared,
            &mut scratch,
        );
        assert_eq!(parts.records.len(), 1);
        assert_eq!(parts.boundary.len(), 1);
        let ctx = parts.records[0].sanitized_context.as_deref().unwrap();
        assert_eq!(ctx, "xxxxxxxxxxxxxxxx*********xxxxxxxxxxxxx***");
        assert!(!ctx.contains("1234"));
        assert!(!ctx.contains("AAAA"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn striping_with_analyzer_preserves_minimum_padding_for_short_plan() {
        use ads_detect::{
            AnalyzerBackend, AnalyzerOutput, DetectionPlan, DetectionScratch, ExternalSpanSignal,
            ScratchBudget,
        };
        use ads_extract::ExtractorRegistry;
        use ads_mask::{MaskConfig, MaskStrategy};
        use ads_pack::{
            ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
            compute_pack_key_id,
        };
        use ads_pattern::{BoundaryRule, BoundarySpec};
        use ads_sink::{MemoryBackedResultSink, ResultSink};
        use ads_types::Normalizer;
        use ads_validate::InMemoryDictionaryProvider;
        use ciborium::cbor;
        use ed25519_dalek::{Signer, SigningKey};
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        use std::collections::BTreeSet;

        struct RecordingBoundaryAnalyzer {
            entity: String,
            left_cue: String,
            seen_slices: Arc<Mutex<Vec<String>>>,
        }
        impl AnalyzerBackend for RecordingBoundaryAnalyzer {
            fn backend_id(&self) -> &'static str {
                "recording-stripe-boundary"
            }
            fn analyze_text(&self, text: &str) -> AnalyzerOutput {
                self.seen_slices.lock().unwrap().push(text.to_owned());
                let mut signals = Vec::new();
                if let Some(pos) = text.find(&self.entity) {
                    signals.push(ExternalSpanSignal {
                        detector_key: String::from("test.short_ml"),
                        start: pos,
                        end: pos + self.entity.len(),
                        field_index: None,
                        confidence_bp: 9500,
                        external_llr: 4.0,
                        boost_only: false,
                    });
                }
                if text.contains(&self.left_cue)
                    && let Some(pos) = text.find("TARGET_WITH_LEFT_CUE")
                {
                    signals.push(ExternalSpanSignal {
                        detector_key: String::from("test.short_ml"),
                        start: pos,
                        end: pos + "TARGET_WITH_LEFT_CUE".len(),
                        field_index: None,
                        confidence_bp: 9500,
                        external_llr: 4.0,
                        boost_only: false,
                    });
                }
                AnalyzerOutput {
                    signals,
                    fault: None,
                }
            }
        }

        // Build a short plan: max_left_ctx = 0 (< 128), max_right_ctx = 0, max_match_bytes = 10 (< 128).
        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        let d_short = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text(String::from("key")),
                ciborium::Value::Text(String::from("test.short_ml")),
            ),
            (
                ciborium::Value::Text(String::from("version")),
                ciborium::Value::Text(String::from("1.0.0")),
            ),
            (
                ciborium::Value::Text(String::from("severity")),
                ciborium::Value::serialized(&ads_types::Severity::High).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("category")),
                ciborium::Value::Text(String::from("pii")),
            ),
            (
                ciborium::Value::Text(String::from("tags")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("pattern")),
                ciborium::Value::Text(String::from(r"SHORT-\d{4}")),
            ),
            (
                ciborium::Value::Text(String::from("capabilities_required")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("boundary")),
                ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode))
                    .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer")),
                ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer_version")),
                ciborium::Value::Integer(1u16.into()),
            ),
            (
                ciborium::Value::Text(String::from("validators")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("recognizer")),
                ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("scoring")),
                cbor!({
                    "prior" => -5.0f64,
                    "report_threshold" => 0.5f64,
                    "pattern_llr" => 0.0f64,
                    "left_ctx" => 0usize,
                    "right_ctx" => 0usize,
                    "context_weights" => BTreeMap::<String, f64>::new(),
                    "field_weights" => BTreeMap::<String, f64>::new(),
                    "external_llr_weight" => 1.0f64,
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("mask_default")),
                ciborium::Value::serialized(&MaskConfig {
                    strategy: MaskStrategy::PreserveFormat,
                    keep_first: 2,
                    keep_last: 2,
                    mask_char: '*',
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("external")),
                ciborium::Value::serialized(&ExternalPolicy {
                    allow_standalone: true,
                    standalone_prior: Some(-1.0),
                    standalone_llr_weight: Some(1.0),
                    ..ExternalPolicy::default()
                })
                .unwrap(),
            ),
        ]);

        let payload = cbor!({
            "pack_version" => "1.0.0",
            "min_engine_abi" => 2u16,
            "detectors" => [d_short],
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);
        let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
        container.extend_from_slice(&header);
        container.extend_from_slice(&sig.to_bytes());
        container.extend_from_slice(&compressed);
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
        let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());
        assert_eq!(plan.max_left_ctx(), 0);
        assert_eq!(plan.max_right_ctx(), 0);
        assert_eq!(plan.max_match_bytes(), 10);

        // 1. Slab size check: stripe_size near 64 KiB boundary must grow when analyzers are present.
        let near_boundary_stripe = (STRIPE_SLAB_ALIGN_BYTES - 100) as u64;
        let cfg_no_analyzer = PipelineConfig {
            cpu_threads: 2,
            stripe_size_bytes: near_boundary_stripe,
            ..PipelineConfig::default()
        };
        let slab_without =
            striping_slab_size_for_mode(&cfg_no_analyzer, &plan, 512 * 1024, false).unwrap();
        assert_eq!(slab_without, 64 * 1024);

        // 110 B entity crossing stripe 0 -> stripe 1 boundary (starts 10 B before boundary, extends 100 B past it)
        // and a left context cue 100 B before stripe 1's core_start.
        let entity = format!("CrossBoundaryEntity_{}", "Z".repeat(90));
        assert_eq!(entity.len(), 110);
        let left_cue = String::from("LEFT_CUE_MARKER");
        let seen_slices = Arc::new(Mutex::new(Vec::new()));
        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(RecordingBoundaryAnalyzer {
            entity: entity.clone(),
            left_cue: left_cue.clone(),
            seen_slices: Arc::clone(&seen_slices),
        });

        let cfg_with_analyzer = PipelineConfig {
            cpu_threads: 2,
            stripe_size_bytes: near_boundary_stripe,
            analyzer_backends: vec![Arc::clone(&analyzer)],
            ..PipelineConfig::default()
        };
        let slab_with =
            striping_slab_size_for_mode(&cfg_with_analyzer, &plan, 512 * 1024, false).unwrap();
        assert_eq!(
            slab_with,
            128 * 1024,
            "slab size with active analyzers must include >=128 B left + >=128 B right padding"
        );

        // 2. End-to-end striping check with stripe_size = 512 B across 2 stripes (total 1024 B):
        let stripe_size = 512u64;
        let mut raw = vec![b' '; 1024];
        // Place left_cue at offset 410 (102 B left of stripe 1's core_start = 512, inside 128 B left pad).
        raw[410..410 + left_cue.len()].copy_from_slice(left_cue.as_bytes());
        // Place crossing entity starting at 502 (10 B before core_end = 512, ending at 612 = 100 B past core_end).
        raw[502..502 + entity.len()].copy_from_slice(entity.as_bytes());
        // Place target marker at 620..640 inside stripe 1 (requires `left_cue` from stripe 1's left pad).
        let target_marker = b"TARGET_WITH_LEFT_CUE";
        raw[620..620 + target_marker.len()].copy_from_slice(target_marker);

        let tel = Arc::new(TelemetryTracker::new());
        let gov = make_exact_slab_gov(4 * 1024 * 1024);
        let mem = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov),
            Arc::clone(&tel),
        ));
        let sink: Arc<dyn ResultSink> = mem.clone();
        let cfg_run = PipelineConfig {
            cpu_threads: 2,
            stripe_size_bytes: stripe_size,
            analyzer_backends: vec![analyzer],
            ..PipelineConfig::default()
        };
        let shared = PipelineShared::new(
            &cfg_run,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            gov,
            Arc::clone(&sink),
            Arc::clone(&tel),
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let state = make_chain_test_state(raw, stripe_size, &tel, None);
        shared.active_stripes.register(Arc::clone(&state));

        let mut scratch =
            DetectionScratch::new(&plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();
        let mut writer = sink.open_worker_writer(0).unwrap();
        while let Some(idx) = state.claim_next_stripe(None) {
            process_stripe(&state, idx, &shared, &mut scratch, writer.as_mut()).unwrap();
        }
        writer.flush().unwrap();
        drop(writer);
        sink.finalize().unwrap();

        let slices = seen_slices.lock().unwrap();
        assert_eq!(slices.len(), 2, "expected 2 analyzer stripe slices");
        assert!(
            slices[0].contains(&entity),
            "stripe 0 analyzer slice must include full boundary-crossing entity via >=128 B right pad"
        );
        assert!(
            slices[1].contains(&left_cue),
            "stripe 1 analyzer slice must include left_cue via >=128 B left pad"
        );

        let findings = mem.indexed_findings();
        assert_eq!(
            findings.len(),
            2,
            "both boundary-crossing entity (via >=128 B right pad) and target needing >=128 B left cue must be detected, got {:?}",
            findings
                .iter()
                .map(|r| (&r.detector_key, &r.locator.segments))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn striping_boundary_arbitration_and_sanitized_context_respect_analyzer_match_extension() {
        use ads_detect::{
            AnalyzerBackend, AnalyzerOutput, DetectionPlan, DetectionScratch, ExternalSpanSignal,
            ScratchBudget,
        };
        use ads_extract::ExtractorRegistry;
        use ads_mask::{MaskConfig, MaskStrategy};
        use ads_pack::{
            ADSPACK_MAGIC, ExternalPolicy, Pack, PackLoadLimits, RecognizerSpec, TrustStore,
            compute_pack_key_id,
        };
        use ads_pattern::{BoundaryRule, BoundarySpec};
        use ads_sink::{MemoryBackedResultSink, ResultSink};
        use ads_types::Normalizer;
        use ads_validate::InMemoryDictionaryProvider;
        use ciborium::cbor;
        use ed25519_dalek::{Signer, SigningKey};
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        use std::collections::BTreeSet;

        struct CrossingEntityAnalyzer {
            entity: String,
        }
        impl AnalyzerBackend for CrossingEntityAnalyzer {
            fn backend_id(&self) -> &'static str {
                "crossing-entity-ml"
            }
            fn analyze_text(&self, text: &str) -> AnalyzerOutput {
                let signals = text
                    .find(&self.entity)
                    .map(|pos| ExternalSpanSignal {
                        detector_key: String::from("test.short_ml"),
                        start: pos,
                        end: pos + self.entity.len(),
                        field_index: None,
                        confidence_bp: 9800,
                        external_llr: 6.0,
                        boost_only: false,
                    })
                    .into_iter()
                    .collect();
                AnalyzerOutput {
                    signals,
                    fault: None,
                }
            }
        }

        // Short plan: max_left_ctx = 0, max_right_ctx = 0, max_match_bytes = 10 (`SHORT-\d{4}`).
        // Regex match gets base logit = 0.2 + 0.5 = 0.7 (sigmoid = 0.668);
        // Standalone ML match gets logit = -1.0 + 6.0 = 5.0 (sigmoid = 0.993) -> ML wins overlap arbitration!
        let sk = SigningKey::from_bytes(&[78u8; 32]);
        let dicts = InMemoryDictionaryProvider::new();
        let d_short = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text(String::from("key")),
                ciborium::Value::Text(String::from("test.short_ml")),
            ),
            (
                ciborium::Value::Text(String::from("version")),
                ciborium::Value::Text(String::from("1.0.0")),
            ),
            (
                ciborium::Value::Text(String::from("severity")),
                ciborium::Value::serialized(&ads_types::Severity::High).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("category")),
                ciborium::Value::Text(String::from("pii")),
            ),
            (
                ciborium::Value::Text(String::from("tags")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("pattern")),
                ciborium::Value::Text(String::from(r"SHORT-\d{4}")),
            ),
            (
                ciborium::Value::Text(String::from("capabilities_required")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("boundary")),
                ciborium::Value::serialized(&BoundaryRule::symmetric(BoundarySpec::WordUnicode))
                    .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer")),
                ciborium::Value::serialized(&Normalizer::Raw).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("normalizer_version")),
                ciborium::Value::Integer(1u16.into()),
            ),
            (
                ciborium::Value::Text(String::from("validators")),
                ciborium::Value::Array(Vec::new()),
            ),
            (
                ciborium::Value::Text(String::from("recognizer")),
                ciborium::Value::serialized(&RecognizerSpec::Regex).unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("scoring")),
                cbor!({
                    "prior" => 0.2f64,
                    "report_threshold" => 0.5f64,
                    "pattern_llr" => 0.5f64,
                    "left_ctx" => 0usize,
                    "right_ctx" => 0usize,
                    "context_weights" => BTreeMap::<String, f64>::new(),
                    "field_weights" => BTreeMap::<String, f64>::new(),
                    "external_llr_weight" => 1.0f64,
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("mask_default")),
                ciborium::Value::serialized(&MaskConfig {
                    strategy: MaskStrategy::PreserveFormat,
                    keep_first: 2,
                    keep_last: 2,
                    mask_char: '*',
                })
                .unwrap(),
            ),
            (
                ciborium::Value::Text(String::from("external")),
                ciborium::Value::serialized(&ExternalPolicy {
                    allow_standalone: true,
                    standalone_prior: Some(-1.0),
                    standalone_llr_weight: Some(1.0),
                    ..ExternalPolicy::default()
                })
                .unwrap(),
            ),
        ]);

        let payload = cbor!({
            "pack_version" => "1.0.0",
            "min_engine_abi" => 2u16,
            "detectors" => [d_short],
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);
        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);
        let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
        container.extend_from_slice(&header);
        container.extend_from_slice(&sig.to_bytes());
        container.extend_from_slice(&compressed);
        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
        let plan = Arc::new(DetectionPlan::from_pack(pack, &BTreeSet::new()).unwrap());
        assert_eq!(plan.max_match_bytes(), 10);

        // 110 B standalone ML entity crossing stripe 0 -> stripe 1 boundary (502..612):
        // Contains `SHORT-1234` at offset 550..560 (inside stripe 1, past core_start + plan.max_match_bytes = 522)
        // and a distinctive tail `TAILSECRET` at 602..612.
        let entity = format!(
            "CrossEntity_{} SHORT-1234 {}TAILSECRET",
            "A".repeat(35),
            "B".repeat(41)
        );
        assert_eq!(entity.len(), 110);
        let stripe_size = 512u64;
        let mut raw = vec![b' '; 1024];
        raw[502..502 + entity.len()].copy_from_slice(entity.as_bytes());
        // Nearby regex finding at 620..630 whose radius=32 sanitized_context reaches back to 588 (inside 502..612).
        raw[620..630].copy_from_slice(b"SHORT-9999");

        let analyzer: Arc<dyn AnalyzerBackend> = Arc::new(CrossingEntityAnalyzer { entity });
        let tel = Arc::new(TelemetryTracker::new());
        let gov = make_exact_slab_gov(4 * 1024 * 1024);
        let mem = Arc::new(MemoryBackedResultSink::with_telemetry(
            Arc::clone(&gov),
            Arc::clone(&tel),
        ));
        let sink: Arc<dyn ResultSink> = mem.clone();
        let cfg = PipelineConfig {
            cpu_threads: 2,
            stripe_size_bytes: stripe_size,
            context_store_policy: ContextStorePolicy::SanitizedAllFindings { radius_chars: 32 },
            analyzer_backends: vec![analyzer],
            ..PipelineConfig::default()
        };
        let shared = PipelineShared::new(
            &cfg,
            Arc::clone(&plan),
            Arc::new(ExtractorRegistry::with_builtin_extractors()),
            gov,
            Arc::clone(&sink),
            Arc::clone(&tel),
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let state = make_chain_test_state(raw, stripe_size, &tel, None);
        shared.active_stripes.register(Arc::clone(&state));

        let mut scratch =
            DetectionScratch::new(&plan, ScratchBudget::new(1024 * 1024).unwrap()).unwrap();
        let mut writer = sink.open_worker_writer(0).unwrap();
        while let Some(idx) = state.claim_next_stripe(None) {
            process_stripe(&state, idx, &shared, &mut scratch, writer.as_mut()).unwrap();
        }
        writer.flush().unwrap();
        drop(writer);
        sink.finalize().unwrap();

        let findings = mem.indexed_findings();
        // Expect exactly 2 findings: winning crossing ML entity (502..612) and SHORT-9999 (620..630).
        // Overlapping SHORT-1234 (550..560) must be arbitrated in BoundaryMergeState, NOT emitted as interior!
        assert_eq!(
            findings.len(),
            2,
            "overlapping SHORT-1234 inside crossing ML entity tail must be arbitrated, got {:?}",
            findings
                .iter()
                .map(|r| (&r.detector_key, &r.locator.segments))
                .collect::<Vec<_>>()
        );

        let nearby = findings
            .iter()
            .find(|r| {
                r.locator.segments
                    == vec![LocatorSegment::FileByteRange {
                        start: 620,
                        end: 630,
                    }]
            })
            .expect("SHORT-9999 finding at 620..630 must be emitted");
        let ctx = nearby
            .sanitized_context
            .as_deref()
            .expect("SHORT-9999 sanitized_context must be present");
        assert!(
            !ctx.contains("TAILSECRET"),
            "SanitizedAllFindings must mask crossing ML entity tail in SHORT-9999 context: {ctx}"
        );
    }
}

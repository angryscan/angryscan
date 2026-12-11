//! Adaptive lock-free parallel striping of large UTF-8 `RandomAccess` text files.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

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
    ActiveObjectHandle, ErrorKind, FindingRecord, ObjectStatus, TelemetryTracker,
    WorkerResultWriter,
};
use ads_types::{
    LocatorSegment, PluginFaultSummary, ReadPlan, StreamOverlapWindow, align_stream_stripe_window,
};

use crate::source::{DiscoveredObject, classify_io_error_kind};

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
/// Reserved abort code for cooperative pause/watchdog integration.
#[allow(dead_code)]
pub(crate) const ABORT_PAUSE: u8 = 2;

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
    slots: Arc<ActiveStripeSlots>,
}

impl ActiveStripeRegistry {
    pub(crate) fn new(cpu_threads: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            queue: Mutex::new(VecDeque::new()),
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
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        queue.push_back(state);
        self.count.store(queue.len(), Ordering::Release);
    }

    pub(crate) fn claim_next_stripe(&self) -> Option<(Arc<StripedObjectState>, u64)> {
        if self.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(state) = queue.pop_front() {
            if let Some(stripe_idx) = state.claim_next_stripe() {
                if stripe_idx.saturating_add(1) < state.total_stripes && !state.is_aborted() {
                    queue.push_back(Arc::clone(&state));
                }
                self.count.store(queue.len(), Ordering::Release);
                return Some((state, stripe_idx));
            }
        }
        self.count.store(0, Ordering::Release);
        None
    }
}

/// Returns `Some(slab_size)` when adaptive parallel striping is enabled by config and a single
/// stripe slab fits within Pool B's `arena_cap`.
pub(crate) fn striping_slab_size_if_available(
    config: &PipelineConfig,
    plan: &ads_detect::DetectionPlan,
    arena_cap: u64,
) -> Option<u64> {
    if config.cpu_threads <= 1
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
) -> Option<u64> {
    if !allow_striping {
        return None;
    }

    let arena_cap = shared
        .slab_pool
        .governor()
        .pool_stats(PoolKind::ChunkSlabArena)
        .capacity_bytes;
    striping_slab_size_if_available(shared.config, &shared.plan, arena_cap)?;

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
    accum: ObjectScanAccum,
    first_error: Option<(ErrorKind, String)>,
}

impl BoundaryMergeState {
    fn new(bom_len: u64) -> Self {
        let accum = ObjectScanAccum {
            scanned_bytes: bom_len,
            ..Default::default()
        };
        Self {
            boundary_candidates: Vec::new(),
            raw_slices: BTreeMap::new(),
            pending_stripe_ends: BTreeMap::new(),
            completed_watermark_idx: 0,
            watermark_byte: bom_len,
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
    next_stripe: AtomicU64,
    remaining_stripes: AtomicU64,
    abort_state: AtomicU8,
    watermark_byte: AtomicU64,
    finished_telemetry: AtomicBool,
    telemetry: Arc<TelemetryTracker>,
    pub(crate) active_handle: ActiveObjectHandle,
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
    ) -> Arc<Self> {
        let content_len = total_len.saturating_sub(bom_len);
        let stripe_step = stripe_size.max(1);
        let total_stripes = content_len.div_ceil(stripe_step).max(1);
        let active_handle =
            telemetry.start_active_object_handle(object_id, &object.uri, object.total_bytes, 0);
        if bom_len > 0 {
            active_handle.add_scanned_bytes(bom_len);
        }

        Arc::new(Self {
            object_id,
            object,
            source,
            total_len,
            bom_len,
            stripe_size: stripe_step,
            total_stripes,
            next_stripe: AtomicU64::new(0),
            remaining_stripes: AtomicU64::new(total_stripes),
            abort_state: AtomicU8::new(ABORT_NONE),
            watermark_byte: AtomicU64::new(bom_len),
            finished_telemetry: AtomicBool::new(false),
            telemetry,
            active_handle,
            boundary_merge: Mutex::new(BoundaryMergeState::new(bom_len)),
            _slot_guard: slot_guard,
        })
    }

    pub(crate) fn is_aborted(&self) -> bool {
        self.abort_state.load(Ordering::Acquire) != ABORT_NONE
    }

    pub(crate) fn abort_code(&self) -> u8 {
        self.abort_state.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub(crate) fn watermark_byte(&self) -> u64 {
        self.watermark_byte.load(Ordering::Acquire)
    }

    pub(crate) fn claim_next_stripe(&self) -> Option<u64> {
        if self.is_aborted() || self.next_stripe.load(Ordering::Acquire) >= self.total_stripes {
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
        self.abort_state.store(code, Ordering::Release);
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

fn acquire_stripe_buffer(
    read_len: usize,
    state: &StripedObjectState,
    shared: &PipelineShared<'_>,
) -> Result<Option<SlabBuffer>, PipelineError> {
    let slab_size = read_len
        .max(1)
        .checked_next_multiple_of(STRIPE_SLAB_ALIGN_BYTES)
        .unwrap_or(read_len);
    loop {
        if shared.is_stopping() || state.is_aborted() {
            return Ok(None);
        }
        match shared.slab_pool.acquire_timeout(slab_size, 8, POLL_INTERVAL) {
            Ok(buf) => return Ok(Some(buf)),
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
    let code = if error.is_some() {
        ABORT_ERROR
    } else {
        state.abort_code()
    };
    let skipped = state.abort_and_drain_unclaimed(code, error);
    let dec = skipped.saturating_add(1);
    if state.remaining_stripes.fetch_sub(dec, Ordering::AcqRel) == dec {
        finalize_striped_object(state, shared, writer, 0)
    } else {
        Ok((0, 0))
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

    let Some(mut buffer) = acquire_stripe_buffer(read_len, state, shared)? else {
        if shared.is_stopping() {
            return Err(PipelineError::Cancelled);
        }
        return Ok(BufferLoad::Aborted(None));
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

    Ok(StripeScanStep::Scanned(ScannedStripe {
        records: parts.records,
        boundary: parts.boundary,
        boundary_raws: parts.boundary_raws,
        plugin_faults: window_out.plugin_faults,
        core_len: abs_win.core_end.saturating_sub(abs_win.core_start),
        core_end_abs: abs_win.core_end,
    }))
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
    if shared.is_stopping() {
        return Err(PipelineError::Cancelled);
    }
    if state.is_aborted() {
        return abort_stripe_and_maybe_finalize(state, None, shared, writer);
    }

    let scanned = match read_and_scan_stripe(state, stripe_idx, shared, scratch)? {
        StripeScanStep::Scanned(scanned) => scanned,
        StripeScanStep::Aborted(err) => {
            return abort_stripe_and_maybe_finalize(state, err, shared, writer);
        }
    };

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

    state.active_handle.add_scanned_bytes(scanned.core_len);
    let hits = u64::try_from(records.len()).unwrap_or(u64::MAX);
    if hits > 0 {
        state.active_handle.add_preliminary_hits(hits);
    }

    let max_batch = max_batch_target(&shared.governor);
    let sent_count = match emit_and_flush_stripe_batches(
        records,
        scanned.plugin_faults,
        writer,
        max_batch,
    ) {
        Ok(n) => n,
        Err(err) => {
            let _ = state.abort_and_drain_unclaimed(ABORT_ERROR, None);
            state.finish_telemetry_once(&shared.telemetry, ObjectStatus::Errored);
            return Err(err);
        }
    };

    if state.remaining_stripes.fetch_sub(1, Ordering::AcqRel) == 1 {
        finalize_striped_object(state, shared, writer, sent_count)
    } else {
        Ok((0, sent_count))
    }
}

fn finalize_striped_object(
    state: &Arc<StripedObjectState>,
    shared: &PipelineShared<'_>,
    writer: &mut dyn WorkerResultWriter,
    already_emitted: u64,
) -> Result<(u64, u64), PipelineError> {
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
    use std::io;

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
        );
        assert_eq!(telemetry.snapshot().active_objects.len(), 1);
        assert_eq!(*slots.active.lock().unwrap_or_else(PoisonError::into_inner), 1);

        drop(state);
        let snap = telemetry.snapshot();
        assert_eq!(snap.active_objects, Vec::new());
        assert_eq!(snap.stats.errored_during_scan.count, 1);
        assert_eq!(*slots.active.lock().unwrap_or_else(PoisonError::into_inner), 0);
    }
}

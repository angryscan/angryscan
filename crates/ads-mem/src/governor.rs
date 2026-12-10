//! Deadlock-free four-pool `MemoryGovernor`, `BufferLease`, and `AlignedBuffer`.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::ptr::{NonNull, without_provenance_mut};
use std::slice;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::cgroup::{detect_cgroup_v2_memory_max, detect_cpu_cores, detect_host_ram_bytes};
use crate::container::{
    AdmissionError, AdmissionGateStats, AntiBombLimits, ChildBudget, ContainerAdmissionGate,
    ContainerAdmissionPermit, ContainerQuotaGuard, LeaseOutcome,
};
use crate::profile::{MemoryPlan, MemoryProfile, PoolKind};

/// Default fallback host RAM when `/proc/meminfo` is unavailable (`1 GiB`).
const DEFAULT_FALLBACK_HOST_RAM_BYTES: u64 = 1024 * 1024 * 1024;

/// Errors returned by pool lease or aligned buffer acquisition operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolError {
    /// Requested byte count exceeds the total configured capacity of the target pool.
    ExceedsPoolCapacity {
        /// Requested byte count.
        requested_bytes: u64,
        /// Maximum capacity of the target pool.
        capacity_bytes: u64,
    },
    /// Pool currently lacks enough free bytes for a non-blocking lease request.
    PoolExhausted {
        /// Requested byte count.
        requested_bytes: u64,
        /// Bytes currently available in the target pool.
        available_bytes: u64,
        /// Maximum capacity of the target pool.
        capacity_bytes: u64,
    },
    /// Target pool or governor has been closed.
    Closed,
    /// Requested alignment is not a power of two `>= 8`.
    InvalidAlignment {
        /// Invalid alignment value passed by caller.
        align: usize,
    },
    /// Timed blocking acquisition expired before sufficient capacity became available.
    TimedOut {
        /// Requested byte count.
        requested_bytes: u64,
        /// Maximum capacity of the target pool.
        capacity_bytes: u64,
    },
    /// System allocator failed to allocate an aligned buffer of the requested size and alignment.
    AllocationFailed {
        /// Requested byte count.
        requested_bytes: usize,
        /// Requested byte alignment.
        align: usize,
    },
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExceedsPoolCapacity {
                requested_bytes,
                capacity_bytes,
            } => write!(
                f,
                "requested {requested_bytes} bytes exceeds pool capacity of {capacity_bytes} bytes"
            ),
            Self::PoolExhausted {
                requested_bytes,
                available_bytes,
                capacity_bytes,
            } => write!(
                f,
                "pool exhausted: requested {requested_bytes} bytes, {available_bytes}/{capacity_bytes} available"
            ),
            Self::Closed => f.write_str("memory pool is closed"),
            Self::InvalidAlignment { align } => {
                write!(f, "invalid alignment {align}: must be a power of two >= 8")
            }
            Self::TimedOut {
                requested_bytes,
                capacity_bytes,
            } => write!(
                f,
                "timed out waiting for {requested_bytes} bytes from pool of capacity {capacity_bytes} bytes"
            ),
            Self::AllocationFailed {
                requested_bytes,
                align,
            } => write!(
                f,
                "aligned allocation failed for {requested_bytes} bytes at alignment {align}"
            ),
        }
    }
}

impl std::error::Error for PoolError {}

/// Snapshot of capacity, utilization, availability, and closed state for one pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    /// Total byte capacity configured for the pool.
    pub capacity_bytes: u64,
    /// Bytes currently leased from the pool.
    pub used_bytes: u64,
    /// Remaining bytes available (`capacity_bytes.saturating_sub(used_bytes)`).
    pub available_bytes: u64,
    /// Whether the pool has been closed.
    pub closed: bool,
}

/// Snapshot of all four isolated pool statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GovernorStats {
    /// Statistics for [`PoolKind::ComputeScratch`].
    pub compute_scratch: PoolStats,
    /// Statistics for [`PoolKind::ChunkSlabArena`].
    pub chunk_slab_arena: PoolStats,
    /// Statistics for [`PoolKind::ContainerState`].
    pub container_state: PoolStats,
    /// Statistics for [`PoolKind::FindingsStream`].
    pub findings_stream: PoolStats,
}

#[derive(Debug)]
struct PoolInner {
    capacity_bytes: u64,
    used_bytes: u64,
    closed: bool,
}

#[derive(Debug)]
pub(crate) struct PoolState {
    kind: PoolKind,
    inner: Mutex<PoolInner>,
    condvar: Condvar,
}

impl PoolState {
    fn new(kind: PoolKind, capacity_bytes: u64) -> Self {
        Self {
            kind,
            inner: Mutex::new(PoolInner {
                capacity_bytes,
                used_bytes: 0,
                closed: false,
            }),
            condvar: Condvar::new(),
        }
    }

    fn stats(&self) -> PoolStats {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        PoolStats {
            capacity_bytes: inner.capacity_bytes,
            used_bytes: inner.used_bytes,
            available_bytes: inner.capacity_bytes.saturating_sub(inner.used_bytes),
            closed: inner.closed,
        }
    }

    fn try_acquire(self: &Arc<Self>, bytes: u64) -> Result<BufferLease, PoolError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.closed {
            return Err(PoolError::Closed);
        }
        if bytes > inner.capacity_bytes {
            return Err(PoolError::ExceedsPoolCapacity {
                requested_bytes: bytes,
                capacity_bytes: inner.capacity_bytes,
            });
        }
        let available = inner.capacity_bytes.saturating_sub(inner.used_bytes);
        if bytes <= available {
            inner.used_bytes += bytes;
            Ok(BufferLease {
                state: Arc::clone(self),
                bytes,
            })
        } else {
            Err(PoolError::PoolExhausted {
                requested_bytes: bytes,
                available_bytes: available,
                capacity_bytes: inner.capacity_bytes,
            })
        }
    }

    fn acquire(self: &Arc<Self>, bytes: u64) -> Result<BufferLease, PoolError> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if inner.closed {
                return Err(PoolError::Closed);
            }
            if bytes > inner.capacity_bytes {
                return Err(PoolError::ExceedsPoolCapacity {
                    requested_bytes: bytes,
                    capacity_bytes: inner.capacity_bytes,
                });
            }
            let available = inner.capacity_bytes.saturating_sub(inner.used_bytes);
            if bytes <= available {
                inner.used_bytes += bytes;
                return Ok(BufferLease {
                    state: Arc::clone(self),
                    bytes,
                });
            }
            inner = self
                .condvar
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn acquire_timeout(
        self: &Arc<Self>,
        bytes: u64,
        timeout: Duration,
    ) -> Result<BufferLease, PoolError> {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return self.acquire(bytes);
        };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if inner.closed {
                return Err(PoolError::Closed);
            }
            if bytes > inner.capacity_bytes {
                return Err(PoolError::ExceedsPoolCapacity {
                    requested_bytes: bytes,
                    capacity_bytes: inner.capacity_bytes,
                });
            }
            let available = inner.capacity_bytes.saturating_sub(inner.used_bytes);
            if bytes <= available {
                inner.used_bytes += bytes;
                return Ok(BufferLease {
                    state: Arc::clone(self),
                    bytes,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(PoolError::TimedOut {
                    requested_bytes: bytes,
                    capacity_bytes: inner.capacity_bytes,
                });
            }
            let (guard, _) = self
                .condvar
                .wait_timeout(inner, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            inner = guard;
        }
    }

    fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.closed = true;
        drop(inner);
        self.condvar.notify_all();
    }
}

/// RAII byte quota lease returning leased bytes to its pool on drop.
#[derive(Debug)]
pub struct BufferLease {
    state: Arc<PoolState>,
    bytes: u64,
}

impl BufferLease {
    /// Returns the pool from which this lease was acquired.
    #[must_use]
    pub fn pool(&self) -> PoolKind {
        self.state.kind
    }

    /// Returns the number of leased bytes held by this token.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Wraps this byte lease into a zero-initialized [`AlignedBuffer`] with verified alignment.
    pub fn into_aligned(self, align: usize) -> Result<AlignedBuffer, PoolError> {
        validate_alignment(align)?;
        let len = usize::try_from(self.bytes).map_err(|_| PoolError::ExceedsPoolCapacity {
            requested_bytes: self.bytes,
            capacity_bytes: self.state.stats().capacity_bytes,
        })?;
        AlignedBuffer::from_lease(self, len, align)
    }
}

impl Drop for BufferLease {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let mut inner = self
                .state
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.used_bytes = inner.used_bytes.saturating_sub(self.bytes);
            drop(inner);
            self.state.condvar.notify_all();
        }
    }
}

/// Validates that `align` is a power of two `>= 8` and representable in [`Layout`].
pub fn validate_alignment(align: usize) -> Result<(), PoolError> {
    if align < 8 || !align.is_power_of_two() || Layout::from_size_align(1, align).is_err() {
        return Err(PoolError::InvalidAlignment { align });
    }
    Ok(())
}

pub(crate) fn build_aligned_layout(
    len: usize,
    align: usize,
    capacity_bytes: u64,
) -> Result<Layout, PoolError> {
    validate_alignment(align)?;
    Layout::from_size_align(len, align).map_err(|_| PoolError::ExceedsPoolCapacity {
        requested_bytes: u64::try_from(len).unwrap_or(u64::MAX),
        capacity_bytes,
    })
}

/// Raw zero-initialized aligned byte allocation without an attached [`BufferLease`].
pub(crate) struct RawAlignedBlock {
    ptr: NonNull<u8>,
    layout: Layout,
}

#[allow(unsafe_code)]
// SAFETY: `RawAlignedBlock` owns its heap allocation exclusively (`NonNull<u8>` is never aliased
// without standard `&` / `&mut` borrowing).
unsafe impl Send for RawAlignedBlock {}

#[allow(unsafe_code)]
// SAFETY: Shared references `&RawAlignedBlock` only permit immutable slice reads (`&[u8]`);
// mutation requires `&mut RawAlignedBlock`.
unsafe impl Sync for RawAlignedBlock {}

impl RawAlignedBlock {
    pub(crate) fn alloc_zeroed(
        len: usize,
        align: usize,
        capacity_bytes: u64,
    ) -> Result<Self, PoolError> {
        let layout = build_aligned_layout(len, align, capacity_bytes)?;
        let ptr = if len == 0 {
            NonNull::new(without_provenance_mut(align))
                .ok_or(PoolError::InvalidAlignment { align })?
        } else {
            #[allow(unsafe_code)]
            // SAFETY: `layout.size() == len > 0` and `layout` was constructed via `Layout::from_size_align`.
            let raw = unsafe { alloc_zeroed(layout) };
            NonNull::new(raw).ok_or(PoolError::AllocationFailed {
                requested_bytes: len,
                align,
            })?
        };
        Ok(Self { ptr, layout })
    }

    pub(crate) const fn len(&self) -> usize {
        self.layout.size()
    }

    pub(crate) const fn align(&self) -> usize {
        self.layout.align()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        #[allow(unsafe_code)]
        // SAFETY: For `size == 0`, `self.ptr` is non-null and aligned to `self.align()`.
        // For `size > 0`, `self.ptr` points to an initialized allocation of `size` bytes
        // valid for the lifetime of `&self`.
        unsafe {
            slice::from_raw_parts(self.ptr.as_ptr(), self.layout.size())
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        #[allow(unsafe_code)]
        // SAFETY: Same invariants as `as_slice`, with exclusive `&mut self` access.
        unsafe {
            slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size())
        }
    }

    pub(crate) const fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    pub(crate) const fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// Volatily zeroes the leading `min(len, self.len())` bytes and inserts a compiler fence
    /// so dead-store elimination cannot elide PII clearing before deallocation.
    pub(crate) fn zeroize_prefix(&mut self, len: usize) {
        let clear_len = len.min(self.len());
        if clear_len == 0 {
            return;
        }
        let base = self.ptr.as_ptr();
        let word_bytes = core::mem::size_of::<u64>();
        let word_count = clear_len / word_bytes;
        let tail_start = word_count * word_bytes;
        #[allow(unsafe_code, clippy::cast_ptr_alignment)]
        // SAFETY: `clear_len <= self.len()`, `self.ptr` is an exclusive allocation of `self.len()`
        // bytes, and `validate_alignment` guarantees `self.align() >= 8 >= align_of::<u64>()`.
        unsafe {
            let word_ptr = base.cast::<u64>();
            for i in 0..word_count {
                core::ptr::write_volatile(word_ptr.add(i), 0);
            }
            for i in tail_start..clear_len {
                core::ptr::write_volatile(base.add(i), 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for RawAlignedBlock {
    fn drop(&mut self) {
        if self.layout.size() > 0 {
            #[allow(unsafe_code)]
            // SAFETY: `self.ptr` was returned by `alloc_zeroed(self.layout)` with `size > 0`
            // and is deallocated exactly once here.
            unsafe {
                dealloc(self.ptr.as_ptr(), self.layout);
            }
        }
    }
}

/// Zero-initialized aligned byte buffer backed by a [`BufferLease`].
///
/// Allocates exact `len` bytes via [`std::alloc::alloc_zeroed`] (or zero heap bytes when `len == 0`)
/// with verified alignment `align >= 8`, releasing both allocation and pool lease on [`Drop`].
pub struct AlignedBuffer {
    // Drop order: deallocate raw storage before releasing `BufferLease` quota.
    raw: RawAlignedBlock,
    lease: BufferLease,
}

impl AlignedBuffer {
    fn from_lease(lease: BufferLease, len: usize, align: usize) -> Result<Self, PoolError> {
        let raw = RawAlignedBlock::alloc_zeroed(len, align, lease.state.stats().capacity_bytes)?;
        Ok(Self { raw, lease })
    }

    /// Returns the logical byte length of the aligned buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.raw.len()
    }

    /// Returns `true` if the buffer has zero logical bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.raw.len() == 0
    }

    /// Returns the verified byte alignment (`>= 8`, power of two).
    #[must_use]
    pub const fn align(&self) -> usize {
        self.raw.align()
    }

    /// Returns the pool from which this buffer's quota is leased.
    #[must_use]
    pub fn pool(&self) -> PoolKind {
        self.lease.pool()
    }

    /// Returns the underlying byte lease quota size.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.lease.bytes()
    }

    /// Returns a reference to the underlying [`BufferLease`].
    #[must_use]
    pub const fn lease(&self) -> &BufferLease {
        &self.lease
    }

    /// Returns the aligned byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.raw.as_slice()
    }

    /// Returns a mutable aligned byte slice.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.raw.as_mut_slice()
    }

    /// Returns an aligned read pointer to the start of the buffer.
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.raw.as_ptr()
    }

    /// Returns an aligned mutable pointer to the start of the buffer.
    #[must_use]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.raw.as_mut_ptr()
    }
}

impl Deref for AlignedBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for AlignedBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for AlignedBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsMut<[u8]> for AlignedBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl fmt::Debug for AlignedBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlignedBuffer")
            .field("pool", &self.lease.pool())
            .field("len", &self.len())
            .field("align", &self.align())
            .field("addr", &self.as_ptr().addr())
            .finish_non_exhaustive()
    }
}

/// Deadlock-free four-pool memory governor with root admission gate and anti-bomb guard.
#[derive(Debug, Clone)]
pub struct MemoryGovernor {
    plan: MemoryPlan,
    compute_scratch: Arc<PoolState>,
    chunk_slab_arena: Arc<PoolState>,
    container_state: Arc<PoolState>,
    findings_stream: Arc<PoolState>,
    admission_gate: ContainerAdmissionGate,
    quota_guard: ContainerQuotaGuard,
}

impl MemoryGovernor {
    /// Creates a new [`MemoryGovernor`] from explicit profile, host RAM, cgroup ceiling, and core count.
    #[must_use]
    pub fn new(
        profile: MemoryProfile,
        host_ram_bytes: u64,
        cgroup_v2_max_bytes: Option<u64>,
        cores: usize,
    ) -> Self {
        Self::from_plan(MemoryPlan::compute(
            profile,
            host_ram_bytes,
            cgroup_v2_max_bytes,
            cores,
        ))
    }

    /// Creates a new [`MemoryGovernor`] from an existing [`MemoryPlan`].
    #[must_use]
    pub fn from_plan(plan: MemoryPlan) -> Self {
        Self {
            plan,
            compute_scratch: Arc::new(PoolState::new(
                PoolKind::ComputeScratch,
                plan.pools.compute_scratch,
            )),
            chunk_slab_arena: Arc::new(PoolState::new(
                PoolKind::ChunkSlabArena,
                plan.pools.chunk_slab_arena,
            )),
            container_state: Arc::new(PoolState::new(
                PoolKind::ContainerState,
                plan.pools.container_state,
            )),
            findings_stream: Arc::new(PoolState::new(
                PoolKind::FindingsStream,
                plan.pools.findings_stream,
            )),
            admission_gate: ContainerAdmissionGate::new(plan.container_admission_slots),
            quota_guard: ContainerQuotaGuard::default(),
        }
    }

    /// Detects host RAM, `cgroup v2` limits, and CPU cores from the OS and constructs a [`MemoryGovernor`].
    #[must_use]
    pub fn from_system(profile: MemoryProfile) -> Self {
        let host_ram = detect_host_ram_bytes().unwrap_or(DEFAULT_FALLBACK_HOST_RAM_BYTES);
        let cgroup_max = detect_cgroup_v2_memory_max();
        let cores = detect_cpu_cores();
        Self::new(profile, host_ram, cgroup_max, cores)
    }

    /// Configures custom [`AntiBombLimits`] for recursive container checks.
    #[must_use]
    pub fn with_anti_bomb_limits(mut self, limits: AntiBombLimits) -> Self {
        self.quota_guard = ContainerQuotaGuard::new(limits);
        self
    }

    /// Returns the resolved [`MemoryPlan`].
    #[must_use]
    pub const fn plan(&self) -> &MemoryPlan {
        &self.plan
    }

    /// Returns a snapshot of statistics for the requested `pool`.
    #[must_use]
    pub fn pool_stats(&self, pool: PoolKind) -> PoolStats {
        self.pool_state(pool).stats()
    }

    /// Returns snapshots of all four isolated pools.
    #[must_use]
    pub fn all_pool_stats(&self) -> GovernorStats {
        GovernorStats {
            compute_scratch: self.compute_scratch.stats(),
            chunk_slab_arena: self.chunk_slab_arena.stats(),
            container_state: self.container_state.stats(),
            findings_stream: self.findings_stream.stats(),
        }
    }

    /// Attempts a non-blocking byte lease from the specified isolated `pool`.
    pub fn try_acquire_lease(&self, pool: PoolKind, bytes: u64) -> Result<BufferLease, PoolError> {
        self.pool_state(pool).try_acquire(bytes)
    }

    /// Acquires a byte lease from the specified `pool`, blocking until quota is freed or the pool closes.
    pub fn acquire_lease(&self, pool: PoolKind, bytes: u64) -> Result<BufferLease, PoolError> {
        self.pool_state(pool).acquire(bytes)
    }

    /// Acquires a byte lease from `pool`, blocking at most `timeout`.
    pub fn acquire_lease_timeout(
        &self,
        pool: PoolKind,
        bytes: u64,
        timeout: Duration,
    ) -> Result<BufferLease, PoolError> {
        self.pool_state(pool).acquire_timeout(bytes, timeout)
    }

    /// Attempts a non-blocking aligned buffer lease from `pool`.
    pub fn try_acquire_aligned_buffer(
        &self,
        pool: PoolKind,
        bytes: usize,
        align: usize,
    ) -> Result<AlignedBuffer, PoolError> {
        let capacity = self.pool_state(pool).stats().capacity_bytes;
        let _ = build_aligned_layout(bytes, align, capacity)?;
        let requested = u64::try_from(bytes).unwrap_or(u64::MAX);
        let lease = self.try_acquire_lease(pool, requested)?;
        AlignedBuffer::from_lease(lease, bytes, align)
    }

    /// Acquires an aligned buffer lease from `pool`, blocking until quota is freed or the pool closes.
    pub fn acquire_aligned_buffer(
        &self,
        pool: PoolKind,
        bytes: usize,
        align: usize,
    ) -> Result<AlignedBuffer, PoolError> {
        let capacity = self.pool_state(pool).stats().capacity_bytes;
        let _ = build_aligned_layout(bytes, align, capacity)?;
        let requested = u64::try_from(bytes).unwrap_or(u64::MAX);
        let lease = self.acquire_lease(pool, requested)?;
        AlignedBuffer::from_lease(lease, bytes, align)
    }

    /// Closes a single pool and wakes all threads blocked on it with [`PoolError::Closed`].
    pub fn close_pool(&self, pool: PoolKind) {
        self.pool_state(pool).close();
    }

    /// Closes all four pools and the [`ContainerAdmissionGate`], waking all blocked callers.
    pub fn close(&self) {
        for pool in PoolKind::ALL {
            self.pool_state(pool).close();
        }
        self.admission_gate.close();
    }

    /// Returns a reference to the root container [`ContainerAdmissionGate`].
    #[must_use]
    pub fn admission_gate(&self) -> &ContainerAdmissionGate {
        &self.admission_gate
    }

    /// Returns current [`AdmissionGateStats`].
    #[must_use]
    pub fn admission_stats(&self) -> AdmissionGateStats {
        self.admission_gate.stats()
    }

    /// Attempts a non-blocking root (`depth == 0`) admission permit.
    pub fn try_admit_root_container(&self) -> Result<ContainerAdmissionPermit, AdmissionError> {
        self.admission_gate.try_admit_root_container()
    }

    /// Acquires a root (`depth == 0`) admission permit, blocking until a slot is free or closed.
    pub fn admit_root_container(&self) -> Result<ContainerAdmissionPermit, AdmissionError> {
        self.admission_gate.admit_root_container()
    }

    /// Requests a non-blocking [`ChildBudget`] from [`PoolKind::ContainerState`] without touching [`ContainerAdmissionGate`].
    ///
    /// When `ContainerState` lacks capacity, returns `Ok(ChildBudget)` with [`LeaseOutcome::SpillToDisk`]
    /// instead of blocking, preventing nested-container deadlocks.
    pub fn try_acquire_child_budget(
        &self,
        depth: u32,
        bytes: u64,
    ) -> Result<ChildBudget, PoolError> {
        let outcome = match self.try_acquire_lease(PoolKind::ContainerState, bytes) {
            Ok(lease) => LeaseOutcome::InMemory(lease),
            Err(PoolError::PoolExhausted { .. } | PoolError::ExceedsPoolCapacity { .. }) => {
                LeaseOutcome::SpillToDisk
            }
            Err(err) => return Err(err),
        };
        Ok(ChildBudget::new(depth, bytes, outcome))
    }

    /// Returns a reference to the [`ContainerQuotaGuard`].
    #[must_use]
    pub const fn quota_guard(&self) -> &ContainerQuotaGuard {
        &self.quota_guard
    }

    fn pool_state(&self, pool: PoolKind) -> &Arc<PoolState> {
        match pool {
            PoolKind::ComputeScratch => &self.compute_scratch,
            PoolKind::ChunkSlabArena => &self.chunk_slab_arena,
            PoolKind::ContainerState => &self.container_state,
            PoolKind::FindingsStream => &self.findings_stream,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RawAlignedBlock;

    #[test]
    fn raw_aligned_block_zeroize_prefix_clears_words_and_tail_bytes() {
        let mut block = RawAlignedBlock::alloc_zeroed(23, 8, 64).unwrap();
        block.as_mut_slice().fill(0xAB);

        block.zeroize_prefix(0);
        assert!(block.as_slice().iter().all(|&b| b == 0xAB));

        // 13 = 1 * u64 + 5 tail bytes; bytes 13..23 must remain untouched.
        block.zeroize_prefix(13);
        assert!(block.as_slice()[..13].iter().all(|&b| b == 0));
        assert!(block.as_slice()[13..].iter().all(|&b| b == 0xAB));

        // Length > block.len() clamps safely.
        block.zeroize_prefix(100);
        assert!(block.as_slice().iter().all(|&b| b == 0));

        let mut empty = RawAlignedBlock::alloc_zeroed(0, 8, 64).unwrap();
        empty.zeroize_prefix(8);
    }
}

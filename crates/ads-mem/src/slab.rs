//! Deadlock-free recycling slab pool for [`PoolKind::ChunkSlabArena`] with PII zeroing on return.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::governor::{
    BufferLease, MemoryGovernor, PoolError, RawAlignedBlock, build_aligned_layout,
};
use crate::profile::PoolKind;

/// Canonical slab size classes (`64 KiB`, `512 KiB`, `4 MiB`, `8 MiB`).
pub const SLAB_SIZE_CLASSES: [usize; 4] = [64 * 1024, 512 * 1024, 4 * 1024 * 1024, 8 * 1024 * 1024];

struct CachedBlock {
    seq: u64,
    block: RawAlignedBlock,
}

#[derive(Debug, Clone, Copy)]
struct LruEntry {
    seq: u64,
    size: usize,
}

#[derive(Default)]
struct SlabCache {
    idle_bytes: usize,
    cached_count: usize,
    next_seq: u64,
    buckets: BTreeMap<usize, VecDeque<CachedBlock>>,
    lru: VecDeque<LruEntry>,
}

impl fmt::Debug for SlabCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabCache")
            .field("idle_bytes", &self.idle_bytes)
            .field("cached_count", &self.cached_count)
            .field("bucket_count", &self.buckets.len())
            .finish_non_exhaustive()
    }
}

impl SlabCache {
    fn take_for(&mut self, size: usize, align: usize) -> Option<RawAlignedBlock> {
        let deque = self.buckets.get_mut(&size)?;
        let pos = deque.iter().rposition(|entry| entry.block.align() >= align)?;
        let removed = deque.remove(pos)?;
        if deque.is_empty() {
            self.buckets.remove(&size);
        }
        self.idle_bytes = self.idle_bytes.saturating_sub(size);
        self.cached_count = self.cached_count.saturating_sub(1);
        Some(removed.block)
    }

    fn evict_one(&mut self) -> Option<RawAlignedBlock> {
        while let Some(entry) = self.lru.pop_front() {
            let Some(deque) = self.buckets.get_mut(&entry.size) else {
                continue;
            };
            let Some(pos) = deque.iter().position(|item| item.seq == entry.seq) else {
                continue;
            };
            let removed = deque.remove(pos)?;
            if deque.is_empty() {
                self.buckets.remove(&entry.size);
            }
            self.idle_bytes = self.idle_bytes.saturating_sub(entry.size);
            self.cached_count = self.cached_count.saturating_sub(1);
            return Some(removed.block);
        }
        None
    }

    fn evict_until(&mut self, target_max_idle: usize, evicted: &mut Vec<RawAlignedBlock>) {
        while self.idle_bytes > target_max_idle {
            let Some(block) = self.evict_one() else {
                break;
            };
            evicted.push(block);
        }
    }

    fn push(&mut self, block: RawAlignedBlock, max_idle_bytes: usize) -> Vec<RawAlignedBlock> {
        let size = block.len();
        let mut evicted = Vec::new();
        if size == 0 || max_idle_bytes == 0 || size > max_idle_bytes {
            self.evict_until(max_idle_bytes, &mut evicted);
            evicted.push(block);
            return evicted;
        }

        self.evict_until(max_idle_bytes.saturating_sub(size), &mut evicted);

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.buckets
            .entry(size)
            .or_default()
            .push_back(CachedBlock { seq, block });
        self.lru.push_back(LruEntry { seq, size });
        self.idle_bytes = self.idle_bytes.saturating_add(size);
        self.cached_count = self.cached_count.saturating_add(1);

        if self.lru.len() > self.cached_count.saturating_mul(2).saturating_add(64) {
            self.compact_lru();
        }
        evicted
    }

    fn compact_lru(&mut self) {
        let mut entries: Vec<(u64, usize)> = self
            .buckets
            .iter()
            .flat_map(|(&size, deque)| deque.iter().map(move |item| (item.seq, size)))
            .collect();
        entries.sort_unstable_by_key(|&(seq, _)| seq);
        self.lru.clear();
        self.lru
            .extend(entries.into_iter().map(|(seq, size)| LruEntry { seq, size }));
    }

    fn clear(&mut self) -> Vec<RawAlignedBlock> {
        self.idle_bytes = 0;
        self.cached_count = 0;
        self.lru.clear();
        let mut drained = Vec::new();
        for (_, mut deque) in std::mem::take(&mut self.buckets) {
            drained.extend(deque.drain(..).map(|entry| entry.block));
        }
        drained
    }
}

#[derive(Debug)]
struct SlabPoolShared {
    governor: Arc<MemoryGovernor>,
    max_idle_bytes: usize,
    cache: Mutex<SlabCache>,
}

/// Deadlock-free recycling slab pool backed by [`PoolKind::ChunkSlabArena`].
///
/// Idle cached buffers never retain a [`BufferLease`], and total cached idle bytes
/// are strictly bounded to at most 25% of `ChunkSlabArena` capacity (with FIFO/LRU eviction).
#[derive(Debug, Clone)]
pub struct ChunkSlabPool {
    shared: Arc<SlabPoolShared>,
}

impl ChunkSlabPool {
    /// Creates a [`ChunkSlabPool`] caching up to 25% of `ChunkSlabArena` capacity.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>) -> Self {
        let default_cap = default_max_idle_bytes(&governor);
        Self::with_max_idle_bytes(governor, default_cap)
    }

    /// Creates a [`ChunkSlabPool`] with a custom idle cache ceiling, clamped to `<= 25%` of `ChunkSlabArena` capacity.
    #[must_use]
    pub fn with_max_idle_bytes(governor: Arc<MemoryGovernor>, max_idle_bytes: usize) -> Self {
        let cap_limit = default_max_idle_bytes(&governor);
        Self {
            shared: Arc::new(SlabPoolShared {
                governor,
                max_idle_bytes: max_idle_bytes.min(cap_limit),
                cache: Mutex::new(SlabCache::default()),
            }),
        }
    }

    /// Returns a reference to the underlying [`MemoryGovernor`].
    #[must_use]
    pub fn governor(&self) -> &Arc<MemoryGovernor> {
        &self.shared.governor
    }

    /// Returns the configured maximum idle cache size in bytes (`<= 25%` of `ChunkSlabArena` capacity).
    #[must_use]
    pub fn max_idle_bytes(&self) -> usize {
        self.shared.max_idle_bytes
    }

    /// Returns the total bytes currently held in the idle cache.
    #[must_use]
    pub fn idle_bytes(&self) -> usize {
        let cache = self
            .shared
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.idle_bytes
    }

    /// Returns the number of buffers currently held in the idle cache.
    #[must_use]
    pub fn cached_count(&self) -> usize {
        let cache = self
            .shared
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.cached_count
    }

    /// Drops all currently cached idle buffers, releasing their allocations back to the OS.
    pub fn clear_idle(&self) {
        let drained = {
            let mut cache = self
                .shared
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.clear()
        };
        drop(drained);
    }

    /// Acquires a zeroed [`SlabBuffer`] of `size` bytes with `align`, blocking until quota is available.
    pub fn acquire(&self, size: usize, align: usize) -> Result<SlabBuffer, PoolError> {
        self.acquire_with(size, align, |gov, requested| {
            gov.acquire_lease(PoolKind::ChunkSlabArena, requested)
        })
    }

    /// Attempts a non-blocking acquisition of a zeroed [`SlabBuffer`] of `size` bytes with `align`.
    pub fn try_acquire(&self, size: usize, align: usize) -> Result<SlabBuffer, PoolError> {
        self.acquire_with(size, align, |gov, requested| {
            gov.try_acquire_lease(PoolKind::ChunkSlabArena, requested)
        })
    }

    /// Acquires a zeroed [`SlabBuffer`] of `size` bytes with `align`, blocking at most `timeout`.
    pub fn acquire_timeout(
        &self,
        size: usize,
        align: usize,
        timeout: Duration,
    ) -> Result<SlabBuffer, PoolError> {
        self.acquire_with(size, align, |gov, requested| {
            gov.acquire_lease_timeout(PoolKind::ChunkSlabArena, requested, timeout)
        })
    }

    fn acquire_with<F>(
        &self,
        size: usize,
        align: usize,
        acquire_lease_fn: F,
    ) -> Result<SlabBuffer, PoolError>
    where
        F: FnOnce(&MemoryGovernor, u64) -> Result<BufferLease, PoolError>,
    {
        let arena_stats = self.shared.governor.pool_stats(PoolKind::ChunkSlabArena);
        let _ = build_aligned_layout(size, align, arena_stats.capacity_bytes)?;
        let requested = u64::try_from(size).map_err(|_| PoolError::ExceedsPoolCapacity {
            requested_bytes: u64::MAX,
            capacity_bytes: arena_stats.capacity_bytes,
        })?;

        let lease = acquire_lease_fn(&self.shared.governor, requested)?;

        if size == 0 {
            let raw = RawAlignedBlock::alloc_zeroed(0, align, arena_stats.capacity_bytes)?;
            return Ok(SlabBuffer::new(Arc::clone(&self.shared), lease, raw, 0));
        }

        let (cached, evicted) = {
            let mut cache = self
                .shared
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(block) = cache.take_for(size, align) {
                (Some(block), Vec::new())
            } else {
                let live_stats = self.shared.governor.pool_stats(PoolKind::ChunkSlabArena);
                let allowed_idle = usize::try_from(
                    live_stats
                        .capacity_bytes
                        .saturating_sub(live_stats.used_bytes),
                )
                .unwrap_or(usize::MAX)
                .min(self.shared.max_idle_bytes);
                let mut evicted = Vec::new();
                cache.evict_until(allowed_idle, &mut evicted);
                (None, evicted)
            }
        };
        drop(evicted);

        let raw = match cached {
            Some(block) => block,
            None => RawAlignedBlock::alloc_zeroed(size, align, arena_stats.capacity_bytes)?,
        };

        Ok(SlabBuffer::new(Arc::clone(&self.shared), lease, raw, size))
    }
}

fn default_max_idle_bytes(governor: &MemoryGovernor) -> usize {
    let arena_cap = governor.pool_stats(PoolKind::ChunkSlabArena).capacity_bytes;
    usize::try_from(arena_cap / 4).unwrap_or(usize::MAX)
}

/// Lease-backed aligned chunk buffer returned by [`ChunkSlabPool`].
///
/// Tracks mutated bytes so any previously written PII is zeroed before returning the underlying
/// allocation to the idle cache (and releasing the [`BufferLease`] back to [`MemoryGovernor`]).
pub struct SlabBuffer {
    pool: Arc<SlabPoolShared>,
    lease: Option<BufferLease>,
    raw: Option<RawAlignedBlock>,
    len: usize,
    max_written_len: usize,
    dirty_all: bool,
}

impl SlabBuffer {
    const fn new(
        pool: Arc<SlabPoolShared>,
        lease: BufferLease,
        raw: RawAlignedBlock,
        len: usize,
    ) -> Self {
        Self {
            pool,
            lease: Some(lease),
            raw: Some(raw),
            len,
            max_written_len: 0,
            dirty_all: false,
        }
    }

    /// Returns the logical byte length requested when acquiring this buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `len() == 0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the backing allocation capacity in bytes (`>= len()`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.raw.as_ref().map_or(0, RawAlignedBlock::len)
    }

    /// Returns the verified byte alignment (`>= 8`, power of two).
    #[must_use]
    pub fn align(&self) -> usize {
        self.raw.as_ref().map_or(8, RawAlignedBlock::align)
    }

    /// Marks the prefix `0..len` (clamped to `self.len()`, monotonically preserving prior high-water marks)
    /// as written, clearing the conservative full-buffer dirty flag set by [`Self::as_mut_slice`] or [`DerefMut`].
    pub fn mark_written(&mut self, len: usize) {
        let clamped = len.min(self.len);
        self.max_written_len = self.max_written_len.max(clamped);
        self.dirty_all = false;
    }

    /// Alias for [`Self::mark_written`].
    pub fn set_dirty_len(&mut self, len: usize) {
        self.mark_written(len);
    }

    /// Returns the number of leading bytes that will be zeroed on [`Drop`].
    #[must_use]
    pub const fn dirty_len(&self) -> usize {
        if self.dirty_all {
            self.len
        } else {
            self.max_written_len
        }
    }

    /// Returns an immutable slice over the logical buffer bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.raw
            .as_ref()
            .map_or(&[], |raw| &raw.as_slice()[..self.len])
    }

    /// Returns a mutable slice over the logical buffer bytes, conservatively marking all bytes dirty
    /// unless [`Self::mark_written`] is subsequently called.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.dirty_all = true;
        let len = self.len;
        self.raw
            .as_mut()
            .map_or(&mut [], |raw| &mut raw.as_mut_slice()[..len])
    }

    /// Returns an aligned read pointer to the start of the buffer.
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.raw
            .as_ref()
            .map_or(std::ptr::NonNull::dangling().as_ptr(), RawAlignedBlock::as_ptr)
    }
}

impl Drop for SlabBuffer {
    fn drop(&mut self) {
        let zero_len = self.dirty_len();
        if let Some(mut raw) = self.raw.take() {
            if zero_len > 0 {
                let clear_end = zero_len.min(raw.len());
                raw.as_mut_slice()[..clear_end].fill(0);
                std::hint::black_box(raw.as_ptr());
            }

            if raw.len() == 0
                || self.pool.max_idle_bytes == 0
                || raw.len() > self.pool.max_idle_bytes
            {
                // Deallocate before releasing the MemoryGovernor quota lease so woken
                // threads do not allocate on top of still-live memory.
                drop(raw);
                drop(self.lease.take());
                return;
            }

            let lease_bytes = self.lease.as_ref().map_or(0, BufferLease::bytes);
            let mut dropped_raw = None;
            let evicted = {
                let mut cache = self
                    .pool
                    .cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let live_stats = self.pool.governor.pool_stats(PoolKind::ChunkSlabArena);
                if live_stats.closed {
                    dropped_raw = Some(raw);
                    Vec::new()
                } else {
                    let used_after_release = live_stats.used_bytes.saturating_sub(lease_bytes);
                    let allowed_idle = usize::try_from(
                        live_stats.capacity_bytes.saturating_sub(used_after_release),
                    )
                    .unwrap_or(usize::MAX)
                    .min(self.pool.max_idle_bytes);
                    cache.push(raw, allowed_idle)
                }
            };
            drop(dropped_raw);
            drop(evicted);
            // Release the MemoryGovernor quota lease AFTER caching or freeing raw storage.
            drop(self.lease.take());
        } else {
            drop(self.lease.take());
        }
    }
}

impl Deref for SlabBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for SlabBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for SlabBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsMut<[u8]> for SlabBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl fmt::Debug for SlabBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlabBuffer")
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .field("align", &self.align())
            .field("dirty_len", &self.dirty_len())
            .finish_non_exhaustive()
    }
}

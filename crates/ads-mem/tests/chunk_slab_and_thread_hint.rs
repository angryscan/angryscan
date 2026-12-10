//! Contract and concurrency tests for `ChunkSlabPool` and `apply_quiet_worker_thread_hint`.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ads_mem::{
    ChunkSlabPool, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities, PoolError, PoolKind,
    apply_quiet_worker_thread_hint,
};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

fn governor_with_arena(arena_bytes: u64) -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Quiet,
        host_ram_bytes: 16 * 1024 * (MIB as u64),
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 16 * 1024 * (MIB as u64),
        total_budget_bytes: arena_bytes * 2,
        pools: PoolCapacities {
            compute_scratch: arena_bytes / 4,
            chunk_slab_arena: arena_bytes,
            container_state: arena_bytes / 2,
            findings_stream: arena_bytes / 4,
        },
        container_admission_slots: 2,
        cpu_threads: 2,
        io_threads: 4,
    };
    Arc::new(MemoryGovernor::from_plan(plan))
}

#[test]
fn chunk_slab_pool_recycles_512kib_without_blocking_4mib_and_8mib() {
    let gov = governor_with_arena(8 * (MIB as u64));
    let pool = ChunkSlabPool::new(Arc::clone(&gov));

    let mut small_bufs = Vec::new();
    for i in 0..8 {
        let mut buf = pool.try_acquire(512 * KIB, 4096).unwrap();
        assert_eq!(buf.len(), 512 * KIB);
        assert!(buf.capacity() >= 512 * KIB);
        assert_eq!(buf.align(), 4096);
        assert_eq!(buf.as_ptr().align_offset(4096), 0);
        buf[..16].fill(0x40 + u8::try_from(i).unwrap());
        small_bufs.push(buf);
    }
    assert_eq!(
        gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes,
        4 * (MIB as u64)
    );

    drop(small_bufs);

    // Idle buffers MUST NOT hold ChunkSlabArena quota.
    assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 0);
    assert!(pool.idle_bytes() <= 2 * MIB);
    assert!(pool.cached_count() > 0);

    // Idle 512 KiB buffers must never block 4 MiB or 8 MiB acquisitions.
    let buf_4m_a = pool.try_acquire(4 * MIB, 4096).unwrap();
    let buf_4m_b = pool.try_acquire(4 * MIB, 4096).unwrap();
    assert_eq!(buf_4m_a.len(), 4 * MIB);
    assert_eq!(buf_4m_b.len(), 4 * MIB);
    drop((buf_4m_a, buf_4m_b));

    let buf_8m = pool.try_acquire(8 * MIB, 4096).unwrap();
    assert_eq!(buf_8m.len(), 8 * MIB);
    assert!(pool.idle_bytes() <= 2 * MIB);
}

#[test]
fn chunk_slab_pool_zeroes_returned_buffers_for_deref_mut_and_mark_written() {
    let gov = governor_with_arena(8 * (MIB as u64));
    let pool = ChunkSlabPool::new(Arc::clone(&gov));

    // Scenario 1: DerefMut without explicit mark_written zeroes full buffer.
    let prev_ptr = {
        let mut buf = pool.try_acquire(512 * KIB, 64).unwrap();
        let ptr = buf.as_ptr();
        buf.fill(0xA5);
        assert_eq!(buf.dirty_len(), 512 * KIB);
        ptr
    };
    assert_eq!(pool.cached_count(), 1);
    {
        let buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        assert_eq!(buf.as_ptr(), prev_ptr);
        assert!(buf.iter().all(|&b| b == 0));
    }
    assert_eq!(pool.cached_count(), 1);

    // Scenario 2: as_mut_slice + mark_written(n) zeroes written prefix.
    let prev_ptr = {
        let mut buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        let ptr = buf.as_ptr();
        let slice = buf.as_mut_slice();
        slice[..137].copy_from_slice(&[0x5A; 137]);
        buf.mark_written(137);
        assert_eq!(buf.dirty_len(), 137);
        ptr
    };
    assert_eq!(pool.cached_count(), 1);
    {
        let buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        assert_eq!(buf.as_ptr(), prev_ptr);
        assert!(buf.iter().all(|&b| b == 0));
    }
    assert_eq!(pool.cached_count(), 1);

    // Scenario 3: shrinking mark_written across multiple writes does not leave tail PII.
    let prev_ptr = {
        let mut buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        let ptr = buf.as_ptr();
        buf.as_mut_slice()[..256].fill(0xBB);
        buf.mark_written(256);
        buf.as_mut_slice()[..64].fill(0xCC);
        buf.mark_written(64);
        assert_eq!(buf.dirty_len(), 256);
        ptr
    };
    assert_eq!(pool.cached_count(), 1);
    {
        let buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        assert_eq!(buf.as_ptr(), prev_ptr);
        assert!(buf.iter().all(|&b| b == 0));
    }
    assert_eq!(pool.cached_count(), 1);

    // Scenario 4: mutating after mark_written without re-marking zeroes full buffer.
    let prev_ptr = {
        let mut buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        let ptr = buf.as_ptr();
        buf.mark_written(16);
        buf.as_mut_slice()[500_000] = 0xEE;
        assert_eq!(buf.dirty_len(), 512 * KIB);
        ptr
    };
    assert_eq!(pool.cached_count(), 1);
    {
        let buf = pool.try_acquire(512 * KIB, 64).unwrap();
        assert_eq!(pool.cached_count(), 0);
        assert_eq!(buf.as_ptr(), prev_ptr);
        assert!(buf.iter().all(|&b| b == 0));
    }
}

#[test]
fn chunk_slab_pool_acquire_timeout_times_out_and_wakes_on_release() {
    let gov = governor_with_arena(8 * (MIB as u64));
    let pool = ChunkSlabPool::new(Arc::clone(&gov));

    let held = pool.try_acquire(8 * MIB, 64).unwrap();
    let start = Instant::now();
    let err = pool
        .acquire_timeout(512 * KIB, 64, Duration::from_millis(35))
        .unwrap_err();
    let elapsed = start.elapsed();
    assert_eq!(
        err,
        PoolError::TimedOut {
            requested_bytes: 512 * (KIB as u64),
            capacity_bytes: 8 * (MIB as u64),
        }
    );
    assert!(elapsed >= Duration::from_millis(20));

    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        drop(held);
    });

    let acquired = pool
        .acquire_timeout(512 * KIB, 64, Duration::from_secs(2))
        .unwrap();
    assert_eq!(acquired.len(), 512 * KIB);
    releaser.join().unwrap();
}

#[test]
fn chunk_slab_pool_enforces_25_percent_idle_cap_arbitrary_sizes_and_close() {
    let gov = governor_with_arena(8 * (MIB as u64));
    let pool = ChunkSlabPool::new(Arc::clone(&gov));

    let mut bufs = Vec::new();
    for _ in 0..6 {
        bufs.push(pool.try_acquire(512 * KIB, 64).unwrap());
    }
    drop(bufs);

    assert!(pool.idle_bytes() <= 2 * MIB);
    assert!(pool.cached_count() <= 4);

    // Custom smaller idle cap works and stays <= 25%.
    let custom_pool = ChunkSlabPool::with_max_idle_bytes(Arc::clone(&gov), MIB);
    let mut custom_bufs = Vec::new();
    for _ in 0..4 {
        custom_bufs.push(custom_pool.try_acquire(512 * KIB, 64).unwrap());
    }
    drop(custom_bufs);
    assert!(custom_pool.idle_bytes() <= MIB);
    assert!(custom_pool.cached_count() <= 2);

    // Arbitrary sizes (including 0 and non-standard sizes) and invalid alignments do not panic.
    let zero_buf = pool.try_acquire(0, 8).unwrap();
    assert_eq!(zero_buf.len(), 0);
    assert!(zero_buf.is_empty());

    let mut odd_buf = pool.try_acquire(123_456, 64).unwrap();
    assert_eq!(odd_buf.len(), 123_456);
    odd_buf[123_455] = 7;
    drop(odd_buf);
    let odd_buf_reused = pool.try_acquire(123_456, 64).unwrap();
    assert_eq!(odd_buf_reused[123_455], 0);
    drop(odd_buf_reused);

    assert_eq!(
        pool.try_acquire(64, 3).unwrap_err(),
        PoolError::InvalidAlignment { align: 3 }
    );
    assert!(matches!(
        pool.try_acquire(16 * MIB, 64).unwrap_err(),
        PoolError::ExceedsPoolCapacity { .. }
    ));

    // Blocking acquire wakes with Closed when governor closes.
    let _full = pool.try_acquire(8 * MIB, 64).unwrap();
    let pool_clone = pool.clone();
    let waiter = thread::spawn(move || pool_clone.acquire(512 * KIB, 64));
    thread::sleep(Duration::from_millis(30));
    gov.close();
    assert_eq!(waiter.join().unwrap().unwrap_err(), PoolError::Closed);
}

#[test]
fn chunk_slab_pool_evicts_idle_on_large_alloc_and_respects_alignment() {
    let gov = governor_with_arena(8 * (MIB as u64));
    let pool = ChunkSlabPool::new(Arc::clone(&gov));

    // Cache 4 x 512 KiB (= 2 MiB, at the 25% idle cap) with align = 64.
    let mut bufs = Vec::new();
    for _ in 0..4 {
        bufs.push(pool.try_acquire(512 * KIB, 64).unwrap());
    }
    drop(bufs);
    assert_eq!(pool.idle_bytes(), 2 * MIB);
    assert_eq!(pool.cached_count(), 4);

    // Requesting 512 KiB with stricter alignment 4096 must not return a 64-aligned cached block.
    let aligned_buf = pool.try_acquire(512 * KIB, 4096).unwrap();
    assert_eq!(aligned_buf.align(), 4096);
    assert_eq!(aligned_buf.as_ptr().align_offset(4096), 0);
    drop(aligned_buf);

    // Acquiring full 8 MiB must evict idle buffers so active + idle <= arena capacity.
    let full = pool.try_acquire(8 * MIB, 4096).unwrap();
    assert_eq!(pool.idle_bytes(), 0);
    assert_eq!(pool.cached_count(), 0);
    drop(full);
    assert_eq!(pool.cached_count(), 0);

    // Dropping a cacheable buffer while active leases fill most of the arena must
    // still preserve `used_bytes + idle_bytes <= capacity_bytes`.
    let big = pool.try_acquire(7 * MIB + 512 * KIB, 64).unwrap();
    let small_a = pool.try_acquire(256 * KIB, 64).unwrap();
    let small_b = pool.try_acquire(256 * KIB, 64).unwrap();
    drop(small_a);
    assert_eq!(pool.idle_bytes(), 256 * KIB);
    drop(small_b);
    let stats = gov.pool_stats(PoolKind::ChunkSlabArena);
    assert!(
        stats.used_bytes + u64::try_from(pool.idle_bytes()).unwrap() <= stats.capacity_bytes,
        "used ({}) + idle ({}) exceeded capacity ({})",
        stats.used_bytes,
        pool.idle_bytes(),
        stats.capacity_bytes
    );
    drop(big);
}

#[test]
fn chunk_slab_pool_concurrent_mixed_sizes_no_deadlock_no_pii_leak() {
    let gov = governor_with_arena(8 * (MIB as u64));
    let pool = ChunkSlabPool::new(Arc::clone(&gov));

    let handles: Vec<_> = (0..4)
        .map(|tid| {
            let pool = pool.clone();
            thread::spawn(move || {
                let tag = u8::try_from(0x30 + tid).unwrap();
                for iter in 0..20 {
                    let size = if (tid + iter) % 5 == 0 {
                        4 * MIB
                    } else {
                        512 * KIB
                    };
                    let mut buf = pool
                        .acquire_timeout(size, 64, Duration::from_secs(5))
                        .unwrap();
                    assert!(buf.iter().all(|&b| b == 0), "PII leaked into fresh slab");
                    buf[..128].fill(tag);
                    buf.mark_written(128);
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 0);
    assert!(pool.idle_bytes() <= 2 * MIB);
}

#[test]
fn apply_quiet_worker_thread_hint_runs_in_worker_thread_without_panic() {
    let handle = thread::spawn(apply_quiet_worker_thread_hint);
    let _applied: bool = handle.join().unwrap();
}

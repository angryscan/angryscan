//! Contract and concurrency tests for `ads-mem`.

use std::fs;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

use ads_mem::{
    AdmissionError, AntiBombLimits, BALANCED_MAX_BUDGET_BYTES, ContainerAdmissionGate,
    ContainerQuotaGuard, LeaseOutcome, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities,
    PoolError, PoolKind, QuotaError, detect_host_ram_bytes, read_cgroup_v2_memory_max,
};
use tempfile::TempDir;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

#[test]
fn profile_budgets_and_pool_shares_under_128_mib_cgroup_and_max() {
    let host_ram = 16 * GIB;
    let cgroup_128_mib = Some(128 * MIB); // 134_217_728 B
    let cores = 8;

    let max_server = MemoryPlan::compute(MemoryProfile::MaxServer, host_ram, cgroup_128_mib, cores);
    assert_eq!(max_server.effective_ceiling_bytes, 134_217_728);
    assert_eq!(max_server.total_budget_bytes, 100_663_296); // 96 MiB
    assert_eq!(max_server.pools.compute_scratch, (100_663_296 * 15) / 100);
    assert_eq!(max_server.pools.chunk_slab_arena, (100_663_296 * 50) / 100);
    assert_eq!(max_server.pools.container_state, (100_663_296 * 25) / 100);
    assert_eq!(max_server.pools.findings_stream, (100_663_296 * 10) / 100);
    assert_eq!(max_server.container_admission_slots, 8);
    assert_eq!(max_server.cpu_threads, 8);
    assert_eq!(max_server.io_threads, 32);

    let quiet = MemoryPlan::compute(MemoryProfile::Quiet, host_ram, cgroup_128_mib, cores);
    assert_eq!(quiet.effective_ceiling_bytes, 134_217_728);
    assert_eq!(quiet.total_budget_bytes, 20_132_659);
    assert_eq!(quiet.pools.compute_scratch, (20_132_659 * 15) / 100);
    assert_eq!(quiet.pools.chunk_slab_arena, (20_132_659 * 45) / 100);
    assert_eq!(quiet.pools.container_state, (20_132_659 * 25) / 100);
    assert_eq!(quiet.pools.findings_stream, (20_132_659 * 15) / 100);
    assert_eq!(quiet.container_admission_slots, 2);
    assert_eq!(quiet.cpu_threads, 2);
    assert_eq!(quiet.io_threads, 4);

    let balanced = MemoryPlan::compute(MemoryProfile::Balanced, host_ram, cgroup_128_mib, cores);
    assert_eq!(balanced.total_budget_bytes, (134_217_728 * 30) / 100);
    assert_eq!(
        balanced.pools.compute_scratch,
        (balanced.total_budget_bytes * 15) / 100
    );
    assert_eq!(
        balanced.pools.chunk_slab_arena,
        (balanced.total_budget_bytes * 50) / 100
    );
    assert_eq!(
        balanced.pools.container_state,
        (balanced.total_budget_bytes * 25) / 100
    );
    assert_eq!(
        balanced.pools.findings_stream,
        (balanced.total_budget_bytes * 10) / 100
    );
    assert_eq!(balanced.container_admission_slots, 4);
    assert_eq!(balanced.cpu_threads, 4);
    assert_eq!(balanced.io_threads, 16);

    let udf_default = MemoryPlan::compute(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: None,
        },
        host_ram,
        cgroup_128_mib,
        cores,
    );
    assert_eq!(udf_default.total_budget_bytes, 16 * MIB);
    assert_eq!(udf_default.pools.compute_scratch, (16 * MIB * 25) / 100);
    assert_eq!(udf_default.pools.chunk_slab_arena, (16 * MIB * 50) / 100);
    assert_eq!(udf_default.pools.container_state, (16 * MIB * 20) / 100);
    assert_eq!(udf_default.pools.findings_stream, (16 * MIB * 5) / 100);
    assert_eq!(udf_default.container_admission_slots, 1);
    assert_eq!(udf_default.cpu_threads, 0);
    assert_eq!(udf_default.io_threads, 0);

    let udf_capped = MemoryPlan::compute(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(256 * MIB),
        },
        host_ram,
        cgroup_128_mib,
        cores,
    );
    assert_eq!(udf_capped.total_budget_bytes, 128 * MIB);

    // "max" (None cgroup limit) uses host_ram = 16 GiB
    let max_server_unbounded = MemoryPlan::compute(MemoryProfile::MaxServer, host_ram, None, cores);
    assert_eq!(max_server_unbounded.effective_ceiling_bytes, 16 * GIB);
    assert_eq!(max_server_unbounded.total_budget_bytes, 12 * GIB);

    let quiet_unbounded = MemoryPlan::compute(MemoryProfile::Quiet, host_ram, None, cores);
    assert_eq!(quiet_unbounded.total_budget_bytes, 256 * MIB);

    let balanced_unbounded = MemoryPlan::compute(MemoryProfile::Balanced, host_ram, None, cores);
    assert_eq!(balanced_unbounded.total_budget_bytes, GIB);
}

#[test]
fn cgroup_v2_ancestor_chain_resolution() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("sys/fs/cgroup");
    let leaf = root.join("kubepods/burstable/pod123");
    fs::create_dir_all(&leaf).unwrap();

    let proc_cgroup = dir.path().join("proc_self_cgroup");
    fs::write(&proc_cgroup, "12:cpuset:/\n0::/kubepods/burstable/pod123\n").unwrap();

    // Multiple numeric limits across ancestors: minimum wins
    fs::write(root.join("memory.max"), "536870912\n").unwrap();
    fs::write(root.join("kubepods/memory.max"), "134217728\n").unwrap();
    fs::write(leaf.join("memory.max"), "268435456\n").unwrap();
    assert_eq!(
        read_cgroup_v2_memory_max(&proc_cgroup, &root),
        Some(134_217_728)
    );

    // Child is "max", ancestor has numeric limit
    fs::write(leaf.join("memory.max"), "max\n").unwrap();
    assert_eq!(
        read_cgroup_v2_memory_max(&proc_cgroup, &root),
        Some(134_217_728)
    );

    // All "max" -> None
    fs::write(root.join("memory.max"), "max\n").unwrap();
    fs::write(root.join("kubepods/memory.max"), "max\n").unwrap();
    assert_eq!(read_cgroup_v2_memory_max(&proc_cgroup, &root), None);

    // Missing proc_cgroup -> None
    assert_eq!(
        read_cgroup_v2_memory_max(&dir.path().join("missing"), &root),
        None
    );
}

#[test]
fn compute_scratch_never_borrows_from_other_pools() {
    let gov = MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(1024),
        },
        1024 * 1024,
        None,
        1,
    );
    // EmbeddedUdf: ComputeScratch = 25% of 1024 = 256 B; other pools have 512/204/51 B free
    let cap = gov.pool_stats(PoolKind::ComputeScratch).capacity_bytes;
    assert_eq!(cap, 256);

    // Other pools are completely untouched and available
    assert_eq!(
        gov.pool_stats(PoolKind::ChunkSlabArena).available_bytes,
        512
    );
    assert_eq!(
        gov.pool_stats(PoolKind::ContainerState).available_bytes,
        204
    );
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).available_bytes, 51);

    // Exhaust ComputeScratch partly and verify remaining request cannot borrow from ChunkSlabArena
    let _lease = gov
        .try_acquire_lease(PoolKind::ComputeScratch, 200)
        .unwrap();
    let err = gov
        .try_acquire_lease(PoolKind::ComputeScratch, 100)
        .unwrap_err();
    assert!(matches!(err, PoolError::PoolExhausted { .. }));

    // Single request larger than ComputeScratch capacity returns ExceedsPoolCapacity even when other pools are empty
    let err_cap = gov
        .try_acquire_lease(PoolKind::ComputeScratch, 300)
        .unwrap_err();
    assert!(matches!(err_cap, PoolError::ExceedsPoolCapacity { .. }));
}

#[test]
fn container_admission_gate_and_nonblocking_nested_spill_to_disk() {
    let gov = MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(1000),
        },
        1024 * 1024,
        None,
        1,
    );
    // EmbeddedUdf: ContainerAdmissionGate = 1 slot, ContainerState = 20% = 200 B
    let _root_permit = gov.try_admit_root_container().unwrap();
    assert!(matches!(
        gov.try_admit_root_container(),
        Err(AdmissionError::Exhausted { .. })
    ));

    // Nested depth >= 1 MUST NOT touch ContainerAdmissionGate and MUST NOT block
    let child1 = gov.try_acquire_child_budget(1, 150).unwrap();
    assert!(matches!(child1.outcome(), LeaseOutcome::InMemory(_)));

    // Next nested container exceeds remaining 50 B -> spills to disk immediately
    let child2 = gov.try_acquire_child_budget(2, 100).unwrap();
    assert!(matches!(child2.outcome(), LeaseOutcome::SpillToDisk));

    // Dropping child1 returns 150 B to ContainerState
    drop(child1);
    let child3 = gov.try_acquire_child_budget(1, 150).unwrap();
    assert!(matches!(child3.outcome(), LeaseOutcome::InMemory(_)));
}

#[test]
fn anti_bomb_deterministic_order() {
    let guard = ContainerQuotaGuard::new(AntiBombLimits::default());

    // 1. Depth checked first even when expanded_bytes and ratio also exceed limits
    assert_eq!(
        guard.check_expansion(9, 0, 600 * MIB),
        Err(QuotaError::MaxDepthExceeded {
            depth: 9,
            max_depth: 8,
        })
    );

    // 2. Max expanded bytes checked second even when ratio is also > 100 (or compressed == 0)
    assert_eq!(
        guard.check_expansion(8, 512 * MIB, 513 * MIB),
        Err(QuotaError::MaxExpandedBytesExceeded {
            expanded_bytes: 513 * MIB,
            max_expanded_bytes: 512 * MIB,
        })
    );
    assert_eq!(
        guard.check_expansion(1, 0, 513 * MIB),
        Err(QuotaError::MaxExpandedBytesExceeded {
            expanded_bytes: 513 * MIB,
            max_expanded_bytes: 512 * MIB,
        })
    );

    // 3. Ratio check after 10 MiB threshold
    assert_eq!(
        guard.check_expansion(2, 64 * KIB, 15 * MIB),
        Err(QuotaError::ArchiveBombSuspected {
            expanded_bytes: 15 * MIB,
            compressed_bytes: 64 * KIB,
            max_expansion_ratio: 100,
        })
    );
    assert_eq!(
        guard.check_expansion(2, 0, 15 * MIB),
        Err(QuotaError::ArchiveBombSuspected {
            expanded_bytes: 15 * MIB,
            compressed_bytes: 0,
            max_expansion_ratio: 100,
        })
    );

    // <= 10 MiB does not trigger ratio check even with 0 compressed bytes
    assert_eq!(guard.check_expansion(8, 0, 10 * MIB), Ok(()));
    assert_eq!(guard.check_expansion(0, 512 * MIB, 512 * MIB), Ok(()));
}

#[test]
fn aligned_buffer_alignment_ownership_and_close_wakeup() {
    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(1000),
        },
        1024 * 1024,
        None,
        1,
    ));
    // ChunkSlabArena = 50% of 1000 = 500 B

    for align in [8usize, 16, 64] {
        let mut buf = gov
            .try_acquire_aligned_buffer(PoolKind::ChunkSlabArena, 128, align)
            .unwrap();
        assert_eq!(buf.len(), 128);
        assert_eq!(buf.align(), align);
        assert_eq!(buf.as_ptr().addr() % align, 0);
        buf[0] = 0xAA;
        buf[127] = 0x55;
        assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 128);
        drop(buf);
        assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 0);
    }

    // Invalid alignments rejected
    for bad_align in [0usize, 1, 2, 4, 6, 12, 24, 48] {
        let err = gov
            .try_acquire_aligned_buffer(PoolKind::ChunkSlabArena, 64, bad_align)
            .unwrap_err();
        assert_eq!(err, PoolError::InvalidAlignment { align: bad_align });
    }
    assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 0);

    // ExceedsPoolCapacity rejected immediately in both try and blocking paths
    assert!(matches!(
        gov.try_acquire_lease(PoolKind::ChunkSlabArena, 501),
        Err(PoolError::ExceedsPoolCapacity { .. })
    ));
    assert!(matches!(
        gov.acquire_lease(PoolKind::ChunkSlabArena, 501),
        Err(PoolError::ExceedsPoolCapacity { .. })
    ));

    // Blocking acquire wakes immediately with PoolError::Closed when governor closes
    let held = gov.try_acquire_lease(PoolKind::FindingsStream, 40).unwrap();
    // FindingsStream capacity = 5% of 1000 = 50 B, available = 10 B
    let gov_clone = Arc::clone(&gov);
    let handle = thread::spawn(move || gov_clone.acquire_lease(PoolKind::FindingsStream, 30));

    thread::sleep(Duration::from_millis(25));
    gov.close();

    let res = handle.join().unwrap();
    assert_eq!(res.unwrap_err(), PoolError::Closed);
    drop(held);
    assert_eq!(gov.pool_stats(PoolKind::FindingsStream).used_bytes, 0);
    assert!(gov.pool_stats(PoolKind::FindingsStream).closed);
}

#[test]
fn eight_thread_stress_no_deadlock_within_10_seconds() {
    // Tight budget (Quiet on 4 MiB => total 629_145 B):
    // ComputeScratch = 94_371 B, ChunkSlabArena = 283_115 B,
    // ContainerState = 157_286 B, FindingsStream = 94_371 B, Gate = 2 slots.
    // All 4 pools experience real contention, Condvar blocking/wakeups, and SpillToDisk.
    let gov = Arc::new(MemoryGovernor::new(MemoryProfile::Quiet, 4 * MIB, None, 4));
    let start = Instant::now();
    let deadline = Duration::from_secs(10);
    let barrier = Arc::new(Barrier::new(8));
    let spill_count = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel();

    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let gov = Arc::clone(&gov);
        let barrier = Arc::clone(&barrier);
        let spill_count = Arc::clone(&spill_count);
        let tx = tx.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..100usize {
                if start.elapsed() >= deadline {
                    break;
                }

                // ComputeScratch (non-blocking, contends with 8 * 24 KiB > 94 KiB)
                let scratch = gov.try_acquire_lease(PoolKind::ComputeScratch, 24 * KIB);

                // ChunkSlabArena (blocking with Condvar, 8 * 64 KiB > 283 KiB)
                let chunk =
                    match gov.acquire_aligned_buffer(PoolKind::ChunkSlabArena, 64 * 1024, 64) {
                        Ok(buf) => buf,
                        Err(PoolError::Closed) => break,
                        Err(err) => panic!("unexpected chunk error on thread {tid}: {err}"),
                    };

                // FindingsStream (blocking with Condvar, 8 * 24 KiB > 94 KiB)
                let findings = match gov.acquire_lease(PoolKind::FindingsStream, 24 * KIB) {
                    Ok(lease) => lease,
                    Err(PoolError::Closed) => break,
                    Err(err) => panic!("unexpected findings error on thread {tid}: {err}"),
                };

                // 3-level container: depth 0 (gate) -> depth 1 (96 KiB) -> depth 2 (96 KiB => spills)
                let root_permit = match gov.admit_root_container() {
                    Ok(permit) => permit,
                    Err(AdmissionError::Closed) => break,
                    Err(err) => panic!("unexpected admission error on thread {tid}: {err}"),
                };
                let depth1 = match gov.try_acquire_child_budget(1, 96 * KIB) {
                    Ok(b) => b,
                    Err(PoolError::Closed) => break,
                    Err(err) => panic!("unexpected child1 error on thread {tid}: {err}"),
                };
                let depth2 = match gov.try_acquire_child_budget(2, 96 * KIB) {
                    Ok(b) => b,
                    Err(PoolError::Closed) => break,
                    Err(err) => panic!("unexpected child2 error on thread {tid}: {err}"),
                };
                if depth1.is_spilled() {
                    spill_count.fetch_add(1, Ordering::Relaxed);
                }
                if depth2.is_spilled() {
                    spill_count.fetch_add(1, Ordering::Relaxed);
                }

                thread::yield_now();

                drop(depth2);
                drop(depth1);
                drop(root_permit);
                drop(findings);
                drop(chunk);
                drop(scratch);
            }
            let _ = tx.send(tid);
        }));
    }
    drop(tx);

    // Hard 10s deadline enforcement in coordinator thread
    let mut completed = 0usize;
    while completed < 8 {
        let remaining = deadline.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            gov.close();
            for h in handles {
                let _ = h.join();
            }
            panic!("eight_thread_stress_no_deadlock_within_10_seconds timed out after 10s");
        }
        if rx.recv_timeout(remaining).is_ok() {
            completed += 1;
        } else {
            gov.close();
            for h in handles {
                let _ = h.join();
            }
            panic!("eight_thread_stress_no_deadlock_within_10_seconds deadlocked/timed out");
        }
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    assert!(start.elapsed() < deadline);
    assert!(
        spill_count.load(Ordering::Relaxed) > 0,
        "expected nested containers to trigger SpillToDisk under contention"
    );
    for pool in PoolKind::ALL {
        let stats = gov.pool_stats(pool);
        assert_eq!(stats.used_bytes, 0, "pool {pool:?} leaked bytes");
        assert_eq!(stats.available_bytes, stats.capacity_bytes);
    }
}

#[test]
fn edge_cases_blocking_release_close_pool_and_u64_max_ceiling() {
    // u64::MAX ceiling must not overflow intermediate percentage multiplication
    let plan = MemoryPlan::compute(MemoryProfile::MaxServer, u64::MAX, None, 1);
    assert_eq!(plan.effective_ceiling_bytes, u64::MAX);
    assert!(plan.total_budget_bytes > 0);
    assert_eq!(plan.container_admission_slots, 4);

    // host_ram smaller than cgroup_v2_max picks host_ram
    let capped = MemoryPlan::compute(MemoryProfile::Quiet, 64 * MIB, Some(512 * MIB), 1);
    assert_eq!(capped.effective_ceiling_bytes, 64 * MIB);
    assert_eq!(capped.cpu_threads, 1);

    // cgroup root path "/" and traversal rejection
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("cgroup");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("memory.max"), "4194304\n").unwrap();
    let proc_root = dir.path().join("proc_root");
    fs::write(&proc_root, "0::/\n").unwrap();
    assert_eq!(
        read_cgroup_v2_memory_max(&proc_root, &root),
        Some(4_194_304)
    );

    let proc_bad = dir.path().join("proc_bad");
    fs::write(&proc_bad, "0::/../escape\n").unwrap();
    assert_eq!(read_cgroup_v2_memory_max(&proc_bad, &root), None);

    // Zero-byte aligned buffer and into_aligned
    let gov = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(1000),
        },
        1024 * 1024,
        None,
        1,
    ));
    let zero_buf = gov
        .try_acquire_aligned_buffer(PoolKind::ChunkSlabArena, 0, 64)
        .unwrap();
    assert!(zero_buf.is_empty());
    assert_eq!(zero_buf.as_ptr().addr() % 64, 0);
    drop(zero_buf);

    let lease = gov.try_acquire_lease(PoolKind::ChunkSlabArena, 64).unwrap();
    let aligned = lease.into_aligned(16).unwrap();
    assert_eq!(aligned.len(), 64);
    assert_eq!(aligned.as_ptr().addr() % 16, 0);
    drop(aligned);

    // Blocking acquire unblocks when lease is dropped
    let held = gov.try_acquire_lease(PoolKind::FindingsStream, 40).unwrap();
    let gov_clone = Arc::clone(&gov);
    let waiter = thread::spawn(move || gov_clone.acquire_lease(PoolKind::FindingsStream, 30));
    thread::sleep(Duration::from_millis(20));
    drop(held);
    let acquired = waiter.join().unwrap().unwrap();
    assert_eq!(acquired.bytes(), 30);
    drop(acquired);

    // Timeout returns TimedOut when pool remains full
    let _full = gov.try_acquire_lease(PoolKind::FindingsStream, 40).unwrap();
    assert!(matches!(
        gov.acquire_lease_timeout(PoolKind::FindingsStream, 30, Duration::from_millis(20)),
        Err(PoolError::TimedOut { .. })
    ));

    // Closing single pool affects only that pool
    gov.close_pool(PoolKind::ComputeScratch);
    assert_eq!(
        gov.try_acquire_lease(PoolKind::ComputeScratch, 1)
            .unwrap_err(),
        PoolError::Closed
    );
    assert!(gov.try_acquire_lease(PoolKind::ContainerState, 10).is_ok());

    // Blocking root admission unblocks on permit drop and errors on close
    let p1 = gov.try_admit_root_container().unwrap();
    let gov_adm = Arc::clone(&gov);
    let adm_waiter = thread::spawn(move || gov_adm.admit_root_container());
    thread::sleep(Duration::from_millis(20));
    drop(p1);
    let p2 = adm_waiter.join().unwrap().unwrap();
    let gov_adm2 = Arc::clone(&gov);
    let adm_waiter2 = thread::spawn(move || gov_adm2.admit_root_container());
    thread::sleep(Duration::from_millis(20));
    gov.close();
    assert_eq!(
        adm_waiter2.join().unwrap().unwrap_err(),
        AdmissionError::Closed
    );
    drop(p2);

    // ArchiveQuotaSession cumulative check
    let mut session = gov.quota_guard().session();
    assert_eq!(session.record_expansion(1, 1024, 2 * MIB), Ok(()));
    assert!(matches!(
        session.record_expansion(1, 0, 9 * MIB),
        Err(QuotaError::ArchiveBombSuspected { .. })
    ));
    assert_eq!(session.total_expanded_bytes(), 2 * MIB);
}

#[test]
fn review_regression_guards_f1_f3_f4_f5_f6() {
    // F1: huge power-of-two alignments must be rejected cleanly without panic or OOM bypass
    let gov = MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(1000),
        },
        1024 * 1024,
        None,
        1,
    );
    let huge_align = 1usize << (usize::BITS - 1);
    assert_eq!(
        gov.try_acquire_aligned_buffer(PoolKind::ChunkSlabArena, 0, huge_align)
            .unwrap_err(),
        PoolError::InvalidAlignment { align: huge_align }
    );
    assert_eq!(
        gov.try_acquire_aligned_buffer(PoolKind::ChunkSlabArena, 1, huge_align)
            .unwrap_err(),
        PoolError::InvalidAlignment { align: huge_align }
    );
    assert_eq!(gov.pool_stats(PoolKind::ChunkSlabArena).used_bytes, 0);

    // F3: u64::MAX pool capacity must return PoolExhausted (not ExceedsPoolCapacity) on partial exhaustion
    let huge_plan = MemoryPlan {
        profile: MemoryProfile::MaxServer,
        host_ram_bytes: u64::MAX,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: u64::MAX,
        total_budget_bytes: u64::MAX,
        pools: PoolCapacities {
            compute_scratch: u64::MAX,
            chunk_slab_arena: u64::MAX,
            container_state: u64::MAX,
            findings_stream: u64::MAX,
        },
        container_admission_slots: 1,
        cpu_threads: 1,
        io_threads: 1,
    };
    let huge_gov = MemoryGovernor::from_plan(huge_plan);
    let _held = huge_gov
        .try_acquire_lease(PoolKind::ComputeScratch, u64::MAX - 10)
        .unwrap();
    assert!(matches!(
        huge_gov.try_acquire_lease(PoolKind::ComputeScratch, 20),
        Err(PoolError::PoolExhausted {
            requested_bytes: 20,
            available_bytes: 10,
            capacity_bytes: u64::MAX,
        })
    ));

    // F4: Duration::MAX in acquire_lease_timeout must not panic on Instant::now() + timeout
    let lease = huge_gov
        .acquire_lease_timeout(PoolKind::ChunkSlabArena, 16, Duration::MAX)
        .unwrap();
    drop(lease);

    // F5: zero-capacity ContainerAdmissionGate must return Exhausted immediately instead of hanging
    let zero_gate = ContainerAdmissionGate::new(0);
    assert_eq!(
        zero_gate.admit_root_container().unwrap_err(),
        AdmissionError::Exhausted { capacity: 0 }
    );

    // F6: governor.admission_gate() returns &ContainerAdmissionGate with usable permit methods
    let permit = gov.admission_gate().try_admit_root_container().unwrap();
    drop(permit);
    let permit2 = gov.admission_gate().admit_root_container().unwrap();
    drop(permit2);
}

#[test]
fn detect_host_ram_bytes_returns_nonzero_on_supported_os() {
    let detected = detect_host_ram_bytes();
    if cfg!(any(target_os = "linux", windows, target_os = "macos")) {
        let bytes = detected.expect("detect_host_ram_bytes() should return Some on supported OS");
        assert!(bytes > 0, "detected host RAM must be > 0, got {bytes}");
    }
}

#[test]
fn memory_governor_from_system_balanced_produces_valid_plan() {
    let gov = MemoryGovernor::from_system(MemoryProfile::Balanced);
    let plan = gov.plan();

    assert_eq!(plan.profile, MemoryProfile::Balanced);
    assert!(plan.host_ram_bytes > 0);
    if let Some(detected) = detect_host_ram_bytes() {
        assert_eq!(plan.host_ram_bytes, detected);
    }

    let expected_ceiling = plan
        .host_ram_bytes
        .min(plan.cgroup_v2_max_bytes.unwrap_or(u64::MAX));
    assert_eq!(plan.effective_ceiling_bytes, expected_ceiling);
    assert!(plan.effective_ceiling_bytes > 0);
    assert!(plan.total_budget_bytes > 0);
    assert!(plan.total_budget_bytes <= plan.effective_ceiling_bytes);
    assert!(plan.total_budget_bytes <= BALANCED_MAX_BUDGET_BYTES);
    assert!(plan.pools.compute_scratch > 0);
    assert!(plan.pools.chunk_slab_arena > 0);
    assert!(plan.pools.container_state > 0);
    assert!(plan.pools.findings_stream > 0);
}

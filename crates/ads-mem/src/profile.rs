//! Memory profiles, pool identifiers, and integer budget calculations.

/// One mebibyte in bytes (`1024 * 1024`).
pub const MIB: u64 = 1024 * 1024;

/// One gibibyte in bytes (`1024 * 1024 * 1024`).
pub const GIB: u64 = 1024 * MIB;

/// Maximum budget for [`MemoryProfile::Quiet`] (`256 MiB`).
pub const QUIET_MAX_BUDGET_BYTES: u64 = 256 * MIB;

/// Maximum budget for [`MemoryProfile::Balanced`] (`1 GiB`).
pub const BALANCED_MAX_BUDGET_BYTES: u64 = GIB;

/// Default budget for [`MemoryProfile::EmbeddedUdf`] when no explicit budget is given (`16 MiB`).
pub const EMBEDDED_UDF_DEFAULT_BUDGET_BYTES: u64 = 16 * MIB;

/// Resource allocation profiles controlling total RAM budget, pool shares, and concurrency limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MemoryProfile {
    /// Low-footprint background mode (`min(256 MiB, 15%)`, `15/45/25/15`, 2 root containers).
    Quiet,
    /// Default desktop/workstation mode (`min(1 GiB, 30%)`, `15/50/25/10`, `max(2, cores/2)` root containers).
    #[default]
    Balanced,
    /// High-throughput server mode (`75%`, `15/50/25/10`, `max(4, cores)` root containers).
    MaxServer,
    /// Synchronous embedded UDF mode (`min(explicit_or_16MiB, ceiling)`, `25/50/20/5`, 1 root container, 0 background threads).
    EmbeddedUdf {
        /// Optional caller-provided memory cap in bytes; defaults to `16 MiB` when `None`.
        explicit_budget_bytes: Option<u64>,
    },
}

/// The four strictly isolated memory pools managed by [`crate::MemoryGovernor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PoolKind {
    /// Scratch buffers for pattern matching and validator evaluation; never borrows from other pools.
    ComputeScratch,
    /// Aligned slab chunks read from scanned targets.
    ChunkSlabArena,
    /// State and decompression buffers for nested containers.
    ContainerState,
    /// Buffered detection findings awaiting sink emission.
    FindingsStream,
}

impl PoolKind {
    /// All four pool variants in canonical `(A, B, C, D)` order.
    pub const ALL: [Self; 4] = [
        Self::ComputeScratch,
        Self::ChunkSlabArena,
        Self::ContainerState,
        Self::FindingsStream,
    ];
}

/// Byte capacities assigned to each of the four isolated pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolCapacities {
    /// Capacity of [`PoolKind::ComputeScratch`] in bytes.
    pub compute_scratch: u64,
    /// Capacity of [`PoolKind::ChunkSlabArena`] in bytes.
    pub chunk_slab_arena: u64,
    /// Capacity of [`PoolKind::ContainerState`] in bytes.
    pub container_state: u64,
    /// Capacity of [`PoolKind::FindingsStream`] in bytes.
    pub findings_stream: u64,
}

impl PoolCapacities {
    /// Returns the byte capacity configured for the specified `pool`.
    #[must_use]
    pub const fn get(self, pool: PoolKind) -> u64 {
        match pool {
            PoolKind::ComputeScratch => self.compute_scratch,
            PoolKind::ChunkSlabArena => self.chunk_slab_arena,
            PoolKind::ContainerState => self.container_state,
            PoolKind::FindingsStream => self.findings_stream,
        }
    }
}

/// Resolved memory ceiling, profile budget, pool capacities, and concurrency limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPlan {
    /// Active memory profile used to derive this plan.
    pub profile: MemoryProfile,
    /// Physical host RAM in bytes supplied or detected.
    pub host_ram_bytes: u64,
    /// Effective `cgroup v2` `memory.max` limit across the ancestor chain, if any.
    pub cgroup_v2_max_bytes: Option<u64>,
    /// `min(host_ram_bytes, cgroup_v2_max_bytes.unwrap_or(u64::MAX))`.
    pub effective_ceiling_bytes: u64,
    /// Total memory budget in bytes computed by the profile function.
    pub total_budget_bytes: u64,
    /// Per-pool byte capacities rounded down by integer division.
    pub pools: PoolCapacities,
    /// Maximum concurrent root (`depth == 0`) container permits in `ContainerAdmissionGate`.
    pub container_admission_slots: usize,
    /// Recommended CPU worker thread count (`0` for `EmbeddedUdf`).
    pub cpu_threads: usize,
    /// Recommended I/O worker thread count (`0` for `EmbeddedUdf`).
    pub io_threads: usize,
}

impl MemoryPlan {
    /// Computes an exact integer memory plan for `profile`, `host_ram_bytes`, `cgroup_v2_max_bytes`, and `cores`.
    #[must_use]
    pub fn compute(
        profile: MemoryProfile,
        host_ram_bytes: u64,
        cgroup_v2_max_bytes: Option<u64>,
        cores: usize,
    ) -> Self {
        let effective_ceiling_bytes = host_ram_bytes.min(cgroup_v2_max_bytes.unwrap_or(u64::MAX));

        let (total_budget_bytes, shares, container_admission_slots, cpu_threads, io_threads) =
            match profile {
                MemoryProfile::Quiet => (
                    QUIET_MAX_BUDGET_BYTES.min(pct_of(effective_ceiling_bytes, 15)),
                    [15, 45, 25, 15],
                    2,
                    (cores / 4).max(1),
                    4,
                ),
                MemoryProfile::Balanced => (
                    BALANCED_MAX_BUDGET_BYTES.min(pct_of(effective_ceiling_bytes, 30)),
                    [15, 50, 25, 10],
                    (cores / 2).max(2),
                    (cores / 2).max(1),
                    cores.saturating_mul(2).max(8),
                ),
                MemoryProfile::MaxServer => (
                    pct_of(effective_ceiling_bytes, 75),
                    [15, 50, 25, 10],
                    cores.max(4),
                    cores,
                    cores.saturating_mul(4),
                ),
                MemoryProfile::EmbeddedUdf {
                    explicit_budget_bytes,
                } => (
                    explicit_budget_bytes
                        .unwrap_or(EMBEDDED_UDF_DEFAULT_BUDGET_BYTES)
                        .min(effective_ceiling_bytes),
                    [25, 50, 20, 5],
                    1,
                    0,
                    0,
                ),
            };

        let pools = PoolCapacities {
            compute_scratch: pct_of(total_budget_bytes, shares[0]),
            chunk_slab_arena: pct_of(total_budget_bytes, shares[1]),
            container_state: pct_of(total_budget_bytes, shares[2]),
            findings_stream: pct_of(total_budget_bytes, shares[3]),
        };

        Self {
            profile,
            host_ram_bytes,
            cgroup_v2_max_bytes,
            effective_ceiling_bytes,
            total_budget_bytes,
            pools,
            container_admission_slots,
            cpu_threads,
            io_threads,
        }
    }
}

#[inline]
fn pct_of(value: u64, pct: u64) -> u64 {
    let scaled = (u128::from(value) * u128::from(pct)) / 100;
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

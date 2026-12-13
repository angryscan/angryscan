//! Deadlock-free 4-pool `MemoryGovernor`, cgroup v2 ceiling reader, and container budgets.

pub mod cgroup;
pub mod container;
pub mod governor;
pub mod profile;
pub mod slab;
pub mod thread_hint;

pub use cgroup::{
    DEFAULT_CGROUP_FS_ROOT, DEFAULT_PROC_CGROUP_PATH, detect_cgroup_v2_memory_max,
    detect_cpu_cores, detect_host_ram_bytes, read_cgroup_v2_memory_max,
};
pub use container::{
    AdmissionError, AdmissionGateStats, AntiBombLimits, ArchiveQuotaSession, ChildBudget,
    ContainerAdmissionGate, ContainerAdmissionPermit, ContainerQuotaGuard,
    DEFAULT_MAX_CONTAINER_DEPTH, DEFAULT_MAX_EXPANDED_BYTES, DEFAULT_MAX_EXPANSION_RATIO,
    DEFAULT_MIN_RATIO_CHECK_BYTES, LeaseOutcome, QuotaError,
};
pub use governor::{
    AlignedBuffer, BufferLease, GovernorStats, MemoryGovernor, PoolError, PoolStats,
    validate_alignment,
};
pub use profile::{
    BALANCED_MAX_BUDGET_BYTES, EMBEDDED_UDF_DEFAULT_BUDGET_BYTES, GIB, MIB, MemoryPlan,
    MemoryProfile, PoolCapacities, PoolKind, QUIET_MAX_BUDGET_BYTES,
};
pub use slab::{ChunkSlabPool, SLAB_SIZE_CLASSES, SlabBuffer};
pub use thread_hint::apply_quiet_worker_thread_hint;

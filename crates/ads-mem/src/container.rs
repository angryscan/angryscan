//! Root container admission gate, nested non-blocking child budgets, and anti-bomb quota guard.

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use crate::governor::BufferLease;
use crate::profile::MIB;

/// Default maximum container nesting depth (`8`).
pub const DEFAULT_MAX_CONTAINER_DEPTH: u32 = 8;

/// Default maximum total expanded bytes across a container (`512 MiB`).
pub const DEFAULT_MAX_EXPANDED_BYTES: u64 = 512 * MIB;

/// Default expanded byte threshold above which expansion ratio checks activate (`10 MiB`).
pub const DEFAULT_MIN_RATIO_CHECK_BYTES: u64 = 10 * MIB;

/// Default maximum expansion ratio (`expanded_bytes / compressed_bytes`) after threshold (`100`).
pub const DEFAULT_MAX_EXPANSION_RATIO: u64 = 100;

/// Errors returned by [`ContainerAdmissionGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// All root container admission slots are currently occupied (non-blocking path).
    Exhausted {
        /// Total configured admission slots.
        capacity: usize,
    },
    /// Admission gate has been closed.
    Closed,
}

impl fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted { capacity } => {
                write!(
                    f,
                    "root container admission gate exhausted ({capacity} slots in use)"
                )
            }
            Self::Closed => f.write_str("root container admission gate is closed"),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Snapshot of [`ContainerAdmissionGate`] capacity and active permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionGateStats {
    /// Total admission slots available to root (`depth == 0`) containers.
    pub capacity: usize,
    /// Currently active root container permits.
    pub active: usize,
    /// Remaining free slots (`capacity.saturating_sub(active)`).
    pub available: usize,
    /// Whether the admission gate has been closed.
    pub closed: bool,
}

#[derive(Debug)]
struct GateInner {
    capacity: usize,
    active: usize,
    closed: bool,
}

#[derive(Debug)]
struct GateShared {
    inner: Mutex<GateInner>,
    condvar: Condvar,
}

/// Concurrency admission gate restricted strictly to root (`depth == 0`) containers.
#[derive(Debug, Clone)]
pub struct ContainerAdmissionGate {
    shared: Arc<GateShared>,
}

impl ContainerAdmissionGate {
    /// Creates a new admission gate with `capacity` root container slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            shared: Arc::new(GateShared {
                inner: Mutex::new(GateInner {
                    capacity,
                    active: 0,
                    closed: false,
                }),
                condvar: Condvar::new(),
            }),
        }
    }

    /// Returns current gate utilization statistics.
    #[must_use]
    pub fn stats(&self) -> AdmissionGateStats {
        let inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        AdmissionGateStats {
            capacity: inner.capacity,
            active: inner.active,
            available: inner.capacity.saturating_sub(inner.active),
            closed: inner.closed,
        }
    }

    /// Attempts a non-blocking root (`depth == 0`) admission permit.
    pub fn try_admit_root_container(&self) -> Result<ContainerAdmissionPermit, AdmissionError> {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if inner.closed {
            return Err(AdmissionError::Closed);
        }
        if inner.active < inner.capacity {
            inner.active += 1;
            Ok(ContainerAdmissionPermit {
                shared: Arc::clone(&self.shared),
            })
        } else {
            Err(AdmissionError::Exhausted {
                capacity: inner.capacity,
            })
        }
    }

    /// Acquires a root (`depth == 0`) admission permit, blocking until a slot frees or the gate closes.
    pub fn admit_root_container(&self) -> Result<ContainerAdmissionPermit, AdmissionError> {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if inner.closed {
                return Err(AdmissionError::Closed);
            }
            if inner.capacity == 0 {
                return Err(AdmissionError::Exhausted { capacity: 0 });
            }
            if inner.active < inner.capacity {
                inner.active += 1;
                return Ok(ContainerAdmissionPermit {
                    shared: Arc::clone(&self.shared),
                });
            }
            inner = self
                .shared
                .condvar
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Closes the admission gate and wakes all blocked root container callers with [`AdmissionError::Closed`].
    pub fn close(&self) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        inner.closed = true;
        drop(inner);
        self.shared.condvar.notify_all();
    }
}

/// RAII slot permit returned by [`ContainerAdmissionGate`] for a root (`depth == 0`) container.
#[derive(Debug)]
pub struct ContainerAdmissionPermit {
    shared: Arc<GateShared>,
}

impl Drop for ContainerAdmissionPermit {
    fn drop(&mut self) {
        let mut inner = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        inner.active = inner.active.saturating_sub(1);
        drop(inner);
        self.shared.condvar.notify_all();
    }
}

/// Outcome of requesting non-blocking [`PoolKind::ContainerState`](crate::PoolKind::ContainerState) quota for a nested container.
#[derive(Debug)]
pub enum LeaseOutcome {
    /// Quota was available in RAM and is held by this RAII [`BufferLease`].
    InMemory(BufferLease),
    /// `ContainerState` quota was exhausted or exceeded; caller must spill extraction to disk.
    SpillToDisk,
}

/// Non-blocking container memory allocation result for nested (`depth >= 1`) containers.
#[derive(Debug)]
pub struct ChildBudget {
    depth: u32,
    requested_bytes: u64,
    outcome: LeaseOutcome,
}

impl ChildBudget {
    #[must_use]
    pub(crate) const fn new(depth: u32, requested_bytes: u64, outcome: LeaseOutcome) -> Self {
        Self {
            depth,
            requested_bytes,
            outcome,
        }
    }

    /// Returns the container nesting depth associated with this budget request.
    #[must_use]
    pub const fn depth(&self) -> u32 {
        self.depth
    }

    /// Returns the byte budget requested for this container level.
    #[must_use]
    pub const fn requested_bytes(&self) -> u64 {
        self.requested_bytes
    }

    /// Returns a reference to the [`LeaseOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> &LeaseOutcome {
        &self.outcome
    }

    /// Consumes this [`ChildBudget`] and returns the inner [`LeaseOutcome`].
    #[must_use]
    pub fn into_outcome(self) -> LeaseOutcome {
        self.outcome
    }

    /// Returns `true` if quota was granted in memory.
    #[must_use]
    pub const fn is_in_memory(&self) -> bool {
        matches!(self.outcome, LeaseOutcome::InMemory(_))
    }

    /// Returns `true` if quota was exhausted and extraction must spill to disk.
    #[must_use]
    pub const fn is_spilled(&self) -> bool {
        matches!(self.outcome, LeaseOutcome::SpillToDisk)
    }
}

/// Configurable limits for deterministic recursive container anti-bomb checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AntiBombLimits {
    /// Maximum allowed inclusive container nesting depth (default `8`).
    pub max_depth: u32,
    /// Maximum allowed cumulative expanded bytes (default `512 MiB`).
    pub max_expanded_bytes: u64,
    /// Minimum expanded byte volume before ratio checks trigger (default `10 MiB`).
    pub min_ratio_check_bytes: u64,
    /// Maximum allowed integer ratio `expanded_bytes / compressed_bytes` above threshold (default `100`).
    pub max_expansion_ratio: u64,
}

impl Default for AntiBombLimits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_CONTAINER_DEPTH,
            max_expanded_bytes: DEFAULT_MAX_EXPANDED_BYTES,
            min_ratio_check_bytes: DEFAULT_MIN_RATIO_CHECK_BYTES,
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
        }
    }
}

/// Deterministic quota violation errors emitted by [`ContainerQuotaGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    /// Nesting depth exceeded `max_depth`.
    MaxDepthExceeded {
        /// Observed nesting depth.
        depth: u32,
        /// Configured maximum depth.
        max_depth: u32,
    },
    /// Expanded byte volume exceeded `max_expanded_bytes`.
    MaxExpandedBytesExceeded {
        /// Observed expanded bytes.
        expanded_bytes: u64,
        /// Configured maximum expanded bytes.
        max_expanded_bytes: u64,
    },
    /// Expansion ratio exceeded `max_expansion_ratio` (or `compressed_bytes == 0`) past `min_ratio_check_bytes`.
    ArchiveBombSuspected {
        /// Observed expanded bytes.
        expanded_bytes: u64,
        /// Observed compressed bytes.
        compressed_bytes: u64,
        /// Configured maximum expansion ratio.
        max_expansion_ratio: u64,
    },
}

impl fmt::Display for QuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxDepthExceeded { depth, max_depth } => {
                write!(f, "container depth {depth} exceeds max_depth {max_depth}")
            }
            Self::MaxExpandedBytesExceeded {
                expanded_bytes,
                max_expanded_bytes,
            } => write!(
                f,
                "expanded size {expanded_bytes} bytes exceeds max_expanded_bytes {max_expanded_bytes}"
            ),
            Self::ArchiveBombSuspected {
                expanded_bytes,
                compressed_bytes,
                max_expansion_ratio,
            } => write!(
                f,
                "suspected archive bomb: {expanded_bytes} expanded bytes from {compressed_bytes} compressed bytes (max ratio {max_expansion_ratio}x)"
            ),
        }
    }
}

impl std::error::Error for QuotaError {}

/// Deterministic anti-bomb controller enforcing depth, expanded volume, and ratio in fixed order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContainerQuotaGuard {
    limits: AntiBombLimits,
}

impl ContainerQuotaGuard {
    /// Creates a new [`ContainerQuotaGuard`] with the given [`AntiBombLimits`].
    #[must_use]
    pub const fn new(limits: AntiBombLimits) -> Self {
        Self { limits }
    }

    /// Returns the configured [`AntiBombLimits`].
    #[must_use]
    pub const fn limits(&self) -> AntiBombLimits {
        self.limits
    }

    /// Validates container expansion parameters in deterministic check order:
    /// 1. `depth > max_depth` -> [`QuotaError::MaxDepthExceeded`]
    /// 2. `expanded_bytes > max_expanded_bytes` -> [`QuotaError::MaxExpandedBytesExceeded`]
    /// 3. `expanded_bytes > min_ratio_check_bytes && (compressed_bytes == 0 || expanded_bytes / compressed_bytes > max_expansion_ratio)` -> [`QuotaError::ArchiveBombSuspected`]
    pub const fn check_expansion(
        &self,
        depth: u32,
        compressed_bytes: u64,
        expanded_bytes: u64,
    ) -> Result<(), QuotaError> {
        if depth > self.limits.max_depth {
            return Err(QuotaError::MaxDepthExceeded {
                depth,
                max_depth: self.limits.max_depth,
            });
        }
        if expanded_bytes > self.limits.max_expanded_bytes {
            return Err(QuotaError::MaxExpandedBytesExceeded {
                expanded_bytes,
                max_expanded_bytes: self.limits.max_expanded_bytes,
            });
        }
        if expanded_bytes > self.limits.min_ratio_check_bytes
            && (compressed_bytes == 0
                || expanded_bytes / compressed_bytes > self.limits.max_expansion_ratio)
        {
            return Err(QuotaError::ArchiveBombSuspected {
                expanded_bytes,
                compressed_bytes,
                max_expansion_ratio: self.limits.max_expansion_ratio,
            });
        }
        Ok(())
    }

    /// Starts a stateful cumulative expansion session against these limits.
    #[must_use]
    pub const fn session(&self) -> ArchiveQuotaSession {
        ArchiveQuotaSession {
            guard: *self,
            total_compressed_bytes: 0,
            total_expanded_bytes: 0,
        }
    }
}

/// Cumulative anti-bomb tracker across multiple entries or chunks of an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveQuotaSession {
    guard: ContainerQuotaGuard,
    total_compressed_bytes: u64,
    total_expanded_bytes: u64,
}

impl ArchiveQuotaSession {
    /// Accumulates an entry or chunk at `depth` and checks cumulative limits deterministically.
    pub fn record_expansion(
        &mut self,
        depth: u32,
        compressed_bytes: u64,
        expanded_bytes: u64,
    ) -> Result<(), QuotaError> {
        let next_compressed = self.total_compressed_bytes.saturating_add(compressed_bytes);
        let next_expanded = self.total_expanded_bytes.saturating_add(expanded_bytes);
        self.guard
            .check_expansion(depth, next_compressed, next_expanded)?;
        self.total_compressed_bytes = next_compressed;
        self.total_expanded_bytes = next_expanded;
        Ok(())
    }

    /// Returns cumulative compressed bytes recorded so far.
    #[must_use]
    pub const fn total_compressed_bytes(&self) -> u64 {
        self.total_compressed_bytes
    }

    /// Returns cumulative expanded bytes recorded so far.
    #[must_use]
    pub const fn total_expanded_bytes(&self) -> u64 {
        self.total_expanded_bytes
    }
}

//! Execution context, quota session handles, and cooperative cancellation for extractors.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ads_mem::{AntiBombLimits, ArchiveQuotaSession, MemoryGovernor};
use ads_sink::ActiveObjectHandle;
use ads_types::ReadPlan;

use crate::contracts::ExtractError;

/// Cooperative cancellation signal checked by long-running or striped extractors.
#[derive(Clone, Copy)]
pub enum CancelToken<'a> {
    /// Atomic boolean cancellation flag.
    Flag(&'a AtomicBool),
    /// Dynamic cancellation predicate (e.g. combining scan cancel + stall watchdog).
    Callback(&'a (dyn Fn() -> bool + Send + Sync)),
}

impl CancelToken<'_> {
    /// Returns `true` if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(self) -> bool {
        match self {
            Self::Flag(flag) => flag.load(Ordering::Relaxed),
            Self::Callback(cb) => cb(),
        }
    }
}

impl fmt::Debug for CancelToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Flag(flag) => f
                .debug_tuple("CancelToken::Flag")
                .field(&flag.load(Ordering::Relaxed))
                .finish(),
            Self::Callback(cb) => f
                .debug_tuple("CancelToken::Callback")
                .field(&cb())
                .finish(),
        }
    }
}

/// Shared execution parameters passed to [`crate::FormatExtractor::extract`].
#[derive(Clone)]
pub struct ExtractContext<'a> {
    /// Sampling/reading strategy (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Shared 4-pool memory governor for bounded extraction buffers.
    pub governor: Arc<MemoryGovernor>,
    /// Recursive container anti-bomb limits.
    pub container_limits: AntiBombLimits,
    /// Optional shared cumulative anti-bomb session across parallel container workers.
    pub quota_session: Option<Arc<Mutex<ArchiveQuotaSession>>>,
    /// Current container nesting depth (`0` for root objects).
    pub depth: u32,
    /// Optional lock-free live progress handle for the active root object.
    pub active_handle: Option<ActiveObjectHandle>,
    /// Optional cooperative cancellation signal.
    pub cancel: Option<CancelToken<'a>>,
}

impl<'a> ExtractContext<'a> {
    /// Creates a root (`depth == 0`) [`ExtractContext`] with [`ReadPlan::Full`] and default limits.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>) -> Self {
        Self {
            read_plan: ReadPlan::Full,
            governor,
            container_limits: AntiBombLimits::default(),
            quota_session: None,
            depth: 0,
            active_handle: None,
            cancel: None,
        }
    }

    /// Sets the [`ReadPlan`] (`Full` or `FastScan`).
    #[must_use]
    pub const fn with_read_plan(mut self, read_plan: ReadPlan) -> Self {
        self.read_plan = read_plan;
        self
    }

    /// Sets the recursive [`AntiBombLimits`].
    #[must_use]
    pub const fn with_container_limits(mut self, limits: AntiBombLimits) -> Self {
        self.container_limits = limits;
        self
    }

    /// Attaches a shared [`ArchiveQuotaSession`].
    #[must_use]
    pub fn with_quota_session(mut self, session: Arc<Mutex<ArchiveQuotaSession>>) -> Self {
        self.quota_session = Some(session);
        self
    }

    /// Sets the container nesting depth.
    #[must_use]
    pub const fn with_depth(mut self, depth: u32) -> Self {
        self.depth = depth;
        self
    }

    /// Attaches an [`ActiveObjectHandle`] for live progress updates.
    #[must_use]
    pub fn with_active_handle(mut self, handle: ActiveObjectHandle) -> Self {
        self.active_handle = Some(handle);
        self
    }

    /// Attaches an atomic boolean cancellation flag.
    #[must_use]
    pub const fn with_cancel_flag(mut self, flag: &'a AtomicBool) -> Self {
        self.cancel = Some(CancelToken::Flag(flag));
        self
    }

    /// Attaches a dynamic cancellation callback.
    #[must_use]
    pub const fn with_cancel_callback(
        mut self,
        callback: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> Self {
        self.cancel = Some(CancelToken::Callback(callback));
        self
    }

    /// Attaches a [`CancelToken`].
    #[must_use]
    pub const fn with_cancel_token(mut self, token: CancelToken<'a>) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Returns `true` if cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_some_and(CancelToken::is_cancelled)
    }

    /// Returns `Err(ExtractError::Cancelled)` when cancelled.
    pub fn check_cancelled(&self) -> Result<(), ExtractError> {
        if self.is_cancelled() {
            Err(ExtractError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Derives a child [`ExtractContext`] at `next_depth`, sharing governor, limits, quota session,
    /// and cancellation token.
    ///
    /// Nested contexts (`next_depth > 0`) clear `active_handle` so child streams cannot mutate or
    /// reset the root container's live progress.
    #[must_use]
    pub fn child_context(&self, next_depth: u32) -> Self {
        Self {
            read_plan: self.read_plan,
            governor: Arc::clone(&self.governor),
            container_limits: self.container_limits,
            quota_session: self.quota_session.clone(),
            depth: next_depth,
            active_handle: if next_depth == 0 {
                self.active_handle.clone()
            } else {
                None
            },
            cancel: self.cancel,
        }
    }
}

impl fmt::Debug for ExtractContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractContext")
            .field("read_plan", &self.read_plan)
            .field("container_limits", &self.container_limits)
            .field("has_quota_session", &self.quota_session.is_some())
            .field("depth", &self.depth)
            .field("has_active_handle", &self.active_handle.is_some())
            .field("cancel", &self.cancel)
            .finish_non_exhaustive()
    }
}

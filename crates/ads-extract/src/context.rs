//! Execution context, quota session handles, and cooperative cancellation for extractors.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
            Self::Callback(cb) => f.debug_tuple("CancelToken::Callback").field(&cb()).finish(),
        }
    }
}

/// Shared atomic token limiter bounding total concurrent nested worker threads across extractors.
#[derive(Debug)]
pub struct CpuThreadLimiter {
    max_threads: usize,
    active: AtomicUsize,
    peak_active: AtomicUsize,
    total_acquired: AtomicUsize,
}

impl CpuThreadLimiter {
    /// Creates a new [`CpuThreadLimiter`] permitting up to `max_threads` concurrent nested workers.
    #[must_use]
    pub const fn new(max_threads: usize) -> Self {
        Self {
            max_threads,
            active: AtomicUsize::new(0),
            peak_active: AtomicUsize::new(0),
            total_acquired: AtomicUsize::new(0),
        }
    }

    /// Returns the configured maximum number of concurrent nested worker threads.
    #[must_use]
    pub const fn max_threads(&self) -> usize {
        self.max_threads
    }

    /// Returns the number of currently held worker thread permits.
    #[must_use]
    pub fn active_threads(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    /// Returns the peak number of concurrently held worker thread permits observed so far.
    #[must_use]
    pub fn peak_active_threads(&self) -> usize {
        self.peak_active.load(Ordering::Acquire)
    }

    /// Returns the cumulative number of worker thread permits acquired over this limiter's lifetime.
    #[must_use]
    pub fn total_acquired(&self) -> usize {
        self.total_acquired.load(Ordering::Acquire)
    }

    /// Attempts to acquire a single nested worker thread permit without blocking.
    #[must_use]
    pub fn try_acquire(&self) -> Option<CpuThreadPermit<'_>> {
        self.try_acquire_up_to(1).into_iter().next()
    }

    /// Attempts to acquire up to `requested` permits without blocking.
    #[must_use]
    pub fn try_acquire_up_to(&self, requested: usize) -> Vec<CpuThreadPermit<'_>> {
        self.try_acquire_up_to_capped(requested, self.max_threads)
    }

    /// Attempts to acquire up to `requested` permits without blocking, also honoring `global_cap`.
    #[must_use]
    pub fn try_acquire_up_to_capped(
        &self,
        requested: usize,
        global_cap: usize,
    ) -> Vec<CpuThreadPermit<'_>> {
        let effective_limit = self.max_threads.min(global_cap);
        if requested == 0 || effective_limit == 0 {
            return Vec::new();
        }
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            let available = effective_limit.saturating_sub(cur);
            if available == 0 {
                return Vec::new();
            }
            let grant = requested.min(available);
            let next = cur.saturating_add(grant);
            match self
                .active
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    self.update_peak(next);
                    self.total_acquired.fetch_add(grant, Ordering::AcqRel);
                    return (0..grant)
                        .map(|_| CpuThreadPermit { limiter: self })
                        .collect();
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn update_peak(&self, observed: usize) {
        let mut peak = self.peak_active.load(Ordering::Acquire);
        while observed > peak {
            match self.peak_active.compare_exchange_weak(
                peak,
                observed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }
}

/// RAII guard representing one active nested worker thread permit in [`CpuThreadLimiter`].
#[derive(Debug)]
pub struct CpuThreadPermit<'a> {
    limiter: &'a CpuThreadLimiter,
}

impl Drop for CpuThreadPermit<'_> {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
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
    /// Maximum nested worker threads allowed for child extractors (defaults to `governor.plan().cpu_threads`).
    pub max_cpu_threads: usize,
    /// Optional shared token limiter bounding concurrent nested worker threads across extractors.
    pub cpu_thread_limiter: Option<Arc<CpuThreadLimiter>>,
    /// Optional normalized file extension without leading dot (e.g. `"tsv"`).
    pub extension: Option<String>,
    /// Optional MIME type hint from an upstream connector or OS metadata.
    pub mime_hint: Option<String>,
    /// Whether an OCR-capable extractor is available in the active registry for escalation.
    pub ocr_available: bool,
    custom_cpu_thread_limiter: bool,
}

impl<'a> ExtractContext<'a> {
    /// Creates a root (`depth == 0`) [`ExtractContext`] with [`ReadPlan::Full`] and default limits.
    #[must_use]
    pub fn new(governor: Arc<MemoryGovernor>) -> Self {
        let max_cpu_threads = governor.plan().cpu_threads;
        Self {
            read_plan: ReadPlan::Full,
            governor,
            container_limits: AntiBombLimits::default(),
            quota_session: None,
            depth: 0,
            active_handle: None,
            cancel: None,
            max_cpu_threads,
            cpu_thread_limiter: Some(Arc::new(CpuThreadLimiter::new(max_cpu_threads))),
            extension: None,
            mime_hint: None,
            ocr_available: false,
            custom_cpu_thread_limiter: false,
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

    /// Overrides the maximum nested worker threads allowed for child extractors.
    ///
    /// If no custom [`CpuThreadLimiter`] has been attached via [`Self::with_cpu_thread_limiter`],
    /// this also replaces the default limiter with a new one bounded to `max_cpu_threads`.
    #[must_use]
    pub fn with_max_cpu_threads(mut self, max_cpu_threads: usize) -> Self {
        self.max_cpu_threads = max_cpu_threads;
        if !self.custom_cpu_thread_limiter {
            self.cpu_thread_limiter = Some(Arc::new(CpuThreadLimiter::new(max_cpu_threads)));
        }
        self
    }

    /// Attaches a shared [`CpuThreadLimiter`] bounding nested worker threads across extractors.
    #[must_use]
    pub fn with_cpu_thread_limiter(mut self, limiter: Arc<CpuThreadLimiter>) -> Self {
        self.cpu_thread_limiter = Some(limiter);
        self.custom_cpu_thread_limiter = true;
        self
    }

    /// Sets an optional file extension hint (normalizing away any leading dot).
    #[must_use]
    pub fn with_extension(mut self, extension: impl Into<String>) -> Self {
        let ext = extension.into();
        let trimmed = ext.trim().trim_start_matches('.');
        self.extension = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Sets an optional MIME type hint.
    #[must_use]
    pub fn with_mime_hint(mut self, mime_hint: impl Into<String>) -> Self {
        let mime = mime_hint.into();
        let trimmed = mime.trim();
        self.mime_hint = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    /// Sets whether an OCR-capable extractor is available for escalation.
    #[must_use]
    pub const fn with_ocr_available(mut self, available: bool) -> Self {
        self.ocr_available = available;
        self
    }

    /// Returns the optional normalized file extension hint.
    #[must_use]
    pub fn extension(&self) -> Option<&str> {
        self.extension.as_deref()
    }

    /// Returns the optional MIME type hint.
    #[must_use]
    pub fn mime_hint(&self) -> Option<&str> {
        self.mime_hint.as_deref()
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
            max_cpu_threads: self.max_cpu_threads,
            cpu_thread_limiter: self.cpu_thread_limiter.clone(),
            extension: if next_depth == 0 {
                self.extension.clone()
            } else {
                None
            },
            mime_hint: if next_depth == 0 {
                self.mime_hint.clone()
            } else {
                None
            },
            ocr_available: self.ocr_available,
            custom_cpu_thread_limiter: self.custom_cpu_thread_limiter,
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
            .field("max_cpu_threads", &self.max_cpu_threads)
            .field("has_cpu_thread_limiter", &self.cpu_thread_limiter.is_some())
            .field("extension", &self.extension)
            .field("mime_hint", &self.mime_hint)
            .field("ocr_available", &self.ocr_available)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_mem::{MemoryPlan, MemoryProfile};

    #[test]
    fn cpu_thread_limiter_caps_and_releases_permits() {
        let limiter = CpuThreadLimiter::new(2);
        let p1 = limiter.try_acquire().expect("first permit");
        assert_eq!(limiter.active_threads(), 1);
        let p2 = limiter.try_acquire().expect("second permit");
        assert_eq!(limiter.active_threads(), 2);
        assert!(limiter.try_acquire().is_none(), "limiter must be exhausted");
        assert_eq!(limiter.peak_active_threads(), 2);
        assert_eq!(limiter.total_acquired(), 2);

        drop(p1);
        assert_eq!(limiter.active_threads(), 1);
        let batch = limiter.try_acquire_up_to(4);
        assert_eq!(batch.len(), 1);
        assert_eq!(limiter.active_threads(), 2);
        drop(batch);
        drop(p2);
        assert_eq!(limiter.active_threads(), 0);
    }

    #[test]
    fn extract_context_preserves_custom_limiter_and_propagates_to_child() {
        let gov = Arc::new(MemoryGovernor::from_plan(MemoryPlan::compute(
            MemoryProfile::Balanced,
            1024 * 1024 * 1024,
            None,
            8,
        )));
        let custom = Arc::new(CpuThreadLimiter::new(3));
        let ctx = ExtractContext::new(Arc::clone(&gov))
            .with_cpu_thread_limiter(Arc::clone(&custom))
            .with_max_cpu_threads(2);
        assert_eq!(ctx.max_cpu_threads, 2);
        assert!(Arc::ptr_eq(
            ctx.cpu_thread_limiter.as_ref().unwrap(),
            &custom
        ));

        let child = ctx.child_context(1);
        assert_eq!(child.depth, 1);
        assert_eq!(child.max_cpu_threads, 2);
        assert!(Arc::ptr_eq(
            child.cpu_thread_limiter.as_ref().unwrap(),
            &custom
        ));

        let default_overridden = ExtractContext::new(gov).with_max_cpu_threads(2);
        assert_eq!(
            default_overridden
                .cpu_thread_limiter
                .as_ref()
                .unwrap()
                .max_threads(),
            2
        );
    }

    #[test]
    fn extract_context_extension_and_mime_hint_builders_and_child_reset() {
        let gov = Arc::new(MemoryGovernor::from_plan(MemoryPlan::compute(
            MemoryProfile::Balanced,
            1024 * 1024 * 1024,
            None,
            8,
        )));
        let ctx = ExtractContext::new(gov)
            .with_extension(".TAB")
            .with_mime_hint(" Text/Tab-Separated-Values ");
        assert_eq!(ctx.extension(), Some("TAB"));
        assert_eq!(ctx.mime_hint(), Some("Text/Tab-Separated-Values"));

        let same_depth = ctx.child_context(0);
        assert_eq!(same_depth.extension(), Some("TAB"));
        assert_eq!(same_depth.mime_hint(), Some("Text/Tab-Separated-Values"));

        let nested = ctx.child_context(1);
        assert_eq!(nested.extension(), None);
        assert_eq!(nested.mime_hint(), None);
    }

    #[test]
    fn extract_context_ocr_available_defaults_false_and_propagates_to_child() {
        let gov = Arc::new(MemoryGovernor::from_plan(MemoryPlan::compute(
            MemoryProfile::Balanced,
            1024 * 1024 * 1024,
            None,
            8,
        )));
        let default_ctx = ExtractContext::new(Arc::clone(&gov));
        assert!(!default_ctx.ocr_available);
        assert!(!default_ctx.child_context(1).ocr_available);

        let ocr_ctx = ExtractContext::new(gov).with_ocr_available(true);
        assert!(ocr_ctx.ocr_available);
        assert!(ocr_ctx.child_context(0).ocr_available);
        assert!(ocr_ctx.child_context(1).ocr_available);
    }
}

//! Zero-overhead cooperative coarse clock and per-object stall watchdog (`ads-flow`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[repr(align(64))]
#[derive(Debug)]
struct AlignedClockMillis(AtomicU64);

#[derive(Debug)]
enum ClockInner {
    Manual {
        now_ms: AlignedClockMillis,
    },
    InstantFallback {
        start: Instant,
    },
    Ticker {
        now_ms: Arc<AlignedClockMillis>,
        stop: Arc<(Mutex<bool>, Condvar)>,
        handle: Option<JoinHandle<()>>,
    },
}

/// Low-overhead millisecond clock supporting a single shared ticker thread,
/// an `Instant::now()` zero-thread fallback (`EmbeddedUdf`), and deterministic manual tests.
#[derive(Debug)]
pub struct CoarseClock {
    inner: ClockInner,
}

impl CoarseClock {
    /// Creates a deterministic manual [`CoarseClock`] starting at `initial_ms` with zero background threads.
    #[must_use]
    pub const fn manual(initial_ms: u64) -> Self {
        Self {
            inner: ClockInner::Manual {
                now_ms: AlignedClockMillis(AtomicU64::new(initial_ms)),
            },
        }
    }

    /// Creates a zero-thread [`CoarseClock`] backed directly by `Instant::now()` (used for `EmbeddedUdf`).
    #[must_use]
    pub fn instant_fallback() -> Self {
        Self {
            inner: ClockInner::InstantFallback {
                start: Instant::now(),
            },
        }
    }

    /// Spawns a single background ticker thread updating a cache-line-aligned `AtomicU64`
    /// every `tick_interval` using `Condvar::wait_timeout`.
    ///
    /// Dropping the returned [`CoarseClock`] wakes the `Condvar` and joins the ticker thread.
    ///
    /// # Panics
    ///
    /// Panics if the OS refuses to spawn the background ticker thread.
    #[must_use]
    pub fn spawn_ticker(tick_interval: Duration) -> Self {
        let interval = tick_interval.max(Duration::from_millis(1));
        let now_ms = Arc::new(AlignedClockMillis(AtomicU64::new(0)));
        let stop = Arc::new((Mutex::new(false), Condvar::new()));

        let now_clone = Arc::clone(&now_ms);
        let stop_clone = Arc::clone(&stop);
        let start = Instant::now();

        let handle = thread::Builder::new()
            .name(String::from("ads-coarse-clock"))
            .spawn(move || {
                let (lock, cvar) = &*stop_clone;
                let mut stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*stopped {
                    let (guard, _) = cvar
                        .wait_timeout(stopped, interval)
                        .unwrap_or_else(PoisonError::into_inner);
                    stopped = guard;
                    let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    now_clone.0.store(elapsed, Ordering::Relaxed);
                }
            })
            .expect("failed to spawn CoarseClock ticker thread");

        Self {
            inner: ClockInner::Ticker {
                now_ms,
                stop,
                handle: Some(handle),
            },
        }
    }

    /// Returns the current coarse timestamp in milliseconds (`Relaxed` atomic load on hot paths).
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        match &self.inner {
            ClockInner::Manual { now_ms } => now_ms.0.load(Ordering::Relaxed),
            ClockInner::InstantFallback { start } => {
                u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
            }
            ClockInner::Ticker { now_ms, .. } => now_ms.0.load(Ordering::Relaxed),
        }
    }

    /// Advances a manual [`CoarseClock`] by `delta` milliseconds (no-op for ticker/fallback modes).
    pub fn advance_ms(&self, delta: u64) {
        if let ClockInner::Manual { now_ms } = &self.inner {
            let mut cur = now_ms.0.load(Ordering::Relaxed);
            loop {
                let next = cur.saturating_add(delta);
                match now_ms.0.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    /// Sets a manual [`CoarseClock`] to `ms` milliseconds (no-op for ticker/fallback modes).
    pub fn set_ms(&self, ms: u64) {
        if let ClockInner::Manual { now_ms } = &self.inner {
            now_ms.0.store(ms, Ordering::Relaxed);
        }
    }
}

impl Drop for CoarseClock {
    fn drop(&mut self) {
        if let ClockInner::Ticker { stop, handle, .. } = &mut self.inner {
            let (lock, cvar) = &**stop;
            {
                let mut stopped = lock.lock().unwrap_or_else(PoisonError::into_inner);
                *stopped = true;
            }
            cvar.notify_all();
            if let Some(join_handle) = handle.take() {
                let _ = join_handle.join();
            }
        }
    }
}

/// Cooperative per-object progress watchdog that triggers only when no byte or structural
/// progress occurs for at least `stall_timeout`.
#[derive(Debug)]
pub struct ObjectStallWatchdog {
    clock: Arc<CoarseClock>,
    stall_timeout_ms: u64,
    last_progress_ms: AtomicU64,
    stalled: AtomicBool,
}

impl ObjectStallWatchdog {
    /// Creates a new [`ObjectStallWatchdog`] anchored to `clock.now_ms()`.
    #[must_use]
    pub fn new(clock: Arc<CoarseClock>, stall_timeout: Duration) -> Self {
        let stall_timeout_ms = if stall_timeout.is_zero() {
            0
        } else {
            u64::try_from(stall_timeout.as_millis())
                .unwrap_or(u64::MAX)
                .max(1)
        };
        let initial_ms = clock.now_ms();
        Self {
            clock,
            stall_timeout_ms,
            last_progress_ms: AtomicU64::new(initial_ms),
            stalled: AtomicBool::new(false),
        }
    }

    /// Records forward progress on the object unless it has already stalled.
    pub fn touch(&self) {
        if !self.stalled.load(Ordering::Relaxed) {
            self.last_progress_ms
                .fetch_max(self.clock.now_ms(), Ordering::Relaxed);
        }
    }

    /// Returns `true` once elapsed time since the last [`Self::touch`] reaches `stall_timeout`.
    #[must_use]
    pub fn is_stalled(&self) -> bool {
        if self.stalled.load(Ordering::Acquire) {
            return true;
        }
        let elapsed = self
            .clock
            .now_ms()
            .saturating_sub(self.last_progress_ms.load(Ordering::Relaxed));
        if elapsed >= self.stall_timeout_ms {
            self.stalled.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Returns the remaining timeout before stalling (or `Duration::ZERO` if already stalled).
    #[must_use]
    pub fn remaining_timeout(&self) -> Duration {
        if self.stalled.load(Ordering::Acquire) {
            return Duration::ZERO;
        }
        let elapsed = self
            .clock
            .now_ms()
            .saturating_sub(self.last_progress_ms.load(Ordering::Relaxed));
        let remaining_ms = self.stall_timeout_ms.saturating_sub(elapsed);
        if remaining_ms == 0 {
            self.stalled.store(true, Ordering::Release);
        }
        Duration::from_millis(remaining_ms)
    }

    /// Returns the configured stall timeout duration.
    #[must_use]
    pub const fn stall_timeout(&self) -> Duration {
        Duration::from_millis(self.stall_timeout_ms)
    }

    /// Returns a reference to the backing [`CoarseClock`].
    #[must_use]
    pub const fn clock(&self) -> &Arc<CoarseClock> {
        &self.clock
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_and_watchdog_transitions() {
        let clock = Arc::new(CoarseClock::manual(10));
        let wd = ObjectStallWatchdog::new(Arc::clone(&clock), Duration::from_millis(50));
        assert!(!wd.is_stalled());
        assert_eq!(wd.remaining_timeout(), Duration::from_millis(50));

        clock.advance_ms(30);
        assert!(!wd.is_stalled());
        assert_eq!(wd.remaining_timeout(), Duration::from_millis(20));

        wd.touch();
        assert_eq!(wd.remaining_timeout(), Duration::from_millis(50));

        // Backward clock observation must never roll back last_progress_ms.
        clock.set_ms(20);
        wd.touch();
        clock.set_ms(40);
        assert_eq!(wd.remaining_timeout(), Duration::from_millis(50));

        clock.set_ms(90);
        assert!(wd.is_stalled());
        assert_eq!(wd.remaining_timeout(), Duration::ZERO);

        wd.touch();
        assert!(wd.is_stalled());
    }

    #[test]
    fn instant_fallback_and_ticker_clock_drop_cleanly() {
        let fb = CoarseClock::instant_fallback();
        let _ = fb.now_ms();

        let ticker = CoarseClock::spawn_ticker(Duration::from_millis(5));
        let _ = ticker.now_ms();
        drop(ticker);
    }
}

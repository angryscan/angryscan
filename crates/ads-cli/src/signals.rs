//! Graceful `SIGINT` / `SIGTERM` controller (`1st signal -> pause + 130`, `2nd signal -> force 130`).

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::terminal::TerminalPolicy;

/// Hooks registered by an active [`ads_app::ScanSession`] for cooperative pause on 1st signal.
pub struct ActiveScanHooks {
    pause_requested: Arc<AtomicBool>,
    pause_fn: Box<dyn Fn() + Send + Sync>,
}

impl fmt::Debug for ActiveScanHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveScanHooks")
            .field(
                "pause_requested",
                &self.pause_requested.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

enum ActiveScanState {
    Idle,
    Starting,
    Running(ActiveScanHooks),
}

/// RAII guard for the `Starting` state between `start_scan`/`resume_scan` and `Running` hook registration.
#[derive(Debug)]
pub struct StartingScanGuard<'a> {
    controller: &'a SignalController,
    armed: bool,
}

impl<'a> StartingScanGuard<'a> {
    /// Atomically transitions `Starting -> Running(hooks)` and returns an [`ActiveScanGuard`].
    #[must_use]
    pub fn promote(
        mut self,
        pause_requested: Arc<AtomicBool>,
        pause_fn: impl Fn() + Send + Sync + 'static,
    ) -> ActiveScanGuard<'a> {
        self.armed = false;
        self.controller
            .register_active_scan(pause_requested, pause_fn)
    }
}

impl Drop for StartingScanGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.controller.clear_if_starting();
        }
    }
}

/// RAII guard that unregisters active scan hooks from [`SignalController`] on drop.
#[derive(Debug)]
pub struct ActiveScanGuard<'a> {
    controller: &'a SignalController,
}

impl Drop for ActiveScanGuard<'_> {
    fn drop(&mut self) {
        self.controller.clear_active_scan();
    }
}

/// Thread-safe interruption controller handling `SIGINT` / `SIGTERM`.
///
/// - 1st signal (`count == 1`):
///   - `Running(hooks)`: triggers the active scan's cooperative `pause()` hook and emits a notice.
///   - `Starting`: emits a pause notice without force-exiting so the starting scan pauses cleanly.
///   - `Idle` (outside an active scan): emits an abort notice and immediately calls `force_exit(130)`.
/// - 2nd+ signal (`count >= 2`): immediately invokes `force_exit(130)`.
pub struct SignalController {
    signal_count: AtomicUsize,
    quiet: AtomicBool,
    color_enabled: AtomicBool,
    progress_enabled: AtomicBool,
    active_scan: Mutex<ActiveScanState>,
    force_exit: Box<dyn Fn(i32) + Send + Sync>,
}

impl fmt::Debug for SignalController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalController")
            .field("signal_count", &self.signal_count.load(Ordering::Relaxed))
            .field("quiet", &self.quiet.load(Ordering::Relaxed))
            .field("has_active_scan", &self.has_active_scan())
            .finish_non_exhaustive()
    }
}

impl Default for SignalController {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalController {
    /// Creates a production [`SignalController`] whose force-exit hook calls `std::process::exit(code)`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_force_exit(|code| std::process::exit(code))
    }

    /// Creates a [`SignalController`] with a custom force-exit hook (for unit tests).
    #[must_use]
    pub fn with_force_exit(force_exit: impl Fn(i32) + Send + Sync + 'static) -> Self {
        Self {
            signal_count: AtomicUsize::new(0),
            quiet: AtomicBool::new(false),
            color_enabled: AtomicBool::new(false),
            progress_enabled: AtomicBool::new(false),
            active_scan: Mutex::new(ActiveScanState::Idle),
            force_exit: Box::new(force_exit),
        }
    }

    /// Returns the process-wide singleton [`SignalController`].
    #[must_use]
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<SignalController> = OnceLock::new();
        GLOBAL.get_or_init(SignalController::new)
    }

    /// Installs the global `ctrlc` (`SIGINT`/`SIGTERM`) handler at most once per process.
    ///
    /// Gracefully ignores [`ctrlc::Error::MultipleHandlers`] when called repeatedly in tests.
    pub fn install_global_handler(&'static self) -> Result<(), ctrlc::Error> {
        static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();
        let res = INSTALLED.get_or_init(|| {
            match ctrlc::set_handler(move || {
                self.handle_signal();
            }) {
                Ok(()) | Err(ctrlc::Error::MultipleHandlers) => Ok(()),
                Err(err) => Err(err.to_string()),
            }
        });
        match res {
            Ok(()) => Ok(()),
            Err(msg) => Err(ctrlc::Error::System(io::Error::other(msg.clone()))),
        }
    }

    /// Updates terminal output flags used for safe `stderr` notices on signal arrival.
    pub fn configure_terminal(&self, policy: TerminalPolicy) {
        self.quiet.store(policy.quiet, Ordering::Release);
        self.color_enabled
            .store(policy.color_enabled, Ordering::Release);
        self.progress_enabled
            .store(policy.progress_enabled, Ordering::Release);
    }

    fn current_policy(&self) -> TerminalPolicy {
        let quiet = self.quiet.load(Ordering::Acquire);
        let progress_enabled = self.progress_enabled.load(Ordering::Acquire);
        let color_enabled = self.color_enabled.load(Ordering::Acquire);
        TerminalPolicy {
            stderr_is_tty: progress_enabled,
            stdout_is_tty: false,
            quiet,
            color_enabled,
            progress_enabled,
        }
    }

    /// Marks that a scan session is starting (`Idle -> Starting`) and returns an RAII guard.
    #[must_use]
    pub fn begin_starting_scan(&self) -> StartingScanGuard<'_> {
        let mut guard = self
            .active_scan
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = ActiveScanState::Starting;
        StartingScanGuard {
            controller: self,
            armed: true,
        }
    }

    /// Registers an active scan's cooperative pause hook (`-> Running`) and returns an RAII guard
    /// that resets state to `Idle` on drop.
    pub fn register_active_scan(
        &self,
        pause_requested: Arc<AtomicBool>,
        pause_fn: impl Fn() + Send + Sync + 'static,
    ) -> ActiveScanGuard<'_> {
        let mut guard = self
            .active_scan
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = ActiveScanState::Running(ActiveScanHooks {
            pause_requested,
            pause_fn: Box::new(pause_fn),
        });
        ActiveScanGuard { controller: self }
    }

    fn clear_if_starting(&self) {
        let mut guard = self
            .active_scan
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(*guard, ActiveScanState::Starting) {
            *guard = ActiveScanState::Idle;
        }
    }

    /// Clears the active scan hooks (`-> Idle`).
    pub fn clear_active_scan(&self) {
        let mut guard = self
            .active_scan
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = ActiveScanState::Idle;
    }

    /// Returns `true` if at least one `SIGINT`/`SIGTERM` has been observed.
    #[must_use]
    pub fn was_interrupted(&self) -> bool {
        self.signal_count.load(Ordering::Acquire) > 0
    }

    /// Returns the total number of signals observed so far.
    #[must_use]
    pub fn signal_count(&self) -> usize {
        self.signal_count.load(Ordering::Acquire)
    }

    /// Returns `true` if active scan hooks are currently registered (`Running`).
    #[must_use]
    pub fn has_active_scan(&self) -> bool {
        matches!(
            *self
                .active_scan
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            ActiveScanState::Running(_)
        )
    }

    /// Handles an incoming `SIGINT`/`SIGTERM` (safe to invoke from the `ctrlc` signal thread
    /// and directly from unit tests).
    pub fn handle_signal(&self) {
        let count = self.signal_count.fetch_add(1, Ordering::SeqCst) + 1;
        if count >= 2 {
            (self.force_exit)(130);
            return;
        }

        let is_scan_active = {
            let guard = self
                .active_scan
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match &*guard {
                ActiveScanState::Running(hooks) => {
                    hooks.pause_requested.store(true, Ordering::Release);
                    (hooks.pause_fn)();
                    true
                }
                ActiveScanState::Starting => true,
                ActiveScanState::Idle => false,
            }
        };

        let policy = self.current_policy();
        if !policy.quiet {
            let msg = if is_scan_active {
                "interrupt received: pausing scan cleanly (send signal again to force exit)"
            } else {
                "interrupt received: aborting with exit code 130"
            };
            let mut stderr = io::stderr().lock();
            write_signal_notice(&mut stderr, policy, msg);
        }

        if !is_scan_active {
            (self.force_exit)(130);
        }
    }
}

fn write_signal_notice(writer: &mut impl Write, policy: TerminalPolicy, msg: &str) {
    if policy.progress_enabled && policy.color_enabled {
        let _ = writeln!(writer, "\r\x1b[2K{msg}");
    } else if policy.progress_enabled {
        let _ = writeln!(writer, "\n{msg}");
    } else {
        let _ = writeln!(writer, "{msg}");
    }
    let _ = writer.flush();
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicI32;

    use super::*;

    #[test]
    fn signal_controller_first_signal_pauses_and_second_signal_forces_130() {
        let pause_calls = Arc::new(AtomicUsize::new(0));
        let force_exit_code = Arc::new(AtomicI32::new(0));
        let pause_flag = Arc::new(AtomicBool::new(false));

        let exit_ref = Arc::clone(&force_exit_code);
        let controller = SignalController::with_force_exit(move |code| {
            exit_ref.store(code, Ordering::SeqCst);
        });
        controller.configure_terminal(TerminalPolicy::resolve(false, false, true, false, false));

        let calls_ref = Arc::clone(&pause_calls);
        let guard = controller.register_active_scan(Arc::clone(&pause_flag), move || {
            calls_ref.fetch_add(1, Ordering::SeqCst);
        });

        // 1st signal -> invokes pause hook, does not force exit
        controller.handle_signal();
        assert!(controller.was_interrupted());
        assert_eq!(controller.signal_count(), 1);
        assert!(pause_flag.load(Ordering::Acquire));
        assert_eq!(pause_calls.load(Ordering::SeqCst), 1);
        assert_eq!(force_exit_code.load(Ordering::SeqCst), 0);

        // 2nd signal -> invokes force exit with 130
        controller.handle_signal();
        assert_eq!(controller.signal_count(), 2);
        assert_eq!(force_exit_code.load(Ordering::SeqCst), 130);

        drop(guard);
        assert!(!controller.has_active_scan());
    }

    #[test]
    fn install_global_handler_is_idempotent_in_process() {
        let global = SignalController::global();
        global.install_global_handler().expect("first install");
        global
            .install_global_handler()
            .expect("second install must ignore MultipleHandlers");
    }

    #[test]
    fn signal_controller_idle_first_signal_forces_130() {
        let force_exit_code = Arc::new(AtomicI32::new(0));
        let exit_ref = Arc::clone(&force_exit_code);
        let controller = SignalController::with_force_exit(move |code| {
            exit_ref.store(code, Ordering::SeqCst);
        });
        controller.configure_terminal(TerminalPolicy::resolve(false, false, true, false, false));

        controller.handle_signal();
        assert!(controller.was_interrupted());
        assert_eq!(force_exit_code.load(Ordering::SeqCst), 130);
    }

    #[test]
    fn signal_controller_starting_first_signal_does_not_force_exit() {
        let force_exit_code = Arc::new(AtomicI32::new(0));
        let exit_ref = Arc::clone(&force_exit_code);
        let controller = SignalController::with_force_exit(move |code| {
            exit_ref.store(code, Ordering::SeqCst);
        });
        controller.configure_terminal(TerminalPolicy::resolve(false, false, true, false, false));

        let starting_guard = controller.begin_starting_scan();
        controller.handle_signal();
        assert!(controller.was_interrupted());
        assert_eq!(force_exit_code.load(Ordering::SeqCst), 0);

        // 2nd signal during Starting still forces exit 130
        controller.handle_signal();
        assert_eq!(force_exit_code.load(Ordering::SeqCst), 130);
        drop(starting_guard);
    }

    #[test]
    fn signal_notice_starts_on_newline_when_progress_enabled_without_color() {
        let mut buf = Vec::new();
        write_signal_notice(
            &mut buf,
            TerminalPolicy::resolve(true, true, false, true, false),
            "interrupt received: pausing",
        );
        let out = String::from_utf8(buf).unwrap();
        assert!(out.starts_with('\n'), "expected leading newline: {out:?}");
        assert!(!out.contains("\x1b["), "NO_COLOR emitted ANSI: {out:?}");

        let mut tty_buf = Vec::new();
        write_signal_notice(
            &mut tty_buf,
            TerminalPolicy::resolve(true, true, false, false, false),
            "interrupt received: pausing",
        );
        let tty_out = String::from_utf8(tty_buf).unwrap();
        assert!(tty_out.starts_with("\r\x1b[2K"));
    }
}

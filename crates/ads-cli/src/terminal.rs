//! Terminal capability detection (`IsTerminal`, `NO_COLOR`, `--quiet`, `TERM=dumb`)
//! and non-intrusive `stderr` progress rendering for `angryscan`.

use std::ffi::OsStr;
use std::io::{self, IsTerminal, Write};

use ads_app::{ScanEvent, ScanProgressSnapshot};

/// Terminal output policy resolved from TTY detection, `--quiet`, `NO_COLOR`, and `TERM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TerminalPolicy {
    /// Whether `stderr` is attached to an interactive terminal.
    pub stderr_is_tty: bool,
    /// Whether `stdout` is attached to an interactive terminal.
    pub stdout_is_tty: bool,
    /// Whether `--quiet` was requested by the user.
    pub quiet: bool,
    /// Whether ANSI color/control sequences on `stderr` are allowed.
    pub color_enabled: bool,
    /// Whether single-line interactive progress updates on `stderr` are enabled.
    pub progress_enabled: bool,
}

impl TerminalPolicy {
    /// Detects terminal capabilities from current process streams and environment variables.
    #[must_use]
    pub fn detect(quiet: bool) -> Self {
        let stderr_is_tty = io::stderr().is_terminal();
        let stdout_is_tty = io::stdout().is_terminal();
        let no_color = no_color_env();
        let term_is_dumb = std::env::var_os("TERM").as_deref() == Some(OsStr::new("dumb"));
        Self::resolve(stderr_is_tty, stdout_is_tty, quiet, no_color, term_is_dumb)
    }

    /// Pure resolver for [`TerminalPolicy`] without reading global environment state.
    #[must_use]
    #[allow(clippy::fn_params_excessive_bools)]
    pub const fn resolve(
        stderr_is_tty: bool,
        stdout_is_tty: bool,
        quiet: bool,
        no_color: bool,
        term_is_dumb: bool,
    ) -> Self {
        let progress_enabled = stderr_is_tty && !quiet;
        let color_enabled = progress_enabled && !no_color && !term_is_dumb;
        Self {
            stderr_is_tty,
            stdout_is_tty,
            quiet,
            color_enabled,
            progress_enabled,
        }
    }
}

/// Returns `true` when the `NO_COLOR` environment variable is set to a non-empty value.
#[must_use]
pub fn no_color_env() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
}

/// Compact single-line `stderr` progress renderer that emits zero PII and zero `value_hmac`.
#[derive(Debug)]
pub struct ProgressRenderer<W: Write> {
    policy: TerminalPolicy,
    writer: W,
    last_len: usize,
    active: bool,
}

impl<W: Write> ProgressRenderer<W> {
    /// Creates a new progress renderer over `writer` honoring `policy`.
    #[must_use]
    pub fn new(policy: TerminalPolicy, writer: W) -> Self {
        Self {
            policy,
            writer,
            last_len: 0,
            active: false,
        }
    }

    /// Formats and renders a single progress update line if `progress_enabled` is true.
    pub fn render(&mut self, snapshot: &ScanProgressSnapshot, findings_indexed: u64) {
        if !self.policy.progress_enabled {
            return;
        }
        let line = format_progress_line(snapshot, findings_indexed);
        if self.policy.color_enabled {
            let _ = write!(self.writer, "\r\x1b[2K{line}");
        } else {
            let pad = self.last_len.saturating_sub(line.len());
            let _ = write!(self.writer, "\r{line}{}", " ".repeat(pad));
        }
        let _ = self.writer.flush();
        self.last_len = line.len();
        self.active = true;
    }

    /// Clears any active single-line progress display before final output is printed.
    pub fn clear(&mut self) {
        if !self.policy.progress_enabled || !self.active {
            return;
        }
        if self.policy.color_enabled {
            let _ = write!(self.writer, "\r\x1b[2K");
        } else {
            let _ = write!(self.writer, "\r{}\r", " ".repeat(self.last_len));
        }
        let _ = self.writer.flush();
        self.last_len = 0;
        self.active = false;
    }

    /// Returns the underlying writer (primarily for tests).
    #[must_use]
    pub fn into_inner(self) -> W {
        self.writer
    }
}

/// Formats a compact single-line progress status with zero PII and zero `value_hmac`.
#[must_use]
pub fn format_progress_line(snapshot: &ScanProgressSnapshot, findings_indexed: u64) -> String {
    let ratio = if snapshot.byte_progress_ratio.is_finite() {
        snapshot.byte_progress_ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let pct = ratio * 100.0;
    let done = snapshot.stats.terminal_selected_count();
    let total = snapshot.stats.selected_for_scan.count;
    let errors = snapshot.stats.errored_during_scan.count;
    format!(
        "[scan] {pct:5.1}% | objects {done}/{total} | findings {findings_indexed} | errors {errors}"
    )
}

/// Consumes push [`ScanEvent`] updates from `events` until a terminal event or channel close,
/// rendering progress to `stderr` when `policy.progress_enabled` is true.
pub fn consume_scan_events<I>(events: I, policy: TerminalPolicy)
where
    I: IntoIterator<Item = ScanEvent>,
{
    let mut renderer = ProgressRenderer::new(policy, io::stderr());
    let mut last_snapshot = ScanProgressSnapshot::default();
    let mut last_findings = 0u64;

    for event in events {
        match event {
            ScanEvent::Started { .. } => {}
            ScanEvent::ProgressTick { snapshot, .. } => {
                last_snapshot = snapshot;
                renderer.render(&last_snapshot, last_findings);
            }
            ScanEvent::IndexUpdated {
                findings_indexed, ..
            } => {
                last_findings = findings_indexed;
                renderer.render(&last_snapshot, last_findings);
            }
            ScanEvent::Paused { .. }
            | ScanEvent::Completed { .. }
            | ScanEvent::Cancelled { .. }
            | ScanEvent::Failed { .. } => {
                break;
            }
        }
    }

    renderer.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use ads_app::DiscoveryStats;

    #[test]
    fn terminal_policy_matrix_respects_tty_quiet_no_color_and_dumb_term() {
        // TTY, not quiet, color allowed
        let tty = TerminalPolicy::resolve(true, true, false, false, false);
        assert!(tty.stderr_is_tty);
        assert!(tty.progress_enabled);
        assert!(tty.color_enabled);

        // Non-TTY disables both progress and color
        let non_tty = TerminalPolicy::resolve(false, false, false, false, false);
        assert!(!non_tty.stderr_is_tty);
        assert!(!non_tty.progress_enabled);
        assert!(!non_tty.color_enabled);

        // --quiet disables both progress and color even on TTY
        let quiet = TerminalPolicy::resolve(true, true, true, false, false);
        assert!(!quiet.progress_enabled);
        assert!(!quiet.color_enabled);

        // NO_COLOR disables color on TTY while keeping non-ANSI progress
        let no_color = TerminalPolicy::resolve(true, true, false, true, false);
        assert!(no_color.progress_enabled);
        assert!(!no_color.color_enabled);

        // TERM=dumb disables color on TTY
        let dumb = TerminalPolicy::resolve(true, true, false, false, true);
        assert!(dumb.progress_enabled);
        assert!(!dumb.color_enabled);
    }

    #[test]
    fn progress_renderer_emits_no_ansi_or_cr_when_disabled_and_no_ansi_under_no_color() {
        let mut stats = DiscoveryStats::default();
        stats.selected_for_scan.count = 10;
        stats.selected_for_scan.bytes = 1000;
        stats.completed_scanned.count = 5;
        stats.completed_scanned.bytes = 500;
        let snap = ScanProgressSnapshot {
            stats,
            active_objects: Vec::new(),
            byte_progress_ratio: 0.5,
        };

        // Non-TTY: zero bytes emitted
        let mut non_tty_renderer = ProgressRenderer::new(
            TerminalPolicy::resolve(false, false, false, false, false),
            Vec::<u8>::new(),
        );
        non_tty_renderer.render(&snap, 3);
        non_tty_renderer.clear();
        assert_eq!(non_tty_renderer.into_inner(), Vec::<u8>::new());

        // --quiet: zero bytes emitted
        let mut quiet_renderer = ProgressRenderer::new(
            TerminalPolicy::resolve(true, true, true, false, false),
            Vec::<u8>::new(),
        );
        quiet_renderer.render(&snap, 3);
        quiet_renderer.clear();
        assert_eq!(quiet_renderer.into_inner(), Vec::<u8>::new());

        // TTY + NO_COLOR: renders progress with \r, zero ANSI \x1b[
        let mut no_color_renderer = ProgressRenderer::new(
            TerminalPolicy::resolve(true, true, false, true, false),
            Vec::<u8>::new(),
        );
        no_color_renderer.render(&snap, 3);
        no_color_renderer.clear();
        let out = String::from_utf8(no_color_renderer.into_inner()).unwrap();
        assert!(out.contains("50.0%"));
        assert!(out.contains("objects 5/10"));
        assert!(!out.contains("\x1b["), "NO_COLOR emitted ANSI: {out:?}");

        // Full TTY: uses \r\x1b[2K
        let mut tty_renderer = ProgressRenderer::new(
            TerminalPolicy::resolve(true, true, false, false, false),
            Vec::<u8>::new(),
        );
        tty_renderer.render(&snap, 3);
        tty_renderer.clear();
        let tty_out = String::from_utf8(tty_renderer.into_inner()).unwrap();
        assert!(tty_out.contains("\r\x1b[2K"));
        assert!(tty_out.contains("findings 3"));
    }

    #[test]
    fn format_progress_line_guards_non_finite_ratio() {
        let mut snap = ScanProgressSnapshot {
            byte_progress_ratio: f64::NAN,
            ..ScanProgressSnapshot::default()
        };
        let line_nan = format_progress_line(&snap, 0);
        assert!(
            line_nan.contains("  0.0%"),
            "expected 0.0% for NaN, got: {line_nan}"
        );

        snap.byte_progress_ratio = f64::INFINITY;
        let line_inf = format_progress_line(&snap, 0);
        assert!(
            line_inf.contains("  0.0%"),
            "expected 0.0% for +inf, got: {line_inf}"
        );
    }
}

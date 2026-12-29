//! Push telemetry subscriber registry and non-busy-looping observer thread.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ads_sink::{ScanProgressSnapshot, TelemetryTracker};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, select};

use super::types::{EMA_ALPHA, ScanEvent, sanitize_non_negative_rate};

pub(super) const EVENT_CHANNEL_CAPACITY: usize = 64;
pub(super) const ELAPSED_MS_PENDING: u64 = u64::MAX;

pub(super) fn elapsed_ms_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis())
        .unwrap_or(ELAPSED_MS_PENDING - 1)
        .min(ELAPSED_MS_PENDING - 1)
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ThroughputSample {
    pub(super) bytes_per_sec: f64,
    pub(super) files_per_sec: f64,
    pub(super) eta_secs: Option<f64>,
}

#[allow(clippy::cast_precision_loss)]
pub(super) fn compute_eta_secs(
    discovery_finished: bool,
    total_bytes: u64,
    done_bytes: u128,
    bytes_per_sec: f64,
) -> Option<f64> {
    if !discovery_finished || total_bytes == 0 {
        return None;
    }
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return None;
    }
    let remaining = u128::from(total_bytes).saturating_sub(done_bytes);
    if remaining == 0 {
        return Some(0.0);
    }
    let eta = (remaining as f64) / bytes_per_sec;
    if eta.is_finite() && eta >= 0.0 {
        Some(eta)
    } else {
        None
    }
}

fn snapshot_done_bytes(snapshot: &ScanProgressSnapshot) -> u128 {
    let active_bytes: u128 = snapshot
        .active_objects
        .iter()
        .map(|obj| {
            if obj.total_bytes > 0 {
                u128::from(obj.scanned_bytes.min(obj.total_bytes))
            } else {
                u128::from(obj.scanned_bytes)
            }
        })
        .sum();
    snapshot
        .stats
        .terminal_selected_bytes()
        .saturating_add(active_bytes)
}

/// Stateful exponential moving average (`alpha = 0.25`) throughput calculator.
pub(super) struct EmaThroughputTracker {
    prev_epoch_bytes: u128,
    prev_files: u64,
    prev_instant: Instant,
    ema_bytes_per_sec: Option<f64>,
    ema_files_per_sec: Option<f64>,
}

impl EmaThroughputTracker {
    pub(super) fn from_snapshot(
        snapshot: &ScanProgressSnapshot,
        prior_epoch_bytes: u64,
        now: Instant,
    ) -> Self {
        let initial_epoch_bytes =
            snapshot_done_bytes(snapshot).saturating_sub(u128::from(prior_epoch_bytes));
        Self {
            prev_epoch_bytes: initial_epoch_bytes,
            prev_files: snapshot.stats.terminal_selected_count(),
            prev_instant: now,
            ema_bytes_per_sec: None,
            ema_files_per_sec: None,
        }
    }

    pub(super) fn record_delta(
        &mut self,
        delta_bytes: f64,
        delta_files: f64,
        dt_secs: f64,
    ) -> (f64, f64) {
        if dt_secs.is_finite() && dt_secs > 0.0 {
            if delta_bytes.is_finite() && delta_bytes >= 0.0 {
                let inst_bps = delta_bytes / dt_secs;
                if inst_bps.is_finite() && inst_bps >= 0.0 {
                    self.ema_bytes_per_sec = Some(match self.ema_bytes_per_sec {
                        None => inst_bps,
                        Some(prev) => EMA_ALPHA * inst_bps + (1.0 - EMA_ALPHA) * prev,
                    });
                }
            }
            if delta_files.is_finite() && delta_files >= 0.0 {
                let inst_fps = delta_files / dt_secs;
                if inst_fps.is_finite() && inst_fps >= 0.0 {
                    self.ema_files_per_sec = Some(match self.ema_files_per_sec {
                        None => inst_fps,
                        Some(prev) => EMA_ALPHA * inst_fps + (1.0 - EMA_ALPHA) * prev,
                    });
                }
            }
        }
        (
            sanitize_non_negative_rate(self.ema_bytes_per_sec.unwrap_or(0.0)),
            sanitize_non_negative_rate(self.ema_files_per_sec.unwrap_or(0.0)),
        )
    }

    #[allow(clippy::cast_precision_loss)]
    pub(super) fn update_from_snapshot(
        &mut self,
        snapshot: &ScanProgressSnapshot,
        prior_epoch_bytes: u64,
        now: Instant,
    ) -> ThroughputSample {
        let done_bytes = snapshot_done_bytes(snapshot);
        let epoch_done_bytes = done_bytes.saturating_sub(u128::from(prior_epoch_bytes));
        let done_files = snapshot.stats.terminal_selected_count();
        let dt_secs = now
            .saturating_duration_since(self.prev_instant)
            .as_secs_f64();

        let (bytes_per_sec, files_per_sec) = if dt_secs.is_finite() && dt_secs > 0.0 {
            let delta_bytes = epoch_done_bytes.saturating_sub(self.prev_epoch_bytes) as f64;
            let delta_files = done_files.saturating_sub(self.prev_files) as f64;
            self.prev_epoch_bytes = self.prev_epoch_bytes.max(epoch_done_bytes);
            self.prev_files = self.prev_files.max(done_files);
            self.prev_instant = now;
            self.record_delta(delta_bytes, delta_files, dt_secs)
        } else {
            (
                sanitize_non_negative_rate(self.ema_bytes_per_sec.unwrap_or(0.0)),
                sanitize_non_negative_rate(self.ema_files_per_sec.unwrap_or(0.0)),
            )
        };

        let eta_secs = compute_eta_secs(
            snapshot.stats.discovery_finished,
            snapshot.stats.selected_for_scan.bytes,
            done_bytes,
            bytes_per_sec,
        );

        ThroughputSample {
            bytes_per_sec,
            files_per_sec,
            eta_secs,
        }
    }
}

pub(super) struct EventSubscribers {
    pub(super) started_event: Option<ScanEvent>,
    pub(super) terminal_event: Option<ScanEvent>,
    pub(super) senders: Vec<Sender<ScanEvent>>,
    pub(super) started_instant: Instant,
    pub(super) finished_elapsed_ms: Arc<AtomicU64>,
    pub(super) last_bytes_per_sec: f64,
    pub(super) last_files_per_sec: f64,
    pub(super) last_eta_secs: Option<f64>,
}

impl EventSubscribers {
    pub(super) fn send_non_terminal(&mut self, event: &ScanEvent) {
        self.senders.retain(|tx| {
            let cap = tx.capacity().unwrap_or(EVENT_CHANNEL_CAPACITY);
            // Always reserve 1 slot so terminal event delivery is guaranteed without blocking.
            if tx.len().saturating_add(1) >= cap {
                return true;
            }
            match tx.try_send(event.clone()) {
                Ok(()) | Err(crossbeam_channel::TrySendError::Full(_)) => true,
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => false,
            }
        });
    }

    pub(super) fn finish(&mut self, terminal: &ScanEvent) {
        let elapsed_ms = elapsed_ms_since(self.started_instant);
        let _ = self.finished_elapsed_ms.compare_exchange(
            ELAPSED_MS_PENDING,
            elapsed_ms,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.terminal_event = Some(terminal.clone());
        for tx in self.senders.drain(..) {
            let _ = tx.try_send(terminal.clone());
        }
    }
}

pub(super) struct ObserverArgs<'a> {
    pub(super) scan_ulid: Option<String>,
    pub(super) done_rx: &'a Receiver<ScanEvent>,
    pub(super) wake_rx: &'a Receiver<()>,
    pub(super) initial_generation: u64,
    pub(super) tick_interval: Duration,
    pub(super) telemetry: &'a TelemetryTracker,
    pub(super) store: Option<&'a ads_store::ScanStore>,
    pub(super) events: &'a Mutex<EventSubscribers>,
}

#[allow(clippy::too_many_lines)]
pub(super) fn run_event_observer(args: ObserverArgs<'_>) {
    let ObserverArgs {
        scan_ulid,
        done_rx,
        wake_rx,
        initial_generation,
        tick_interval,
        telemetry,
        store,
        events,
    } = args;
    let mut last_generation = initial_generation;
    let (initial_snap, initial_prior) = telemetry.snapshot_with_prior_epoch_bytes();
    let mut throughput =
        EmaThroughputTracker::from_snapshot(&initial_snap, initial_prior, Instant::now());
    let mut wake_open = true;

    loop {
        if wake_open {
            select! {
                recv(done_rx) -> msg => {
                    if finish_from_done_msg(
                        msg,
                        scan_ulid.clone(),
                        telemetry,
                        store,
                        &mut last_generation,
                        &mut throughput,
                        events,
                    ) {
                        break;
                    }
                }
                recv(wake_rx) -> msg => {
                    match msg {
                        Ok(()) => {
                            let final_msg = done_rx.recv();
                            let _ = finish_from_done_msg(
                                final_msg,
                                scan_ulid,
                                telemetry,
                                store,
                                &mut last_generation,
                                &mut throughput,
                                events,
                            );
                            break;
                        }
                        Err(_) => {
                            wake_open = false;
                        }
                    }
                }
                default(tick_interval) => {
                    emit_tick_and_index(
                        telemetry,
                        store,
                        &mut last_generation,
                        &mut throughput,
                        events,
                    );
                }
            }
        } else {
            match done_rx.recv_timeout(tick_interval) {
                Err(RecvTimeoutError::Timeout) => {
                    emit_tick_and_index(
                        telemetry,
                        store,
                        &mut last_generation,
                        &mut throughput,
                        events,
                    );
                }
                Ok(terminal_event) => {
                    let _ = finish_from_done_msg(
                        Ok(terminal_event),
                        scan_ulid,
                        telemetry,
                        store,
                        &mut last_generation,
                        &mut throughput,
                        events,
                    );
                    break;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let _ = finish_from_done_msg(
                        Err(crossbeam_channel::RecvError),
                        scan_ulid,
                        telemetry,
                        store,
                        &mut last_generation,
                        &mut throughput,
                        events,
                    );
                    break;
                }
            }
        }
    }
}

fn finish_from_done_msg(
    msg: Result<ScanEvent, crossbeam_channel::RecvError>,
    scan_ulid: Option<String>,
    telemetry: &TelemetryTracker,
    store: Option<&ads_store::ScanStore>,
    last_generation: &mut u64,
    throughput: &mut EmaThroughputTracker,
    events: &Mutex<EventSubscribers>,
) -> bool {
    if let Ok(terminal_event) = msg {
        emit_tick_and_index(telemetry, store, last_generation, throughput, events);
        let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.finish(&terminal_event);
        true
    } else {
        let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.finish(&ScanEvent::Failed {
            scan_ulid,
            error: String::from("scan coordinator thread panicked"),
        });
        true
    }
}

fn emit_tick_and_index(
    telemetry: &TelemetryTracker,
    store: Option<&ads_store::ScanStore>,
    last_generation: &mut u64,
    throughput: &mut EmaThroughputTracker,
    events: &Mutex<EventSubscribers>,
) {
    let (snapshot, prior_epoch_bytes) = telemetry.snapshot_with_prior_epoch_bytes();
    let sample = throughput.update_from_snapshot(&snapshot, prior_epoch_bytes, Instant::now());
    let snap_event = ScanEvent::ProgressTick {
        snapshot,
        bytes_per_sec: sample.bytes_per_sec,
        files_per_sec: sample.files_per_sec,
        eta_secs: sample.eta_secs,
    };
    let index_event = store.and_then(|s| {
        let index_snap = s.live_index_snapshot();
        if index_snap.generation > *last_generation {
            *last_generation = index_snap.generation;
            let summary = s.scan_summary();
            Some(ScanEvent::IndexUpdated {
                generation: index_snap.generation,
                objects_indexed: u64::from(index_snap.total_rows),
                findings_indexed: summary.total_occurrences,
            })
        } else {
            None
        }
    });

    let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
    guard.last_bytes_per_sec = sample.bytes_per_sec;
    guard.last_files_per_sec = sample.files_per_sec;
    guard.last_eta_secs = sample.eta_secs;
    guard.send_non_terminal(&snap_event);
    if let Some(idx_ev) = index_event {
        guard.send_non_terminal(&idx_ev);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use crossbeam_channel::bounded;

    use super::*;

    #[test]
    fn observer_emits_failed_event_when_coordinator_channel_disconnects() {
        let finished_elapsed_ms = Arc::new(AtomicU64::new(ELAPSED_MS_PENDING));
        let events = Arc::new(Mutex::new(EventSubscribers {
            started_event: Some(ScanEvent::Started {
                scan_ulid: Some(String::from("scan-panic-test")),
                epoch: 0,
            }),
            terminal_event: None,
            senders: Vec::new(),
            started_instant: Instant::now(),
            finished_elapsed_ms: Arc::clone(&finished_elapsed_ms),
            last_bytes_per_sec: 0.0,
            last_files_per_sec: 0.0,
            last_eta_secs: None,
        }));
        let (sub_tx, sub_rx) = bounded(16);
        {
            let mut guard = events.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(started) = &guard.started_event {
                let _ = sub_tx.try_send(started.clone());
            }
            guard.senders.push(sub_tx);
        }

        let (done_tx, done_rx) = bounded::<ScanEvent>(1);
        let (_wake_tx, wake_rx) = bounded::<()>(1);
        let telemetry = Arc::new(TelemetryTracker::new());
        let events_bg = Arc::clone(&events);
        let observer = thread::spawn(move || {
            run_event_observer(ObserverArgs {
                scan_ulid: Some(String::from("scan-panic-test")),
                done_rx: &done_rx,
                wake_rx: &wake_rx,
                initial_generation: 0,
                tick_interval: Duration::from_millis(20),
                telemetry: &telemetry,
                store: None,
                events: &events_bg,
            });
        });

        drop(done_tx);
        observer.join().expect("observer join");

        let received: Vec<ScanEvent> = sub_rx.try_iter().collect();
        assert!(matches!(received.first(), Some(ScanEvent::Started { .. })));
        assert!(matches!(
            received.last(),
            Some(ScanEvent::Failed { scan_ulid: Some(id), error })
            if id == "scan-panic-test" && error.contains("panicked")
        ));
        assert_ne!(
            finished_elapsed_ms.load(Ordering::Acquire),
            ELAPSED_MS_PENDING
        );
    }

    #[test]
    fn event_subscribers_finish_freezes_elapsed_ms_on_first_terminal_event() {
        let finished_elapsed_ms = Arc::new(AtomicU64::new(ELAPSED_MS_PENDING));
        let mut subscribers = EventSubscribers {
            started_event: None,
            terminal_event: None,
            senders: Vec::new(),
            started_instant: Instant::now(),
            finished_elapsed_ms: Arc::clone(&finished_elapsed_ms),
            last_bytes_per_sec: 0.0,
            last_files_per_sec: 0.0,
            last_eta_secs: None,
        };
        assert_eq!(
            finished_elapsed_ms.load(Ordering::Acquire),
            ELAPSED_MS_PENDING
        );

        thread::sleep(Duration::from_millis(15));
        subscribers.finish(&ScanEvent::Cancelled {
            scan_ulid: Some(String::from("scan-freeze-test")),
        });
        let first_frozen = finished_elapsed_ms.load(Ordering::Acquire);
        assert_ne!(first_frozen, ELAPSED_MS_PENDING);

        thread::sleep(Duration::from_millis(25));
        subscribers.finish(&ScanEvent::Failed {
            scan_ulid: Some(String::from("scan-freeze-test")),
            error: String::from("second terminal event"),
        });
        assert_eq!(
            finished_elapsed_ms.load(Ordering::Acquire),
            first_frozen,
            "finished_elapsed_ms must remain frozen after first finish()"
        );
    }

    #[test]
    fn ema_throughput_alpha_0_25_math_dt_zero_non_finite_and_resume_reset() {
        let t0 = Instant::now();
        let mut tracker =
            EmaThroughputTracker::from_snapshot(&ScanProgressSnapshot::default(), 0, t0);

        // First valid sample initializes EMA directly to instantaneous rate.
        let (bps1, fps1) = tracker.record_delta(1_000.0, 10.0, 2.0);
        assert!((bps1 - 500.0).abs() < 1e-9);
        assert!((fps1 - 5.0).abs() < 1e-9);

        // Second valid sample applies alpha = 0.25: 0.25 * inst + 0.75 * prev.
        // inst_bps = 900 / 1 = 900 => 0.25 * 900 + 0.75 * 500 = 225 + 375 = 600
        // inst_fps = 13 / 1 = 13 => 0.25 * 13 + 0.75 * 5 = 3.25 + 3.75 = 7.0
        let (bps2, fps2) = tracker.record_delta(900.0, 13.0, 1.0);
        assert!((bps2 - 600.0).abs() < 1e-9);
        assert!((fps2 - 7.0).abs() < 1e-9);

        // dt == 0, negative dt, NaN, Inf must NOT divide by zero or corrupt prior EMA.
        for bad_dt in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let (bps, fps) = tracker.record_delta(10_000.0, 50.0, bad_dt);
            assert!((bps - 600.0).abs() < 1e-9);
            assert!((fps - 7.0).abs() < 1e-9);
        }
        for bad_delta in [-100.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let (bps, fps) = tracker.record_delta(bad_delta, bad_delta, 1.0);
            assert!((bps - 600.0).abs() < 1e-9);
            assert!((fps - 7.0).abs() < 1e-9);
        }

        // ETA edge cases.
        assert_eq!(compute_eta_secs(false, 10_000, 1_000, 500.0), None);
        assert_eq!(compute_eta_secs(true, 0, 0, 500.0), None);
        assert_eq!(compute_eta_secs(true, 10_000, 1_000, 0.0), None);
        assert_eq!(compute_eta_secs(true, 10_000, 1_000, -10.0), None);
        assert_eq!(compute_eta_secs(true, 10_000, 1_000, f64::NAN), None);
        assert_eq!(compute_eta_secs(true, 10_000, 1_000, f64::INFINITY), None);
        assert_eq!(compute_eta_secs(true, 10_000, 10_000, 500.0), Some(0.0));
        let eta = compute_eta_secs(true, 10_000, 4_000, 600.0).expect("valid eta");
        assert!((eta - 10.0).abs() < 1e-9);

        // Resume via TelemetryTracker::start_resumed_active_object_handle with raw URI containing
        // credentials & query params (sanitized vs raw mismatch does not affect offset) AND
        // completion between ticks before observer sees active_objects:
        // 1) Active giant file with watermark_byte = 50_000 + 400 newly scanned bytes.
        let t_resume = t0 + Duration::from_secs(10);
        let telemetry = TelemetryTracker::new();
        telemetry.record_selected(100_000);
        telemetry.mark_discovery_finished();
        let (init_snap, init_prior) = telemetry.snapshot_with_prior_epoch_bytes();
        let mut resumed_tracker =
            EmaThroughputTracker::from_snapshot(&init_snap, init_prior, t_resume);

        let handle = telemetry.start_resumed_active_object_handle(
            1,
            "https://user:secret@s3.internal/bucket/giant.bin?token=abc#frag",
            100_000,
            0,
            50_000,
            50_000,
        );
        handle.add_scanned_bytes(400);
        let (snap_active, prior_active) = telemetry.snapshot_with_prior_epoch_bytes();
        let sample = resumed_tracker.update_from_snapshot(
            &snap_active,
            prior_active,
            t_resume + Duration::from_secs(2),
        );
        // Only delta = 400 newly scanned bytes / 2s = 200 B/s (zero spike from 50_000 watermark!).
        assert!((sample.bytes_per_sec - 200.0).abs() < 1e-9);
        assert_eq!(sample.files_per_sec, 0.0);
        // Remaining = 100_000 - 50_400 = 49_600 / 200 = 248.0 s.
        assert!((sample.eta_secs.expect("eta") - 248.0).abs() < 1e-9);

        // 2) Giant file completes -> prior_epoch_bytes (50_000) stays subtracted in TelemetryTracker.
        telemetry.finish_object(1, ads_sink::ObjectStatus::Affected, 100_000);
        let (snap_done, prior_done) = telemetry.snapshot_with_prior_epoch_bytes();
        let sample_done = resumed_tracker.update_from_snapshot(
            &snap_done,
            prior_done,
            t_resume + Duration::from_secs(102),
        );
        // inst_bps = 49_600 / 100 = 496 => ema = 0.25 * 496 + 0.75 * 200 = 274 B/s.
        assert!((sample_done.bytes_per_sec - 274.0).abs() < 1e-9);
        assert_eq!(sample_done.eta_secs, Some(0.0));

        // 3) Giant file starts AND finishes entirely between two observer ticks (never seen active):
        let telemetry_fast = TelemetryTracker::new();
        telemetry_fast.record_selected(100_000);
        telemetry_fast.mark_discovery_finished();
        let (fast_init_snap, fast_init_prior) = telemetry_fast.snapshot_with_prior_epoch_bytes();
        let mut fast_tracker =
            EmaThroughputTracker::from_snapshot(&fast_init_snap, fast_init_prior, t_resume);

        let fast_handle = telemetry_fast.start_resumed_active_object_handle(
            2,
            "s3://user:pw@bucket/fast_giant.bin?sig=xyz",
            100_000,
            0,
            90_000,
            90_000,
        );
        fast_handle.add_scanned_bytes(10_000);
        telemetry_fast.finish_object(2, ads_sink::ObjectStatus::Clean, 100_000);

        let (fast_snap, fast_prior) = telemetry_fast.snapshot_with_prior_epoch_bytes();
        assert_eq!(fast_snap.active_objects.len(), 0);
        let fast_sample = fast_tracker.update_from_snapshot(
            &fast_snap,
            fast_prior,
            t_resume + Duration::from_secs(5),
        );
        // Only the 10_000 bytes scanned in this epoch count -> 10_000 / 5s = 2_000 B/s (NOT 20_000 B/s!).
        assert!((fast_sample.bytes_per_sec - 2_000.0).abs() < 1e-9);
        assert_eq!(fast_sample.eta_secs, Some(0.0));
    }
}

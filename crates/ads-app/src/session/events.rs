//! Push telemetry subscriber registry and non-busy-looping observer thread.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ads_sink::TelemetryTracker;
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, select};

use super::types::ScanEvent;

pub(super) const EVENT_CHANNEL_CAPACITY: usize = 64;
pub(super) const ELAPSED_MS_PENDING: u64 = u64::MAX;

pub(super) fn elapsed_ms_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis())
        .unwrap_or(ELAPSED_MS_PENDING - 1)
        .min(ELAPSED_MS_PENDING - 1)
}

pub(super) struct EventSubscribers {
    pub(super) started_event: Option<ScanEvent>,
    pub(super) terminal_event: Option<ScanEvent>,
    pub(super) senders: Vec<Sender<ScanEvent>>,
    pub(super) started_instant: Instant,
    pub(super) finished_elapsed_ms: Arc<AtomicU64>,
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
                    emit_tick_and_index(telemetry, store, &mut last_generation, events);
                }
            }
        } else {
            match done_rx.recv_timeout(tick_interval) {
                Err(RecvTimeoutError::Timeout) => {
                    emit_tick_and_index(telemetry, store, &mut last_generation, events);
                }
                Ok(terminal_event) => {
                    let _ = finish_from_done_msg(
                        Ok(terminal_event),
                        scan_ulid,
                        telemetry,
                        store,
                        &mut last_generation,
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
    events: &Mutex<EventSubscribers>,
) -> bool {
    if let Ok(terminal_event) = msg {
        emit_tick_and_index(telemetry, store, last_generation, events);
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
    events: &Mutex<EventSubscribers>,
) {
    let snap_event = ScanEvent::ProgressTick(telemetry.snapshot());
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
}

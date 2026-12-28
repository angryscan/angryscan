//! Zero-double-count transactional emitter for tiered extractor escalation.

use std::fmt;

use ads_sink::{ActiveObjectHandle, StructuralUnit};
use ads_types::ObjectFlags;

use crate::contracts::{ExtractError, ExtractEvent, OwnedRecordField};

/// Downstream consumer receiving committed [`ExtractEvent`] items and post-commit rollback signals.
pub trait ExtractSink {
    /// Processes a single committed [`ExtractEvent`].
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError>;

    /// Processes a committed borrowed slice of [`OwnedRecordField`] items without transferring
    /// ownership of the outer vector or per-column buffers, allowing tabular extractors to reuse
    /// row buffers across rows.
    fn on_record_batch_slice(&mut self, fields: &[OwnedRecordField]) -> Result<(), ExtractError> {
        self.on_event(ExtractEvent::RecordBatch {
            fields: fields.to_vec(),
        })
    }

    /// Rolls back staged findings/state for the current object when an escalation occurs
    /// after [`AttemptEmitter::mark_committed`] was already called.
    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        Ok(())
    }

    /// Receives per-object [`ObjectFlags`] emitted for the current extraction attempt.
    fn on_object_flags(&mut self, _flags: ObjectFlags) -> Result<(), ExtractError> {
        Ok(())
    }

    /// Marks the start of a nested container child extraction attempt (`depth > 0`).
    fn begin_child_attempt(&mut self) {}

    /// Rolls back staged state produced by the active child attempt (`depth > 0`)
    /// without discarding previously committed sibling entries or root state.
    fn rollback_child_attempt(&mut self) {}

    /// Commits the active child attempt (`depth > 0`) into the parent/root staged state.
    fn commit_child_attempt(&mut self) {}
}

/// Transactional event emitter guarding downstream sinks and live progress against double counting.
///
/// Until [`AttemptEmitter::mark_committed`] is called, all emitted events and progress deltas
/// are buffered locally. If the extractor returns [`crate::ExtractOutcome::Escalate`], the
/// buffered state is dropped without touching [`ExtractSink`] or [`ActiveObjectHandle`].
/// If escalation occurs *after* `mark_committed()`, [`AttemptEmitter::discard`] invokes
/// [`ExtractSink::on_discard_committed`] and resets [`ActiveObjectHandle`] back to zero.
pub struct AttemptEmitter<'a> {
    sink: &'a mut dyn ExtractSink,
    active_handle: Option<ActiveObjectHandle>,
    committed: bool,
    buffered_events: Vec<ExtractEvent<'static>>,
    buffered_scanned_bytes: u64,
    buffered_structural: Option<(StructuralUnit, u64, Option<u64>)>,
    buffered_object_flags: ObjectFlags,
    committed_event_count: u64,
    had_sink_error: bool,
}

impl<'a> AttemptEmitter<'a> {
    /// Creates a fresh uncommitted [`AttemptEmitter`] bound to `sink` and an optional `active_handle`.
    #[must_use]
    pub fn new(sink: &'a mut dyn ExtractSink, active_handle: Option<ActiveObjectHandle>) -> Self {
        Self {
            sink,
            active_handle,
            committed: false,
            buffered_events: Vec::new(),
            buffered_scanned_bytes: 0,
            buffered_structural: None,
            buffered_object_flags: ObjectFlags::EMPTY,
            committed_event_count: 0,
            had_sink_error: false,
        }
    }

    /// Returns `true` if [`AttemptEmitter::mark_committed`] has been called for the active attempt.
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        self.committed
    }

    /// Returns `true` if the downstream [`ExtractSink`] returned an error during this attempt.
    #[must_use]
    pub const fn had_sink_error(&self) -> bool {
        self.had_sink_error
    }

    /// Returns the number of non-progress events currently buffered awaiting commit.
    #[must_use]
    pub fn buffered_event_count(&self) -> usize {
        self.buffered_events.len()
    }

    /// Returns the byte progress delta currently buffered awaiting commit.
    #[must_use]
    pub const fn buffered_scanned_bytes(&self) -> u64 {
        self.buffered_scanned_bytes
    }

    /// Returns the number of events delivered to the downstream [`ExtractSink`] so far.
    #[must_use]
    pub const fn committed_event_count(&self) -> u64 {
        self.committed_event_count
    }

    /// Emits an [`ExtractEvent`], buffering locally before commit or streaming directly after commit.
    pub fn emit(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        if !self.committed {
            match event {
                ExtractEvent::Progress {
                    scanned_bytes_delta,
                    structural,
                } => {
                    self.buffered_scanned_bytes = self
                        .buffered_scanned_bytes
                        .saturating_add(scanned_bytes_delta);
                    if let Some(s) = structural {
                        self.buffered_structural = Some(s);
                    }
                }
                other => {
                    self.buffered_events.push(other.into_owned());
                }
            }
            return Ok(());
        }

        self.dispatch_committed(event)
    }

    /// Emits a borrowed slice of [`OwnedRecordField`] items, buffering an owned copy prior to
    /// [`AttemptEmitter::mark_committed`] and streaming directly with zero clones once committed.
    pub fn emit_record_batch_slice(
        &mut self,
        fields: &[OwnedRecordField],
    ) -> Result<(), ExtractError> {
        if !self.committed {
            self.buffered_events.push(ExtractEvent::RecordBatch {
                fields: fields.to_vec(),
            });
            return Ok(());
        }
        if let Err(err) = self.sink.on_record_batch_slice(fields) {
            self.had_sink_error = true;
            return Err(err);
        }
        self.committed_event_count = self.committed_event_count.saturating_add(1);
        Ok(())
    }

    /// Emits per-object [`ObjectFlags`], buffering locally prior to
    /// [`AttemptEmitter::mark_committed`] and delivering immediately once committed.
    pub fn emit_object_flags(&mut self, flags: ObjectFlags) -> Result<(), ExtractError> {
        if flags.is_empty() {
            return Ok(());
        }
        if !self.committed {
            self.buffered_object_flags.insert(flags);
            return Ok(());
        }
        if let Err(err) = self.sink.on_object_flags(flags) {
            self.had_sink_error = true;
            return Err(err);
        }
        Ok(())
    }

    /// Commits the active extraction attempt, flushing buffered progress and events downstream.
    ///
    /// Idempotent if already committed.
    pub fn mark_committed(&mut self) -> Result<(), ExtractError> {
        if self.committed {
            return Ok(());
        }
        self.committed = true;

        let flags = self.buffered_object_flags;
        self.buffered_object_flags = ObjectFlags::EMPTY;
        if !flags.is_empty()
            && let Err(err) = self.sink.on_object_flags(flags)
        {
            self.had_sink_error = true;
            return Err(err);
        }

        let scanned_bytes_delta = self.buffered_scanned_bytes;
        let structural = self.buffered_structural.take();
        self.buffered_scanned_bytes = 0;

        if scanned_bytes_delta > 0 || structural.is_some() {
            self.dispatch_committed(ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            })?;
        }

        let buffered = std::mem::take(&mut self.buffered_events);
        for event in buffered {
            self.dispatch_committed(event)?;
        }

        Ok(())
    }

    /// Discards the active attempt's buffered events and, if already committed, triggers
    /// downstream staged rollback and resets [`ActiveObjectHandle`] progress to zero.
    pub fn discard(&mut self) -> Result<(), ExtractError> {
        self.discard_uncommitted();
        if self.committed {
            self.committed = false;
            self.committed_event_count = 0;
            if let Some(handle) = &self.active_handle {
                handle.reset_progress();
            }
            if let Err(err) = self.sink.on_discard_committed() {
                self.had_sink_error = true;
                return Err(err);
            }
        }
        Ok(())
    }

    /// Drops only uncommitted local buffers without notifying the downstream sink.
    pub fn discard_uncommitted(&mut self) {
        self.buffered_events.clear();
        self.buffered_scanned_bytes = 0;
        self.buffered_structural = None;
        self.buffered_object_flags = ObjectFlags::EMPTY;
    }

    fn dispatch_committed(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        let progress = match &event {
            ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            } => Some((*scanned_bytes_delta, *structural)),
            _ => None,
        };
        if let Err(err) = self.sink.on_event(event) {
            self.had_sink_error = true;
            return Err(err);
        }
        if let Some((scanned_bytes_delta, structural)) = progress
            && let Some(handle) = &self.active_handle
        {
            if scanned_bytes_delta > 0 {
                handle.add_scanned_bytes(scanned_bytes_delta);
            }
            if let Some((unit, current, total)) = structural {
                handle.set_structural(unit, current, total);
            }
        }
        self.committed_event_count = self.committed_event_count.saturating_add(1);
        Ok(())
    }
}

impl fmt::Debug for AttemptEmitter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttemptEmitter")
            .field("committed", &self.committed)
            .field("buffered_events", &self.buffered_events.len())
            .field("buffered_scanned_bytes", &self.buffered_scanned_bytes)
            .field("buffered_structural", &self.buffered_structural)
            .field("buffered_object_flags", &self.buffered_object_flags)
            .field("committed_event_count", &self.committed_event_count)
            .field("had_sink_error", &self.had_sink_error)
            .field("has_active_handle", &self.active_handle.is_some())
            .finish_non_exhaustive()
    }
}

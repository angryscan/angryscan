//! [`AttemptObserver`] adapters bridging [`ExtractorRegistry`](ads_extract::ExtractorRegistry)
//! attempt lifecycle hooks to [`PluginSupervisor`] fault circuit breakers.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use ads_extract::{AttemptObserver, EscalateReason, ExtractError, ExtractorCapabilities};
use ads_plugin::{PluginState, PluginSupervisor};
use ads_sink::ErrorKind;

fn supervisor_before_attempt(supervisor: &Mutex<PluginSupervisor>) -> bool {
    let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
    guard.state() != PluginState::DisabledFaulted
}

fn supervisor_on_completed(supervisor: &Mutex<PluginSupervisor>) {
    let mut guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
    guard.record_success();
}

fn supervisor_on_error(supervisor: &Mutex<PluginSupervisor>, error: &ExtractError) {
    if matches!(
        error,
        ExtractError::Cancelled
            | ExtractError::Aborted(ErrorKind::PermissionDenied)
            | ExtractError::Sink(_)
    ) {
        return;
    }
    let mut guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
    guard.record_fault(error.to_string());
}

/// [`AttemptObserver`] integrating one or more [`PluginSupervisor`] instances without
/// penalizing `consecutive_faults` on cooperative [`ads_extract::ExtractOutcome::Escalate`].
pub struct SupervisorAttemptObserver<'a> {
    supervisors: BTreeMap<String, &'a Mutex<PluginSupervisor>>,
}

impl<'a> SupervisorAttemptObserver<'a> {
    /// Creates an empty [`SupervisorAttemptObserver`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            supervisors: BTreeMap::new(),
        }
    }

    /// Creates a [`SupervisorAttemptObserver`] observing a single optional [`PluginSupervisor`].
    #[must_use]
    pub fn from_option(supervisor: Option<&'a Mutex<PluginSupervisor>>) -> Self {
        let mut observer = Self::new();
        if let Some(sup) = supervisor {
            observer.add_supervisor(sup);
        }
        observer
    }

    /// Registers an additional [`PluginSupervisor`] matched by [`ExtractorCapabilities::id`].
    pub fn add_supervisor(&mut self, supervisor: &'a Mutex<PluginSupervisor>) {
        let plugin_id = {
            let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
            guard.plugin_id().to_owned()
        };
        self.supervisors.insert(plugin_id, supervisor);
    }

    fn find_supervisor(&self, plugin_id: &str) -> Option<&'a Mutex<PluginSupervisor>> {
        self.supervisors.get(plugin_id).copied()
    }
}

impl Default for SupervisorAttemptObserver<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl AttemptObserver for SupervisorAttemptObserver<'_> {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        self.find_supervisor(&caps.id)
            .is_none_or(supervisor_before_attempt)
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.find_supervisor(&caps.id)
            .is_none_or(supervisor_before_attempt)
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        if let Some(sup) = self.find_supervisor(&caps.id) {
            supervisor_on_completed(sup);
        }
    }

    fn on_escalate(&self, _caps: &ExtractorCapabilities, _reason: &EscalateReason) {
        // Deliberate no-op: cooperative escalation never increments `consecutive_faults`.
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        if let Some(sup) = self.find_supervisor(&caps.id) {
            supervisor_on_error(sup, error);
        }
    }
}

impl fmt::Debug for SupervisorAttemptObserver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisorAttemptObserver")
            .field("supervisor_count", &self.supervisors.len())
            .finish()
    }
}

/// `'static`, thread-safe [`AttemptObserver`] holding shared [`Arc<Mutex<PluginSupervisor>>`]
/// instances for concurrent `ads-flow` worker pools.
#[derive(Default, Clone)]
pub struct SharedSupervisorAttemptObserver {
    supervisors: BTreeMap<String, Arc<Mutex<PluginSupervisor>>>,
}

impl SharedSupervisorAttemptObserver {
    /// Creates an empty [`SharedSupervisorAttemptObserver`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            supervisors: BTreeMap::new(),
        }
    }

    /// Creates a [`SharedSupervisorAttemptObserver`] observing a single optional [`PluginSupervisor`].
    #[must_use]
    pub fn from_option(supervisor: Option<Arc<Mutex<PluginSupervisor>>>) -> Self {
        let mut observer = Self::new();
        if let Some(sup) = supervisor {
            observer.add_supervisor(sup);
        }
        observer
    }

    /// Registers an additional shared [`PluginSupervisor`] matched by [`ExtractorCapabilities::id`].
    pub fn add_supervisor(&mut self, supervisor: Arc<Mutex<PluginSupervisor>>) {
        let plugin_id = {
            let guard = supervisor.lock().unwrap_or_else(PoisonError::into_inner);
            guard.plugin_id().to_owned()
        };
        self.supervisors.insert(plugin_id, supervisor);
    }

    /// Builder-style helper registering an additional shared [`PluginSupervisor`].
    #[must_use]
    pub fn with_supervisor(mut self, supervisor: Arc<Mutex<PluginSupervisor>>) -> Self {
        self.add_supervisor(supervisor);
        self
    }

    /// Returns the registered supervisor handle for `plugin_id`, if present.
    #[must_use]
    pub fn supervisor(&self, plugin_id: &str) -> Option<&Arc<Mutex<PluginSupervisor>>> {
        self.supervisors.get(plugin_id)
    }
}

impl AttemptObserver for SharedSupervisorAttemptObserver {
    fn is_candidate_enabled(&self, caps: &ExtractorCapabilities) -> bool {
        self.supervisors
            .get(&caps.id)
            .is_none_or(|sup| supervisor_before_attempt(sup))
    }

    fn before_attempt(&self, caps: &ExtractorCapabilities) -> bool {
        self.supervisors
            .get(&caps.id)
            .is_none_or(|sup| supervisor_before_attempt(sup))
    }

    fn on_completed(&self, caps: &ExtractorCapabilities) {
        if let Some(sup) = self.supervisors.get(&caps.id) {
            supervisor_on_completed(sup);
        }
    }

    fn on_escalate(&self, _caps: &ExtractorCapabilities, _reason: &EscalateReason) {
        // Deliberate no-op: cooperative escalation never increments `consecutive_faults`.
    }

    fn on_error(&self, caps: &ExtractorCapabilities, error: &ExtractError) {
        if let Some(sup) = self.supervisors.get(&caps.id) {
            supervisor_on_error(sup, error);
        }
    }
}

impl fmt::Debug for SharedSupervisorAttemptObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSupervisorAttemptObserver")
            .field("supervisor_count", &self.supervisors.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    use ads_extract::{
        AttemptEmitter, AttemptObserver, EscalateReason, ExtractContext, ExtractError,
        ExtractEvent, ExtractInput, ExtractOutcome, ExtractRouteOutcome, ExtractSink,
        ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, ProbeInfo,
        ProbeMatch,
    };
    use ads_mem::{MemoryGovernor, MemoryProfile};
    use ads_plugin::{PluginKind, PluginState, PluginSupervisor};
    use ads_sink::{ErrorKind, SinkError, SkipReason};
    use ads_types::LocatorSegment;

    use super::{SharedSupervisorAttemptObserver, SupervisorAttemptObserver};

    fn test_governor() -> Arc<MemoryGovernor> {
        Arc::new(MemoryGovernor::new(
            MemoryProfile::Balanced,
            64 * 1024 * 1024,
            None,
            2,
        ))
    }

    #[derive(Default)]
    struct NoopSink;

    impl ExtractSink for NoopSink {
        fn on_event(&mut self, _event: ExtractEvent<'_>) -> Result<(), ExtractError> {
            Ok(())
        }
    }

    #[derive(Clone)]
    enum StubOutcome {
        Complete(&'static str),
        Escalate(EscalateReason),
        Fail(ExtractError),
    }

    struct StubExtractor {
        caps: ExtractorCapabilities,
        outcome: StubOutcome,
    }

    impl FormatExtractor for StubExtractor {
        fn capabilities(&self) -> ExtractorCapabilities {
            self.caps.clone()
        }

        fn probe(&self, _info: &ProbeInfo<'_>) -> ProbeMatch {
            ProbeMatch::Magic
        }

        fn extract(
            &self,
            _input: &mut ExtractInput<'_>,
            _ctx: &ExtractContext<'_>,
            emitter: &mut AttemptEmitter<'_>,
        ) -> Result<ExtractOutcome, ExtractError> {
            match &self.outcome {
                StubOutcome::Complete(text) => {
                    emitter.mark_committed()?;
                    emitter.emit(ExtractEvent::TextChunk {
                        text: Cow::Borrowed(text),
                        locator_segments: vec![LocatorSegment::FileByteRange {
                            start: 0,
                            end: text.len() as u64,
                        }],
                        base_offset: Some(0),
                        encoding: None,
                        offset_map: None,
                    })?;
                    Ok(ExtractOutcome::Completed {
                        estimated: false,
                        encoding: None,
                        detected_format: None,
                    })
                }
                StubOutcome::Escalate(reason) => Ok(ExtractOutcome::Escalate(reason.clone())),
                StubOutcome::Fail(err) => Err(err.clone()),
            }
        }
    }

    #[test]
    fn supervisor_observer_ignores_escalation_and_non_plugin_errors() {
        let governor = test_governor();
        let wasm_sup = Mutex::new(PluginSupervisor::with_default_threshold(
            "doc.wasm",
            PluginKind::Extractor,
            Arc::clone(&governor),
        ));
        let bad_sup = Mutex::new(PluginSupervisor::new(
            "plugin.bad",
            PluginKind::Extractor,
            Arc::clone(&governor),
            1,
        ));
        let unrelated_sup = Mutex::new(PluginSupervisor::new(
            "plugin.unrelated",
            PluginKind::Extractor,
            Arc::clone(&governor),
            1,
        ));

        let mut esc_reg = ExtractorRegistry::new();
        esc_reg.register(Arc::new(StubExtractor {
            caps: ExtractorCapabilities::new("doc.wasm", "doc", ExtractorTier::PluginWasm),
            outcome: StubOutcome::Escalate(EscalateReason::XfaForm),
        }));
        esc_reg.register(Arc::new(StubExtractor {
            caps: ExtractorCapabilities::new("doc.native", "doc", ExtractorTier::PluginNative),
            outcome: StubOutcome::Complete("ok"),
        }));
        let ctx = ExtractContext::new(Arc::clone(&governor));
        let probe = ProbeInfo::new(b"DOC");
        let wasm_obs = SupervisorAttemptObserver::from_option(Some(&wasm_sup));
        let route = esc_reg
            .extract_with_observer(
                &probe,
                &mut ExtractInput::from_slice(b"DOC"),
                &ctx,
                &mut NoopSink,
                &wasm_obs,
            )
            .expect("escalation succeeds");
        assert!(route.is_completed());
        assert_eq!(wasm_sup.lock().unwrap().consecutive_faults(), 0);
        assert_eq!(wasm_sup.lock().unwrap().fault_count(), 0);

        let mut multi_obs = SupervisorAttemptObserver::new();
        multi_obs.add_supervisor(&bad_sup);
        multi_obs.add_supervisor(&unrelated_sup);
        let bad_caps =
            ExtractorCapabilities::new("plugin.bad", "custom", ExtractorTier::PluginNative);
        multi_obs.on_error(&bad_caps, &ExtractError::Cancelled);
        multi_obs.on_error(
            &bad_caps,
            &ExtractError::Aborted(ErrorKind::PermissionDenied),
        );
        multi_obs.on_error(&bad_caps, &ExtractError::Sink(SinkError::Closed));
        multi_obs.on_error(
            &bad_caps,
            &ExtractError::Sink(SinkError::Io(String::from("disk full"))),
        );
        assert_eq!(bad_sup.lock().unwrap().consecutive_faults(), 0);
        assert_eq!(unrelated_sup.lock().unwrap().consecutive_faults(), 0);
    }

    #[test]
    fn shared_supervisor_observer_disables_at_threshold_and_gates_ocr() {
        let governor = test_governor();
        let bad_sup = Arc::new(Mutex::new(PluginSupervisor::new(
            "plugin.bad",
            PluginKind::Extractor,
            Arc::clone(&governor),
            2,
        )));
        let bad_caps =
            ExtractorCapabilities::new("plugin.bad", "custom", ExtractorTier::PluginNative)
                .with_supports_ocr(true);
        let multi_obs = SupervisorAttemptObserver::from_option(Some(bad_sup.as_ref()));
        let ctx = ExtractContext::new(Arc::clone(&governor));
        let probe = ProbeInfo::new(b"CUST");

        // 3. Real plugin errors increment faults, disable at threshold, and gate OCR availability.
        let mut bad_reg = ExtractorRegistry::new();
        bad_reg.register(Arc::new(StubExtractor {
            caps: bad_caps.clone(),
            outcome: StubOutcome::Fail(ExtractError::Corrupt(String::from("bad header"))),
        }));
        let shared_obs =
            SharedSupervisorAttemptObserver::new().with_supervisor(Arc::clone(&bad_sup));
        assert!(shared_obs.supervisor("plugin.bad").is_some());
        assert!(bad_reg.has_active_ocr_extractor(&multi_obs));
        assert!(bad_reg.has_active_ocr_extractor(&shared_obs));

        let _ = bad_reg
            .extract_with_observer(
                &probe,
                &mut ExtractInput::from_slice(b"C1"),
                &ctx,
                &mut NoopSink,
                &shared_obs,
            )
            .expect_err("first fault");
        assert_eq!(bad_sup.lock().unwrap().consecutive_faults(), 1);
        assert_eq!(bad_sup.lock().unwrap().state(), PluginState::Active);

        let _ = bad_reg
            .extract_with_observer(
                &probe,
                &mut ExtractInput::from_slice(b"C2"),
                &ctx,
                &mut NoopSink,
                &shared_obs,
            )
            .expect_err("second fault trips DisabledFaulted");
        assert_eq!(bad_sup.lock().unwrap().consecutive_faults(), 2);
        assert_eq!(
            bad_sup.lock().unwrap().state(),
            PluginState::DisabledFaulted
        );
        assert!(!bad_reg.has_active_ocr_extractor(&multi_obs));
        assert!(!bad_reg.has_active_ocr_extractor(&shared_obs));

        let bypassed = bad_reg
            .extract_with_observer(
                &probe,
                &mut ExtractInput::from_slice(b"C3"),
                &ctx,
                &mut NoopSink,
                &shared_obs,
            )
            .expect("DisabledFaulted candidate is bypassed");
        assert!(matches!(
            bypassed,
            ExtractRouteOutcome::Skipped(SkipReason::EscalationUnavailable { .. })
        ));
    }
}

//! Quota-backed plugin supervisor, deterministic `MemoryGovernor` pool mapping,
//! and consecutive-fault fail-open state machine (`DisabledFaulted`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{BufferLease, MemoryGovernor, PoolError, PoolKind};
use ads_types::{FindingFlags, PluginFaultSummary};
use ads_validate::{CustomValidator, Verdict};

use crate::error::IpcFault;
use crate::manifest::PluginKind;

/// Default number of consecutive faults before a plugin transitions to [`PluginState::DisabledFaulted`].
pub const DEFAULT_MAX_CONSECUTIVE_FAULTS: u32 = 3;

/// Deterministic mapping from [`PluginKind`] to the isolated [`PoolKind`] in `MemoryGovernor`.
#[must_use]
pub const fn pool_for_kind(kind: PluginKind) -> PoolKind {
    match kind {
        PluginKind::Validator | PluginKind::Analyzer | PluginKind::Engine => {
            PoolKind::ComputeScratch
        }
        PluginKind::Extractor | PluginKind::Connector => PoolKind::ContainerState,
        PluginKind::Exporter => PoolKind::FindingsStream,
    }
}

/// Lifecycle state of a supervised plugin instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PluginState {
    /// Plugin is healthy and eligible to handle candidate batches.
    Active,
    /// Plugin hit `max_consecutive_faults` consecutive faults and is bypassed with fail-open `Verdict::Unknown`.
    DisabledFaulted,
}

/// Errors that count as faults in [`PluginSupervisor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorCallError {
    /// Plugin returned an error status or panicked.
    PluginError(String),
    /// Plugin execution or IPC wait exceeded its deadline.
    Timeout(String),
    /// `MemoryGovernor` pool lease or quota check failed.
    QuotaExceeded(PoolError),
    /// Out-of-process SHM IPC framing or sequence fault.
    Ipc(IpcFault),
    /// `validate_batch` returned a different number of verdicts than submitted candidates.
    ResponseLengthMismatch {
        /// Number of candidates submitted.
        expected: usize,
        /// Number of verdicts returned.
        actual: usize,
    },
}

impl fmt::Display for SupervisorCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PluginError(msg) => write!(f, "plugin error: {msg}"),
            Self::Timeout(msg) => write!(f, "plugin timeout: {msg}"),
            Self::QuotaExceeded(err) => write!(f, "quota exceeded: {err}"),
            Self::Ipc(fault) => write!(f, "IPC fault: {fault}"),
            Self::ResponseLengthMismatch { expected, actual } => write!(
                f,
                "validate_batch length mismatch: expected {expected} verdicts, got {actual}"
            ),
        }
    }
}

impl std::error::Error for SupervisorCallError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::QuotaExceeded(err) => Some(err),
            Self::Ipc(fault) => Some(fault),
            _ => None,
        }
    }
}

impl From<PoolError> for SupervisorCallError {
    fn from(err: PoolError) -> Self {
        Self::QuotaExceeded(err)
    }
}

impl From<IpcFault> for SupervisorCallError {
    fn from(fault: IpcFault) -> Self {
        Self::Ipc(fault)
    }
}

/// Result of supervising a single candidate validation batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisedBatchOutcome {
    /// Verdicts aligned 1:1 with the input `candidates` slice.
    pub verdicts: Vec<Verdict>,
    /// Finding flags to propagate (`UNVERIFIED_PLUGIN_ERROR` when any verdict is `Unknown` or faulted).
    pub flags: FindingFlags,
    /// `true` if the underlying plugin callback was actually invoked for this batch.
    pub invoked_plugin: bool,
    /// Snapshot of cumulative fault diagnostics for this plugin.
    pub fault_summary: PluginFaultSummary,
}

/// Fault-tolerant, quota-enforcing supervisor for a single plugin module.
#[derive(Debug)]
pub struct PluginSupervisor {
    plugin_id: String,
    kind: PluginKind,
    pool: PoolKind,
    governor: Arc<MemoryGovernor>,
    max_consecutive_faults: u32,
    state: PluginState,
    consecutive_faults: u32,
    fault_count: u64,
    last_error: Option<String>,
}

impl PluginSupervisor {
    /// Creates a new supervisor with explicit `max_consecutive_faults`.
    #[must_use]
    pub fn new(
        plugin_id: impl Into<String>,
        kind: PluginKind,
        governor: Arc<MemoryGovernor>,
        max_consecutive_faults: u32,
    ) -> Self {
        let state = if max_consecutive_faults == 0 {
            PluginState::DisabledFaulted
        } else {
            PluginState::Active
        };
        Self {
            plugin_id: plugin_id.into(),
            kind,
            pool: pool_for_kind(kind),
            governor,
            max_consecutive_faults,
            state,
            consecutive_faults: 0,
            fault_count: 0,
            last_error: None,
        }
    }

    /// Creates a new supervisor with [`DEFAULT_MAX_CONSECUTIVE_FAULTS`] (`3`).
    #[must_use]
    pub fn with_default_threshold(
        plugin_id: impl Into<String>,
        kind: PluginKind,
        governor: Arc<MemoryGovernor>,
    ) -> Self {
        Self::new(plugin_id, kind, governor, DEFAULT_MAX_CONSECUTIVE_FAULTS)
    }

    /// Returns the plugin identifier.
    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.plugin_id
    }

    /// Returns the supervised [`PluginKind`].
    #[must_use]
    pub const fn kind(&self) -> PluginKind {
        self.kind
    }

    /// Returns the deterministic [`PoolKind`] in `MemoryGovernor` for this plugin.
    #[must_use]
    pub const fn pool(&self) -> PoolKind {
        self.pool
    }

    /// Returns a reference to the backing [`MemoryGovernor`].
    #[must_use]
    pub const fn governor(&self) -> &Arc<MemoryGovernor> {
        &self.governor
    }

    /// Returns the current lifecycle state (`Active` or `DisabledFaulted`).
    #[must_use]
    pub const fn state(&self) -> PluginState {
        self.state
    }

    /// Returns the number of consecutive faults since the last successful batch.
    #[must_use]
    pub const fn consecutive_faults(&self) -> u32 {
        self.consecutive_faults
    }

    /// Returns the cumulative number of faults recorded for this plugin.
    #[must_use]
    pub const fn fault_count(&self) -> u64 {
        self.fault_count
    }

    /// Returns the diagnostic message of the most recent fault, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Builds a [`PluginFaultSummary`] snapshot compatible with `ads-types` and `ads-sink`.
    #[must_use]
    pub fn fault_summary(&self) -> PluginFaultSummary {
        PluginFaultSummary {
            plugin_id: self.plugin_id.clone(),
            fault_count: self.fault_count,
            disabled_faulted: self.state == PluginState::DisabledFaulted,
            last_error: self.last_error.clone(),
        }
    }

    /// Records a successful batch execution and resets `consecutive_faults` to `0` (while Active).
    pub fn record_success(&mut self) {
        if self.state == PluginState::Active {
            self.consecutive_faults = 0;
        }
    }

    /// Records a fault and transitions to [`PluginState::DisabledFaulted`] at `max_consecutive_faults`.
    pub fn record_fault(&mut self, reason: impl Into<String>) {
        self.consecutive_faults = self.consecutive_faults.saturating_add(1);
        self.fault_count = self.fault_count.saturating_add(1);
        self.last_error = Some(reason.into());
        if self.consecutive_faults >= self.max_consecutive_faults {
            self.state = PluginState::DisabledFaulted;
        }
    }

    /// Records an [`IpcFault`] observed on the out-of-process SHM transport.
    pub fn record_ipc_fault(&mut self, fault: &IpcFault) {
        self.record_fault(fault.to_string());
    }

    /// Executes `invoke` under a `MemoryGovernor` lease on `self.pool()`, enforcing the
    /// consecutive-fault state machine and fail-open `Verdict::Unknown` after `DisabledFaulted`.
    pub fn validate_batch<F>(
        &mut self,
        candidates: &[&[u8]],
        quota_bytes: u64,
        invoke: F,
    ) -> SupervisedBatchOutcome
    where
        F: FnOnce(&[&[u8]], &BufferLease) -> Result<Vec<Verdict>, SupervisorCallError>,
    {
        if self.state == PluginState::DisabledFaulted {
            return self.fail_open_outcome(candidates.len(), false);
        }

        let lease = match self.governor.try_acquire_lease(self.pool, quota_bytes) {
            Ok(lease) => lease,
            Err(pool_err) => {
                self.record_fault(SupervisorCallError::QuotaExceeded(pool_err).to_string());
                return self.fail_open_outcome(candidates.len(), false);
            }
        };

        let result = invoke(candidates, &lease);
        drop(lease);

        match result {
            Ok(verdicts) if verdicts.len() == candidates.len() => {
                self.record_success();
                let flags = if verdicts.contains(&Verdict::Unknown) {
                    FindingFlags::UNVERIFIED_PLUGIN_ERROR
                } else {
                    FindingFlags::EMPTY
                };
                SupervisedBatchOutcome {
                    verdicts,
                    flags,
                    invoked_plugin: true,
                    fault_summary: self.fault_summary(),
                }
            }
            Ok(verdicts) => {
                let err = SupervisorCallError::ResponseLengthMismatch {
                    expected: candidates.len(),
                    actual: verdicts.len(),
                };
                self.record_fault(err.to_string());
                self.fail_open_outcome(candidates.len(), true)
            }
            Err(err) => {
                self.record_fault(err.to_string());
                self.fail_open_outcome(candidates.len(), true)
            }
        }
    }

    fn fail_open_outcome(&self, count: usize, invoked_plugin: bool) -> SupervisedBatchOutcome {
        SupervisedBatchOutcome {
            verdicts: vec![Verdict::Unknown; count],
            flags: FindingFlags::UNVERIFIED_PLUGIN_ERROR,
            invoked_plugin,
            fault_summary: self.fault_summary(),
        }
    }
}

/// Thread-safe [`CustomValidator`] adapter wrapping a [`PluginSupervisor`] and validator callback.
pub struct SupervisedCustomValidator<F> {
    supervisor: Mutex<PluginSupervisor>,
    quota_bytes: u64,
    invoke: F,
}

impl<F> fmt::Debug for SupervisedCustomValidator<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisedCustomValidator")
            .field("quota_bytes", &self.quota_bytes)
            .finish_non_exhaustive()
    }
}

impl<F> SupervisedCustomValidator<F> {
    /// Creates a new [`SupervisedCustomValidator`] around `supervisor` and a per-batch callback.
    #[must_use]
    pub const fn new(supervisor: PluginSupervisor, quota_bytes: u64, invoke: F) -> Self {
        Self {
            supervisor: Mutex::new(supervisor),
            quota_bytes,
            invoke,
        }
    }

    /// Returns a snapshot of the underlying [`PluginFaultSummary`].
    #[must_use]
    pub fn fault_summary(&self) -> PluginFaultSummary {
        self.supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fault_summary()
    }
}

impl<F> CustomValidator for SupervisedCustomValidator<F>
where
    F: Fn(&str, &str, &[&[u8]], &BufferLease) -> Result<Vec<Verdict>, SupervisorCallError>,
{
    fn handles_plugin(&self, plugin_id: &str) -> bool {
        let guard = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        plugin_id == guard.plugin_id()
    }

    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        if out_verdicts.len() != candidates.len() {
            out_verdicts.fill(Verdict::Unknown);
            return;
        }
        let mut guard = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if plugin_id != guard.plugin_id() {
            out_verdicts.fill(Verdict::Unknown);
            return;
        }
        let outcome = guard.validate_batch(candidates, self.quota_bytes, |cands, lease| {
            (self.invoke)(plugin_id, detector_key, cands, lease)
        });
        out_verdicts.copy_from_slice(&outcome.verdicts);
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        let guard = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (plugin_id == guard.plugin_id()).then(|| guard.fault_summary())
    }
}

type ValidatorInvokeFn = Arc<
    dyn Fn(&str, &str, &[&[u8]], &BufferLease) -> Result<Vec<Verdict>, SupervisorCallError>
        + Send
        + Sync,
>;

#[derive(Debug)]
struct DispatchedState {
    supervisor: PluginSupervisor,
    pending_fault_drain: bool,
}

struct DispatchedValidator {
    state: Mutex<DispatchedState>,
    quota_bytes: u64,
    invoke: Option<ValidatorInvokeFn>,
}

/// Multi-plugin thread-safe [`CustomValidator`] dispatcher backed by per-plugin
/// [`PluginSupervisor`]s and quota-enforced callbacks (`Send + Sync`).
pub struct PluginValidatorDispatcher {
    plugins: BTreeMap<String, DispatchedValidator>,
    fallback_invoke: Option<ValidatorInvokeFn>,
}

impl fmt::Debug for PluginValidatorDispatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginValidatorDispatcher")
            .field("plugin_count", &self.plugins.len())
            .field("has_fallback_router", &self.fallback_invoke.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for PluginValidatorDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginValidatorDispatcher {
    /// Creates an empty [`PluginValidatorDispatcher`] with per-plugin callbacks.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            plugins: BTreeMap::new(),
            fallback_invoke: None,
        }
    }

    /// Creates a [`PluginValidatorDispatcher`] with a shared router callback used for plugins
    /// registered via [`Self::register_supervisor`].
    #[must_use]
    pub fn with_router<F>(invoke: F) -> Self
    where
        F: Fn(&str, &str, &[&[u8]], &BufferLease) -> Result<Vec<Verdict>, SupervisorCallError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            plugins: BTreeMap::new(),
            fallback_invoke: Some(Arc::new(invoke)),
        }
    }

    /// Registers a supervised validator plugin with its dedicated `quota_bytes` and callback.
    pub fn register_plugin<F>(&mut self, supervisor: PluginSupervisor, quota_bytes: u64, invoke: F)
    where
        F: Fn(&str, &str, &[&[u8]], &BufferLease) -> Result<Vec<Verdict>, SupervisorCallError>
            + Send
            + Sync
            + 'static,
    {
        self.insert_entry(supervisor, quota_bytes, Some(Arc::new(invoke)));
    }

    /// Registers a supervised validator plugin with `quota_bytes` routed via the shared callback.
    pub fn register_supervisor(&mut self, supervisor: PluginSupervisor, quota_bytes: u64) {
        self.insert_entry(supervisor, quota_bytes, None);
    }

    fn insert_entry(
        &mut self,
        supervisor: PluginSupervisor,
        quota_bytes: u64,
        invoke: Option<ValidatorInvokeFn>,
    ) {
        let plugin_id = supervisor.plugin_id().to_owned();
        let pending_fault_drain = supervisor.fault_count() > 0
            || supervisor.state() == PluginState::DisabledFaulted
            || supervisor.last_error().is_some();
        self.plugins.insert(
            plugin_id,
            DispatchedValidator {
                state: Mutex::new(DispatchedState {
                    supervisor,
                    pending_fault_drain,
                }),
                quota_bytes,
                invoke,
            },
        );
    }

    /// Returns `true` when `plugin_id` is registered in this dispatcher.
    #[must_use]
    pub fn contains(&self, plugin_id: &str) -> bool {
        self.plugins.contains_key(plugin_id)
    }

    /// Returns the number of registered validator plugins.
    #[must_use]
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Returns `true` when no validator plugins are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Returns deterministic fault snapshots for all registered plugins sorted by `plugin_id`.
    #[must_use]
    pub fn fault_summaries(&self) -> Vec<PluginFaultSummary> {
        self.plugins
            .values()
            .map(|entry| {
                entry
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .supervisor
                    .fault_summary()
            })
            .collect()
    }

    /// Drains and returns fault summaries for plugins that experienced faults since the last drain.
    #[must_use]
    pub fn drain_fault_summaries(&self) -> Vec<PluginFaultSummary> {
        let mut drained = Vec::new();
        for entry in self.plugins.values() {
            let mut guard = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.pending_fault_drain {
                guard.pending_fault_drain = false;
                drained.push(guard.supervisor.fault_summary());
            }
        }
        drained
    }
}

impl CustomValidator for PluginValidatorDispatcher {
    fn handles_plugin(&self, plugin_id: &str) -> bool {
        self.contains(plugin_id)
    }

    fn validate_batch(
        &self,
        plugin_id: &str,
        detector_key: &str,
        candidates: &[&[u8]],
        out_verdicts: &mut [Verdict],
    ) {
        if out_verdicts.len() != candidates.len() {
            out_verdicts.fill(Verdict::Unknown);
            return;
        }
        let Some(entry) = self.plugins.get(plugin_id) else {
            out_verdicts.fill(Verdict::Unknown);
            return;
        };
        let invoke = entry.invoke.as_ref().or(self.fallback_invoke.as_ref());
        let mut guard = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
        let prev_faults = guard.supervisor.fault_count();
        let outcome =
            guard
                .supervisor
                .validate_batch(candidates, entry.quota_bytes, |cands, lease| match invoke {
                    Some(cb) => cb(plugin_id, detector_key, cands, lease),
                    None => Err(SupervisorCallError::PluginError(format!(
                        "no validator callback registered for plugin '{plugin_id}'"
                    ))),
                });
        if guard.supervisor.fault_count() > prev_faults
            || outcome.fault_summary.disabled_faulted
            || !outcome.flags.is_empty()
        {
            guard.pending_fault_drain = true;
        }
        out_verdicts.copy_from_slice(&outcome.verdicts);
    }

    fn fault_summary(&self, plugin_id: &str) -> Option<PluginFaultSummary> {
        let entry = self.plugins.get(plugin_id)?;
        let guard = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
        Some(guard.supervisor.fault_summary())
    }
}

#[cfg(test)]
mod tests {
    use ads_mem::MemoryProfile;
    use ads_validate::NoopCustomValidator;

    use super::*;

    #[test]
    fn dispatcher_membership_and_handles_plugin_contract() {
        let gov = Arc::new(MemoryGovernor::from_system(MemoryProfile::Quiet));
        let mut dispatcher = PluginValidatorDispatcher::new();
        assert!(dispatcher.is_empty());
        assert_eq!(dispatcher.len(), 0);
        assert!(!dispatcher.contains("val.a"));
        assert!(!dispatcher.handles_plugin("val.a"));

        let sup_a = PluginSupervisor::with_default_threshold(
            "val.a",
            PluginKind::Validator,
            Arc::clone(&gov),
        );
        dispatcher.register_plugin(sup_a, 0, |_pid, _key, cands, _lease| {
            Ok(vec![Verdict::Pass; cands.len()])
        });

        assert!(!dispatcher.is_empty());
        assert_eq!(dispatcher.len(), 1);
        assert!(dispatcher.contains("val.a"));
        assert!(dispatcher.handles_plugin("val.a"));
        assert!(!dispatcher.contains("val.b"));
        assert!(!dispatcher.handles_plugin("val.b"));

        let sup_b = PluginSupervisor::with_default_threshold("val.b", PluginKind::Validator, gov);
        let supervised = SupervisedCustomValidator::new(
            sup_b,
            0,
            |_pid: &str, _key: &str, cands: &[&[u8]], _lease: &BufferLease| {
                Ok(vec![Verdict::Pass; cands.len()])
            },
        );
        assert!(supervised.handles_plugin("val.b"));
        assert!(!supervised.handles_plugin("val.a"));

        let noop = NoopCustomValidator;
        assert!(!noop.handles_plugin("val.a"));
        let noop_ref: &dyn CustomValidator = &noop;
        assert!(!noop_ref.handles_plugin("val.a"));
    }
}

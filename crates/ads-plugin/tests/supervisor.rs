use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ads_mem::{MIB, MemoryGovernor, MemoryProfile, PoolError, PoolKind};
use ads_plugin::{
    DEFAULT_MAX_CONSECUTIVE_FAULTS, PluginKind, PluginState, PluginSupervisor,
    SupervisedCustomValidator, SupervisorCallError, pool_for_kind,
};
use ads_types::FindingFlags;
use ads_validate::{ValidatorSpec, Verdict, validate_chain};

fn test_governor() -> Arc<MemoryGovernor> {
    Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(16 * MIB),
        },
        64 * MIB,
        None,
        1,
    ))
}

#[test]
fn deterministic_memory_pool_mapping_for_all_six_kinds() {
    assert_eq!(
        pool_for_kind(PluginKind::Validator),
        PoolKind::ComputeScratch
    );
    assert_eq!(
        pool_for_kind(PluginKind::Analyzer),
        PoolKind::ComputeScratch
    );
    assert_eq!(pool_for_kind(PluginKind::Engine), PoolKind::ComputeScratch);
    assert_eq!(
        pool_for_kind(PluginKind::Extractor),
        PoolKind::ContainerState
    );
    assert_eq!(
        pool_for_kind(PluginKind::Connector),
        PoolKind::ContainerState
    );
    assert_eq!(
        pool_for_kind(PluginKind::Exporter),
        PoolKind::FindingsStream
    );
}

#[test]
fn supervisor_resets_consecutive_faults_on_success_and_fails_open_after_disabled_faulted() {
    assert_eq!(DEFAULT_MAX_CONSECUTIVE_FAULTS, 3);
    let governor = test_governor();
    let mut supervisor = PluginSupervisor::with_default_threshold(
        "custom-validator",
        PluginKind::Validator,
        governor,
    );

    let calls = AtomicUsize::new(0);
    let candidates: [&[u8]; 2] = [b"cand-1", b"cand-2"];

    // Fault 1: explicit plugin error
    let out1 = supervisor.validate_batch(&candidates, 1024, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        Err(SupervisorCallError::PluginError("boom-1".to_owned()))
    });
    assert!(out1.invoked_plugin);
    assert_eq!(out1.verdicts, vec![Verdict::Unknown, Verdict::Unknown]);
    assert!(out1.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
    assert_eq!(supervisor.state(), PluginState::Active);
    assert_eq!(supervisor.consecutive_faults(), 1);
    assert_eq!(supervisor.fault_count(), 1);

    // Fault 2: validate_batch response length mismatch (returns 1 verdict for 2 candidates)
    let out2 = supervisor.validate_batch(&candidates, 1024, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![Verdict::Pass])
    });
    assert!(out2.invoked_plugin);
    assert_eq!(out2.verdicts, vec![Verdict::Unknown, Verdict::Unknown]);
    assert!(out2.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
    assert_eq!(supervisor.state(), PluginState::Active);
    assert_eq!(supervisor.consecutive_faults(), 2);
    assert_eq!(supervisor.fault_count(), 2);

    // Success batch resets consecutive_faults to 0, plugin remains Active!
    let out_ok = supervisor.validate_batch(&candidates, 1024, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![Verdict::Pass, Verdict::Fail])
    });
    assert!(out_ok.invoked_plugin);
    assert_eq!(out_ok.verdicts, vec![Verdict::Pass, Verdict::Fail]);
    assert!(out_ok.flags.is_empty());
    assert_eq!(supervisor.state(), PluginState::Active);
    assert_eq!(supervisor.consecutive_faults(), 0);
    assert_eq!(supervisor.fault_count(), 2);

    // Now 3 consecutive faults: timeout, quota overflow, plugin error -> DisabledFaulted
    let out_f1 = supervisor.validate_batch(&candidates, 1024, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        Err(SupervisorCallError::Timeout("5000ms exceeded".to_owned()))
    });
    assert_eq!(out_f1.verdicts, vec![Verdict::Unknown, Verdict::Unknown]);
    assert_eq!(supervisor.state(), PluginState::Active);
    assert_eq!(supervisor.consecutive_faults(), 1);

    // Quota overflow on ComputeScratch (16 MiB * 25% = 4 MiB capacity)
    let out_f2 = supervisor.validate_batch(&candidates, 64 * MIB, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![Verdict::Pass, Verdict::Pass])
    });
    assert!(!out_f2.invoked_plugin);
    assert_eq!(out_f2.verdicts, vec![Verdict::Unknown, Verdict::Unknown]);
    assert_eq!(supervisor.state(), PluginState::Active);
    assert_eq!(supervisor.consecutive_faults(), 2);

    let out_f3 = supervisor.validate_batch(&candidates, 1024, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        Err(SupervisorCallError::QuotaExceeded(
            PoolError::PoolExhausted {
                requested_bytes: 1024,
                available_bytes: 0,
                capacity_bytes: 4 * MIB,
            },
        ))
    });
    assert_eq!(out_f3.verdicts, vec![Verdict::Unknown, Verdict::Unknown]);
    assert_eq!(supervisor.state(), PluginState::DisabledFaulted);
    assert_eq!(supervisor.consecutive_faults(), 3);
    assert_eq!(supervisor.fault_count(), 5);

    let calls_before_disabled = calls.load(Ordering::SeqCst);

    // Subsequent candidate MUST NOT invoke the disabled plugin!
    let next_cand: [&[u8]; 1] = [b"cand-after-disable"];
    let out_disabled = supervisor.validate_batch(&next_cand, 1024, |_cands, _lease| {
        calls.fetch_add(1, Ordering::SeqCst);
        panic!("disabled plugin must never be invoked again");
    });

    assert_eq!(calls.load(Ordering::SeqCst), calls_before_disabled);
    assert!(!out_disabled.invoked_plugin);
    assert_eq!(out_disabled.verdicts, vec![Verdict::Unknown]);
    assert!(
        out_disabled
            .flags
            .contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR)
    );
    assert_eq!(out_disabled.fault_summary.plugin_id, "custom-validator");
    assert!(out_disabled.fault_summary.disabled_faulted);
    assert_eq!(out_disabled.fault_summary.fault_count, 5);
    assert!(out_disabled.fault_summary.last_error.is_some());
}

#[test]
fn supervised_custom_validator_integrates_with_ads_validate_chain() {
    let governor = test_governor();
    let supervisor = PluginSupervisor::new("chain-plugin", PluginKind::Validator, governor, 2);
    let calls = AtomicUsize::new(0);
    let adapter = SupervisedCustomValidator::new(
        supervisor,
        1024,
        |_pid: &str, _key: &str, cands: &[&[u8]], _lease: &ads_mem::BufferLease| {
            let idx = calls.fetch_add(1, Ordering::SeqCst);
            if idx < 2 {
                Err(SupervisorCallError::PluginError(format!("err-{idx}")))
            } else {
                Ok(vec![Verdict::Pass; cands.len()])
            }
        },
    );

    let chain = [ValidatorSpec::CustomValidator {
        plugin_id: String::from("chain-plugin"),
    }];

    // Mismatched plugin_id must not invoke this supervisor or alter its fault count
    let wrong_chain = [ValidatorSpec::CustomValidator {
        plugin_id: String::from("other-plugin"),
    }];
    let wrong_res = validate_chain(&wrong_chain, "k", b"v0", None, Some(&adapter));
    assert_eq!(wrong_res.verdict, Verdict::Unknown);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(adapter.fault_summary().fault_count, 0);

    let res1 = validate_chain(&chain, "k", b"v1", None, Some(&adapter));
    let res2 = validate_chain(&chain, "k", b"v2", None, Some(&adapter));
    let res3 = validate_chain(&chain, "k", b"v3", None, Some(&adapter));

    assert_eq!(res1.verdict, Verdict::Unknown);
    assert_eq!(res2.verdict, Verdict::Unknown);
    assert_eq!(res3.verdict, Verdict::Unknown);
    assert!(res3.flags.contains(FindingFlags::UNVERIFIED_PLUGIN_ERROR));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(adapter.fault_summary().disabled_faulted);
}

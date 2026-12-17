use std::sync::Arc;
use std::time::Duration;

use ads_mem::{MIB, MemoryGovernor, MemoryProfile};
use ads_plugin::{
    DEFAULT_FRAME_DEADLINE_MS, DEFAULT_MAX_FRAME_PAYLOAD_BYTES, ExecutionMode, ExecutionPolicy,
    FrameStatus, IpcFault, IsolationPolicy, NativeTrustOrigin, PluginAbi, PluginError,
    PluginIsolation, PluginKind, PluginState, PluginSupervisor, SHM_FRAME_HEADER_LEN,
    SHM_FRAME_MAGIC, ShmFrameCodec, ShmFrameSession, select_execution_mode,
    select_execution_mode_with_policy,
};

#[test]
fn execution_mode_policy_isolates_untrusted_native_and_wasm() {
    assert_eq!(
        select_execution_mode(PluginAbi::WasmWit, NativeTrustOrigin::Untrusted),
        ExecutionMode::WasmSandbox
    );
    assert_eq!(
        select_execution_mode(PluginAbi::WasmWit, NativeTrustOrigin::OfficialRelease),
        ExecutionMode::WasmSandbox
    );
    assert_eq!(
        select_execution_mode(PluginAbi::NativeCAbi, NativeTrustOrigin::OfficialRelease),
        ExecutionMode::NativeInProcess
    );
    assert_eq!(
        select_execution_mode(PluginAbi::NativeCAbi, NativeTrustOrigin::AdminKey),
        ExecutionMode::NativeInProcess
    );
    assert_eq!(
        select_execution_mode(PluginAbi::NativeCAbi, NativeTrustOrigin::Untrusted),
        ExecutionMode::NativeOutOfProcess
    );
}

#[test]
fn shm_frame_codec_valid_roundtrip() {
    assert_eq!(SHM_FRAME_HEADER_LEN, 24);
    assert_eq!(DEFAULT_MAX_FRAME_PAYLOAD_BYTES, 4 * 1024 * 1024);
    assert_eq!(DEFAULT_FRAME_DEADLINE_MS, 5_000);

    let mut session = ShmFrameSession::default();

    let (seq1, req1) = session
        .encode_request(b"validate-payload-1")
        .expect("encode req 1");
    assert_eq!(seq1, 1);
    assert_eq!(req1.len(), 24 + b"validate-payload-1".len());
    assert_eq!(
        u32::from_le_bytes(req1[0..4].try_into().unwrap()),
        SHM_FRAME_MAGIC
    );

    let resp1 = session
        .codec()
        .encode_frame(seq1, FrameStatus::Ok, b"ok-1")
        .expect("encode resp 1");
    let decoded1 = session
        .decode_response(seq1, &resp1, Some(Duration::from_millis(10)))
        .expect("decode resp 1");
    assert_eq!(decoded1.seq, 1);
    assert_eq!(decoded1.status, FrameStatus::Ok);
    assert_eq!(decoded1.payload, b"ok-1");

    let (seq2, _req2) = session
        .encode_request(b"validate-payload-2")
        .expect("encode req 2");
    assert_eq!(seq2, 2);
    let resp2 = session
        .codec()
        .encode_frame(seq2, FrameStatus::Ok, b"ok-2")
        .expect("encode resp 2");
    let decoded2 = session
        .decode_response(seq2, &resp2, None)
        .expect("decode resp 2");
    assert_eq!(decoded2.seq, 2);
    assert_eq!(decoded2.payload, b"ok-2");
}

#[test]
fn shm_frame_fault_detection_feeds_supervisor() {
    let mut session = ShmFrameSession::default();
    let (seq1, _) = session.encode_request(b"req1").expect("req1");
    let resp1 = session
        .codec()
        .encode_frame(seq1, FrameStatus::Ok, b"ok-1")
        .expect("resp1");
    let (seq2, _) = session.encode_request(b"req2").expect("req2");
    let resp2 = session
        .codec()
        .encode_frame(seq2, FrameStatus::Ok, b"ok-2")
        .expect("resp2");

    let governor = Arc::new(MemoryGovernor::new(
        MemoryProfile::EmbeddedUdf {
            explicit_budget_bytes: Some(16 * MIB),
        },
        64 * MIB,
        None,
        1,
    ));
    let mut supervisor =
        PluginSupervisor::new("third-party-native", PluginKind::Validator, governor, 5);

    // 1. InvalidMagic
    let mut bad_magic = resp2.clone();
    bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let f_magic = session
        .decode_response(seq2, &bad_magic, None)
        .expect_err("bad magic");
    assert!(matches!(
        f_magic,
        IpcFault::InvalidMagic { found: 0xDEAD_BEEF }
    ));
    supervisor.record_ipc_fault(&f_magic);

    // 2. OversizedFrame
    let small_codec = ShmFrameCodec::new(8, Duration::from_millis(5_000));
    let mut oversized_hdr = [0u8; 24];
    oversized_hdr[0..4].copy_from_slice(&SHM_FRAME_MAGIC.to_le_bytes());
    oversized_hdr[4..12].copy_from_slice(&1u64.to_le_bytes());
    oversized_hdr[12..16].copy_from_slice(&64u32.to_le_bytes());
    let f_oversized = small_codec
        .decode_frame(1, &oversized_hdr, None)
        .expect_err("oversized frame");
    assert!(matches!(
        f_oversized,
        IpcFault::OversizedFrame {
            payload_len: 64,
            max_payload_bytes: 8
        }
    ));
    supervisor.record_ipc_fault(&f_oversized);

    // 3a. CorruptFrame via flipped CRC32C bit
    let mut bad_crc = resp2.clone();
    bad_crc[16] ^= 0x01;
    let f_crc = session
        .decode_response(seq2, &bad_crc, None)
        .expect_err("corrupt crc");
    assert!(matches!(f_crc, IpcFault::CorruptFrame(_)));

    // 3b. CorruptFrame via unknown status = 99 (even with valid CRC32C)
    let mut bad_status = [0u8; 26];
    bad_status[0..4].copy_from_slice(&SHM_FRAME_MAGIC.to_le_bytes());
    bad_status[4..12].copy_from_slice(&seq2.to_le_bytes());
    bad_status[12..16].copy_from_slice(&2u32.to_le_bytes());
    bad_status[20..24].copy_from_slice(&99u32.to_le_bytes());
    bad_status[24..26].copy_from_slice(b"hi");
    let mut crc = crc32c::crc32c(&bad_status[0..16]);
    crc = crc32c::crc32c_append(crc, &bad_status[20..24]);
    crc = crc32c::crc32c_append(crc, &bad_status[24..26]);
    bad_status[16..20].copy_from_slice(&crc.to_le_bytes());
    let f_status = session
        .decode_response(seq2, &bad_status, None)
        .expect_err("unknown status = 99");
    assert!(matches!(f_status, IpcFault::CorruptFrame(_)));
    supervisor.record_ipc_fault(&f_status);

    // 4. UnexpectedSeq (replay seq 1 when expecting seq 2)
    let f_seq = session
        .decode_response(seq2, &resp1, None)
        .expect_err("unexpected seq");
    assert!(matches!(
        f_seq,
        IpcFault::UnexpectedSeq {
            expected: 2,
            found: 1
        }
    ));
    supervisor.record_ipc_fault(&f_seq);

    // 5a. TruncatedOrTimedOutFrame (truncated buffer)
    let f_trunc = session
        .decode_response(seq2, &resp2[..resp2.len() - 1], None)
        .expect_err("truncated frame");
    assert!(matches!(f_trunc, IpcFault::TruncatedOrTimedOutFrame(_)));

    // 5b. TruncatedOrTimedOutFrame (expired deadline)
    let f_timeout = session
        .decode_response(seq2, &resp2, Some(Duration::from_millis(5_001)))
        .expect_err("timed out frame");
    assert!(matches!(f_timeout, IpcFault::TruncatedOrTimedOutFrame(_)));
    supervisor.record_ipc_fault(&f_timeout);

    assert_eq!(supervisor.consecutive_faults(), 5);
    assert_eq!(supervisor.state(), PluginState::DisabledFaulted);
}

#[test]
fn execution_policy_forces_untrusted_oop_and_honors_manifest_and_override() {
    // Untrusted native always goes OOP; downgrading to in-process is rejected.
    for manifest_iso in [PluginIsolation::Auto, PluginIsolation::OutOfProcess] {
        for override_iso in [
            None,
            Some(IsolationPolicy::Auto),
            Some(IsolationPolicy::OutOfProcess),
        ] {
            let mode = select_execution_mode_with_policy(
                PluginAbi::NativeCAbi,
                NativeTrustOrigin::Untrusted,
                ExecutionPolicy {
                    manifest_isolation: manifest_iso,
                    override_isolation: override_iso,
                },
            )
            .expect("untrusted non-in-process policy must succeed");
            assert_eq!(mode, ExecutionMode::NativeOutOfProcess);
        }

        let err = select_execution_mode_with_policy(
            PluginAbi::NativeCAbi,
            NativeTrustOrigin::Untrusted,
            ExecutionPolicy {
                manifest_isolation: manifest_iso,
                override_isolation: Some(IsolationPolicy::InProcess),
            },
        )
        .expect_err("untrusted in-process downgrade must be rejected");
        assert!(matches!(err, PluginError::IsolationPolicyViolation(_)));
    }

    // Trusted origins honor manifest isolation and overrides.
    for trust in [
        NativeTrustOrigin::OfficialRelease,
        NativeTrustOrigin::AdminKey,
    ] {
        assert_eq!(
            select_execution_mode_with_policy(
                PluginAbi::NativeCAbi,
                trust,
                ExecutionPolicy::from_manifest(PluginIsolation::Auto),
            )
            .unwrap(),
            ExecutionMode::NativeInProcess
        );
        assert_eq!(
            select_execution_mode_with_policy(
                PluginAbi::NativeCAbi,
                trust,
                ExecutionPolicy::from_manifest(PluginIsolation::OutOfProcess),
            )
            .unwrap(),
            ExecutionMode::NativeOutOfProcess
        );
        assert_eq!(
            select_execution_mode_with_policy(
                PluginAbi::NativeCAbi,
                trust,
                ExecutionPolicy {
                    manifest_isolation: PluginIsolation::Auto,
                    override_isolation: Some(IsolationPolicy::OutOfProcess),
                },
            )
            .unwrap(),
            ExecutionMode::NativeOutOfProcess
        );
        assert_eq!(
            select_execution_mode_with_policy(
                PluginAbi::NativeCAbi,
                trust,
                ExecutionPolicy {
                    manifest_isolation: PluginIsolation::OutOfProcess,
                    override_isolation: Some(IsolationPolicy::InProcess),
                },
            )
            .unwrap(),
            ExecutionMode::NativeInProcess
        );
    }

    // WasmWit always resolves to WasmSandbox.
    assert_eq!(
        select_execution_mode_with_policy(
            PluginAbi::WasmWit,
            NativeTrustOrigin::Untrusted,
            ExecutionPolicy::from_manifest(PluginIsolation::OutOfProcess),
        )
        .unwrap(),
        ExecutionMode::WasmSandbox
    );
}

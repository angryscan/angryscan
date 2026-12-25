//! Single-threaded child worker entrypoint (`ads-plugin-host`) executing native `ADS_ABI_V1`
//! plugins inside OS containment and serving bidirectional RPC v1.2 over dual SPSC SHM rings.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{
    ADS_ERR_CANCELLED, ADS_ERR_RESOURCE_LIMIT, DEFAULT_FRAME_DEADLINE_MS,
    DEFAULT_MAX_FRAME_PAYLOAD_BYTES, FrameStatus, IpcFault, PluginError, ShmFrameCodec,
};
use ads_types::LocatorSegment;
use ads_validate::Verdict;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, Zeroizing};

use crate::native_in_process::{LoadedNativePlugin, NativeInProcessRuntime};
use crate::oop::containment::apply_child_containment_with_limits;
use crate::oop::protocol::{
    MAX_OOP_BULK_CHUNK_BYTES, RpcAnalyzeBatchReq, RpcAnalyzeBatchResp, RpcBeginExportReq,
    RpcCapsResp, RpcCbChildIdReq, RpcCbChildWriteReqRef, RpcCbEmitChunkReqRef,
    RpcCbEmitProgressReq, RpcCbEmitRecordBatchMultiReqRef, RpcCbEmitRecordBatchReqRef,
    RpcCbEscalateReq, RpcCbOpenChildReq, RpcCbOpenChildResp, RpcCbPushLocatorReq, RpcCbReadAtReq,
    RpcCbReadReq, RpcCbReadResp, RpcCbSkipReq, RpcErrorBody, RpcExportBatchItem,
    RpcExportSinkWriteReqRef, RpcExtractReq, RpcExtractResp, RpcInitReq, RpcInitResp, RpcOp,
    RpcPacketRef, RpcProbeReq, RpcProbeResp, RpcResolveArchiveEntryReq, RpcResolveLocatorReq,
    RpcResolveLocatorResp, RpcValidateBatchReq, RpcValidateBatchResp, RpcWriteDistinctReq,
    RpcWriteExportBatchReq, RpcWriteFindingReq, RpcWriteObjectReq, decode_rpc_body,
    decode_rpc_packet_borrowed,
};
use crate::oop::shm::{ChildTransportArgs, ShmCancelHandle, ShmChannel, scrub_and_reset_scratch};
use crate::types::{
    RuntimeChildStream, RuntimeExportSink, RuntimeExtractorSink, RuntimeExtractorSource,
    RuntimeOffsetMap, RuntimeProgressInfo, RuntimeRecordField,
};

/// Entrypoint invoked by `crates/ads-plugin-host/src/main.rs`.
#[must_use]
pub fn run_host_from_env_args() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run_host_inner(&args) {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("ads-plugin-host fatal: {msg}");
            1
        }
    }
}

struct ParsedArgs {
    transport: ChildTransportArgs,
    ppid: Option<u32>,
    mem_limit: Option<u64>,
    cpu_limit: Option<u64>,
    max_frame_bytes: u32,
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    #[cfg(unix)]
    let mut shm_fd: Option<i32> = None;
    #[cfg(unix)]
    let mut h2c_fd: Option<i32> = None;
    #[cfg(unix)]
    let mut c2h_fd: Option<i32> = None;
    #[cfg(windows)]
    let mut shm_name: Option<String> = None;

    let mut ppid: Option<u32> = None;
    let mut mem_limit: Option<u64> = None;
    let mut cpu_limit: Option<u64> = None;
    let mut max_frame_bytes: u32 = DEFAULT_MAX_FRAME_PAYLOAD_BYTES;

    let mut i = 0;
    while i < args.len() {
        let key = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        match key {
            #[cfg(unix)]
            "--shm-fd" => {
                shm_fd = Some(
                    val.parse()
                        .map_err(|_| format!("invalid --shm-fd: {val}"))?,
                );
            }
            #[cfg(unix)]
            "--h2c-fd" => {
                h2c_fd = Some(
                    val.parse()
                        .map_err(|_| format!("invalid --h2c-fd: {val}"))?,
                );
            }
            #[cfg(unix)]
            "--c2h-fd" => {
                c2h_fd = Some(
                    val.parse()
                        .map_err(|_| format!("invalid --c2h-fd: {val}"))?,
                );
            }
            #[cfg(windows)]
            "--shm-name" => {
                shm_name = Some(val.clone());
            }
            "--ppid" => {
                ppid = Some(val.parse().map_err(|_| format!("invalid --ppid: {val}"))?);
            }
            "--mem-limit" => {
                mem_limit = Some(
                    val.parse()
                        .map_err(|_| format!("invalid --mem-limit: {val}"))?,
                );
            }
            "--cpu-limit" => {
                cpu_limit = Some(
                    val.parse()
                        .map_err(|_| format!("invalid --cpu-limit: {val}"))?,
                );
            }
            "--max-frame-bytes" => {
                max_frame_bytes = val
                    .parse()
                    .map_err(|_| format!("invalid --max-frame-bytes: {val}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 2;
    }

    #[cfg(unix)]
    let transport = ChildTransportArgs {
        shm_fd: shm_fd.ok_or("missing --shm-fd")?,
        h2c_notify_read_fd: h2c_fd.ok_or("missing --h2c-fd")?,
        c2h_notify_write_fd: c2h_fd.ok_or("missing --c2h-fd")?,
    };
    #[cfg(windows)]
    let transport = ChildTransportArgs {
        mapping_name: shm_name.ok_or("missing --shm-name")?,
    };

    Ok(ParsedArgs {
        transport,
        ppid,
        mem_limit,
        cpu_limit,
        max_frame_bytes,
    })
}

#[allow(clippy::too_many_lines)]
fn run_host_inner(args: &[String]) -> Result<(), String> {
    let parsed = parse_args(args)?;

    // Apply OS containment strictly BEFORE loading any plugin library.
    apply_child_containment_with_limits(parsed.ppid, parsed.mem_limit, parsed.cpu_limit)
        .map_err(|e| format!("containment setup failed: {e}"))?;

    let codec = ShmFrameCodec::new(
        parsed.max_frame_bytes,
        Duration::from_millis(DEFAULT_FRAME_DEADLINE_MS),
    );
    let channel = ShmChannel::attach_child(&parsed.transport, codec)
        .map_err(|e| format!("SHM attach failed: {e}"))?;
    let channel = Arc::new(Mutex::new(channel));
    let cancel_handle = ShmChannel::cancel_handle(&channel);

    let mut rx_buf = Zeroizing::new(Vec::new());

    // Wait for initial `RpcOp::Init` command.
    let (init_call_id, init_stream_id, init_req) = {
        let init_pkt = recv_packet_into(&channel, &mut rx_buf)
            .map_err(|e| format!("failed to receive Init: {e}"))?;
        let op = init_pkt.op;
        let ids = (init_pkt.call_id, init_pkt.stream_id);
        if op != RpcOp::Init {
            scrub_and_reset_scratch(&mut rx_buf);
            return Err(format!("expected Init op, got {op:?}"));
        }
        let req_res = decode_rpc_body::<RpcInitReq>(init_pkt.body);
        scrub_and_reset_scratch(&mut rx_buf);
        let req = req_res.map_err(|e| format!("invalid Init payload: {e}"))?;
        (ids.0, ids.1, req)
    };

    let governor = Arc::new(MemoryGovernor::from_system(MemoryProfile::Balanced));
    let plugin = match NativeInProcessRuntime::load_from_path(
        Path::new(&init_req.library_path),
        Path::new(&init_req.module_dir),
        init_req.kind,
        &init_req.cfg_json,
        governor,
    ) {
        Ok(p) => {
            let resp = RpcInitResp {
                plugin_id: p.plugin_id().map(str::to_owned),
                plugin_version: p.plugin_version().map(str::to_owned),
                exporter_format_id: p.exporter_format_id(),
                exporter_supports_streaming: p.exporter_supports_streaming(),
            };
            send_ok(&channel, init_call_id, init_stream_id, &resp).map_err(|e| e.to_string())?;
            p
        }
        Err(err) => {
            let _ = send_plugin_err(&channel, init_call_id, init_stream_id, &err);
            return Err(format!("plugin init failed: {err}"));
        }
    };

    // Main single-threaded RPC loop.
    loop {
        let Ok(pkt) = recv_packet_into(&channel, &mut rx_buf) else {
            scrub_and_reset_scratch(&mut rx_buf);
            break; // Host closed channel -> exit cleanly and run plugin Drop.
        };
        let keep_running = match pkt.op {
            RpcOp::Shutdown => {
                let _ = send_ok(&channel, pkt.call_id, pkt.stream_id, &());
                false
            }
            RpcOp::GetCapabilities => match plugin.extractor_capabilities() {
                Ok(capabilities) => send_ok_or_handle(
                    &channel,
                    pkt.call_id,
                    pkt.stream_id,
                    &RpcCapsResp { capabilities },
                ),
                Err(err) => send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err).is_ok(),
            },
            RpcOp::Probe => match decode_rpc_body::<RpcProbeReq>(pkt.body) {
                Ok(req) => match plugin.probe(&req.info) {
                    Ok(score) => {
                        let resp = RpcProbeResp {
                            supported: score.supported,
                            probe_match: score.probe_match,
                            confidence: score.confidence,
                            tier: score.tier,
                            priority: score.priority,
                        };
                        send_ok_or_handle(&channel, pkt.call_id, pkt.stream_id, &resp)
                    }
                    Err(err) => send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err).is_ok(),
                },
                Err(err) => {
                    send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string()).is_ok()
                }
            },
            RpcOp::ExtractStreamV2 => match decode_rpc_body::<RpcExtractReq>(pkt.body) {
                Ok(req) => {
                    let call_id = pkt.call_id;
                    let stream_id = pkt.stream_id;
                    scrub_and_reset_scratch(&mut rx_buf);
                    let mut source = RpcSourceProxy {
                        channel: Arc::clone(&channel),
                        call_id,
                        stream_id,
                        total_len: req.total_len,
                        is_random_access: req.is_random_access,
                    };
                    let mut sink = RpcSinkProxy::new(
                        Arc::clone(&channel),
                        cancel_handle.clone(),
                        call_id,
                        stream_id,
                        parsed.max_frame_bytes,
                    );
                    match plugin.extract_stream(&mut source, &req.ctx, &mut sink) {
                        Ok(outcome) => {
                            if sink.is_cancelled() {
                                sink.drop_and_zeroize();
                                send_ok_or_handle(
                                    &channel,
                                    call_id,
                                    stream_id,
                                    &RpcExtractResp { outcome },
                                )
                            } else {
                                match sink.finish_extract() {
                                    Ok(()) => send_ok_or_handle(
                                        &channel,
                                        call_id,
                                        stream_id,
                                        &RpcExtractResp { outcome },
                                    ),
                                    Err(err) => {
                                        send_plugin_err(&channel, call_id, stream_id, &err).is_ok()
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            sink.drop_and_zeroize();
                            send_plugin_err(&channel, call_id, stream_id, &err).is_ok()
                        }
                    }
                }
                Err(err) => {
                    send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string()).is_ok()
                }
            },
            RpcOp::ResolveLocatorText => match decode_rpc_body::<RpcResolveLocatorReq>(pkt.body) {
                Ok(req) => {
                    let call_id = pkt.call_id;
                    let stream_id = pkt.stream_id;
                    scrub_and_reset_scratch(&mut rx_buf);
                    let mut source = RpcSourceProxy {
                        channel: Arc::clone(&channel),
                        call_id,
                        stream_id,
                        total_len: req.total_len,
                        is_random_access: req.is_random_access,
                    };
                    match plugin.resolve_locator_text(&mut source, &req.segments) {
                        Ok(resolved) => {
                            let resp = RpcResolveLocatorResp { resolved };
                            send_ok_or_handle(&channel, call_id, stream_id, &resp)
                        }
                        Err(err) => send_plugin_err(&channel, call_id, stream_id, &err).is_ok(),
                    }
                }
                Err(err) => {
                    send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string()).is_ok()
                }
            },
            RpcOp::ResolveArchiveEntry => {
                match decode_rpc_body::<RpcResolveArchiveEntryReq>(pkt.body) {
                    Ok(req) => {
                        let call_id = pkt.call_id;
                        let stream_id = pkt.stream_id;
                        scrub_and_reset_scratch(&mut rx_buf);
                        let mut source = RpcSourceProxy {
                            channel: Arc::clone(&channel),
                            call_id,
                            stream_id,
                            total_len: req.total_len,
                            is_random_access: req.is_random_access,
                        };
                        let child = Box::new(RpcChildProxy {
                            channel: Arc::clone(&channel),
                            call_id,
                            stream_id,
                            child_id: req.child_id,
                        });
                        match plugin.resolve_archive_entry(&mut source, &req.entry_path, child) {
                            Ok(()) => send_ok_or_handle(&channel, call_id, stream_id, &()),
                            Err(err) => send_plugin_err(&channel, call_id, stream_id, &err).is_ok(),
                        }
                    }
                    Err(err) => {
                        send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string()).is_ok()
                    }
                }
            }
            RpcOp::BeginExportV2 => {
                let begin_res = decode_rpc_body::<RpcBeginExportReq>(pkt.body);
                let call_id = pkt.call_id;
                let stream_id = pkt.stream_id;
                scrub_and_reset_scratch(&mut rx_buf);
                handle_export_session(
                    &plugin,
                    &channel,
                    cancel_handle.clone(),
                    &mut rx_buf,
                    call_id,
                    stream_id,
                    begin_res,
                )
            }
            RpcOp::ValidateBatch => match decode_rpc_body::<RpcValidateBatchReq>(pkt.body) {
                Ok(req) => {
                    let slices: Vec<&[u8]> = req.candidates.iter().map(Vec::as_slice).collect();
                    match plugin.validate_batch(&req.detector_key, &slices) {
                        Ok(verdicts) => {
                            let raw: Vec<u8> = verdicts
                                .into_iter()
                                .map(|v| match v {
                                    Verdict::Fail => 0,
                                    Verdict::Pass => 1,
                                    Verdict::Unknown => 2,
                                })
                                .collect();
                            send_ok_or_handle(
                                &channel,
                                pkt.call_id,
                                pkt.stream_id,
                                &RpcValidateBatchResp { verdicts: raw },
                            )
                        }
                        Err(err) => {
                            send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err).is_ok()
                        }
                    }
                }
                Err(err) => {
                    send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string()).is_ok()
                }
            },
            RpcOp::AnalyzeBatch => match decode_rpc_body::<RpcAnalyzeBatchReq>(pkt.body) {
                Ok(req) => match plugin.analyze_batch(&req.chunks) {
                    Ok(findings) => send_ok_or_handle(
                        &channel,
                        pkt.call_id,
                        pkt.stream_id,
                        &RpcAnalyzeBatchResp { findings },
                    ),
                    Err(err) => send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err).is_ok(),
                },
                Err(err) => {
                    send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string()).is_ok()
                }
            },
            other => {
                let _ = send_err(
                    &channel,
                    pkt.call_id,
                    pkt.stream_id,
                    1,
                    &format!("unexpected RPC op {other:?}"),
                );
                true
            }
        };
        scrub_and_reset_scratch(&mut rx_buf);
        if !keep_running {
            break;
        }
    }

    scrub_and_reset_scratch(&mut rx_buf);
    drop(plugin);
    Ok(())
}

/// Handles a full `BeginExportV2 .. FinishExport | AbortExport` session on the stack so
/// `NativeExportSession<'_>` borrows `plugin` cleanly without `unsafe`.
/// Returns `false` if the outer worker loop should exit (`Shutdown` or channel EOF).
#[allow(clippy::too_many_lines)]
fn handle_export_session(
    plugin: &LoadedNativePlugin,
    channel: &Arc<Mutex<ShmChannel>>,
    cancel_handle: ShmCancelHandle,
    rx_buf: &mut Zeroizing<Vec<u8>>,
    begin_call_id: u64,
    begin_stream_id: u64,
    begin_req: Result<RpcBeginExportReq, IpcFault>,
) -> bool {
    let req = match begin_req {
        Ok(r) => r,
        Err(err) => {
            let _ = send_err(channel, begin_call_id, begin_stream_id, 1, &err.to_string());
            return true;
        }
    };

    let active_call_id = Arc::new(Mutex::new(begin_call_id));
    let sink = Box::new(RpcExportSinkProxy {
        channel: Arc::clone(channel),
        cancel_handle,
        call_id: Arc::clone(&active_call_id),
        stream_id: begin_stream_id,
    });

    let mut session = match plugin.begin_export(&req.meta_json, sink) {
        Ok(s) => {
            if !send_ok_or_handle(channel, begin_call_id, begin_stream_id, &()) {
                s.abort();
                return false;
            }
            s
        }
        Err(err) => {
            return send_plugin_err(channel, begin_call_id, begin_stream_id, &err).is_ok();
        }
    };

    loop {
        let Ok(pkt) = recv_packet_into(channel, rx_buf) else {
            scrub_and_reset_scratch(rx_buf);
            session.abort();
            return false;
        };
        let call_id = pkt.call_id;
        let stream_id = pkt.stream_id;
        *active_call_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = call_id;

        match pkt.op {
            RpcOp::WriteObjectV2 => {
                let decoded = decode_rpc_body::<RpcWriteObjectReq>(pkt.body);
                scrub_and_reset_scratch(rx_buf);
                match decoded {
                    Ok(req) => match session.write_object(&req.object) {
                        Ok(()) => {
                            if !send_ok_or_handle(channel, call_id, stream_id, &()) {
                                session.abort();
                                return false;
                            }
                        }
                        Err(err) => {
                            if send_plugin_err(channel, call_id, stream_id, &err).is_err() {
                                session.abort();
                                return false;
                            }
                        }
                    },
                    Err(err) => {
                        if send_err(channel, call_id, stream_id, 1, &err.to_string()).is_err() {
                            session.abort();
                            return false;
                        }
                    }
                }
            }
            RpcOp::WriteFindingV2 => {
                let decoded = decode_rpc_body::<RpcWriteFindingReq>(pkt.body);
                scrub_and_reset_scratch(rx_buf);
                match decoded {
                    Ok(req) => match session.write_finding(&req.finding) {
                        Ok(()) => {
                            if !send_ok_or_handle(channel, call_id, stream_id, &()) {
                                session.abort();
                                return false;
                            }
                        }
                        Err(err) => {
                            if send_plugin_err(channel, call_id, stream_id, &err).is_err() {
                                session.abort();
                                return false;
                            }
                        }
                    },
                    Err(err) => {
                        if send_err(channel, call_id, stream_id, 1, &err.to_string()).is_err() {
                            session.abort();
                            return false;
                        }
                    }
                }
            }
            RpcOp::WriteDistinctV2 => {
                let decoded = decode_rpc_body::<RpcWriteDistinctReq>(pkt.body);
                scrub_and_reset_scratch(rx_buf);
                match decoded {
                    Ok(req) => match session.write_distinct(&req.distinct) {
                        Ok(()) => {
                            if !send_ok_or_handle(channel, call_id, stream_id, &()) {
                                session.abort();
                                return false;
                            }
                        }
                        Err(err) => {
                            if send_plugin_err(channel, call_id, stream_id, &err).is_err() {
                                session.abort();
                                return false;
                            }
                        }
                    },
                    Err(err) => {
                        if send_err(channel, call_id, stream_id, 1, &err.to_string()).is_err() {
                            session.abort();
                            return false;
                        }
                    }
                }
            }
            RpcOp::WriteExportBatch => {
                let decoded = decode_rpc_body::<RpcWriteExportBatchReq>(pkt.body);
                scrub_and_reset_scratch(rx_buf);
                match decoded {
                    Ok(req) => {
                        let mut batch_res = Ok(());
                        for item in &req.items {
                            let step = match item {
                                RpcExportBatchItem::Object(obj) => session.write_object(obj),
                                RpcExportBatchItem::Finding(finding) => {
                                    session.write_finding(finding)
                                }
                                RpcExportBatchItem::Distinct(distinct) => {
                                    session.write_distinct(distinct)
                                }
                            };
                            if let Err(err) = step {
                                batch_res = Err(err);
                                break;
                            }
                        }
                        match batch_res {
                            Ok(()) => {
                                if !send_ok_or_handle(channel, call_id, stream_id, &()) {
                                    session.abort();
                                    return false;
                                }
                            }
                            Err(err) => {
                                if send_plugin_err(channel, call_id, stream_id, &err).is_err() {
                                    session.abort();
                                    return false;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if send_err(channel, call_id, stream_id, 1, &err.to_string()).is_err() {
                            session.abort();
                            return false;
                        }
                    }
                }
            }
            RpcOp::FinishExport => {
                scrub_and_reset_scratch(rx_buf);
                return match session.finish() {
                    Ok(()) => send_ok_or_handle(channel, call_id, stream_id, &()),
                    Err(err) => send_plugin_err(channel, call_id, stream_id, &err).is_ok(),
                };
            }
            RpcOp::AbortExport => {
                scrub_and_reset_scratch(rx_buf);
                session.abort();
                return send_ok_or_handle(channel, call_id, stream_id, &());
            }
            RpcOp::Shutdown => {
                scrub_and_reset_scratch(rx_buf);
                session.abort();
                let _ = send_ok(channel, call_id, stream_id, &());
                return false;
            }
            other => {
                scrub_and_reset_scratch(rx_buf);
                let _ = send_err(
                    channel,
                    call_id,
                    stream_id,
                    1,
                    &format!("unexpected op {other:?} during active export session"),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Child-side callback proxies
// ---------------------------------------------------------------------------

fn recv_packet_into<'a>(
    channel: &Arc<Mutex<ShmChannel>>,
    rx_buf: &'a mut Zeroizing<Vec<u8>>,
) -> Result<RpcPacketRef<'a>, IpcFault> {
    let payload_range = {
        let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
        let frame = ch.recv_frame_into(rx_buf, None, None)?;
        let start = ads_plugin::SHM_FRAME_HEADER_LEN;
        let end = start + frame.payload.len();
        start..end
    };
    if let Err(err) = decode_rpc_packet_borrowed(&rx_buf[payload_range.clone()]) {
        scrub_and_reset_scratch(rx_buf);
        return Err(err);
    }
    decode_rpc_packet_borrowed(&rx_buf[payload_range])
}

fn send_ok<T: Serialize>(
    channel: &Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    val: &T,
) -> Result<(), IpcFault> {
    let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
    ch.send_rpc_with_cancel(
        FrameStatus::Ok,
        call_id,
        stream_id,
        RpcOp::ResponseOk,
        val,
        None,
        None,
    )?;
    Ok(())
}

/// Sends a `ResponseOk` frame. On [`IpcFault::OversizedFrame`], replies with `ResponseErr`
/// (`ADS_ERR_RESOURCE_LIMIT`) so the host receives an error instead of timing out.
/// Returns `false` if the channel is closed/broken and the worker loop should exit.
fn send_ok_or_handle<T: Serialize>(
    channel: &Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    val: &T,
) -> bool {
    match send_ok(channel, call_id, stream_id, val) {
        Ok(()) => true,
        Err(err @ IpcFault::OversizedFrame { .. }) => send_err(
            channel,
            call_id,
            stream_id,
            ADS_ERR_RESOURCE_LIMIT,
            &err.to_string(),
        )
        .is_ok(),
        Err(_) => false,
    }
}

fn send_err(
    channel: &Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    status: i32,
    message: &str,
) -> Result<(), IpcFault> {
    let body = RpcErrorBody {
        status,
        message: message.to_owned(),
    };
    let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
    ch.send_rpc_with_cancel(
        FrameStatus::ErrPlugin,
        call_id,
        stream_id,
        RpcOp::ResponseErr,
        &body,
        None,
        None,
    )?;
    Ok(())
}

fn send_plugin_err(
    channel: &Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    err: &PluginError,
) -> Result<(), IpcFault> {
    let status = match err {
        PluginError::PluginInitFailed { status, .. }
        | PluginError::PluginInvocationFailed { status, .. } => *status,
        PluginError::QuotaExceeded(_) | PluginError::Ipc(IpcFault::OversizedFrame { .. }) => {
            ADS_ERR_RESOURCE_LIMIT
        }
        _ => 1,
    };
    send_err(channel, call_id, stream_id, status, &err.to_string())
}

fn invoke_host_cb<Req: Serialize, Resp: DeserializeOwned>(
    channel: &Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    op: RpcOp,
    req: &Req,
) -> Result<Resp, PluginError> {
    let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
    ch.send_rpc_with_cancel(FrameStatus::Ok, call_id, stream_id, op, req, None, None)?;
    let mut cb_result: Option<Result<Resp, PluginError>> = None;
    ch.with_recv_frame(None, None, |frame| {
        let reply_pkt = decode_rpc_packet_borrowed(frame.payload)?;
        let res = match reply_pkt.op {
            RpcOp::CbResponseOk => Ok(decode_rpc_body(reply_pkt.body)?),
            RpcOp::CbResponseErr => {
                let err: RpcErrorBody = decode_rpc_body(reply_pkt.body)?;
                Err(PluginError::PluginInvocationFailed {
                    status: err.status,
                    message: err.message,
                })
            }
            other => {
                return Err(IpcFault::CorruptFrame(format!(
                    "unexpected callback response op {other:?}"
                )));
            }
        };
        cb_result = Some(res);
        Ok(())
    })?;
    cb_result.unwrap_or_else(|| {
        Err(PluginError::Ipc(IpcFault::TruncatedOrTimedOutFrame(
            String::from("missing callback response"),
        )))
    })
}

struct RpcSourceProxy {
    channel: Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    total_len: Option<u64>,
    is_random_access: bool,
}

impl RuntimeExtractorSource for RpcSourceProxy {
    fn total_len(&self) -> Option<u64> {
        self.total_len
    }

    fn is_random_access(&self) -> bool {
        self.is_random_access
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, PluginError> {
        let cap = buf.len().min(MAX_OOP_BULK_CHUNK_BYTES);
        let resp: RpcCbReadResp = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbRead,
            &RpcCbReadReq {
                max_bytes: u32::try_from(cap).unwrap_or(u32::MAX),
            },
        )?;
        let n = resp.data.len().min(buf.len());
        buf[..n].copy_from_slice(&resp.data[..n]);
        Ok(n)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, PluginError> {
        let cap = buf.len().min(MAX_OOP_BULK_CHUNK_BYTES);
        let resp: RpcCbReadResp = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbReadAt,
            &RpcCbReadAtReq {
                offset,
                max_bytes: u32::try_from(cap).unwrap_or(u32::MAX),
            },
        )?;
        let n = resp.data.len().min(buf.len());
        buf[..n].copy_from_slice(&resp.data[..n]);
        Ok(n)
    }
}

struct RpcChildProxy {
    channel: Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    child_id: u64,
}

impl RuntimeChildStream for RpcChildProxy {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        for chunk in data.chunks(MAX_OOP_BULK_CHUNK_BYTES) {
            let _: () = invoke_host_cb(
                &self.channel,
                self.call_id,
                self.stream_id,
                RpcOp::CbChildWrite,
                &RpcCbChildWriteReqRef {
                    child_id: self.child_id,
                    data: chunk,
                },
            )?;
        }
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<(), PluginError> {
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbChildFinish,
            &RpcCbChildIdReq {
                child_id: self.child_id,
            },
        )?;
        Ok(())
    }

    fn abort(self: Box<Self>) {
        let _: Result<(), PluginError> = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbChildAbort,
            &RpcCbChildIdReq {
                child_id: self.child_id,
            },
        );
    }
}

/// Maximum rows buffered inside [`RpcSinkProxy`] before sending `CbEmitRecordBatchMulti`.
const MAX_BUFFERED_RECORD_ROWS: usize = 128;

struct BufferedRecordRows {
    rows: Vec<Vec<RuntimeRecordField>>,
    approx_bytes: usize,
}

impl BufferedRecordRows {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            approx_bytes: 0,
        }
    }

    fn clear_and_zeroize(&mut self) {
        for row in &mut self.rows {
            for field in row {
                field.value.zeroize();
                field.name.zeroize();
            }
        }
        self.rows.clear();
        self.approx_bytes = 0;
    }
}

impl Drop for BufferedRecordRows {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

fn estimate_locator_segment_wire_bytes(seg: &LocatorSegment) -> usize {
    match seg {
        LocatorSegment::FileByteRange { .. }
        | LocatorSegment::DocumentPage { .. }
        | LocatorSegment::Utf8Span { .. } => 64,
        LocatorSegment::ArchiveEntry { path } | LocatorSegment::JsonPath { path } => {
            64 + path.len()
        }
        LocatorSegment::SpreadsheetCell { sheet, .. } => 80 + sheet.len(),
        LocatorSegment::DbCell { table, column, .. } => 96 + table.len() + column.len(),
        LocatorSegment::DbRecord {
            schema,
            table,
            row_locator,
            column,
            ..
        } => {
            112 + schema.as_ref().map_or(0, String::len)
                + table.len()
                + row_locator.len()
                + column.len()
        }
    }
}

fn estimate_record_row_wire_bytes(fields: &[RuntimeRecordField]) -> usize {
    let mut total = 24usize;
    for field in fields {
        total = total
            .saturating_add(72)
            .saturating_add(field.name.len())
            .saturating_add(field.value.len());
        for seg in &field.locator_segments {
            total = total.saturating_add(estimate_locator_segment_wire_bytes(seg));
        }
        if let Some(omap) = &field.offset_map {
            let omap_bytes = match omap {
                RuntimeOffsetMap::Identity { .. } => 48,
                RuntimeOffsetMap::Runs { runs, .. } => 80usize.saturating_add(runs.len() * 64),
            };
            total = total.saturating_add(omap_bytes);
        }
    }
    total
}

struct RpcSinkProxy {
    channel: Arc<Mutex<ShmChannel>>,
    cancel_handle: ShmCancelHandle,
    call_id: u64,
    stream_id: u64,
    max_batch_bytes: usize,
    pending_rows: BufferedRecordRows,
    deferred_flush_err: Option<PluginError>,
}

impl RpcSinkProxy {
    fn new(
        channel: Arc<Mutex<ShmChannel>>,
        cancel_handle: ShmCancelHandle,
        call_id: u64,
        stream_id: u64,
        max_frame_payload_bytes: u32,
    ) -> Self {
        let half_max_frame = ((max_frame_payload_bytes as usize) / 2).max(1);
        let max_batch_bytes = MAX_OOP_BULK_CHUNK_BYTES.min(half_max_frame);
        Self {
            channel,
            cancel_handle,
            call_id,
            stream_id,
            max_batch_bytes,
            pending_rows: BufferedRecordRows::new(),
            deferred_flush_err: None,
        }
    }

    fn drop_and_zeroize(&mut self) {
        self.pending_rows.clear_and_zeroize();
    }

    fn take_deferred_err(&mut self) -> Result<(), PluginError> {
        if let Some(err) = self.deferred_flush_err.take() {
            self.pending_rows.clear_and_zeroize();
            return Err(err);
        }
        Ok(())
    }

    fn check_cancelled_and_drop_buffer(&mut self) -> Result<(), PluginError> {
        if self.cancel_handle.is_cancelled() {
            self.pending_rows.clear_and_zeroize();
            return Err(PluginError::PluginInvocationFailed {
                status: ADS_ERR_CANCELLED,
                message: String::from("extraction cancelled"),
            });
        }
        Ok(())
    }

    fn send_record_rows_slice(&self, rows: &[Vec<RuntimeRecordField>]) -> Result<(), PluginError> {
        if rows.is_empty() {
            return Ok(());
        }
        let send_res: Result<(), PluginError> = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbEmitRecordBatchMulti,
            &RpcCbEmitRecordBatchMultiReqRef { rows },
        );
        match send_res {
            Ok(()) => Ok(()),
            Err(PluginError::Ipc(IpcFault::OversizedFrame { .. })) if rows.len() > 1 => {
                let mid = rows.len() / 2;
                self.send_record_rows_slice(&rows[..mid])?;
                self.send_record_rows_slice(&rows[mid..])
            }
            Err(err) => Err(err),
        }
    }

    fn flush_pending_records(&mut self) -> Result<(), PluginError> {
        self.take_deferred_err()?;
        if self.pending_rows.rows.is_empty() {
            return Ok(());
        }
        self.check_cancelled_and_drop_buffer()?;
        let res = self.send_record_rows_slice(&self.pending_rows.rows);
        self.pending_rows.clear_and_zeroize();
        res
    }

    fn finish_extract(&mut self) -> Result<(), PluginError> {
        self.flush_pending_records()
    }
}

impl RuntimeExtractorSink<'static> for RpcSinkProxy {
    fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
        self.flush_pending_records()?;
        if offset_map.is_none() && text.len() > MAX_OOP_BULK_CHUNK_BYTES {
            let mut byte_pos = 0usize;
            while byte_pos < text.len() {
                let mut end = (byte_pos + MAX_OOP_BULK_CHUNK_BYTES).min(text.len());
                while end > byte_pos && !text.is_char_boundary(end) {
                    end -= 1;
                }
                if end == byte_pos {
                    end = text.len();
                }
                let slice = &text[byte_pos..end];
                let chunk_base = base_offset.map(|b| b.saturating_add(byte_pos as u64));
                let _: () = invoke_host_cb(
                    &self.channel,
                    self.call_id,
                    self.stream_id,
                    RpcOp::CbEmitChunkV2,
                    &RpcCbEmitChunkReqRef {
                        text: slice,
                        base_offset: chunk_base,
                        encoding,
                        offset_map: None,
                    },
                )?;
                byte_pos = end;
            }
            return Ok(());
        }
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbEmitChunkV2,
            &RpcCbEmitChunkReqRef {
                text,
                base_offset,
                encoding,
                offset_map,
            },
        )?;
        Ok(())
    }

    fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError> {
        self.flush_pending_records()?;
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbPushLocatorV2,
            &RpcCbPushLocatorReq { segment },
        )?;
        Ok(())
    }

    fn pop_locator(&mut self) {
        if let Err(err) = self.flush_pending_records()
            && self.deferred_flush_err.is_none()
        {
            self.deferred_flush_err = Some(err);
        }
        let _: Result<(), PluginError> = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbPopLocator,
            &(),
        );
    }

    fn open_child_stream(
        &mut self,
        entry_path: &str,
        known_len: Option<u64>,
        locator: Option<LocatorSegment>,
        mime_hint: Option<&str>,
    ) -> Result<Box<dyn RuntimeChildStream>, PluginError> {
        self.flush_pending_records()?;
        let resp: RpcCbOpenChildResp = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbOpenChildStreamV2,
            &RpcCbOpenChildReq {
                entry_path: entry_path.to_owned(),
                known_len,
                locator,
                mime_hint: mime_hint.map(str::to_owned),
            },
        )?;
        Ok(Box::new(RpcChildProxy {
            channel: Arc::clone(&self.channel),
            call_id: self.call_id,
            stream_id: self.stream_id,
            child_id: resp.child_id,
        }))
    }

    fn emit_record_batch(&mut self, fields: &[RuntimeRecordField]) -> Result<(), PluginError> {
        self.take_deferred_err()?;
        self.check_cancelled_and_drop_buffer()?;

        let row_est = estimate_record_row_wire_bytes(fields);
        if !self.pending_rows.rows.is_empty()
            && (self.pending_rows.rows.len() >= MAX_BUFFERED_RECORD_ROWS
                || self.pending_rows.approx_bytes.saturating_add(row_est) > self.max_batch_bytes)
        {
            self.flush_pending_records()?;
        }

        if row_est > self.max_batch_bytes {
            let _: () = invoke_host_cb(
                &self.channel,
                self.call_id,
                self.stream_id,
                RpcOp::CbEmitRecordBatchV2,
                &RpcCbEmitRecordBatchReqRef { fields },
            )?;
            return Ok(());
        }

        self.pending_rows.rows.push(fields.to_vec());
        self.pending_rows.approx_bytes = self.pending_rows.approx_bytes.saturating_add(row_est);
        if self.pending_rows.rows.len() >= MAX_BUFFERED_RECORD_ROWS
            || self.pending_rows.approx_bytes >= self.max_batch_bytes
        {
            self.flush_pending_records()?;
        }
        Ok(())
    }

    fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
        self.flush_pending_records()?;
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbEmitProgress,
            &RpcCbEmitProgressReq {
                progress: progress.clone(),
            },
        )?;
        Ok(())
    }

    fn escalate(&mut self, reason_code: u32, detail: &str) -> Result<(), PluginError> {
        self.flush_pending_records()?;
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbEscalate,
            &RpcCbEscalateReq {
                reason_code,
                detail: detail.to_owned(),
            },
        )?;
        Ok(())
    }

    fn skip(&mut self, reason_code: u32) -> Result<(), PluginError> {
        self.flush_pending_records()?;
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbSkip,
            &RpcCbSkipReq { reason_code },
        )?;
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_handle.is_cancelled()
    }
}

struct RpcExportSinkProxy {
    channel: Arc<Mutex<ShmChannel>>,
    cancel_handle: ShmCancelHandle,
    call_id: Arc<Mutex<u64>>,
    stream_id: u64,
}

impl RuntimeExportSink for RpcExportSinkProxy {
    fn write(&mut self, data: &[u8]) -> Result<(), PluginError> {
        let call_id = *self.call_id.lock().unwrap_or_else(PoisonError::into_inner);
        for chunk in data.chunks(MAX_OOP_BULK_CHUNK_BYTES) {
            let _: () = invoke_host_cb(
                &self.channel,
                call_id,
                self.stream_id,
                RpcOp::CbExportSinkWrite,
                &RpcExportSinkWriteReqRef { data: chunk },
            )?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), PluginError> {
        let call_id = *self.call_id.lock().unwrap_or_else(PoisonError::into_inner);
        let _: () = invoke_host_cb(
            &self.channel,
            call_id,
            self.stream_id,
            RpcOp::CbExportSinkFlush,
            &(),
        )?;
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_handle.is_cancelled()
    }
}

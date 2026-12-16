//! Single-threaded child worker entrypoint (`ads-plugin-host`) executing native `ADS_ABI_V1`
//! plugins inside OS containment and serving bidirectional RPC v1.2 over dual SPSC SHM rings.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{MemoryGovernor, MemoryProfile};
use ads_plugin::{FrameStatus, IpcFault, PluginError, ShmFrameCodec};
use ads_types::LocatorSegment;
use ads_validate::Verdict;
use serde::{Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::native_in_process::{LoadedNativePlugin, NativeInProcessRuntime};
use crate::oop::containment::apply_child_containment;
use crate::oop::protocol::{
    MAX_OOP_BULK_CHUNK_BYTES, RpcAnalyzeBatchReq, RpcAnalyzeBatchResp, RpcBeginExportReq,
    RpcCapsResp, RpcCbCancelledResp, RpcCbChildIdReq, RpcCbChildWriteReq, RpcCbEmitChunkReq,
    RpcCbEmitProgressReq, RpcCbEmitRecordBatchReq, RpcCbEscalateReq, RpcCbOpenChildReq,
    RpcCbOpenChildResp, RpcCbPushLocatorReq, RpcCbReadAtReq, RpcCbReadReq, RpcCbReadResp,
    RpcCbSkipReq, RpcErrorBody, RpcExportSinkWriteReq, RpcExtractReq, RpcExtractResp, RpcInitReq,
    RpcInitResp, RpcOp, RpcPacket, RpcProbeReq, RpcProbeResp, RpcResolveArchiveEntryReq,
    RpcResolveLocatorReq, RpcResolveLocatorResp, RpcValidateBatchReq, RpcValidateBatchResp,
    RpcWriteDistinctReq, RpcWriteFindingReq, RpcWriteObjectReq, decode_rpc_body, decode_rpc_packet,
    encode_rpc,
};
use crate::oop::shm::{ChildTransportArgs, ShmChannel};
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

    let mut i = 0;
    while i < args.len() {
        let key = args[i].as_str();
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        match key {
            #[cfg(unix)]
            "--shm-fd" => {
                shm_fd = Some(val.parse().map_err(|_| format!("invalid --shm-fd: {val}"))?);
            }
            #[cfg(unix)]
            "--h2c-fd" => {
                h2c_fd = Some(val.parse().map_err(|_| format!("invalid --h2c-fd: {val}"))?);
            }
            #[cfg(unix)]
            "--c2h-fd" => {
                c2h_fd = Some(val.parse().map_err(|_| format!("invalid --c2h-fd: {val}"))?);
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
    })
}

#[allow(clippy::too_many_lines)]
fn run_host_inner(args: &[String]) -> Result<(), String> {
    let parsed = parse_args(args)?;

    // Apply OS containment strictly BEFORE loading any plugin library.
    apply_child_containment(parsed.ppid, parsed.mem_limit)
        .map_err(|e| format!("containment setup failed: {e}"))?;

    let channel = ShmChannel::attach_child(&parsed.transport, ShmFrameCodec::default())
        .map_err(|e| format!("SHM attach failed: {e}"))?;
    let channel = Arc::new(Mutex::new(channel));

    // Wait for initial `RpcOp::Init` command.
    let init_pkt = recv_packet(&channel).map_err(|e| format!("failed to receive Init: {e}"))?;
    if init_pkt.op != RpcOp::Init {
        return Err(format!("expected Init op, got {:?}", init_pkt.op));
    }
    let init_req: RpcInitReq =
        decode_rpc_body(&init_pkt.body).map_err(|e| format!("invalid Init payload: {e}"))?;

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
            send_ok(&channel, init_pkt.call_id, init_pkt.stream_id, &resp)
                .map_err(|e| e.to_string())?;
            p
        }
        Err(err) => {
            let _ = send_plugin_err(&channel, init_pkt.call_id, init_pkt.stream_id, &err);
            return Err(format!("plugin init failed: {err}"));
        }
    };

    // Main single-threaded RPC loop.
    loop {
        let Ok(pkt) = recv_packet(&channel) else {
            break; // Host closed channel -> exit cleanly and run plugin Drop.
        };
        match pkt.op {
            RpcOp::Shutdown => {
                let _ = send_ok(&channel, pkt.call_id, pkt.stream_id, &());
                break;
            }
            RpcOp::GetCapabilities => match plugin.extractor_capabilities() {
                Ok(capabilities) => {
                    let _ = send_ok(
                        &channel,
                        pkt.call_id,
                        pkt.stream_id,
                        &RpcCapsResp { capabilities },
                    );
                }
                Err(err) => {
                    let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                }
            },
            RpcOp::Probe => match decode_rpc_body::<RpcProbeReq>(&pkt.body) {
                Ok(req) => match plugin.probe(&req.info) {
                    Ok(score) => {
                        let resp = RpcProbeResp {
                            supported: score.supported,
                            probe_match: score.probe_match,
                            confidence: score.confidence,
                            tier: score.tier,
                            priority: score.priority,
                        };
                        let _ = send_ok(&channel, pkt.call_id, pkt.stream_id, &resp);
                    }
                    Err(err) => {
                        let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                    }
                },
                Err(err) => {
                    let _ = send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::ExtractStreamV2 => match decode_rpc_body::<RpcExtractReq>(&pkt.body) {
                Ok(req) => {
                    let mut source = RpcSourceProxy {
                        channel: Arc::clone(&channel),
                        call_id: pkt.call_id,
                        stream_id: pkt.stream_id,
                        total_len: req.total_len,
                        is_random_access: req.is_random_access,
                    };
                    let mut sink = RpcSinkProxy {
                        channel: Arc::clone(&channel),
                        call_id: pkt.call_id,
                        stream_id: pkt.stream_id,
                    };
                    match plugin.extract_stream(&mut source, &req.ctx, &mut sink) {
                        Ok(outcome) => {
                            let _ = send_ok(
                                &channel,
                                pkt.call_id,
                                pkt.stream_id,
                                &RpcExtractResp { outcome },
                            );
                        }
                        Err(err) => {
                            let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                        }
                    }
                }
                Err(err) => {
                    let _ = send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::ResolveLocatorText => match decode_rpc_body::<RpcResolveLocatorReq>(&pkt.body) {
                Ok(req) => {
                    let mut source = RpcSourceProxy {
                        channel: Arc::clone(&channel),
                        call_id: pkt.call_id,
                        stream_id: pkt.stream_id,
                        total_len: req.total_len,
                        is_random_access: req.is_random_access,
                    };
                    match plugin.resolve_locator_text(&mut source, &req.segments) {
                        Ok(resolved) => {
                            let _ = send_ok(
                                &channel,
                                pkt.call_id,
                                pkt.stream_id,
                                &RpcResolveLocatorResp { resolved },
                            );
                        }
                        Err(err) => {
                            let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                        }
                    }
                }
                Err(err) => {
                    let _ = send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::ResolveArchiveEntry => {
                match decode_rpc_body::<RpcResolveArchiveEntryReq>(&pkt.body) {
                    Ok(req) => {
                        let mut source = RpcSourceProxy {
                            channel: Arc::clone(&channel),
                            call_id: pkt.call_id,
                            stream_id: pkt.stream_id,
                            total_len: req.total_len,
                            is_random_access: req.is_random_access,
                        };
                        let child = Box::new(RpcChildProxy {
                            channel: Arc::clone(&channel),
                            call_id: pkt.call_id,
                            stream_id: pkt.stream_id,
                            child_id: req.child_id,
                        });
                        match plugin.resolve_archive_entry(&mut source, &req.entry_path, child) {
                            Ok(()) => {
                                let _ = send_ok(&channel, pkt.call_id, pkt.stream_id, &());
                            }
                            Err(err) => {
                                let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                            }
                        }
                    }
                    Err(err) => {
                        let _ = send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                    }
                }
            }
            RpcOp::BeginExportV2 => {
                if !handle_export_session(&plugin, &channel, &pkt) {
                    break;
                }
            }
            RpcOp::ValidateBatch => match decode_rpc_body::<RpcValidateBatchReq>(&pkt.body) {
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
                            let _ = send_ok(
                                &channel,
                                pkt.call_id,
                                pkt.stream_id,
                                &RpcValidateBatchResp { verdicts: raw },
                            );
                        }
                        Err(err) => {
                            let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                        }
                    }
                }
                Err(err) => {
                    let _ = send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::AnalyzeBatch => match decode_rpc_body::<RpcAnalyzeBatchReq>(&pkt.body) {
                Ok(req) => match plugin.analyze_batch(&req.chunks) {
                    Ok(findings) => {
                        let _ = send_ok(
                            &channel,
                            pkt.call_id,
                            pkt.stream_id,
                            &RpcAnalyzeBatchResp { findings },
                        );
                    }
                    Err(err) => {
                        let _ = send_plugin_err(&channel, pkt.call_id, pkt.stream_id, &err);
                    }
                },
                Err(err) => {
                    let _ = send_err(&channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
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
            }
        }
    }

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
    begin_pkt: &RpcPacket,
) -> bool {
    let req: RpcBeginExportReq = match decode_rpc_body(&begin_pkt.body) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_err(
                channel,
                begin_pkt.call_id,
                begin_pkt.stream_id,
                1,
                &err.to_string(),
            );
            return true;
        }
    };

    let active_call_id = Arc::new(Mutex::new(begin_pkt.call_id));
    let sink = Box::new(RpcExportSinkProxy {
        channel: Arc::clone(channel),
        call_id: Arc::clone(&active_call_id),
        stream_id: begin_pkt.stream_id,
    });

    let mut session = match plugin.begin_export(&req.meta_json, sink) {
        Ok(s) => {
            if send_ok(channel, begin_pkt.call_id, begin_pkt.stream_id, &()).is_err() {
                s.abort();
                return false;
            }
            s
        }
        Err(err) => {
            let _ = send_plugin_err(channel, begin_pkt.call_id, begin_pkt.stream_id, &err);
            return true;
        }
    };

    loop {
        let Ok(pkt) = recv_packet(channel) else {
            session.abort();
            return false;
        };
        *active_call_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = pkt.call_id;

        match pkt.op {
            RpcOp::WriteObjectV2 => match decode_rpc_body::<RpcWriteObjectReq>(&pkt.body) {
                Ok(req) => match session.write_object(&req.object) {
                    Ok(()) => {
                        let _ = send_ok(channel, pkt.call_id, pkt.stream_id, &());
                    }
                    Err(err) => {
                        let _ = send_plugin_err(channel, pkt.call_id, pkt.stream_id, &err);
                    }
                },
                Err(err) => {
                    let _ = send_err(channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::WriteFindingV2 => match decode_rpc_body::<RpcWriteFindingReq>(&pkt.body) {
                Ok(req) => match session.write_finding(&req.finding) {
                    Ok(()) => {
                        let _ = send_ok(channel, pkt.call_id, pkt.stream_id, &());
                    }
                    Err(err) => {
                        let _ = send_plugin_err(channel, pkt.call_id, pkt.stream_id, &err);
                    }
                },
                Err(err) => {
                    let _ = send_err(channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::WriteDistinctV2 => match decode_rpc_body::<RpcWriteDistinctReq>(&pkt.body) {
                Ok(req) => match session.write_distinct(&req.distinct) {
                    Ok(()) => {
                        let _ = send_ok(channel, pkt.call_id, pkt.stream_id, &());
                    }
                    Err(err) => {
                        let _ = send_plugin_err(channel, pkt.call_id, pkt.stream_id, &err);
                    }
                },
                Err(err) => {
                    let _ = send_err(channel, pkt.call_id, pkt.stream_id, 1, &err.to_string());
                }
            },
            RpcOp::FinishExport => {
                match session.finish() {
                    Ok(()) => {
                        let _ = send_ok(channel, pkt.call_id, pkt.stream_id, &());
                    }
                    Err(err) => {
                        let _ = send_plugin_err(channel, pkt.call_id, pkt.stream_id, &err);
                    }
                }
                return true;
            }
            RpcOp::AbortExport => {
                session.abort();
                let _ = send_ok(channel, pkt.call_id, pkt.stream_id, &());
                return true;
            }
            RpcOp::Shutdown => {
                session.abort();
                let _ = send_ok(channel, pkt.call_id, pkt.stream_id, &());
                return false;
            }
            other => {
                let _ = send_err(
                    channel,
                    pkt.call_id,
                    pkt.stream_id,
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

fn recv_packet(channel: &Arc<Mutex<ShmChannel>>) -> Result<RpcPacket, IpcFault> {
    let frame = {
        let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
        ch.recv_frame(None, None)?
    };
    let payload = Zeroizing::new(frame.payload);
    decode_rpc_packet(&payload)
}

fn send_ok<T: Serialize>(
    channel: &Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
    val: &T,
) -> Result<(), IpcFault> {
    let payload = encode_rpc(call_id, stream_id, RpcOp::ResponseOk, val)?;
    let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
    ch.send_frame(FrameStatus::Ok, &payload, None, None)?;
    Ok(())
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
    let payload = encode_rpc(call_id, stream_id, RpcOp::ResponseErr, &body)?;
    let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
    ch.send_frame(FrameStatus::ErrPlugin, &payload, None, None)?;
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
    let payload = encode_rpc(call_id, stream_id, op, req)?;
    let reply_pkt = {
        let mut ch = channel.lock().unwrap_or_else(PoisonError::into_inner);
        ch.send_frame(FrameStatus::Ok, &payload, None, None)?;
        let frame = ch.recv_frame(None, None)?;
        let raw = Zeroizing::new(frame.payload);
        decode_rpc_packet(&raw)?
    };
    match reply_pkt.op {
        RpcOp::CbResponseOk => Ok(decode_rpc_body(&reply_pkt.body)?),
        RpcOp::CbResponseErr => {
            let err: RpcErrorBody = decode_rpc_body(&reply_pkt.body)?;
            Err(PluginError::PluginInvocationFailed {
                status: err.status,
                message: err.message,
            })
        }
        other => Err(PluginError::Ipc(IpcFault::CorruptFrame(format!(
            "unexpected callback response op {other:?}"
        )))),
    }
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
                &RpcCbChildWriteReq {
                    child_id: self.child_id,
                    data: chunk.to_vec(),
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

struct RpcSinkProxy {
    channel: Arc<Mutex<ShmChannel>>,
    call_id: u64,
    stream_id: u64,
}

impl RuntimeExtractorSink for RpcSinkProxy {
    fn emit_chunk(
        &mut self,
        text: &str,
        base_offset: Option<u64>,
        encoding: Option<&str>,
        offset_map: Option<&RuntimeOffsetMap>,
    ) -> Result<(), PluginError> {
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
                    &RpcCbEmitChunkReq {
                        text: slice.to_owned(),
                        base_offset: chunk_base,
                        encoding: encoding.map(str::to_owned),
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
            &RpcCbEmitChunkReq {
                text: text.to_owned(),
                base_offset,
                encoding: encoding.map(str::to_owned),
                offset_map: offset_map.cloned(),
            },
        )?;
        Ok(())
    }

    fn push_locator(&mut self, segment: LocatorSegment) -> Result<(), PluginError> {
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
        let _: () = invoke_host_cb(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbEmitRecordBatchV2,
            &RpcCbEmitRecordBatchReq {
                fields: fields.to_vec(),
            },
        )?;
        Ok(())
    }

    fn emit_progress(&mut self, progress: &RuntimeProgressInfo) -> Result<(), PluginError> {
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
        invoke_host_cb::<(), RpcCbCancelledResp>(
            &self.channel,
            self.call_id,
            self.stream_id,
            RpcOp::CbCheckCancelled,
            &(),
        )
        .map_or(true, |r| r.cancelled)
    }
}

struct RpcExportSinkProxy {
    channel: Arc<Mutex<ShmChannel>>,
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
                &RpcExportSinkWriteReq {
                    data: chunk.to_vec(),
                },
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
        let call_id = *self.call_id.lock().unwrap_or_else(PoisonError::into_inner);
        invoke_host_cb::<(), RpcCbCancelledResp>(
            &self.channel,
            call_id,
            self.stream_id,
            RpcOp::CbExportCheckCancelled,
            &(),
        )
        .map_or(true, |r| r.cancelled)
    }
}

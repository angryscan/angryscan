//! Bidirectional RPC v1.2 wire protocol carried inside `ShmFrameCodec` frames.
//!
//! Each frame payload begins with a fixed 17-byte little-endian RPC header:
//! - `0..8`: `call_id: u64`
//! - `8..16`: `stream_id: u64`
//! - `16`: `op: u8` ([`RpcOp`])
//! - `17..`: CBOR-encoded message body (`ciborium`).

use std::io::Cursor;

use ads_plugin::{IpcFault, PluginKind};
use ads_types::LocatorSegment;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::types::{
    RuntimeChunkInput, RuntimeExportDistinct, RuntimeExportFinding, RuntimeExportObject,
    RuntimeExtractContext, RuntimeExtractOutcome, RuntimeExtractorCapabilities, RuntimeOffsetMap,
    RuntimeProbeInfo, RuntimeProbeMatch, RuntimeProgressInfo, RuntimeRecordField,
    RuntimeResolvedLocatorText, RuntimeSpanFinding,
};

/// Fixed RPC header size in bytes (`call_id: u64` + `stream_id: u64` + `op: u8`).
pub const RPC_HEADER_LEN: usize = 17;

/// Maximum bulk chunk size transferred per SHM RPC message (`256 KiB`).
pub const MAX_OOP_BULK_CHUNK_BYTES: usize = 256 * 1024;

/// RPC operation tag byte (`offset 16` of every SHM frame payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RpcOp {
    // Lifecycle
    Init = 1,
    Shutdown = 2,
    GetCapabilities = 3,
    Probe = 4,

    // Extractor & callbacks
    ExtractStreamV2 = 10,
    CbRead = 11,
    CbReadAt = 12,
    CbEmitChunkV2 = 13,
    CbPushLocatorV2 = 14,
    CbPopLocator = 15,
    CbOpenChildStreamV2 = 16,
    CbChildWrite = 17,
    CbChildFinish = 18,
    CbChildAbort = 19,
    CbEmitRecordBatchV2 = 20,
    CbEmitProgress = 21,
    CbEscalate = 22,
    CbSkip = 23,
    CbCheckCancelled = 24,

    // Reveal
    ResolveLocatorText = 30,
    ResolveArchiveEntry = 31,

    // Exporter & callbacks
    BeginExportV2 = 40,
    WriteObjectV2 = 41,
    WriteFindingV2 = 42,
    WriteDistinctV2 = 43,
    FinishExport = 44,
    AbortExport = 45,
    CbExportSinkWrite = 46,
    CbExportSinkFlush = 47,
    CbExportCheckCancelled = 48,

    // Validator / Analyzer
    ValidateBatch = 50,
    AnalyzeBatch = 51,

    // Responses
    ResponseOk = 100,
    ResponseErr = 101,
    CbResponseOk = 102,
    CbResponseErr = 103,
}

impl RpcOp {
    /// Parses a raw opcode byte.
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            1 => Some(Self::Init),
            2 => Some(Self::Shutdown),
            3 => Some(Self::GetCapabilities),
            4 => Some(Self::Probe),
            10 => Some(Self::ExtractStreamV2),
            11 => Some(Self::CbRead),
            12 => Some(Self::CbReadAt),
            13 => Some(Self::CbEmitChunkV2),
            14 => Some(Self::CbPushLocatorV2),
            15 => Some(Self::CbPopLocator),
            16 => Some(Self::CbOpenChildStreamV2),
            17 => Some(Self::CbChildWrite),
            18 => Some(Self::CbChildFinish),
            19 => Some(Self::CbChildAbort),
            20 => Some(Self::CbEmitRecordBatchV2),
            21 => Some(Self::CbEmitProgress),
            22 => Some(Self::CbEscalate),
            23 => Some(Self::CbSkip),
            24 => Some(Self::CbCheckCancelled),
            30 => Some(Self::ResolveLocatorText),
            31 => Some(Self::ResolveArchiveEntry),
            40 => Some(Self::BeginExportV2),
            41 => Some(Self::WriteObjectV2),
            42 => Some(Self::WriteFindingV2),
            43 => Some(Self::WriteDistinctV2),
            44 => Some(Self::FinishExport),
            45 => Some(Self::AbortExport),
            46 => Some(Self::CbExportSinkWrite),
            47 => Some(Self::CbExportSinkFlush),
            48 => Some(Self::CbExportCheckCancelled),
            50 => Some(Self::ValidateBatch),
            51 => Some(Self::AnalyzeBatch),
            100 => Some(Self::ResponseOk),
            101 => Some(Self::ResponseErr),
            102 => Some(Self::CbResponseOk),
            103 => Some(Self::CbResponseErr),
            _ => None,
        }
    }
}

/// Decoded RPC message header (`17` bytes) + zeroizing body bytes.
#[derive(Debug)]
pub struct RpcPacket {
    pub call_id: u64,
    pub stream_id: u64,
    pub op: RpcOp,
    pub body: Zeroizing<Vec<u8>>,
}

/// Encodes `(call_id, stream_id, op, body)` into a zeroizing payload buffer for `ShmFrameCodec`.
pub fn encode_rpc<T: Serialize>(
    call_id: u64,
    stream_id: u64,
    op: RpcOp,
    value: &T,
) -> Result<Zeroizing<Vec<u8>>, IpcFault> {
    let mut out = Zeroizing::new(Vec::with_capacity(RPC_HEADER_LEN + 64));
    out.extend_from_slice(&call_id.to_le_bytes());
    out.extend_from_slice(&stream_id.to_le_bytes());
    out.push(op as u8);
    ciborium::into_writer(value, &mut *out)
        .map_err(|err| IpcFault::CorruptFrame(format!("CBOR encode failed: {err}")))?;
    Ok(out)
}

/// Decodes a 17-byte RPC header from a validated `ShmFrameCodec` payload.
pub fn decode_rpc_packet(payload: &[u8]) -> Result<RpcPacket, IpcFault> {
    if payload.len() < RPC_HEADER_LEN {
        return Err(IpcFault::TruncatedOrTimedOutFrame(format!(
            "RPC payload too short: {} bytes",
            payload.len()
        )));
    }
    let call_id = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0; 8]));
    let stream_id = u64::from_le_bytes(payload[8..16].try_into().unwrap_or([0; 8]));
    let op = RpcOp::from_u8(payload[16])
        .ok_or_else(|| IpcFault::CorruptFrame(format!("unknown RPC op {}", payload[16])))?;
    Ok(RpcPacket {
        call_id,
        stream_id,
        op,
        body: Zeroizing::new(payload[RPC_HEADER_LEN..].to_vec()),
    })
}

/// Deserializes a CBOR body from an [`RpcPacket`].
pub fn decode_rpc_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, IpcFault> {
    ciborium::from_reader(Cursor::new(body))
        .map_err(|err| IpcFault::CorruptFrame(format!("CBOR decode failed: {err}")))
}

// ---------------------------------------------------------------------------
// Wire DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcInitReq {
    pub library_path: String,
    pub module_dir: String,
    pub kind: PluginKind,
    pub cfg_json: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcInitResp {
    pub plugin_id: Option<String>,
    pub plugin_version: Option<String>,
    pub exporter_format_id: Option<String>,
    pub exporter_supports_streaming: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcErrorBody {
    pub status: i32,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCapsResp {
    pub capabilities: Option<RuntimeExtractorCapabilities>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcProbeReq {
    pub info: RuntimeProbeInfo,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcProbeResp {
    pub supported: bool,
    pub probe_match: RuntimeProbeMatch,
    pub confidence: u8,
    pub tier: u8,
    pub priority: u16,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcExtractReq {
    pub total_len: Option<u64>,
    pub is_random_access: bool,
    pub ctx: RuntimeExtractContext,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcExtractResp {
    pub outcome: RuntimeExtractOutcome,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbReadReq {
    pub max_bytes: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbReadAtReq {
    pub offset: u64,
    pub max_bytes: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbReadResp {
    pub data: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEmitChunkReq {
    pub text: String,
    pub base_offset: Option<u64>,
    pub encoding: Option<String>,
    pub offset_map: Option<RuntimeOffsetMap>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbPushLocatorReq {
    pub segment: LocatorSegment,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbOpenChildReq {
    pub entry_path: String,
    pub known_len: Option<u64>,
    pub locator: Option<LocatorSegment>,
    pub mime_hint: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbOpenChildResp {
    pub child_id: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbChildWriteReq {
    pub child_id: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbChildIdReq {
    pub child_id: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEmitRecordBatchReq {
    pub fields: Vec<RuntimeRecordField>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEmitProgressReq {
    pub progress: RuntimeProgressInfo,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEscalateReq {
    pub reason_code: u32,
    pub detail: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbSkipReq {
    pub reason_code: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbCancelledResp {
    pub cancelled: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResolveLocatorReq {
    pub total_len: Option<u64>,
    pub is_random_access: bool,
    pub segments: Vec<LocatorSegment>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResolveLocatorResp {
    pub resolved: Option<RuntimeResolvedLocatorText>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResolveArchiveEntryReq {
    pub total_len: Option<u64>,
    pub is_random_access: bool,
    pub entry_path: String,
    pub child_id: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcBeginExportReq {
    pub meta_json: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcWriteObjectReq {
    pub object: RuntimeExportObject,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcWriteFindingReq {
    pub finding: RuntimeExportFinding,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcWriteDistinctReq {
    pub distinct: RuntimeExportDistinct,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcExportSinkWriteReq {
    pub data: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcValidateBatchReq {
    pub detector_key: String,
    pub candidates: Vec<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcValidateBatchResp {
    pub verdicts: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcAnalyzeBatchReq {
    pub chunks: Vec<RuntimeChunkInput>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcAnalyzeBatchResp {
    pub findings: Vec<RuntimeSpanFinding>,
}

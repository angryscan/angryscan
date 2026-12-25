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
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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
    CbEmitRecordBatchMulti = 25,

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
    WriteExportBatch = 49,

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
            25 => Some(Self::CbEmitRecordBatchMulti),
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
            49 => Some(Self::WriteExportBatch),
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

/// Zero-copy borrowed RPC packet header (`17` bytes) + body slice.
#[derive(Debug, Clone, Copy)]
pub struct RpcPacketRef<'a> {
    pub call_id: u64,
    pub stream_id: u64,
    pub op: RpcOp,
    pub body: &'a [u8],
}

/// Returns a right-sized initial capacity hint for encoding an [`RpcOp`] payload.
#[must_use]
pub const fn rpc_initial_capacity_hint(op: RpcOp) -> usize {
    match op {
        RpcOp::CbEmitChunkV2
        | RpcOp::CbChildWrite
        | RpcOp::CbExportSinkWrite
        | RpcOp::CbEmitRecordBatchMulti
        | RpcOp::WriteExportBatch
        | RpcOp::AnalyzeBatch
        | RpcOp::ValidateBatch
        | RpcOp::Probe => RPC_HEADER_LEN + 4096,
        RpcOp::ResponseOk | RpcOp::CbResponseOk => RPC_HEADER_LEN + 1024,
        _ => RPC_HEADER_LEN + 512,
    }
}

/// Encodes `(call_id, stream_id, op, body)` into a zeroizing payload buffer for `ShmFrameCodec`.
pub fn encode_rpc<T: Serialize>(
    call_id: u64,
    stream_id: u64,
    op: RpcOp,
    value: &T,
) -> Result<Zeroizing<Vec<u8>>, IpcFault> {
    let mut out = Zeroizing::new(Vec::with_capacity(rpc_initial_capacity_hint(op)));
    encode_rpc_into(&mut out, call_id, stream_id, op, value)?;
    Ok(out)
}

/// Encodes `(call_id, stream_id, op, body)` into an existing `Zeroizing<Vec<u8>>` buffer,
/// clearing any previous contents before encoding.
pub fn encode_rpc_into<T: Serialize>(
    out: &mut Zeroizing<Vec<u8>>,
    call_id: u64,
    stream_id: u64,
    op: RpcOp,
    value: &T,
) -> Result<(), IpcFault> {
    if !out.is_empty() {
        out.as_mut_slice().zeroize();
        out.clear();
    }
    let hint = rpc_initial_capacity_hint(op);
    let cur_cap = out.capacity();
    if cur_cap < hint {
        out.reserve(hint - cur_cap);
    }
    out.extend_from_slice(&call_id.to_le_bytes());
    out.extend_from_slice(&stream_id.to_le_bytes());
    out.push(op as u8);
    ciborium::into_writer(value, &mut **out)
        .map_err(|err| IpcFault::CorruptFrame(format!("CBOR encode failed: {err}")))?;
    Ok(())
}

/// Decodes a 17-byte RPC header from a validated `ShmFrameCodec` payload without copying the body.
pub fn decode_rpc_packet_borrowed(payload: &[u8]) -> Result<RpcPacketRef<'_>, IpcFault> {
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
    Ok(RpcPacketRef {
        call_id,
        stream_id,
        op,
        body: &payload[RPC_HEADER_LEN..],
    })
}

/// Decodes a 17-byte RPC header from a validated `ShmFrameCodec` payload.
pub fn decode_rpc_packet(payload: &[u8]) -> Result<RpcPacket, IpcFault> {
    let borrowed = decode_rpc_packet_borrowed(payload)?;
    Ok(RpcPacket {
        call_id: borrowed.call_id,
        stream_id: borrowed.stream_id,
        op: borrowed.op,
        body: Zeroizing::new(borrowed.body.to_vec()),
    })
}

/// Internal `serde` helpers encoding raw byte buffers as compact CBOR byte strings (Major Type 2)
/// while accepting both CBOR byte strings and legacy CBOR/JSON integer sequences on decode.
pub(crate) mod cbor_bytes {
    use std::fmt;

    use serde::de::{Deserializer, Error as DeError, SeqAccess, Visitor};
    use serde::ser::{Serialize, Serializer};
    use zeroize::Zeroizing;

    /// Maximum initial byte capacity reserved from an untrusted `SeqAccess::size_hint()`
    /// in fallback sequence decoding (`CWE-789` protection).
    const MAX_UNTRUSTED_SEQ_INITIAL_RESERVE: usize = 4096;

    pub fn serialize<T: AsRef<[u8]> + ?Sized, S: Serializer>(
        bytes: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes.as_ref())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        deserializer.deserialize_any(BytesVisitor)
    }

    struct BytesVisitor;

    impl<'de> Visitor<'de> for BytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a CBOR byte string or sequence of u8")
        }

        fn visit_bytes<E: DeError>(self, v: &[u8]) -> Result<Self::Value, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: DeError>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            // CWE-789 guard: NEVER trust `seq.size_hint()` directly for `Vec::with_capacity`.
            let init_cap = seq
                .size_hint()
                .unwrap_or(0)
                .min(MAX_UNTRUSTED_SEQ_INITIAL_RESERVE);
            let mut out = Zeroizing::new(Vec::with_capacity(init_cap));
            while let Some(byte) = seq.next_element::<u8>()? {
                out.push(byte);
            }
            Ok(std::mem::take(&mut *out))
        }
    }

    pub(crate) struct ByteSliceRef<'a>(pub &'a [u8]);

    impl Serialize for ByteSliceRef<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    pub(crate) struct ByteBufEntry(pub Vec<u8>);

    impl<'de> serde::Deserialize<'de> for ByteBufEntry {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::cbor_bytes::deserialize(deserializer).map(Self)
        }
    }

    pub mod option {
        use std::fmt;

        use serde::de::{Deserializer, Error as DeError, SeqAccess, Visitor};
        use serde::ser::Serializer;

        use super::{ByteSliceRef, BytesVisitor};

        #[allow(clippy::ref_option)]
        pub fn serialize<T: AsRef<[u8]>, S: Serializer>(
            opt: &Option<T>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match opt {
                Some(bytes) => serializer.serialize_some(&ByteSliceRef(bytes.as_ref())),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            deserializer.deserialize_option(OptionBytesVisitor)
        }

        struct OptionBytesVisitor;

        impl<'de> Visitor<'de> for OptionBytesVisitor {
            type Value = Option<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an optional CBOR byte string or sequence of u8")
            }

            fn visit_none<E: DeError>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_any(BytesVisitor).map(Some)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                BytesVisitor.visit_seq(seq).map(Some)
            }
        }
    }

    #[allow(dead_code)]
    pub mod zeroizing {
        use serde::de::Deserializer;
        use serde::ser::Serializer;
        use zeroize::Zeroizing;

        pub fn serialize<S: Serializer>(
            bytes: &Zeroizing<Vec<u8>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            super::serialize(bytes.as_slice(), serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Zeroizing<Vec<u8>>, D::Error> {
            super::deserialize(deserializer).map(Zeroizing::new)
        }
    }

    pub mod vec_of_bytes {
        use std::fmt;

        use serde::de::{Deserializer, SeqAccess, Visitor};
        use serde::ser::{SerializeSeq, Serializer};
        use zeroize::Zeroize;

        use super::{ByteBufEntry, ByteSliceRef, MAX_UNTRUSTED_SEQ_INITIAL_RESERVE};

        pub fn serialize<S: Serializer>(
            items: &[Vec<u8>],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(items.len()))?;
            for item in items {
                seq.serialize_element(&ByteSliceRef(item.as_slice()))?;
            }
            seq.end()
        }

        pub fn serialize_slices<S: Serializer>(
            items: &[&[u8]],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(items.len()))?;
            for item in items {
                seq.serialize_element(&ByteSliceRef(item))?;
            }
            seq.end()
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<Vec<u8>>, D::Error> {
            deserializer.deserialize_seq(VecOfBytesVisitor)
        }

        struct VecOfBytesVisitor;

        impl<'de> Visitor<'de> for VecOfBytesVisitor {
            type Value = Vec<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of byte buffers")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let max_elems =
                    (MAX_UNTRUSTED_SEQ_INITIAL_RESERVE / std::mem::size_of::<Vec<u8>>()).max(1);
                let init_cap = seq.size_hint().unwrap_or(0).min(max_elems);
                let mut guard = PartialVecGuard(Vec::with_capacity(init_cap));
                while let Some(entry) = seq.next_element::<ByteBufEntry>()? {
                    guard.0.push(entry.0);
                }
                Ok(std::mem::take(&mut guard.0))
            }
        }

        struct PartialVecGuard(Vec<Vec<u8>>);

        impl Drop for PartialVecGuard {
            fn drop(&mut self) {
                for buf in &mut self.0 {
                    buf.zeroize();
                }
            }
        }
    }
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
    #[serde(with = "cbor_bytes")]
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

impl Drop for RpcProbeReq {
    fn drop(&mut self) {
        self.info.head.zeroize();
        if let Some(tail) = &mut self.info.tail {
            tail.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RpcProbeReq {}

/// Borrowing serialization wrapper for [`RpcProbeReq`].
#[derive(Debug, Serialize)]
pub struct RpcProbeReqRef<'a> {
    pub info: &'a RuntimeProbeInfo,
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

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RpcCbReadResp {
    #[serde(with = "cbor_bytes")]
    pub data: Vec<u8>,
}

/// Borrowing serialization wrapper for [`RpcCbReadResp`].
#[derive(Debug, Serialize)]
pub struct RpcCbReadRespRef<'a> {
    #[serde(serialize_with = "cbor_bytes::serialize")]
    pub data: &'a [u8],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEmitChunkReq {
    pub text: String,
    pub base_offset: Option<u64>,
    pub encoding: Option<String>,
    pub offset_map: Option<RuntimeOffsetMap>,
}

impl Drop for RpcCbEmitChunkReq {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl ZeroizeOnDrop for RpcCbEmitChunkReq {}

/// Borrowing serialization wrapper for [`RpcCbEmitChunkReq`].
#[derive(Debug, Serialize)]
pub struct RpcCbEmitChunkReqRef<'a> {
    pub text: &'a str,
    pub base_offset: Option<u64>,
    pub encoding: Option<&'a str>,
    pub offset_map: Option<&'a RuntimeOffsetMap>,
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
    #[serde(with = "cbor_bytes")]
    pub data: Vec<u8>,
}

impl Drop for RpcCbChildWriteReq {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl ZeroizeOnDrop for RpcCbChildWriteReq {}

/// Borrowing serialization wrapper for [`RpcCbChildWriteReq`].
#[derive(Debug, Serialize)]
pub struct RpcCbChildWriteReqRef<'a> {
    pub child_id: u64,
    #[serde(serialize_with = "cbor_bytes::serialize")]
    pub data: &'a [u8],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbChildIdReq {
    pub child_id: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEmitRecordBatchReq {
    pub fields: Vec<RuntimeRecordField>,
}

impl Drop for RpcCbEmitRecordBatchReq {
    fn drop(&mut self) {
        for field in &mut self.fields {
            field.value.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RpcCbEmitRecordBatchReq {}

/// Borrowing serialization wrapper for [`RpcCbEmitRecordBatchReq`].
#[derive(Debug, Serialize)]
pub struct RpcCbEmitRecordBatchReqRef<'a> {
    pub fields: &'a [RuntimeRecordField],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcCbEmitRecordBatchMultiReq {
    pub rows: Vec<Vec<RuntimeRecordField>>,
}

impl Drop for RpcCbEmitRecordBatchMultiReq {
    fn drop(&mut self) {
        for row in &mut self.rows {
            for field in row {
                field.value.zeroize();
                field.name.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for RpcCbEmitRecordBatchMultiReq {}

/// Borrowing serialization wrapper for [`RpcCbEmitRecordBatchMultiReq`].
#[derive(Debug, Serialize)]
pub struct RpcCbEmitRecordBatchMultiReqRef<'a> {
    pub rows: &'a [Vec<RuntimeRecordField>],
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

impl Drop for RpcResolveLocatorResp {
    fn drop(&mut self) {
        if let Some(resolved) = &mut self.resolved {
            resolved.text.zeroize();
            if let Some(header) = &mut resolved.header_line {
                header.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for RpcResolveLocatorResp {}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResolveArchiveEntryReq {
    pub total_len: Option<u64>,
    pub is_random_access: bool,
    pub entry_path: String,
    pub child_id: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcBeginExportReq {
    #[serde(with = "cbor_bytes")]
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

impl Drop for RpcWriteFindingReq {
    fn drop(&mut self) {
        self.finding.masked_preview.zeroize();
        if let Some(ctx) = &mut self.finding.sanitized_context {
            ctx.zeroize();
        }
        if let Some(raw) = &mut self.finding.raw_value {
            raw.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RpcWriteFindingReq {}

/// Borrowing serialization wrapper for [`RpcWriteFindingReq`].
#[derive(Debug, Serialize)]
pub struct RpcWriteFindingReqRef<'a> {
    pub finding: &'a RuntimeExportFinding,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcWriteDistinctReq {
    pub distinct: RuntimeExportDistinct,
}

impl Drop for RpcWriteDistinctReq {
    fn drop(&mut self) {
        self.distinct.masked_preview.zeroize();
        if let Some(raw) = &mut self.distinct.raw_value {
            raw.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RpcWriteDistinctReq {}

/// Borrowing serialization wrapper for [`RpcWriteDistinctReq`].
#[derive(Debug, Serialize)]
pub struct RpcWriteDistinctReqRef<'a> {
    pub distinct: &'a RuntimeExportDistinct,
}

/// Single ordered export item inside [`RpcWriteExportBatchReq`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RpcExportBatchItem {
    Object(RuntimeExportObject),
    Finding(RuntimeExportFinding),
    Distinct(RuntimeExportDistinct),
}

impl RpcExportBatchItem {
    pub fn zeroize_sensitive(&mut self) {
        match self {
            Self::Object(obj) => {
                obj.source_uri.zeroize();
                if let Some(err) = &mut obj.error_message {
                    err.zeroize();
                }
            }
            Self::Finding(finding) => {
                finding.masked_preview.zeroize();
                if let Some(ctx) = &mut finding.sanitized_context {
                    ctx.zeroize();
                }
                if let Some(raw) = &mut finding.raw_value {
                    raw.zeroize();
                }
                if let Some(hmac) = &mut finding.value_hmac {
                    hmac.zeroize();
                }
            }
            Self::Distinct(distinct) => {
                distinct.masked_preview.zeroize();
                if let Some(raw) = &mut distinct.raw_value {
                    raw.zeroize();
                }
                if let Some(hmac) = &mut distinct.value_hmac {
                    hmac.zeroize();
                }
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcWriteExportBatchReq {
    pub items: Vec<RpcExportBatchItem>,
}

impl Drop for RpcWriteExportBatchReq {
    fn drop(&mut self) {
        for item in &mut self.items {
            item.zeroize_sensitive();
        }
    }
}

impl ZeroizeOnDrop for RpcWriteExportBatchReq {}

/// Borrowing serialization wrapper for [`RpcWriteExportBatchReq`].
#[derive(Debug, Serialize)]
pub struct RpcWriteExportBatchReqRef<'a> {
    pub items: &'a [RpcExportBatchItem],
}

#[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RpcExportSinkWriteReq {
    #[serde(with = "cbor_bytes")]
    pub data: Vec<u8>,
}

/// Borrowing serialization wrapper for [`RpcExportSinkWriteReq`].
#[derive(Debug, Serialize)]
pub struct RpcExportSinkWriteReqRef<'a> {
    #[serde(serialize_with = "cbor_bytes::serialize")]
    pub data: &'a [u8],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcValidateBatchReq {
    pub detector_key: String,
    #[serde(with = "cbor_bytes::vec_of_bytes")]
    pub candidates: Vec<Vec<u8>>,
}

impl Drop for RpcValidateBatchReq {
    fn drop(&mut self) {
        for cand in &mut self.candidates {
            cand.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RpcValidateBatchReq {}

/// Borrowing serialization wrapper for [`RpcValidateBatchReq`].
#[derive(Debug, Serialize)]
pub struct RpcValidateBatchReqRef<'a> {
    pub detector_key: &'a str,
    #[serde(serialize_with = "cbor_bytes::vec_of_bytes::serialize_slices")]
    pub candidates: &'a [&'a [u8]],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcValidateBatchResp {
    #[serde(with = "cbor_bytes")]
    pub verdicts: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcAnalyzeBatchReq {
    pub chunks: Vec<RuntimeChunkInput>,
}

impl Drop for RpcAnalyzeBatchReq {
    fn drop(&mut self) {
        for chunk in &mut self.chunks {
            chunk.data.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RpcAnalyzeBatchReq {}

/// Borrowing serialization wrapper for [`RpcAnalyzeBatchReq`].
#[derive(Debug, Serialize)]
pub struct RpcAnalyzeBatchReqRef<'a> {
    pub chunks: &'a [RuntimeChunkInput],
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcAnalyzeBatchResp {
    pub findings: Vec<RuntimeSpanFinding>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{RuntimeAntiBombLimits, RuntimeReadPlan};

    #[derive(Serialize)]
    struct LegacyRuntimeExtractContext {
        file_name: Option<String>,
        extension: Option<String>,
        mime_hint: Option<String>,
        read_plan: RuntimeReadPlan,
        limits: RuntimeAntiBombLimits,
        max_cpu_threads: u32,
    }

    #[derive(Serialize)]
    struct LegacyRpcExtractReq {
        total_len: Option<u64>,
        is_random_access: bool,
        ctx: LegacyRuntimeExtractContext,
    }

    #[derive(Serialize)]
    #[allow(clippy::struct_excessive_bools)]
    struct LegacyRuntimeExtractorCapabilities {
        format_name: String,
        supported_formats: Vec<String>,
        is_container: bool,
        supports_fast_scan: bool,
        supports_structured_records: bool,
        supports_random_access_striping: bool,
        requires_random_access: bool,
        supports_reveal_resolve: bool,
    }

    #[derive(Serialize)]
    struct LegacyRpcCapsResp {
        capabilities: Option<LegacyRuntimeExtractorCapabilities>,
    }

    #[test]
    fn cbor_roundtrip_and_backcompat_for_extract_req_and_caps_resp() {
        let req = RpcExtractReq {
            total_len: Some(1234),
            is_random_access: true,
            ctx: RuntimeExtractContext {
                file_name: Some(String::from("scan.pdf")),
                extension: Some(String::from("pdf")),
                mime_hint: Some(String::from("application/pdf")),
                read_plan: RuntimeReadPlan::Full,
                limits: RuntimeAntiBombLimits::default(),
                max_cpu_threads: 2,
                ocr_available: true,
            },
        };
        let encoded = encode_rpc(1, 0, RpcOp::ExtractStreamV2, &req).expect("encode RpcExtractReq");
        let pkt = decode_rpc_packet(&encoded).expect("decode packet");
        let decoded: RpcExtractReq = decode_rpc_body(&pkt.body).expect("decode RpcExtractReq");
        assert!(decoded.ctx.ocr_available);
        assert_eq!(decoded.ctx.file_name.as_deref(), Some("scan.pdf"));

        // Legacy CBOR payload without `ocr_available` must deserialize with `ocr_available == false`.
        let legacy_req = LegacyRpcExtractReq {
            total_len: Some(42),
            is_random_access: false,
            ctx: LegacyRuntimeExtractContext {
                file_name: None,
                extension: Some(String::from("pdf")),
                mime_hint: None,
                read_plan: RuntimeReadPlan::Full,
                limits: RuntimeAntiBombLimits::default(),
                max_cpu_threads: 1,
            },
        };
        let legacy_encoded =
            encode_rpc(2, 0, RpcOp::ExtractStreamV2, &legacy_req).expect("encode legacy req");
        let legacy_pkt = decode_rpc_packet(&legacy_encoded).expect("decode legacy packet");
        let legacy_decoded: RpcExtractReq =
            decode_rpc_body(&legacy_pkt.body).expect("decode legacy RpcExtractReq");
        assert!(!legacy_decoded.ctx.ocr_available);

        // RpcCapsResp roundtrip with `supports_ocr = true`.
        let caps_resp = RpcCapsResp {
            capabilities: Some(RuntimeExtractorCapabilities {
                format_name: String::from("image"),
                supported_formats: vec![String::from("image"), String::from("pdf")],
                supports_ocr: true,
                ..RuntimeExtractorCapabilities::default()
            }),
        };
        let caps_encoded =
            encode_rpc(3, 0, RpcOp::ResponseOk, &caps_resp).expect("encode RpcCapsResp");
        let caps_pkt = decode_rpc_packet(&caps_encoded).expect("decode caps packet");
        let caps_decoded: RpcCapsResp =
            decode_rpc_body(&caps_pkt.body).expect("decode RpcCapsResp");
        assert!(caps_decoded.capabilities.expect("caps").supports_ocr);

        // Legacy CBOR payload without `supports_ocr` must deserialize with `supports_ocr == false`.
        let legacy_caps = LegacyRpcCapsResp {
            capabilities: Some(LegacyRuntimeExtractorCapabilities {
                format_name: String::from("pdf"),
                supported_formats: vec![String::from("pdf")],
                is_container: false,
                supports_fast_scan: false,
                supports_structured_records: false,
                supports_random_access_striping: false,
                requires_random_access: true,
                supports_reveal_resolve: true,
            }),
        };
        let legacy_caps_encoded =
            encode_rpc(4, 0, RpcOp::ResponseOk, &legacy_caps).expect("encode legacy caps");
        let legacy_caps_pkt =
            decode_rpc_packet(&legacy_caps_encoded).expect("decode legacy caps packet");
        let legacy_caps_decoded: RpcCapsResp =
            decode_rpc_body(&legacy_caps_pkt.body).expect("decode legacy RpcCapsResp");
        assert!(!legacy_caps_decoded.capabilities.expect("caps").supports_ocr);
    }

    #[derive(Serialize)]
    struct LegacySeqBytesDto {
        data: Vec<u8>,
    }

    #[derive(Serialize, Deserialize)]
    struct ZeroizingBytesDto {
        #[serde(with = "cbor_bytes::zeroizing")]
        secret: Zeroizing<Vec<u8>>,
    }

    #[test]
    fn cbor_bytes_encodes_compact_byte_strings_and_supports_legacy_seq_with_capped_size_hint() {
        // 1. 4096 bytes >= 128 must encode as a compact CBOR byte string (Major Type 2), NOT ~2x int array.
        let raw_payload = vec![0xEEu8; 4096];
        let encoded = encode_rpc(
            7,
            0,
            RpcOp::CbResponseOk,
            &RpcCbReadRespRef { data: &raw_payload },
        )
        .expect("encode RpcCbReadRespRef");
        assert!(
            encoded.len() < RPC_HEADER_LEN + raw_payload.len() + 32,
            "expected compact CBOR byte string, got {} bytes",
            encoded.len()
        );
        let pkt = decode_rpc_packet_borrowed(&encoded).expect("decode borrowed packet");
        let decoded: RpcCbReadResp = decode_rpc_body(pkt.body).expect("decode RpcCbReadResp");
        assert_eq!(decoded.data, raw_payload);

        // 2. Zeroizing<Vec<u8>> roundtrip via `cbor_bytes::zeroizing`.
        let z_dto = ZeroizingBytesDto {
            secret: Zeroizing::new(vec![1, 2, 250, 255]),
        };
        let z_enc = encode_rpc(8, 0, RpcOp::ResponseOk, &z_dto).expect("encode zeroizing dto");
        let z_pkt = decode_rpc_packet_borrowed(&z_enc).expect("decode zeroizing packet");
        let z_dec: ZeroizingBytesDto = decode_rpc_body(z_pkt.body).expect("decode zeroizing dto");
        assert_eq!(&*z_dec.secret, &[1, 2, 250, 255]);

        // 3. Backward-compatible fallback `visit_seq` from legacy CBOR integer-array payload.
        let legacy_bytes: Vec<u8> = (0u8..=255).collect();
        let legacy_enc = encode_rpc(
            9,
            0,
            RpcOp::CbResponseOk,
            &LegacySeqBytesDto {
                data: legacy_bytes.clone(),
            },
        )
        .expect("encode legacy seq dto");
        let legacy_pkt = decode_rpc_packet_borrowed(&legacy_enc).expect("decode legacy seq pkt");
        let legacy_dec: RpcCbReadResp =
            decode_rpc_body(legacy_pkt.body).expect("decode legacy seq into cbor_bytes");
        assert_eq!(legacy_dec.data, legacy_bytes);

        // 4. CWE-789 guard: truncated CBOR map `{"data": <array claiming 0xFFFF_FFFF items>}`
        //    must fail cleanly with EOF without attempting a multi-GiB `Vec::with_capacity`.
        let malicious_cbor: &[u8] = &[
            0xa1, // map(1)
            0x64, b'd', b'a', b't', b'a', // text(4) "data"
            0x9a, 0xff, 0xff, 0xff, 0xff, // array(4_294_967_295) + immediate EOF
        ];
        let err = decode_rpc_body::<RpcCbReadResp>(malicious_cbor)
            .expect_err("truncated huge array must fail cleanly without OOM");
        assert!(matches!(err, IpcFault::CorruptFrame(_)));
    }
}

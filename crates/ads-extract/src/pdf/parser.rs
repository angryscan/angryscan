//! Low-level PDF lexical parser, `xref`/`/XRef` tables, `/ObjStm`, and quota-bounded
//! `FlateDecode` + PNG predictor decompression.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{self, Read};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ads_mem::{BufferLease, PoolError, PoolKind, QuotaError};
use flate2::read::ZlibDecoder;

use crate::archive::{ContainerQuotaState, QuotaLimitedReader, materialize_bounded_stream};
use crate::context::ExtractContext;
use crate::contracts::{ChildStreamData, EscalateReason, ExtractError};
use crate::source::{ExtractInput, RandomAccessSource};

const PDF_MAGIC: &[u8] = b"%PDF-";
const PDF_MAGIC_SCAN_LIMIT: usize = 1024;
const TAIL_SCAN_BYTES: u64 = 16 * 1024;
const INITIAL_OBJ_WINDOW: usize = 16 * 1024;
const MAX_OBJ_WINDOW: usize = 4 * 1024 * 1024;
const MAX_PREV_CHAIN: usize = 128;
const MAX_REF_DEPTH: usize = 32;
const MAX_PARSE_DEPTH: usize = 64;
const DECOMPRESS_CHUNK_BYTES: usize = 8 * 1024;
const MAX_XREF_ROWS: usize = 4_000_000;
const MAX_OBJSTM_ENTRIES: usize = 500_000;
const MAX_OBJSTM_NESTING: usize = 8;
const MAX_OBJSTM_CACHE_ENTRIES: usize = 32;
const MAX_OBJSTM_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MAX_FILTER_CHAIN_LEN: usize = 8;

/// Internal error distinguishing cooperative Tier-2 escalation from hard extraction errors.
#[derive(Debug)]
pub(crate) enum PdfFail {
    Escalate(EscalateReason),
    Hard(ExtractError),
}

impl From<ExtractError> for PdfFail {
    fn from(err: ExtractError) -> Self {
        Self::Hard(err)
    }
}

impl From<QuotaError> for PdfFail {
    fn from(err: QuotaError) -> Self {
        Self::Hard(ExtractError::Quota(err))
    }
}

/// Random-access byte source abstraction avoiding full-file copies for `Slice` and `RandomAccess`.
pub(crate) enum PdfSource<'a> {
    Slice(&'a [u8]),
    RandomAccess(Arc<dyn RandomAccessSource>),
}

impl<'a> PdfSource<'a> {
    pub(crate) fn from_input(
        input: &mut ExtractInput<'a>,
        ctx: &ExtractContext<'_>,
    ) -> Result<Self, ExtractError> {
        if let Some(slice) = input.as_slice() {
            return Ok(Self::Slice(slice));
        }
        if let Some(ra) = input.as_random_access() {
            return Ok(Self::RandomAccess(Arc::clone(ra)));
        }
        let known_len = input.known_len();
        let ra: Arc<dyn RandomAccessSource> =
            match materialize_bounded_stream(input, known_len, ctx, |_, err| {
                ExtractError::from(io::Error::new(err.kind(), err.to_string()))
            })? {
                ChildStreamData::RandomAccess(ra) => ra,
                ChildStreamData::Bytes(bytes) => Arc::new(bytes),
                ChildStreamData::Reader(_) => {
                    unreachable!("materialize_bounded_stream never produces Reader")
                }
            };
        input.promote_to_random_access(Arc::clone(&ra));
        Ok(Self::RandomAccess(ra))
    }

    pub(crate) fn len(&self) -> u64 {
        match self {
            Self::Slice(s) => u64::try_from(s.len()).unwrap_or(u64::MAX),
            Self::RandomAccess(ra) => ra.len(),
        }
    }

    pub(crate) fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ExtractError> {
        match self {
            Self::Slice(s) => Ok(s.read_at(offset, buf)?),
            Self::RandomAccess(ra) => Ok(ra.read_at(offset, buf)?),
        }
    }

    pub(crate) fn read_window(
        &self,
        offset: u64,
        max_len: usize,
    ) -> Result<Cow<'a, [u8]>, ExtractError> {
        let total = self.len();
        if offset >= total || max_len == 0 {
            return Ok(Cow::Borrowed(&[]));
        }
        let avail = usize::try_from(total - offset)
            .unwrap_or(usize::MAX)
            .min(max_len);
        match self {
            Self::Slice(s) => {
                let start = usize::try_from(offset).unwrap_or(s.len());
                let end = start.saturating_add(avail).min(s.len());
                Ok(Cow::Borrowed(&s[start..end]))
            }
            Self::RandomAccess(ra) => {
                let mut buf = vec![0u8; avail];
                ra.read_exact_at(offset, &mut buf)?;
                Ok(Cow::Owned(buf))
            }
        }
    }
}

/// Bounded streaming `io::Read` over a byte range `[pos, end)` in [`PdfSource`].
pub(crate) struct PdfSliceReader<'src, 'a> {
    source: &'src PdfSource<'a>,
    pos: u64,
    end: u64,
    bytes_read: Arc<AtomicU64>,
    io_error: Arc<Mutex<Option<ExtractError>>>,
}

impl<'src, 'a> PdfSliceReader<'src, 'a> {
    pub(crate) fn new(source: &'src PdfSource<'a>, start: u64, len: u64) -> Result<Self, PdfFail> {
        let end = start.checked_add(len).ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "stream range overflow",
            )))
        })?;
        if end > source.len() {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("stream exceeds file length"),
            )));
        }
        Ok(Self {
            source,
            pos: start,
            end,
            bytes_read: Arc::new(AtomicU64::new(0)),
            io_error: Arc::new(Mutex::new(None)),
        })
    }

    pub(crate) fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_read)
    }

    pub(crate) fn io_error(&self) -> Arc<Mutex<Option<ExtractError>>> {
        Arc::clone(&self.io_error)
    }
}

impl Read for PdfSliceReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.end {
            return Ok(0);
        }
        let remaining = self.end - self.pos;
        let max_len = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        match self.source.read_at(self.pos, &mut buf[..max_len]) {
            Ok(n) => {
                if n > max_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "read_at returned more bytes than requested",
                    ));
                }
                let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                self.pos = self.pos.saturating_add(n_u64);
                self.bytes_read.fetch_add(n_u64, Ordering::Relaxed);
                Ok(n)
            }
            Err(err) => {
                let mut guard = self.io_error.lock().unwrap_or_else(PoisonError::into_inner);
                if guard.is_none() {
                    *guard = Some(err.clone());
                }
                Err(io::Error::other(err.to_string()))
            }
        }
    }
}

/// PDF object representation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PdfObj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(Vec<u8>),
    String(Vec<u8>),
    Array(Vec<PdfObj>),
    Dict(BTreeMap<Vec<u8>, PdfObj>),
    Stream {
        dict: BTreeMap<Vec<u8>, PdfObj>,
        data_offset: u64,
    },
    Ref(u32, u16),
}

impl PdfObj {
    pub(crate) fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, PdfObj>> {
        match self {
            Self::Dict(d) | Self::Stream { dict: d, .. } => Some(d),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[PdfObj]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn as_name(&self) -> Option<&[u8]> {
        match self {
            Self::Name(n) => Some(n),
            _ => None,
        }
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn as_number(&self) -> Option<f64> {
        match self {
            Self::Int(v) => Some(*v as f64),
            Self::Real(v) => Some(*v),
            _ => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_ref(&self) -> Option<(u32, u16)> {
        match self {
            Self::Ref(obj, generation) => Some((*obj, *generation)),
            _ => None,
        }
    }
}

pub(crate) fn dict_get<'a>(dict: &'a BTreeMap<Vec<u8>, PdfObj>, key: &[u8]) -> Option<&'a PdfObj> {
    dict.get(key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XrefEntry {
    Free,
    InUse { offset: u64, generation: u16 },
    Compressed { obj_stm_num: u32, index: u32 },
}

/// Decompressed stream bytes backed by `PoolKind::ContainerState` [`BufferLease`]s.
pub(crate) struct LeasedBytes {
    data: Vec<u8>,
    _leases: Vec<BufferLease>,
}

impl LeasedBytes {
    fn empty() -> Self {
        Self {
            data: Vec::new(),
            _leases: Vec::new(),
        }
    }
}

impl Deref for LeasedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

struct CachedObjStm {
    objects: HashMap<u32, PdfObj>,
    bytes: usize,
    _leases: Vec<BufferLease>,
}

struct ObjStmLruCache {
    entries: HashMap<u32, CachedObjStm>,
    order: VecDeque<u32>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl ObjStmLruCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&mut self, obj_stm_num: u32) -> Option<&HashMap<u32, PdfObj>> {
        if !self.entries.contains_key(&obj_stm_num) {
            return None;
        }
        self.order.retain(|&id| id != obj_stm_num);
        self.order.push_back(obj_stm_num);
        self.entries.get(&obj_stm_num).map(|e| &e.objects)
    }

    fn evict_one(&mut self) -> bool {
        while let Some(evict_id) = self.order.pop_front() {
            if let Some(removed) = self.entries.remove(&evict_id) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
                return true;
            }
        }
        false
    }

    fn insert(
        &mut self,
        obj_stm_num: u32,
        objects: HashMap<u32, PdfObj>,
        bytes: usize,
        leases: Vec<BufferLease>,
    ) {
        if self.max_entries == 0 || bytes > self.max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&obj_stm_num) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes);
            self.order.retain(|&id| id != obj_stm_num);
        }
        while (self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(bytes) > self.max_bytes)
            && self.evict_one()
        {}
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.order.push_back(obj_stm_num);
        self.entries.insert(
            obj_stm_num,
            CachedObjStm {
                objects,
                bytes,
                _leases: leases,
            },
        );
    }
}

fn acquire_container_lease_with_cache(
    objstm_cache: &mut ObjStmLruCache,
    ctx: &ExtractContext<'_>,
    bytes: u64,
) -> Result<BufferLease, PdfFail> {
    loop {
        match ctx
            .governor
            .try_acquire_lease(PoolKind::ContainerState, bytes)
        {
            Ok(lease) => return Ok(lease),
            Err(PoolError::PoolExhausted { .. }) if objstm_cache.evict_one() => {}
            Err(err) => return Err(PdfFail::Hard(ExtractError::Pool(err))),
        }
    }
}

struct ParsedObjStm {
    objects: HashMap<u32, PdfObj>,
    bytes: usize,
    leases: Vec<BufferLease>,
}

fn parse_objstm_header(
    header_slice: &[u8],
    count: usize,
    ctx: &ExtractContext<'_>,
) -> Result<Vec<(u32, usize)>, PdfFail> {
    let mut header_pos = 0usize;
    let mut pairs = Vec::with_capacity(count);
    let mut prev_rel_off: Option<usize> = None;
    for idx in 0..count {
        if idx % 1024 == 0 {
            ctx.check_cancelled()?;
        }
        let num = parse_u32_token(header_slice, &mut header_pos).ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "invalid /ObjStm object number",
            )))
        })?;
        let rel_off = parse_usize_token(header_slice, &mut header_pos).ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "invalid /ObjStm object offset",
            )))
        })?;
        if let Some(prev) = prev_rel_off
            && rel_off <= prev
        {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("non-increasing /ObjStm object offset"),
            )));
        }
        prev_rel_off = Some(rel_off);
        pairs.push((num, rel_off));
    }
    Ok(pairs)
}

fn parse_objstm_entries(
    raw: &[u8],
    count: usize,
    first: usize,
    objstm_cache: &mut ObjStmLruCache,
    ctx: &ExtractContext<'_>,
) -> Result<ParsedObjStm, PdfFail> {
    if first > raw.len() {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("/ObjStm /First beyond decoded stream"),
        )));
    }
    if count > first.saturating_add(1) / 3 {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("/ObjStm /N exceeds /First header capacity"),
        )));
    }

    let pairs_bytes = count.saturating_mul(std::mem::size_of::<(u32, usize)>());
    let pairs_lease = if pairs_bytes > 0 {
        Some(acquire_container_lease_with_cache(
            objstm_cache,
            ctx,
            u64::try_from(pairs_bytes).unwrap_or(u64::MAX),
        )?)
    } else {
        None
    };

    let pairs = parse_objstm_header(&raw[..first], count, ctx)?;

    let table_bytes = count
        .saturating_mul(std::mem::size_of::<u32>() + std::mem::size_of::<PdfObj>() + 8)
        .max(64);
    let mut leases = vec![acquire_container_lease_with_cache(
        objstm_cache,
        ctx,
        u64::try_from(table_bytes).unwrap_or(u64::MAX),
    )?];
    let mut total_bytes = table_bytes;
    let mut leased_bytes = table_bytes;

    let mut parsed_entries = HashMap::with_capacity(count);
    let body = &raw[first..];
    let mut next_min_off: Option<usize> = None;
    for (idx, (num, rel_off)) in pairs.into_iter().enumerate() {
        if idx % 256 == 0 {
            ctx.check_cancelled()?;
        }
        if rel_off >= body.len() || next_min_off.is_some_and(|min_off| rel_off < min_off) {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("/ObjStm offset out of bounds or overlapping"),
            )));
        }
        let mut pos = rel_off;
        let parsed = parse_object(body, &mut pos, 0, 0, true).map_err(|_| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "corrupt object inside /ObjStm",
            )))
        })?;
        next_min_off = Some(pos);

        let obj_bytes = estimate_pdf_obj_bytes(&parsed);
        total_bytes = total_bytes.saturating_add(obj_bytes);
        let pending = total_bytes.saturating_sub(leased_bytes);
        if pending >= 256 {
            let lease = acquire_container_lease_with_cache(
                objstm_cache,
                ctx,
                u64::try_from(pending).unwrap_or(u64::MAX),
            )?;
            let granted = usize::try_from(lease.bytes()).unwrap_or(usize::MAX);
            leased_bytes = leased_bytes.saturating_add(granted);
            leases.push(lease);
        }
        parsed_entries.insert(num, parsed);
    }

    drop(pairs_lease);
    let remaining = total_bytes.saturating_sub(leased_bytes);
    if remaining > 0 {
        let lease = acquire_container_lease_with_cache(
            objstm_cache,
            ctx,
            u64::try_from(remaining).unwrap_or(u64::MAX),
        )?;
        leases.push(lease);
    }

    Ok(ParsedObjStm {
        objects: parsed_entries,
        bytes: total_bytes,
        leases,
    })
}

fn estimate_pdf_obj_bytes(obj: &PdfObj) -> usize {
    std::mem::size_of::<PdfObj>()
        + match obj {
            PdfObj::Null
            | PdfObj::Bool(_)
            | PdfObj::Int(_)
            | PdfObj::Real(_)
            | PdfObj::Ref(_, _) => 0,
            PdfObj::Name(v) | PdfObj::String(v) => v.capacity(),
            PdfObj::Array(arr) => {
                arr.capacity() * std::mem::size_of::<PdfObj>()
                    + arr.iter().map(estimate_pdf_obj_bytes).sum::<usize>()
            }
            PdfObj::Dict(d) | PdfObj::Stream { dict: d, .. } => d
                .iter()
                .map(|(k, v)| {
                    k.capacity() + std::mem::size_of::<Vec<u8>>() + estimate_pdf_obj_bytes(v) + 48
                })
                .sum::<usize>(),
        }
}

/// Open parsed PDF document supporting lazy indirect object resolution and stream decompression.
pub(crate) struct PdfDocument<'src, 'a> {
    source: &'src PdfSource<'a>,
    xref: HashMap<u32, XrefEntry>,
    trailer: BTreeMap<Vec<u8>, PdfObj>,
    objstm_cache: ObjStmLruCache,
    loading_objstms: HashSet<u32>,
}

struct ClassicXrefParsed {
    trailer: BTreeMap<Vec<u8>, PdfObj>,
    entries: Vec<(u32, XrefEntry)>,
}

struct XrefStreamParsed {
    dict: BTreeMap<Vec<u8>, PdfObj>,
    entries: Vec<(u32, XrefEntry)>,
}

impl<'src, 'a> PdfDocument<'src, 'a> {
    pub(crate) fn open(
        source: &'src PdfSource<'a>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<Self, PdfFail> {
        ctx.check_cancelled()?;
        let file_len = source.len();
        if file_len < 16 {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("file too small for PDF"),
            )));
        }
        let head = source.read_window(0, PDF_MAGIC_SCAN_LIMIT)?;
        if !head.windows(PDF_MAGIC.len()).any(|w| w == PDF_MAGIC) {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("missing %PDF- header"),
            )));
        }

        let startxref = find_startxref(source)?;
        let mut doc = Self {
            source,
            xref: HashMap::new(),
            trailer: BTreeMap::new(),
            objstm_cache: ObjStmLruCache::new(MAX_OBJSTM_CACHE_ENTRIES, MAX_OBJSTM_CACHE_BYTES),
            loading_objstms: HashSet::new(),
        };

        doc.load_xref_chain(startxref, quota, ctx)?;

        if dict_get(&doc.trailer, b"Encrypt").is_some() {
            return Err(PdfFail::Escalate(EscalateReason::Encrypted));
        }

        Ok(doc)
    }

    pub(crate) fn trailer(&self) -> &BTreeMap<Vec<u8>, PdfObj> {
        &self.trailer
    }

    fn load_xref_chain(
        &mut self,
        initial_offset: u64,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<(), PdfFail> {
        let mut visited = HashSet::new();
        let mut queue = vec![initial_offset];
        let mut steps = 0usize;

        while let Some(offset) = queue.pop() {
            ctx.check_cancelled()?;
            steps += 1;
            if steps > MAX_PREV_CHAIN {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("xref /Prev chain too deep"),
                )));
            }
            if !visited.insert(offset) {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("cycle in xref /Prev chain"),
                )));
            }
            if offset >= self.source.len() {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("xref offset beyond EOF"),
                )));
            }

            let probe_win = self.source.read_window(offset, 64)?;
            let mut idx = 0usize;
            skip_ws_and_comments(&probe_win, &mut idx);

            if probe_win[idx..].starts_with(b"xref")
                && probe_win
                    .get(idx + 4)
                    .is_none_or(|b| is_pdf_ws(*b) || *b == b'%')
            {
                if let Some(prev_u64) =
                    self.load_classic_or_hybrid_xref(offset, &mut visited, quota, ctx)?
                {
                    queue.push(prev_u64);
                }
            } else {
                let parsed = self.parse_xref_stream(offset, quota, ctx)?;
                if dict_get(&parsed.dict, b"Encrypt").is_some() {
                    return Err(PdfFail::Escalate(EscalateReason::Encrypted));
                }
                for (id, entry) in parsed.entries {
                    self.xref.entry(id).or_insert(entry);
                }
                if let Some(prev_off) = dict_get(&parsed.dict, b"Prev").and_then(PdfObj::as_int) {
                    let prev_u64 = u64::try_from(prev_off).map_err(|_| {
                        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                            "negative /Prev offset",
                        )))
                    })?;
                    queue.push(prev_u64);
                }
                merge_trailer_into(&mut self.trailer, parsed.dict);
            }
        }

        if self.xref.is_empty() {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("empty xref table"),
            )));
        }

        Ok(())
    }

    fn load_classic_or_hybrid_xref(
        &mut self,
        offset: u64,
        visited: &mut HashSet<u64>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<Option<u64>, PdfFail> {
        let parsed = self.parse_classic_xref_table(offset)?;
        if dict_get(&parsed.trailer, b"Encrypt").is_some() {
            return Err(PdfFail::Escalate(EscalateReason::Encrypted));
        }
        let mut rev_map: HashMap<u32, XrefEntry> = HashMap::with_capacity(parsed.entries.len());
        for (id, entry) in parsed.entries {
            rev_map.insert(id, entry);
        }
        if let Some(xref_stm_off) = dict_get(&parsed.trailer, b"XRefStm").and_then(PdfObj::as_int) {
            let stm_off = u64::try_from(xref_stm_off).map_err(|_| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "negative /XRefStm offset",
                )))
            })?;
            if stm_off >= self.source.len() {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("/XRefStm offset beyond EOF"),
                )));
            }
            if visited.insert(stm_off) {
                let stm = self.parse_xref_stream(stm_off, quota, ctx)?;
                if dict_get(&stm.dict, b"Encrypt").is_some() {
                    return Err(PdfFail::Escalate(EscalateReason::Encrypted));
                }
                for (id, entry) in stm.entries {
                    if !matches!(entry, XrefEntry::Free) {
                        rev_map.insert(id, entry);
                    }
                }
                merge_trailer_into(&mut self.trailer, stm.dict);
            }
        }
        for (id, entry) in rev_map {
            self.xref.entry(id).or_insert(entry);
        }
        let prev = match dict_get(&parsed.trailer, b"Prev").and_then(PdfObj::as_int) {
            Some(prev_off) => Some(u64::try_from(prev_off).map_err(|_| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "negative /Prev offset",
                )))
            })?),
            None => None,
        };
        merge_trailer_into(&mut self.trailer, parsed.trailer);
        Ok(prev)
    }

    fn parse_classic_xref_table(&self, offset: u64) -> Result<ClassicXrefParsed, PdfFail> {
        let mut window_size = INITIAL_OBJ_WINDOW;
        loop {
            let win = self.source.read_window(offset, window_size)?;
            let at_eof = offset.saturating_add(win.len() as u64) >= self.source.len();
            match try_parse_classic_xref(&win, at_eof) {
                Ok(res) => return Ok(res),
                Err(ParseIncomplete::NeedMore) if window_size < MAX_OBJ_WINDOW && !at_eof => {
                    window_size = (window_size * 2).min(MAX_OBJ_WINDOW);
                }
                Err(ParseIncomplete::NeedMore) => {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                        String::from("truncated classic xref table"),
                    )));
                }
                Err(ParseIncomplete::Corrupt(msg)) => {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(msg)));
                }
            }
        }
    }

    fn parse_xref_stream(
        &mut self,
        offset: u64,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<XrefStreamParsed, PdfFail> {
        let (_, obj) = self.parse_indirect_object_at(offset)?;
        let PdfObj::Stream { dict, data_offset } = obj else {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("expected /XRef stream object"),
            )));
        };

        let is_xref = dict_get(&dict, b"Type")
            .and_then(PdfObj::as_name)
            .is_some_and(|n| n == b"XRef");
        if !is_xref {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("stream at startxref is not /Type /XRef"),
            )));
        }

        // Check /Encrypt early before decompressing stream
        if dict_get(&dict, b"Encrypt").is_some() {
            return Err(PdfFail::Escalate(EscalateReason::Encrypted));
        }

        let layout = parse_xref_w_and_index(&dict)?;
        let widths = layout.widths;
        let index_pairs = layout.index_pairs;
        let row_len = widths[0] + widths[1] + widths[2];

        let raw = self.decode_stream_bytes(&dict, data_offset, quota, ctx)?;
        let mut entries = Vec::new();
        let mut cursor = 0usize;
        let mut total_rows = 0usize;
        for (start_id, count) in index_pairs {
            total_rows = total_rows.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
            if total_rows > MAX_XREF_ROWS {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("/XRef entry count exceeds limit"),
                )));
            }
            for offset_id in 0..count {
                let end = cursor.checked_add(row_len).ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                        "xref stream offset overflow",
                    )))
                })?;
                let row = raw.get(cursor..end).ok_or_else(|| {
                    PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                        "truncated /XRef stream",
                    )))
                })?;
                cursor = end;

                let f0 = if widths[0] == 0 {
                    1
                } else {
                    read_be_u64(&row[..widths[0]])
                };
                let f1 = read_be_u64(&row[widths[0]..widths[0] + widths[1]]);
                let f2 = read_be_u64(&row[widths[0] + widths[1]..]);

                let obj_id = start_id.saturating_add(offset_id);
                let entry = match f0 {
                    0 => XrefEntry::Free,
                    1 => XrefEntry::InUse {
                        offset: f1,
                        generation: u16::try_from(f2).unwrap_or(0),
                    },
                    2 => {
                        let stm_num = u32::try_from(f1).map_err(|_| {
                            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                                "invalid ObjStm number in /XRef",
                            )))
                        })?;
                        let idx = u32::try_from(f2).map_err(|_| {
                            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                                "invalid ObjStm index in /XRef",
                            )))
                        })?;
                        XrefEntry::Compressed {
                            obj_stm_num: stm_num,
                            index: idx,
                        }
                    }
                    _ => continue,
                };
                entries.push((obj_id, entry));
            }
        }

        Ok(XrefStreamParsed { dict, entries })
    }

    pub(crate) fn resolve(
        &mut self,
        obj: &PdfObj,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<PdfObj, PdfFail> {
        let mut current = obj.clone();
        for _ in 0..MAX_REF_DEPTH {
            match current {
                PdfObj::Ref(obj_num, _) => {
                    current = self.get_object(obj_num, quota, ctx)?;
                }
                other => return Ok(other),
            }
        }
        Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("indirect reference cycle"),
        )))
    }

    pub(crate) fn get_object(
        &mut self,
        obj_num: u32,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<PdfObj, PdfFail> {
        ctx.check_cancelled()?;
        let Some(&entry) = self.xref.get(&obj_num) else {
            return Ok(PdfObj::Null);
        };
        match entry {
            XrefEntry::Free => Ok(PdfObj::Null),
            XrefEntry::InUse { offset, .. } => {
                let (parsed_num, obj) = self.parse_indirect_object_at(offset)?;
                if parsed_num != obj_num {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                        String::from("xref offset object number mismatch"),
                    )));
                }
                Ok(obj)
            }
            XrefEntry::Compressed { obj_stm_num, .. } => {
                if let Some(map) = self.objstm_cache.get(obj_stm_num) {
                    return Ok(map.get(&obj_num).cloned().unwrap_or(PdfObj::Null));
                }
                self.load_objstm(obj_stm_num, obj_num, quota, ctx)
            }
        }
    }

    fn load_objstm(
        &mut self,
        obj_stm_num: u32,
        target_obj_num: u32,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<PdfObj, PdfFail> {
        if self.loading_objstms.contains(&obj_stm_num) {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("cycle in /ObjStm loading"),
            )));
        }
        if self.loading_objstms.len() >= MAX_OBJSTM_NESTING {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("/ObjStm nesting depth exceeded"),
            )));
        }
        self.loading_objstms.insert(obj_stm_num);
        let res = self.load_objstm_inner(obj_stm_num, target_obj_num, quota, ctx);
        self.loading_objstms.remove(&obj_stm_num);
        res
    }

    fn load_objstm_inner(
        &mut self,
        obj_stm_num: u32,
        target_obj_num: u32,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<PdfObj, PdfFail> {
        let Some(&XrefEntry::InUse { offset, .. }) = self.xref.get(&obj_stm_num) else {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("/ObjStm must be uncompressed in xref"),
            )));
        };
        let (_, obj) = self.parse_indirect_object_at(offset)?;
        let PdfObj::Stream { dict, data_offset } = obj else {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("expected /ObjStm stream"),
            )));
        };

        let n_val = dict_get(&dict, b"N")
            .and_then(PdfObj::as_int)
            .ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "/ObjStm missing /N",
                )))
            })?;
        let first_val = dict_get(&dict, b"First")
            .and_then(PdfObj::as_int)
            .ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "/ObjStm missing /First",
                )))
            })?;
        let count = usize::try_from(n_val).map_err(|_| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "invalid /ObjStm /N",
            )))
        })?;
        if count > MAX_OBJSTM_ENTRIES {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("/ObjStm /N exceeds limit"),
            )));
        }
        let first = usize::try_from(first_val).map_err(|_| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "invalid /ObjStm /First",
            )))
        })?;

        let parsed = {
            let raw = self.decode_stream_bytes(&dict, data_offset, quota, ctx)?;
            parse_objstm_entries(&raw, count, first, &mut self.objstm_cache, ctx)?
        };

        let target_obj = parsed
            .objects
            .get(&target_obj_num)
            .cloned()
            .unwrap_or(PdfObj::Null);
        self.objstm_cache
            .insert(obj_stm_num, parsed.objects, parsed.bytes, parsed.leases);
        Ok(target_obj)
    }

    fn parse_indirect_object_at(&self, offset: u64) -> Result<(u32, PdfObj), PdfFail> {
        let mut window_size = INITIAL_OBJ_WINDOW;
        loop {
            let win = self.source.read_window(offset, window_size)?;
            let at_eof = offset.saturating_add(win.len() as u64) >= self.source.len();
            match try_parse_indirect_object(&win, offset, at_eof) {
                Ok(res) => return Ok(res),
                Err(ParseIncomplete::NeedMore) if window_size < MAX_OBJ_WINDOW && !at_eof => {
                    window_size = (window_size * 2).min(MAX_OBJ_WINDOW);
                }
                Err(ParseIncomplete::NeedMore) => {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                        String::from("truncated indirect object"),
                    )));
                }
                Err(ParseIncomplete::Corrupt(msg)) => {
                    return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(msg)));
                }
            }
        }
    }

    /// Validates that a stream's `/Filter` and `/DecodeParms` are supported by Tier-1 without
    /// decompressing the stream payload.
    pub(crate) fn validate_stream_filter(
        &mut self,
        dict: &BTreeMap<Vec<u8>, PdfObj>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<Vec<StreamFilterSpec>, PdfFail> {
        let filters = match dict_get(dict, b"Filter") {
            None => Vec::new(),
            Some(obj) => {
                let resolved = self.resolve(obj, quota, ctx)?;
                match resolved {
                    PdfObj::Null => Vec::new(),
                    PdfObj::Name(name) => vec![name],
                    PdfObj::Array(arr) => {
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            let r = self.resolve(&item, quota, ctx)?;
                            let name = r.as_name().ok_or_else(|| {
                                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                                    "non-name entry in /Filter array",
                                )))
                            })?;
                            out.push(name.to_vec());
                        }
                        out
                    }
                    _ => {
                        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                            String::from("invalid /Filter type"),
                        )));
                    }
                }
            }
        };

        let decode_parms_list = match dict_get(dict, b"DecodeParms") {
            None => Vec::new(),
            Some(obj) => {
                let resolved = self.resolve(obj, quota, ctx)?;
                match resolved {
                    PdfObj::Null => Vec::new(),
                    PdfObj::Dict(d) => vec![Some(d)],
                    PdfObj::Array(arr) => {
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            let r = self.resolve(&item, quota, ctx)?;
                            match r {
                                PdfObj::Null => out.push(None),
                                PdfObj::Dict(d) => out.push(Some(d)),
                                _ => {
                                    return Err(PdfFail::Escalate(
                                        EscalateReason::CorruptStructure(String::from(
                                            "invalid /DecodeParms array element",
                                        )),
                                    ));
                                }
                            }
                        }
                        out
                    }
                    _ => {
                        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                            String::from("invalid /DecodeParms type"),
                        )));
                    }
                }
            }
        };

        let mut specs = Vec::with_capacity(filters.len().min(MAX_FILTER_CHAIN_LEN));
        if filters.len() > MAX_FILTER_CHAIN_LEN {
            return Err(PdfFail::Escalate(EscalateReason::UnsupportedFilter(
                String::from("filter_chain_too_deep"),
            )));
        }
        for (idx, name) in filters.iter().enumerate() {
            if name == b"FlateDecode" || name == b"Fl" {
                let predictor = match decode_parms_list.get(idx).and_then(|o| o.as_ref()) {
                    Some(parms) => self.parse_predictor_parms(parms, quota, ctx)?,
                    None => None,
                };
                specs.push(StreamFilterSpec::Flate { predictor });
            } else if name == b"ASCII85Decode" || name == b"A85" {
                if let Some(parms) = decode_parms_list.get(idx).and_then(|o| o.as_ref())
                    && !parms.is_empty()
                {
                    return Err(PdfFail::Escalate(EscalateReason::UnsupportedFilter(
                        String::from("ASCII85Decode:DecodeParms"),
                    )));
                }
                specs.push(StreamFilterSpec::Ascii85);
            } else {
                let label = String::from_utf8_lossy(name).into_owned();
                return Err(PdfFail::Escalate(EscalateReason::UnsupportedFilter(label)));
            }
        }

        Ok(specs)
    }

    pub(crate) fn stream_byte_len(
        &mut self,
        dict: &BTreeMap<Vec<u8>, PdfObj>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<u64, PdfFail> {
        let len_obj = dict_get(dict, b"Length").ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "stream missing /Length",
            )))
        })?;
        let resolved = self.resolve(len_obj, quota, ctx)?;
        let len_i64 = resolved.as_int().ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "stream /Length is not an integer",
            )))
        })?;
        u64::try_from(len_i64).map_err(|_| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "negative stream /Length",
            )))
        })
    }

    pub(crate) fn validate_stream_range(
        &mut self,
        dict: &BTreeMap<Vec<u8>, PdfObj>,
        data_offset: u64,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<u64, PdfFail> {
        let len = self.stream_byte_len(dict, quota, ctx)?;
        let end = data_offset.checked_add(len).ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "stream range overflow",
            )))
        })?;
        if end > self.source.len() {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("stream exceeds file length"),
            )));
        }
        Ok(len)
    }

    /// Decompresses and un-predicts a PDF stream strictly under `ContainerQuotaState`
    /// and `PoolKind::ContainerState`.
    pub(crate) fn decode_stream_bytes(
        &mut self,
        dict: &BTreeMap<Vec<u8>, PdfObj>,
        data_offset: u64,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<LeasedBytes, PdfFail> {
        let specs = self.validate_stream_filter(dict, quota, ctx)?;
        let raw_len = self.stream_byte_len(dict, quota, ctx)?;
        let slice_reader = PdfSliceReader::new(self.source, data_offset, raw_len)?;
        let counter = slice_reader.counter();
        let io_error = slice_reader.io_error();

        let mut bytes = if specs.is_empty() {
            let mut limited = QuotaLimitedReader::new(
                slice_reader,
                counter,
                0,
                ctx.depth,
                Arc::clone(&quota.session),
                quota.local_session(),
                Arc::clone(&quota.tripwire),
                ctx.cancel,
                Some(io_error),
            );
            read_all_quota_limited(&mut limited, &mut self.objstm_cache, ctx)?
        } else {
            let first_end = specs
                .iter()
                .position(|s| s.predictor().is_some())
                .map_or(specs.len(), |pos| pos + 1);
            let mut decoded = {
                let chain = build_streaming_filter_chain(slice_reader, &specs[..first_end]);
                let mut limited = QuotaLimitedReader::new(
                    chain,
                    counter,
                    0,
                    ctx.depth,
                    Arc::clone(&quota.session),
                    quota.local_session(),
                    Arc::clone(&quota.tripwire),
                    ctx.cancel,
                    Some(io_error),
                );
                read_all_quota_limited(&mut limited, &mut self.objstm_cache, ctx)?
            };
            if let Some(parms) = specs[first_end - 1].predictor() {
                decoded = apply_png_predictor(&decoded, parms, &mut self.objstm_cache, ctx)?;
            }

            let mut offset = first_end;
            while offset < specs.len() {
                let seg_end = specs[offset..]
                    .iter()
                    .position(|s| s.predictor().is_some())
                    .map_or(specs.len(), |rel| offset + rel + 1);
                let next = {
                    let chain = build_streaming_filter_chain(
                        io::Cursor::new(&*decoded),
                        &specs[offset..seg_end],
                    );
                    let mut extra_limited = QuotaLimitedReader::new(
                        chain,
                        Arc::new(AtomicU64::new(0)),
                        0,
                        ctx.depth,
                        Arc::clone(&quota.session),
                        quota.local_session(),
                        Arc::clone(&quota.tripwire),
                        ctx.cancel,
                        None,
                    );
                    read_all_quota_limited(&mut extra_limited, &mut self.objstm_cache, ctx)?
                };
                decoded = next;
                if let Some(parms) = specs[seg_end - 1].predictor() {
                    decoded = apply_png_predictor(&decoded, parms, &mut self.objstm_cache, ctx)?;
                }
                offset = seg_end;
            }
            decoded
        };

        // Ensure small streams also check max_expanded_bytes when zero bytes read.
        quota.tripwire.check()?;
        bytes.data.shrink_to_fit();
        Ok(bytes)
    }
    fn parse_predictor_parms(
        &mut self,
        dict: &BTreeMap<Vec<u8>, PdfObj>,
        quota: &ContainerQuotaState,
        ctx: &ExtractContext<'_>,
    ) -> Result<Option<PngPredictorParms>, PdfFail> {
        let predictor =
            resolve_optional_int(self, dict, b"Predictor", "Predictor", quota, ctx)?.unwrap_or(1);
        if predictor == 1 {
            return Ok(None);
        }
        if !(10..=15).contains(&predictor) {
            return Err(PdfFail::Escalate(EscalateReason::UnsupportedFilter(
                format!("Predictor:{predictor}"),
            )));
        }
        let columns =
            resolve_optional_int(self, dict, b"Columns", "Columns", quota, ctx)?.unwrap_or(1);
        let colors =
            resolve_optional_int(self, dict, b"Colors", "Colors", quota, ctx)?.unwrap_or(1);
        let bpc = resolve_optional_int(
            self,
            dict,
            b"BitsPerComponent",
            "BitsPerComponent",
            quota,
            ctx,
        )?
        .unwrap_or(8);

        let columns_u = usize::try_from(columns)
            .ok()
            .filter(|&c| (1..=1_048_576).contains(&c))
            .ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "invalid PNG predictor /Columns",
                )))
            })?;
        let colors_u = usize::try_from(colors)
            .ok()
            .filter(|&c| (1..=16).contains(&c))
            .ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "invalid PNG predictor /Colors",
                )))
            })?;
        let bpc_u = usize::try_from(bpc)
            .ok()
            .filter(|&b| matches!(b, 1 | 2 | 4 | 8 | 16))
            .ok_or_else(|| {
                PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                    "invalid PNG predictor /BitsPerComponent",
                )))
            })?;

        Ok(Some(PngPredictorParms {
            columns: columns_u,
            colors: colors_u,
            bits_per_component: bpc_u,
        }))
    }
}

fn resolve_optional_int(
    doc: &mut PdfDocument<'_, '_>,
    dict: &BTreeMap<Vec<u8>, PdfObj>,
    key: &[u8],
    label: &str,
    quota: &ContainerQuotaState,
    ctx: &ExtractContext<'_>,
) -> Result<Option<i64>, PdfFail> {
    let Some(val) = dict_get(dict, key) else {
        return Ok(None);
    };
    let resolved = doc.resolve(val, quota, ctx)?;
    match resolved {
        PdfObj::Null => Ok(None),
        PdfObj::Int(v) => Ok(Some(v)),
        _ => Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            format!("invalid PNG predictor /{label}"),
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamFilterSpec {
    Flate {
        predictor: Option<PngPredictorParms>,
    },
    Ascii85,
}

impl StreamFilterSpec {
    pub(crate) const fn predictor(self) -> Option<PngPredictorParms> {
        match self {
            Self::Flate { predictor } => predictor,
            Self::Ascii85 => None,
        }
    }
}

/// Composes a streaming PDF filter chain (`Ascii85Decoder`, `ZlibDecoder`) directly over
/// `reader` without intermediate `LeasedBytes` buffering.
pub(crate) fn build_streaming_filter_chain<'r, R: Read + 'r>(
    reader: R,
    specs: &[StreamFilterSpec],
) -> Box<dyn Read + 'r> {
    let mut current: Box<dyn Read + 'r> = Box::new(reader);
    for spec in specs {
        current = match spec {
            StreamFilterSpec::Ascii85 => Box::new(Ascii85Decoder::new(current)),
            StreamFilterSpec::Flate { .. } => Box::new(ZlibDecoder::new(current)),
        };
    }
    current
}

/// Streaming pure-Rust PDF `/ASCII85Decode` (`A85`) decoder implementing [`io::Read`].
pub(crate) struct Ascii85Decoder<R> {
    inner: R,
    in_buf: [u8; 4096],
    in_pos: usize,
    in_len: usize,
    out_buf: [u8; 4],
    out_pos: usize,
    out_len: usize,
    group: [u8; 5],
    group_len: usize,
    saw_tilde: bool,
    eod: bool,
}

impl<R> Ascii85Decoder<R> {
    pub(crate) const fn new(inner: R) -> Self {
        Self {
            inner,
            in_buf: [0u8; 4096],
            in_pos: 0,
            in_len: 0,
            out_buf: [0u8; 4],
            out_pos: 0,
            out_len: 0,
            group: [0u8; 5],
            group_len: 0,
            saw_tilde: false,
            eod: false,
        }
    }

    fn finish_group(&mut self) -> io::Result<()> {
        match self.group_len {
            0 => Ok(()),
            1 => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid 1-byte trailing ASCII85 group",
            )),
            n @ 2..=4 => {
                for slot in &mut self.group[n..] {
                    *slot = 84;
                }
                let val = decode_ascii85_tuple(self.group)?;
                let bytes = val.to_be_bytes();
                let emit_len = n - 1;
                self.out_buf[..emit_len].copy_from_slice(&bytes[..emit_len]);
                self.out_pos = 0;
                self.out_len = emit_len;
                self.group_len = 0;
                Ok(())
            }
            _ => unreachable!(),
        }
    }
    fn emit_four_bytes(&mut self, bytes: [u8; 4], buf: &mut [u8], written: &mut usize) -> bool {
        if buf.len() - *written >= 4 {
            buf[*written..*written + 4].copy_from_slice(&bytes);
            *written += 4;
            *written < buf.len()
        } else {
            self.out_buf = bytes;
            self.out_pos = 0;
            self.out_len = 4;
            false
        }
    }

    fn process_buffered_input(&mut self, buf: &mut [u8], written: &mut usize) -> io::Result<()> {
        while self.in_pos < self.in_len {
            let b = self.in_buf[self.in_pos];
            self.in_pos += 1;

            if self.saw_tilde {
                if b == b'>' {
                    self.saw_tilde = false;
                    self.finish_group()?;
                    self.eod = true;
                    break;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid ASCII85 EOD sequence",
                ));
            }
            if is_pdf_ws(b) {
                continue;
            }
            if b == b'~' {
                self.saw_tilde = true;
                continue;
            }
            if b == b'z' {
                if self.group_len != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected 'z' inside ASCII85 group",
                    ));
                }
                if !self.emit_four_bytes([0u8; 4], buf, written) {
                    break;
                }
                continue;
            }
            if (b'!'..=b'u').contains(&b) {
                self.group[self.group_len] = b - b'!';
                self.group_len += 1;
                if self.group_len == 5 {
                    let decoded = decode_ascii85_tuple(self.group)?.to_be_bytes();
                    self.group_len = 0;
                    if !self.emit_four_bytes(decoded, buf, written) {
                        break;
                    }
                }
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid ASCII85 byte: 0x{b:02X}"),
            ));
        }
        Ok(())
    }
}

fn decode_ascii85_tuple(g: [u8; 5]) -> io::Result<u32> {
    let val = u64::from(g[0]) * 52_200_625
        + u64::from(g[1]) * 614_125
        + u64::from(g[2]) * 7_225
        + u64::from(g[3]) * 85
        + u64::from(g[4]);
    u32::try_from(val)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ASCII85 group overflow"))
}

impl<R: Read> Read for Ascii85Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < buf.len() {
            if self.out_pos < self.out_len {
                let avail = self.out_len - self.out_pos;
                let n = avail.min(buf.len() - written);
                buf[written..written + n]
                    .copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                written += n;
                continue;
            }
            if self.eod {
                break;
            }
            if self.in_pos >= self.in_len {
                if written > 0 {
                    break;
                }
                match self.inner.read(&mut self.in_buf) {
                    Ok(0) => {
                        if self.saw_tilde {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated ASCII85 EOD marker",
                            ));
                        }
                        self.finish_group()?;
                        self.eod = true;
                        continue;
                    }
                    Ok(n) => {
                        self.in_pos = 0;
                        self.in_len = n;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
            self.process_buffered_input(buf, &mut written)?;
        }
        Ok(written)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PngPredictorParms {
    pub(crate) columns: usize,
    pub(crate) colors: usize,
    pub(crate) bits_per_component: usize,
}

fn apply_png_predictor(
    data: &[u8],
    parms: PngPredictorParms,
    objstm_cache: &mut ObjStmLruCache,
    ctx: &ExtractContext<'_>,
) -> Result<LeasedBytes, PdfFail> {
    if data.is_empty() {
        return Ok(LeasedBytes::empty());
    }
    let bits_per_pixel = parms.colors.saturating_mul(parms.bits_per_component);
    let bpp = bits_per_pixel.div_ceil(8).max(1);
    let row_bits = parms.columns.checked_mul(bits_per_pixel).ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "PNG predictor row overflow",
        )))
    })?;
    let row_bytes = row_bits.div_ceil(8);
    let stride = row_bytes + 1;
    if data.len() % stride != 0 {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("PNG predictor stream length mismatch"),
        )));
    }
    let row_count = data.len() / stride;
    let out_bytes = row_count.checked_mul(row_bytes).ok_or_else(|| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "PNG predictor output overflow",
        )))
    })?;
    let out_lease = acquire_container_lease_with_cache(
        objstm_cache,
        ctx,
        u64::try_from(out_bytes).unwrap_or(u64::MAX),
    )?;
    let scratch_bytes = row_bytes.saturating_mul(2);
    let _scratch_lease = acquire_container_lease_with_cache(
        objstm_cache,
        ctx,
        u64::try_from(scratch_bytes).unwrap_or(u64::MAX),
    )?;
    let mut out = Vec::with_capacity(out_bytes);
    let mut prev = vec![0u8; row_bytes];
    let mut curr = vec![0u8; row_bytes];

    for chunk in data.chunks_exact(stride) {
        let filter = chunk[0];
        let src = &chunk[1..];
        match filter {
            0 => curr.copy_from_slice(src),
            1 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { curr[i - bpp] } else { 0 };
                    curr[i] = src[i].wrapping_add(left);
                }
            }
            2 => {
                for i in 0..row_bytes {
                    curr[i] = src[i].wrapping_add(prev[i]);
                }
            }
            3 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { curr[i - bpp] } else { 0 };
                    let avg = u8::midpoint(left, prev[i]);
                    curr[i] = src[i].wrapping_add(avg);
                }
            }
            4 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { curr[i - bpp] } else { 0 };
                    let up = prev[i];
                    let upper_left = if i >= bpp { prev[i - bpp] } else { 0 };
                    curr[i] = src[i].wrapping_add(paeth_predictor(left, up, upper_left));
                }
            }
            other => {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    format!("unknown PNG predictor filter {other}"),
                )));
            }
        }
        out.extend_from_slice(&curr);
        prev.copy_from_slice(&curr);
    }

    Ok(LeasedBytes {
        data: out,
        _leases: vec![out_lease],
    })
}

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ia = i32::from(a);
    let ib = i32::from(b);
    let ic = i32::from(c);
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn read_all_quota_limited<R: Read>(
    reader: &mut QuotaLimitedReader<'_, R>,
    objstm_cache: &mut ObjStmLruCache,
    ctx: &ExtractContext<'_>,
) -> Result<LeasedBytes, PdfFail> {
    let mut out = Vec::new();
    let mut leases = Vec::new();
    let mut leased_bytes: u64 = 0;
    let mut chunk = [0u8; DECOMPRESS_CHUNK_BYTES];
    loop {
        ctx.check_cancelled()?;
        match reader.read(&mut chunk) {
            Ok(0) => {
                return Ok(LeasedBytes {
                    data: out,
                    _leases: leases,
                });
            }
            Ok(n) => {
                let next_len = u64::try_from(out.len().saturating_add(n)).unwrap_or(u64::MAX);
                if next_len > leased_bytes {
                    let delta = next_len - leased_bytes;
                    let lease = acquire_container_lease_with_cache(objstm_cache, ctx, delta)?;
                    leased_bytes = leased_bytes.saturating_add(lease.bytes());
                    leases.push(lease);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                let mapped = reader.classify_error(&err);
                return Err(match mapped {
                    ExtractError::Corrupt(msg) => {
                        PdfFail::Escalate(EscalateReason::CorruptStructure(msg))
                    }
                    other => PdfFail::Hard(other),
                });
            }
        }
    }
}

struct XrefStreamLayout {
    widths: [usize; 3],
    index_pairs: Vec<(u32, u32)>,
}

fn parse_xref_w_and_index(dict: &BTreeMap<Vec<u8>, PdfObj>) -> Result<XrefStreamLayout, PdfFail> {
    let w_arr = dict_get(dict, b"W")
        .and_then(PdfObj::as_array)
        .ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "/XRef missing /W",
            )))
        })?;
    if w_arr.len() != 3 {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("/XRef /W must have 3 elements"),
        )));
    }
    let mut widths = [0usize; 3];
    for (i, item) in w_arr.iter().enumerate() {
        let v = item.as_int().ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "invalid /XRef /W entry",
            )))
        })?;
        if !(0..=8).contains(&v) {
            return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                String::from("/XRef /W width out of bounds"),
            )));
        }
        widths[i] = usize::try_from(v).unwrap_or(0);
    }
    if widths[0] + widths[1] + widths[2] == 0 {
        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
            String::from("/XRef /W sum is zero"),
        )));
    }

    let size_val = dict_get(dict, b"Size")
        .and_then(PdfObj::as_int)
        .ok_or_else(|| {
            PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
                "/XRef missing /Size",
            )))
        })?;
    let size_u32 = u32::try_from(size_val).map_err(|_| {
        PdfFail::Escalate(EscalateReason::CorruptStructure(String::from(
            "invalid /XRef /Size",
        )))
    })?;

    let index_pairs: Vec<(u32, u32)> =
        if let Some(idx_arr) = dict_get(dict, b"Index").and_then(PdfObj::as_array) {
            if idx_arr.len() % 2 != 0 {
                return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                    String::from("odd /XRef /Index length"),
                )));
            }
            let mut pairs = Vec::with_capacity(idx_arr.len() / 2);
            for pair in idx_arr.chunks_exact(2) {
                let first = pair[0].as_int().and_then(|v| u32::try_from(v).ok());
                let count = pair[1].as_int().and_then(|v| u32::try_from(v).ok());
                match (first, count) {
                    (Some(f), Some(c)) => pairs.push((f, c)),
                    _ => {
                        return Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
                            String::from("invalid /XRef /Index pair"),
                        )));
                    }
                }
            }
            pairs
        } else {
            vec![(0, size_u32)]
        };

    Ok(XrefStreamLayout {
        widths,
        index_pairs,
    })
}

fn find_startxref(source: &PdfSource<'_>) -> Result<u64, PdfFail> {
    let total = source.len();
    let tail_len = usize::try_from(total.min(TAIL_SCAN_BYTES)).unwrap_or(usize::MAX);
    let tail_offset = total.saturating_sub(u64::try_from(tail_len).unwrap_or(u64::MAX));
    let tail = source.read_window(tail_offset, tail_len)?;

    let needle = b"startxref";
    let mut pos = tail.len();
    while let Some(idx) = rfind_bytes(&tail[..pos], needle) {
        let before_ok = idx == 0 || is_pdf_ws(tail[idx - 1]);
        let after_idx = idx + needle.len();
        let after_ok = tail.get(after_idx).is_some_and(|b| is_pdf_ws(*b));
        if before_ok && after_ok {
            let mut p = after_idx;
            skip_ws(&tail, &mut p);
            if let Some(off) = parse_u64_token(&tail, &mut p)
                && off < total
            {
                return Ok(off);
            }
        }
        pos = idx;
    }

    Err(PdfFail::Escalate(EscalateReason::CorruptStructure(
        String::from("missing or invalid startxref"),
    )))
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn merge_trailer_into(
    target: &mut BTreeMap<Vec<u8>, PdfObj>,
    newer_or_older: BTreeMap<Vec<u8>, PdfObj>,
) {
    for (k, v) in newer_or_older {
        target.entry(k).or_insert(v);
    }
}

pub(crate) enum ParseIncomplete {
    NeedMore,
    Corrupt(String),
}

fn try_parse_classic_xref(data: &[u8], at_eof: bool) -> Result<ClassicXrefParsed, ParseIncomplete> {
    let mut pos = 0usize;
    skip_ws_and_comments(data, &mut pos);
    if !at_eof && data.len().saturating_sub(pos) < 4 {
        return Err(ParseIncomplete::NeedMore);
    }
    if !data[pos..].starts_with(b"xref") {
        return Err(ParseIncomplete::Corrupt(String::from(
            "missing xref keyword",
        )));
    }
    pos += 4;
    skip_ws_and_comments(data, &mut pos);

    let mut staged: Vec<(u32, XrefEntry)> = Vec::new();
    loop {
        skip_ws_and_comments(data, &mut pos);
        if pos >= data.len() {
            return Err(ParseIncomplete::NeedMore);
        }
        if !at_eof && data.len().saturating_sub(pos) < 8 {
            return Err(ParseIncomplete::NeedMore);
        }
        if data[pos..].starts_with(b"trailer")
            && data
                .get(pos + 7)
                .is_none_or(|b| is_pdf_ws(*b) || *b == b'<')
        {
            pos += 7;
            break;
        }
        let start_id = match parse_u32_token(data, &mut pos) {
            Some(v) if at_eof || pos < data.len() => v,
            Some(_) => return Err(ParseIncomplete::NeedMore),
            None if !at_eof && pos >= data.len() => return Err(ParseIncomplete::NeedMore),
            None => {
                return Err(ParseIncomplete::Corrupt(String::from(
                    "invalid xref start id",
                )));
            }
        };
        let count = match parse_u32_token(data, &mut pos) {
            Some(v) if at_eof || pos < data.len() => v,
            Some(_) => return Err(ParseIncomplete::NeedMore),
            None if !at_eof && pos >= data.len() => return Err(ParseIncomplete::NeedMore),
            None => return Err(ParseIncomplete::Corrupt(String::from("invalid xref count"))),
        };
        if staged.len().saturating_add(count as usize) > MAX_XREF_ROWS {
            return Err(ParseIncomplete::Corrupt(String::from(
                "xref entry count exceeds limit",
            )));
        }
        for i in 0..count {
            skip_ws_and_comments(data, &mut pos);
            if pos >= data.len() {
                return Err(ParseIncomplete::NeedMore);
            }
            let off_val = parse_u64_token(data, &mut pos).ok_or(ParseIncomplete::NeedMore)?;
            if !at_eof && pos >= data.len() {
                return Err(ParseIncomplete::NeedMore);
            }
            let gen_val = parse_u16_token(data, &mut pos).ok_or(ParseIncomplete::NeedMore)?;
            skip_ws(data, &mut pos);
            let flag = *data.get(pos).ok_or(ParseIncomplete::NeedMore)?;
            pos += 1;
            let entry = match flag {
                b'n' => XrefEntry::InUse {
                    offset: off_val,
                    generation: gen_val,
                },
                b'f' => XrefEntry::Free,
                _ => {
                    return Err(ParseIncomplete::Corrupt(String::from(
                        "invalid xref entry flag",
                    )));
                }
            };
            staged.push((start_id.saturating_add(i), entry));
        }
    }

    skip_ws_and_comments(data, &mut pos);
    let obj = parse_object(data, &mut pos, 0, 0, at_eof)?;
    let PdfObj::Dict(trailer_dict) = obj else {
        return Err(ParseIncomplete::Corrupt(String::from(
            "trailer is not a dictionary",
        )));
    };

    Ok(ClassicXrefParsed {
        trailer: trailer_dict,
        entries: staged,
    })
}

fn try_parse_indirect_object(
    data: &[u8],
    base_offset: u64,
    at_eof: bool,
) -> Result<(u32, PdfObj), ParseIncomplete> {
    let mut pos = 0usize;
    skip_ws_and_comments(data, &mut pos);
    let obj_num = match parse_u32_token(data, &mut pos) {
        Some(v) if at_eof || pos < data.len() => v,
        Some(_) => return Err(ParseIncomplete::NeedMore),
        None if !at_eof && pos >= data.len() => return Err(ParseIncomplete::NeedMore),
        None => {
            return Err(ParseIncomplete::Corrupt(String::from(
                "expected object number",
            )));
        }
    };
    let _gen_num = match parse_u16_token(data, &mut pos) {
        Some(v) if at_eof || pos < data.len() => v,
        Some(_) => return Err(ParseIncomplete::NeedMore),
        None if !at_eof && pos >= data.len() => return Err(ParseIncomplete::NeedMore),
        None => {
            return Err(ParseIncomplete::Corrupt(String::from(
                "expected generation number",
            )));
        }
    };
    skip_ws_and_comments(data, &mut pos);
    if pos + 3 > data.len() || (!at_eof && pos + 4 > data.len()) {
        return Err(ParseIncomplete::NeedMore);
    }
    if &data[pos..pos + 3] != b"obj"
        || data
            .get(pos + 3)
            .is_some_and(|b| !is_pdf_ws(*b) && !is_pdf_delim(*b))
    {
        return Err(ParseIncomplete::Corrupt(String::from(
            "expected 'obj' keyword",
        )));
    }
    pos += 3;
    let obj = parse_object(data, &mut pos, base_offset, 0, at_eof)?;
    Ok((obj_num, obj))
}

fn parse_object(
    data: &[u8],
    pos: &mut usize,
    base_offset: u64,
    depth: usize,
    at_eof: bool,
) -> Result<PdfObj, ParseIncomplete> {
    if depth > MAX_PARSE_DEPTH {
        return Err(ParseIncomplete::Corrupt(String::from(
            "PDF object nesting depth exceeded",
        )));
    }
    skip_ws_and_comments(data, pos);
    let first = *data.get(*pos).ok_or(ParseIncomplete::NeedMore)?;
    match first {
        b'/' => parse_name_bounded(data, pos, at_eof).map(PdfObj::Name),
        b'(' => parse_literal_string(data, pos).map(PdfObj::String),
        b'<' => {
            if *pos + 1 >= data.len() && !at_eof {
                return Err(ParseIncomplete::NeedMore);
            }
            if data.get(*pos + 1) == Some(&b'<') {
                parse_dict_or_stream(data, pos, base_offset, depth, at_eof)
            } else {
                parse_hex_string(data, pos).map(PdfObj::String)
            }
        }
        b'[' => parse_array(data, pos, base_offset, depth, at_eof),
        _ => {
            let word = read_token_word(data, pos);
            if !at_eof && *pos >= data.len() {
                return Err(ParseIncomplete::NeedMore);
            }
            match word {
                b"true" => Ok(PdfObj::Bool(true)),
                b"false" => Ok(PdfObj::Bool(false)),
                b"null" => Ok(PdfObj::Null),
                _ => {
                    if let Ok(s) = std::str::from_utf8(word) {
                        if let Ok(int_val) = s.parse::<i64>() {
                            if int_val >= 0 && !s.starts_with('+') && !s.starts_with('-') {
                                let saved = *pos;
                                skip_ws_and_comments(data, pos);
                                if !at_eof && *pos >= data.len() {
                                    return Err(ParseIncomplete::NeedMore);
                                }
                                let next_w = read_token_word(data, pos);
                                if !at_eof && *pos >= data.len() {
                                    return Err(ParseIncomplete::NeedMore);
                                }
                                if let Ok(gen_str) = std::str::from_utf8(next_w)
                                    && let Ok(gen_val) = gen_str.parse::<u16>()
                                {
                                    skip_ws_and_comments(data, pos);
                                    if !at_eof && *pos >= data.len() {
                                        return Err(ParseIncomplete::NeedMore);
                                    }
                                    let r_w = read_token_word(data, pos);
                                    if !at_eof && *pos >= data.len() {
                                        return Err(ParseIncomplete::NeedMore);
                                    }
                                    if r_w == b"R"
                                        && let Ok(obj_u32) = u32::try_from(int_val)
                                    {
                                        return Ok(PdfObj::Ref(obj_u32, gen_val));
                                    }
                                }
                                *pos = saved;
                            }
                            return Ok(PdfObj::Int(int_val));
                        }
                        if let Ok(real_val) = s.parse::<f64>() {
                            return Ok(PdfObj::Real(real_val));
                        }
                    }
                    Err(ParseIncomplete::Corrupt(format!(
                        "unexpected token in PDF object: {:?}",
                        String::from_utf8_lossy(word)
                    )))
                }
            }
        }
    }
}

fn parse_dict_or_stream(
    data: &[u8],
    pos: &mut usize,
    base_offset: u64,
    depth: usize,
    at_eof: bool,
) -> Result<PdfObj, ParseIncomplete> {
    if !data[*pos..].starts_with(b"<<") {
        return Err(ParseIncomplete::NeedMore);
    }
    *pos += 2;
    let mut dict = BTreeMap::new();
    loop {
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return Err(ParseIncomplete::NeedMore);
        }
        if !at_eof && data.len().saturating_sub(*pos) < 2 {
            return Err(ParseIncomplete::NeedMore);
        }
        if data[*pos..].starts_with(b">>") {
            *pos += 2;
            break;
        }
        if data[*pos] != b'/' {
            return Err(ParseIncomplete::Corrupt(String::from(
                "expected /Name key in dictionary",
            )));
        }
        let key = parse_name_bounded(data, pos, at_eof)?;
        let val = parse_object(data, pos, base_offset, depth + 1, at_eof)?;
        dict.insert(key, val);
    }

    let saved = *pos;
    skip_ws_and_comments(data, pos);
    if !at_eof && data.len().saturating_sub(*pos) < 8 {
        return Err(ParseIncomplete::NeedMore);
    }
    if data[*pos..].starts_with(b"stream")
        && data
            .get(*pos + 6)
            .is_some_and(|b| *b == b'\n' || *b == b'\r')
    {
        *pos += 6;
        if data.get(*pos) == Some(&b'\r') && data.get(*pos + 1) == Some(&b'\n') {
            *pos += 2;
        } else if data.get(*pos) == Some(&b'\r') && data.get(*pos + 1).is_none() && !at_eof {
            return Err(ParseIncomplete::NeedMore);
        } else if data.get(*pos) == Some(&b'\n') {
            *pos += 1;
        } else if data.get(*pos) == Some(&b'\r') {
            // Tolerance for broken producers emitting bare CR before stream payload.
            *pos += 1;
        } else {
            return Err(ParseIncomplete::NeedMore);
        }
        let data_offset = base_offset.saturating_add(u64::try_from(*pos).unwrap_or(u64::MAX));
        Ok(PdfObj::Stream { dict, data_offset })
    } else {
        *pos = saved;
        Ok(PdfObj::Dict(dict))
    }
}

fn parse_array(
    data: &[u8],
    pos: &mut usize,
    base_offset: u64,
    depth: usize,
    at_eof: bool,
) -> Result<PdfObj, ParseIncomplete> {
    *pos += 1; // skip '['
    let mut items = Vec::new();
    loop {
        skip_ws_and_comments(data, pos);
        if *pos >= data.len() {
            return Err(ParseIncomplete::NeedMore);
        }
        if data[*pos] == b']' {
            *pos += 1;
            return Ok(PdfObj::Array(items));
        }
        items.push(parse_object(data, pos, base_offset, depth + 1, at_eof)?);
    }
}

pub(crate) fn parse_name(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, ParseIncomplete> {
    parse_name_bounded(data, pos, true)
}

fn parse_name_bounded(
    data: &[u8],
    pos: &mut usize,
    at_eof: bool,
) -> Result<Vec<u8>, ParseIncomplete> {
    *pos += 1; // skip '/'
    let mut out = Vec::new();
    while *pos < data.len() {
        let b = data[*pos];
        if is_pdf_ws(b) || is_pdf_delim(b) {
            return Ok(out);
        }
        if b == b'#' {
            let h1 = data
                .get(*pos + 1)
                .copied()
                .ok_or(ParseIncomplete::NeedMore)?;
            let h2 = data
                .get(*pos + 2)
                .copied()
                .ok_or(ParseIncomplete::NeedMore)?;
            if let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2)) {
                out.push((v1 << 4) | v2);
                *pos += 3;
                continue;
            }
        }
        out.push(b);
        *pos += 1;
    }
    if !at_eof {
        return Err(ParseIncomplete::NeedMore);
    }
    Ok(out)
}

pub(crate) fn parse_literal_string(
    data: &[u8],
    pos: &mut usize,
) -> Result<Vec<u8>, ParseIncomplete> {
    *pos += 1; // skip '('
    let mut out = Vec::new();
    let mut paren_depth = 1usize;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        match b {
            b'(' => {
                paren_depth += 1;
                out.push(b'(');
            }
            b')' => {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Ok(out);
                }
                out.push(b')');
            }
            b'\\' => {
                let esc = *data.get(*pos).ok_or(ParseIncomplete::NeedMore)?;
                *pos += 1;
                match esc {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0C),
                    b'(' => out.push(b'('),
                    b')' => out.push(b')'),
                    b'\\' => out.push(b'\\'),
                    b'\r' => {
                        if data.get(*pos) == Some(&b'\n') {
                            *pos += 1;
                        }
                    }
                    b'\n' => {}
                    b'0'..=b'7' => {
                        let mut oct = u16::from(esc - b'0');
                        for _ in 0..2 {
                            if let Some(&next) = data.get(*pos)
                                && (b'0'..=b'7').contains(&next)
                            {
                                oct = (oct << 3) | u16::from(next - b'0');
                                *pos += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((oct & 0xFF) as u8);
                    }
                    other => out.push(other),
                }
            }
            b'\r' => {
                if data.get(*pos) == Some(&b'\n') {
                    *pos += 1;
                }
                out.push(b'\n');
            }
            other => out.push(other),
        }
    }
    Err(ParseIncomplete::NeedMore)
}

pub(crate) fn parse_hex_string(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, ParseIncomplete> {
    *pos += 1; // skip '<'
    let mut out = Vec::new();
    let mut high: Option<u8> = None;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        if b == b'>' {
            if let Some(h) = high {
                out.push(h << 4);
            }
            return Ok(out);
        }
        if is_pdf_ws(b) {
            continue;
        }
        let nibble = hex_val(b).ok_or_else(|| {
            ParseIncomplete::Corrupt(String::from("invalid hex digit in PDF hex string"))
        })?;
        if let Some(h) = high.take() {
            out.push((h << 4) | nibble);
        } else {
            high = Some(nibble);
        }
    }
    Err(ParseIncomplete::NeedMore)
}

#[inline]
pub(crate) const fn is_pdf_ws(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

#[inline]
pub(crate) const fn is_pdf_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

#[inline]
pub(crate) const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn skip_ws(data: &[u8], pos: &mut usize) {
    while *pos < data.len() && is_pdf_ws(data[*pos]) {
        *pos += 1;
    }
}

pub(crate) fn skip_ws_and_comments(data: &[u8], pos: &mut usize) {
    while *pos < data.len() {
        let b = data[*pos];
        if is_pdf_ws(b) {
            *pos += 1;
        } else if b == b'%' {
            *pos += 1;
            while *pos < data.len() && data[*pos] != b'\n' && data[*pos] != b'\r' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

fn read_token_word<'a>(data: &'a [u8], pos: &mut usize) -> &'a [u8] {
    let start = *pos;
    while *pos < data.len() && !is_pdf_ws(data[*pos]) && !is_pdf_delim(data[*pos]) {
        *pos += 1;
    }
    &data[start..*pos]
}

fn parse_u64_token(data: &[u8], pos: &mut usize) -> Option<u64> {
    skip_ws_and_comments(data, pos);
    let w = read_token_word(data, pos);
    std::str::from_utf8(w).ok()?.parse::<u64>().ok()
}

fn parse_u32_token(data: &[u8], pos: &mut usize) -> Option<u32> {
    skip_ws_and_comments(data, pos);
    let w = read_token_word(data, pos);
    std::str::from_utf8(w).ok()?.parse::<u32>().ok()
}

fn parse_u16_token(data: &[u8], pos: &mut usize) -> Option<u16> {
    skip_ws_and_comments(data, pos);
    let w = read_token_word(data, pos);
    std::str::from_utf8(w).ok()?.parse::<u16>().ok()
}

fn parse_usize_token(data: &[u8], pos: &mut usize) -> Option<usize> {
    skip_ws_and_comments(data, pos);
    let w = read_token_word(data, pos);
    std::str::from_utf8(w).ok()?.parse::<usize>().ok()
}

fn read_be_u64(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}

/// Decodes a PDF text string (either UTF-16BE with FEFF BOM or PDFDocEncoding/UTF-8).
pub(crate) fn decode_pdf_text_string(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        for pair in bytes[2..].chunks_exact(2) {
            units.push(u16::from_be_bytes([pair[0], pair[1]]));
        }
        return String::from_utf16_lossy(&units);
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    // PDFDocEncoding fallback: 0x00..=0x7F ASCII, 0xA0..=0xFF Latin-1, plus 0x80..=0x9F subset.
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        out.push(char::from(b));
    }
    out
}

#[cfg(test)]
mod tests {
    use ads_mem::{MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities, PoolKind};

    use super::*;

    fn test_gov(container_state_bytes: u64) -> Arc<MemoryGovernor> {
        let plan = MemoryPlan {
            profile: MemoryProfile::Balanced,
            host_ram_bytes: 64 * 1024 * 1024,
            cgroup_v2_max_bytes: None,
            effective_ceiling_bytes: 64 * 1024 * 1024,
            total_budget_bytes: 16 * 1024 * 1024,
            pools: PoolCapacities {
                compute_scratch: 1024 * 1024,
                chunk_slab_arena: 1024 * 1024,
                container_state: container_state_bytes,
                findings_stream: 1024 * 1024,
            },
            io_threads: 1,
            cpu_threads: 1,
            container_admission_slots: 1,
        };
        Arc::new(MemoryGovernor::from_plan(plan))
    }

    #[test]
    fn objstm_lru_cache_evicts_least_recently_used_and_releases_leases() {
        let gov = test_gov(1024);
        let ctx = ExtractContext::new(Arc::clone(&gov));
        let mut cache = ObjStmLruCache::new(2, 1024);

        let l1 = acquire_container_lease_with_cache(&mut cache, &ctx, 200).unwrap();
        cache.insert(1, HashMap::new(), 200, vec![l1]);
        let l2 = acquire_container_lease_with_cache(&mut cache, &ctx, 200).unwrap();
        cache.insert(2, HashMap::new(), 200, vec![l2]);
        assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 400);

        // Touch entry 1 so entry 2 becomes LRU.
        assert!(cache.get(1).is_some());

        let l3 = acquire_container_lease_with_cache(&mut cache, &ctx, 200).unwrap();
        cache.insert(3, HashMap::new(), 200, vec![l3]);

        assert!(cache.get(1).is_some(), "recently used entry 1 must stay");
        assert!(cache.get(2).is_none(), "LRU entry 2 must be evicted");
        assert!(cache.get(3).is_some(), "newly inserted entry 3 must stay");
        assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 400);

        // Oversized entry exceeding max_bytes must not violate cache invariants.
        let l_huge = acquire_container_lease_with_cache(&mut cache, &ctx, 1025);
        assert!(l_huge.is_err());
        let mut zero_cap_cache = ObjStmLruCache::new(0, 1024);
        let l_zero = acquire_container_lease_with_cache(&mut zero_cap_cache, &ctx, 100).unwrap();
        zero_cap_cache.insert(99, HashMap::new(), 100, vec![l_zero]);
        assert!(zero_cap_cache.get(99).is_none());
        assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 400);

        drop(cache);
        assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 0);
    }

    #[test]
    fn ascii85_decoder_handles_eod_z_whitespace_tails_and_errors() {
        let decode = |input: &[u8]| -> io::Result<Vec<u8>> {
            let mut dec = Ascii85Decoder::new(io::Cursor::new(input));
            let mut out = Vec::new();
            dec.read_to_end(&mut out)?;
            Ok(out)
        };

        assert_eq!(decode(b"~>").unwrap(), b"");
        assert_eq!(decode(b" \t\r\n\x0C\0~>trailing_ignored").unwrap(), b"");
        assert_eq!(decode(b"z~>").unwrap(), &[0, 0, 0, 0]);
        assert_eq!(decode(b"5l~>").unwrap(), b"A");
        assert_eq!(decode(b"5sd~>").unwrap(), b"AB");
        assert_eq!(decode(b"5sdp~>").unwrap(), b"ABC");
        assert_eq!(decode(b"5sdq,~>").unwrap(), b"ABCD");
        assert_eq!(decode(b"5\ns\td q , z 5 l ~>").unwrap(), b"ABCD\0\0\0\0A");

        // 1-byte read buffer checks out_buf buffering across small reads
        let mut small_dec = Ascii85Decoder::new(io::Cursor::new(b"5sdq,z~>"));
        let mut small_out = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = small_dec.read(&mut one).unwrap();
            if n == 0 {
                break;
            }
            small_out.push(one[0]);
        }
        assert_eq!(small_out, b"ABCD\0\0\0\0");

        // Error cases
        assert!(decode(b"a~>").is_err(), "1-char tail must fail");
        assert!(decode(b"az~>").is_err(), "'z' inside group must fail");
        assert!(
            decode(b"s8W-\"~>").is_err(),
            "> u32::MAX overflow must fail"
        );
        assert!(decode(b"5sdq,v~>").is_err(), "invalid char 'v' must fail");
        assert!(decode(b"5sdq,~").is_err(), "truncated '~' must fail");
        assert!(decode(b"5sdq,~x").is_err(), "'~' without '>' must fail");
    }
}

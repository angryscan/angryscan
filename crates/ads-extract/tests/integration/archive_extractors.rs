#![allow(
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::struct_excessive_bools
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use ads_detect::{DetectionPlan, Engine, RustEngine, ScratchBudget, scan_text};
use ads_extract::{
    AttemptEmitter, Bzip2Extractor, CancelToken, ChildStreamData, EscalateReason, ExtractContext,
    ExtractError, ExtractEvent, ExtractInput, ExtractOutcome, ExtractRouteOutcome, ExtractSink,
    ExtractorCapabilities, ExtractorRegistry, ExtractorTier, FormatExtractor, GzipExtractor,
    OwnedRecordField, ProbeInfo, ProbeMatch, QuotaTripwire, RandomAccessSource, TarExtractor,
    ZipArchive, ZipExtractor, ZstdExtractor,
};
use ads_mask::{MaskConfig, MaskStrategy};
use ads_mem::{
    AntiBombLimits, MemoryGovernor, MemoryPlan, MemoryProfile, PoolCapacities, PoolKind, QuotaError,
};
use ads_pack::{
    ADSPACK_MAGIC, Pack, PackLoadLimits, RecognizerSpec, ScoringConfig, TrustStore,
    compute_pack_key_id,
};
use ads_pattern::{BoundaryRule, BoundarySpec};
use ads_sink::{ErrorKind, SkipReason, StructuralUnit};
use ads_types::{LocatorSegment, Normalizer};
use ads_validate::{InMemoryDictionaryProvider, ValidatorSpec};
use ciborium::cbor;
use ed25519_dalek::{Signer, SigningKey};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

type CapturedTextChunk = (String, Vec<LocatorSegment>, Option<u64>, Option<String>);
type StructuralSnapshot = (StructuralUnit, u64, Option<u64>);

#[derive(Default)]
struct CapturingSink {
    chunks: Vec<CapturedTextChunk>,
    records: Vec<Vec<OwnedRecordField>>,
    progress: Vec<(u64, Option<StructuralSnapshot>)>,
    child_streams: Vec<(String, Option<u64>, LocatorSegment)>,
}

impl ExtractSink for CapturingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        match event {
            ExtractEvent::TextChunk {
                text,
                locator_segments,
                base_offset,
                encoding,
                ..
            } => {
                self.chunks
                    .push((text.into_owned(), locator_segments, base_offset, encoding));
            }
            ExtractEvent::RecordBatch { fields } => {
                self.records.push(fields);
            }
            ExtractEvent::Progress {
                scanned_bytes_delta,
                structural,
            } => {
                self.progress.push((scanned_bytes_delta, structural));
            }
            ExtractEvent::ChildStream {
                entry_path,
                known_len,
                locator_segment,
                ..
            } => {
                self.child_streams
                    .push((entry_path, known_len, locator_segment));
            }
        }
        Ok(())
    }
}

fn governor_with_slots(
    slots: usize,
    container_state_bytes: u64,
    limits: AntiBombLimits,
) -> Arc<MemoryGovernor> {
    let plan = MemoryPlan {
        profile: MemoryProfile::Balanced,
        host_ram_bytes: 64 * 1024 * 1024,
        cgroup_v2_max_bytes: None,
        effective_ceiling_bytes: 64 * 1024 * 1024,
        total_budget_bytes: 16 * 1024 * 1024,
        pools: PoolCapacities {
            compute_scratch: 2 * 1024 * 1024,
            chunk_slab_arena: 4 * 1024 * 1024,
            container_state: container_state_bytes,
            findings_stream: 2 * 1024 * 1024,
        },
        io_threads: 1,
        cpu_threads: 1,
        container_admission_slots: slots,
    };
    Arc::new(MemoryGovernor::from_plan(plan).with_anti_bomb_limits(limits))
}

fn default_governor() -> Arc<MemoryGovernor> {
    governor_with_slots(4, 4 * 1024 * 1024, AntiBombLimits::default())
}

fn build_email_plan() -> &'static DetectionPlan {
    static PLAN: OnceLock<DetectionPlan> = OnceLock::new();
    PLAN.get_or_init(|| {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let scoring = ScoringConfig {
            prior: -3.0,
            report_threshold: 0.5,
            pattern_llr: 4.5,
            field_weights: BTreeMap::new(),
            context_weights: BTreeMap::new(),
            left_ctx: 0,
            right_ctx: 0,
            full_cell_llr: 0.0,
            field_token_weights: BTreeMap::new(),
            peer_detector_weights: BTreeMap::new(),
            high_recall_threshold: None,
            external_llr_weight: 1.0,
        };
        let boundary = BoundaryRule::symmetric(BoundarySpec::WordAscii);
        let normalizer = Normalizer::Raw;
        let validators: Vec<ValidatorSpec> = Vec::new();
        let recognizer = RecognizerSpec::Regex;
        let mask_val = ciborium::Value::serialized(&MaskConfig {
            strategy: MaskStrategy::Redact,
            keep_first: 0,
            keep_last: 0,
            mask_char: '*',
        })
        .unwrap();

        let det = cbor!({
            "key" => "pii.email",
            "version" => "1.0.0",
            "severity" => "high",
            "category" => "pii",
            "jurisdiction" => "global",
            "pattern" => r"[a-zA-Z0-9._%+-]{2,20}@[a-zA-Z0-9.-]{2,20}\.[a-zA-Z]{2,6}",
            "capabilities_required" => [],
            "boundary" => ciborium::Value::serialized(&boundary).unwrap(),
            "normalizer" => ciborium::Value::serialized(&normalizer).unwrap(),
            "normalizer_version" => 1u64,
            "validators" => ciborium::Value::serialized(&validators).unwrap(),
            "recognizer" => ciborium::Value::serialized(&recognizer).unwrap(),
            "scoring" => ciborium::Value::serialized(&scoring).unwrap(),
            "mask_default" => mask_val
        })
        .unwrap();

        let dicts = InMemoryDictionaryProvider::new();
        let payload = cbor!({
            "pack_id" => "ads.test.archive",
            "pack_version" => "1.0.0",
            "min_engine_abi" => 1u64,
            "detectors" => [det],
            "dictionaries" => ciborium::Value::serialized(&dicts).unwrap(),
            "locales" => ciborium::Value::serialized(&BTreeMap::<String, String>::new()).unwrap()
        })
        .unwrap();

        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut cbor_bytes).unwrap();
        let compressed = compress_to_vec(cbor_bytes.as_slice(), CompressionLevel::Fastest);

        let vk = sk.verifying_key();
        let key_id = compute_pack_key_id(vk.as_bytes());
        let mut header = Vec::with_capacity(64);
        header.extend_from_slice(ADSPACK_MAGIC);
        header.extend_from_slice(&64u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&key_id);
        header.extend_from_slice(&(cbor_bytes.len() as u64).to_le_bytes());
        header.extend_from_slice(&(compressed.len() as u64).to_le_bytes());

        let mut signed_msg = Vec::with_capacity(header.len() + compressed.len());
        signed_msg.extend_from_slice(&header);
        signed_msg.extend_from_slice(&compressed);
        let sig = sk.sign(&signed_msg);

        let mut container = Vec::with_capacity(header.len() + 64 + compressed.len());
        container.extend_from_slice(&header);
        container.extend_from_slice(&sig.to_bytes());
        container.extend_from_slice(&compressed);

        let mut trust = TrustStore::empty();
        trust.add_pubkey(vk.as_bytes()).unwrap();
        let pack =
            Arc::new(Pack::from_bytes(&container, &trust, &PackLoadLimits::default()).unwrap());
        RustEngine::new()
            .compile_pack(pack, &BTreeSet::new())
            .unwrap()
    })
}

struct ZipInputEntry<'a> {
    name: &'a str,
    data: &'a [u8],
    deflate: bool,
    encrypted: bool,
    force_zip64: bool,
    is_dir: bool,
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

struct CdRecord {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc: u32,
    comp_size: u64,
    uncomp_size: u64,
    lfh_offset: u64,
    force_zip64: bool,
}

fn build_zip_bytes(entries: &[ZipInputEntry<'_>], use_zip64_eocd: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut records = Vec::new();

    for entry in entries {
        let lfh_offset = out.len() as u64;
        let compressed = if entry.deflate {
            deflate_raw(entry.data)
        } else {
            entry.data.to_vec()
        };
        let method = if entry.deflate { 8u16 } else { 0u16 };
        let mut flags = 0x0800u16; // UTF-8
        if entry.encrypted {
            flags |= 0x0001;
        }
        let crc = crc32(entry.data);
        let uncomp_size = entry.data.len() as u64;
        let comp_size = compressed.len() as u64;
        let name = entry.name.as_bytes().to_vec();

        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&(if entry.force_zip64 { 45u16 } else { 20u16 }).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mtime
        out.extend_from_slice(&0u16.to_le_bytes()); // mdate
        out.extend_from_slice(&crc.to_le_bytes());
        if entry.force_zip64 {
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        } else {
            out.extend_from_slice(&(comp_size as u32).to_le_bytes());
            out.extend_from_slice(&(uncomp_size as u32).to_le_bytes());
        }
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        let lfh_extra = if entry.force_zip64 {
            let mut ex = Vec::new();
            ex.extend_from_slice(&0x0001u16.to_le_bytes());
            ex.extend_from_slice(&16u16.to_le_bytes());
            ex.extend_from_slice(&uncomp_size.to_le_bytes());
            ex.extend_from_slice(&comp_size.to_le_bytes());
            ex
        } else {
            Vec::new()
        };
        out.extend_from_slice(&(lfh_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&name);
        out.extend_from_slice(&lfh_extra);
        if !entry.is_dir {
            out.extend_from_slice(&compressed);
        }

        records.push(CdRecord {
            name,
            flags,
            method,
            crc,
            comp_size: if entry.is_dir { 0 } else { comp_size },
            uncomp_size: if entry.is_dir { 0 } else { uncomp_size },
            lfh_offset,
            force_zip64: entry.force_zip64,
        });
    }

    let cd_offset = out.len() as u64;
    for rec in &records {
        out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        out.extend_from_slice(&(if rec.force_zip64 { 45u16 } else { 20u16 }).to_le_bytes());
        out.extend_from_slice(&(if rec.force_zip64 { 45u16 } else { 20u16 }).to_le_bytes());
        out.extend_from_slice(&rec.flags.to_le_bytes());
        out.extend_from_slice(&rec.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&rec.crc.to_le_bytes());
        if rec.force_zip64 {
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        } else {
            out.extend_from_slice(&(rec.comp_size as u32).to_le_bytes());
            out.extend_from_slice(&(rec.uncomp_size as u32).to_le_bytes());
        }
        out.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
        let mut extra = Vec::new();
        if rec.force_zip64 {
            extra.extend_from_slice(&0x0001u16.to_le_bytes());
            extra.extend_from_slice(&24u16.to_le_bytes());
            extra.extend_from_slice(&rec.uncomp_size.to_le_bytes());
            extra.extend_from_slice(&rec.comp_size.to_le_bytes());
            extra.extend_from_slice(&rec.lfh_offset.to_le_bytes());
        }
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        if rec.force_zip64 {
            out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        } else {
            out.extend_from_slice(&(rec.lfh_offset as u32).to_le_bytes());
        }
        out.extend_from_slice(&rec.name);
        out.extend_from_slice(&extra);
    }
    let cd_size = out.len() as u64 - cd_offset;
    let total_entries = records.len() as u64;

    if use_zip64_eocd {
        let zip64_eocd_offset = out.len() as u64;
        out.extend_from_slice(&0x0606_4B50u32.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&total_entries.to_le_bytes());
        out.extend_from_slice(&total_entries.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());

        // ZIP64 EOCD Locator
        out.extend_from_slice(&0x0706_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&zip64_eocd_offset.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }

    // Standard EOCD
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    if use_zip64_eocd {
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    } else {
        out.extend_from_slice(&(total_entries as u16).to_le_bytes());
        out.extend_from_slice(&(total_entries as u16).to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn build_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, data) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zstd_bytes(data: &[u8]) -> Vec<u8> {
    compress_to_vec(data, CompressionLevel::Fastest)
}

/// Encodes a single-block BZIP2 stream using RLE1, BWT, MTF, and canonical Huffman coding.
fn build_minimal_bzip2_bytes(data: &[u8]) -> Vec<u8> {
    encode_bzip2_single_block(data)
}

fn encode_bzip2_single_block(input: &[u8]) -> Vec<u8> {
    struct BitWriter {
        bytes: Vec<u8>,
        cur: u8,
        bits: u8,
    }
    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }
        fn write_bits(&mut self, val: u64, count: u8) {
            for shift in (0..count).rev() {
                self.cur = (self.cur << 1) | (((val >> shift) & 1) as u8);
                self.bits += 1;
                if self.bits == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits = 0;
                }
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.cur <<= 8 - self.bits;
                self.bytes.push(self.cur);
            }
            self.bytes
        }
    }

    fn bz2_crc32(data: &[u8]) -> u32 {
        // BZIP2 uses big-endian CRC-32 with polynomial 0x04C11DB7, MSB-first
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b) << 24;
            for _ in 0..8 {
                if (crc & 0x8000_0000) != 0 {
                    crc = (crc << 1) ^ 0x04C1_1DB7;
                } else {
                    crc <<= 1;
                }
            }
        }
        !crc
    }

    let mut bw = BitWriter::new();
    // Stream header "BZh9"
    for &b in b"BZh9" {
        bw.write_bits(u64::from(b), 8);
    }

    if input.is_empty() {
        // Empty stream footer
        bw.write_bits(0x1772_4538_5090, 48);
        bw.write_bits(0, 32);
        return bw.finish();
    }

    assert!(
        input.len() < 800_000,
        "test encoder supports single block <= 800KB"
    );

    // Step 1: Initial RLE (runs of >=4 identical bytes)
    let mut rle1 = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        let mut run = 1usize;
        while i + run < input.len() && input[i + run] == b && run < 259 {
            run += 1;
        }
        if run >= 4 {
            rle1.extend_from_slice(&[b, b, b, b, (run - 4) as u8]);
            i += run;
        } else {
            for _ in 0..run {
                rle1.push(b);
            }
            i += run;
        }
    }

    // Step 2: BWT
    let n = rle1.len();
    let mut indices: Vec<usize> = (0..n).collect();
    indices.sort_by(|&a, &b| {
        if a == b {
            return std::cmp::Ordering::Equal;
        }
        for k in 0..n {
            let ca = rle1[(a + k) % n];
            let cb = rle1[(b + k) % n];
            if ca != cb {
                return ca.cmp(&cb);
            }
        }
        std::cmp::Ordering::Equal
    });
    let orig_ptr = indices.iter().position(|&idx| idx == 0).unwrap() as u32;
    let bwt: Vec<u8> = indices.iter().map(|&idx| rle1[(idx + n - 1) % n]).collect();

    // Step 3: MTF + Zero-run encoding (RUNA=0, RUNB=1, byte+1 for 1..=255, EOB=alpha_size-1)
    let mut in_use = [false; 256];
    for &b in &bwt {
        in_use[b as usize] = true;
    }
    let mut unseq_to_seq = [0u8; 256];
    let mut mtf_list = Vec::new();
    let mut num_in_use = 0usize;
    for b in 0..256 {
        if in_use[b] {
            unseq_to_seq[b] = num_in_use as u8;
            mtf_list.push(num_in_use as u8);
            num_in_use += 1;
        }
    }
    let eob = (num_in_use + 1) as u16;
    let alpha_size = num_in_use + 2;
    assert!(alpha_size <= 258);

    let mut syms: Vec<u16> = Vec::new();
    let mut z_run = 0usize;
    let flush_z = |z: &mut usize, syms: &mut Vec<u16>| {
        let mut r = *z;
        while r > 0 {
            r -= 1;
            syms.push((r & 1) as u16); // 0=RUNA, 1=RUNB
            r >>= 1;
        }
        *z = 0;
    };
    for &b in &bwt {
        let target = unseq_to_seq[b as usize];
        let pos = mtf_list.iter().position(|&x| x == target).unwrap();
        if pos == 0 {
            z_run += 1;
        } else {
            flush_z(&mut z_run, &mut syms);
            mtf_list.copy_within(0..pos, 1);
            mtf_list[0] = target;
            syms.push((pos + 1) as u16);
        }
    }
    flush_z(&mut z_run, &mut syms);
    syms.push(eob);

    // Block header
    let block_crc = bz2_crc32(input);
    bw.write_bits(0x3141_5926_5359, 48);
    bw.write_bits(u64::from(block_crc), 32);
    bw.write_bits(0, 1); // not randomised
    bw.write_bits(u64::from(orig_ptr), 24);

    // SymMap (inUse16 + inUse)
    let mut in_use_16 = 0u16;
    for g in 0..16 {
        if in_use[g * 16..(g + 1) * 16].iter().any(|&v| v) {
            in_use_16 |= 1 << (15 - g);
        }
    }
    bw.write_bits(u64::from(in_use_16), 16);
    for g in 0..16 {
        if (in_use_16 & (1 << (15 - g))) != 0 {
            let mut bits = 0u16;
            for j in 0..16 {
                if in_use[g * 16 + j] {
                    bits |= 1 << (15 - j);
                }
            }
            bw.write_bits(u64::from(bits), 16);
        }
    }

    // Construct a Kraft-complete canonical Huffman table with lengths in {k - 1, k}.
    let k = (usize::BITS - (alpha_size - 1).leading_zeros()) as u8;
    let short_count = (1usize << k) - alpha_size;
    let mut lengths = Vec::with_capacity(alpha_size);
    for idx in 0..alpha_size {
        lengths.push(if idx < short_count { k - 1 } else { k });
    }
    // Build canonical codes
    let mut codes = vec![0u32; alpha_size];
    let mut code = 0u32;
    for len in 1..=20u8 {
        for sym in 0..alpha_size {
            if lengths[sym] == len {
                codes[sym] = code;
                code += 1;
            }
        }
        code <<= 1;
    }

    let n_groups = 2u8;
    let n_selectors = syms.len().div_ceil(50);
    bw.write_bits(u64::from(n_groups), 3);
    bw.write_bits(n_selectors as u64, 15);
    // Selectors: all group 0 -> MTF value 0 -> unary '0'
    for _ in 0..n_selectors {
        bw.write_bits(0, 1);
    }
    // 2 identical tables delta-encoded
    for _ in 0..n_groups {
        let mut cur_len = lengths[0];
        bw.write_bits(u64::from(cur_len), 5);
        for &target_len in &lengths {
            while cur_len != target_len {
                if cur_len < target_len {
                    bw.write_bits(0b10, 2); // +1
                    cur_len += 1;
                } else {
                    bw.write_bits(0b11, 2); // -1
                    cur_len -= 1;
                }
            }
            bw.write_bits(0, 1);
        }
    }
    // Encoded symbols
    for &sym in &syms {
        let s = sym as usize;
        bw.write_bits(u64::from(codes[s]), lengths[s]);
    }

    // Stream footer
    bw.write_bits(0x1772_4538_5090, 48);
    bw.write_bits(u64::from(block_crc), 32);
    bw.finish()
}

fn scan_chunks_for_emails(chunks: &[CapturedTextChunk]) -> Vec<(String, Vec<LocatorSegment>)> {
    let plan = build_email_plan();
    let engine = RustEngine::new();
    let mut scratch = engine.new_scratch(plan, ScratchBudget::default()).unwrap();
    let mut hits = Vec::new();
    for (text, locators, base_offset, _) in chunks {
        let out = scan_text(plan, &mut scratch, text, None).unwrap();
        for f in out.findings {
            let mut segs = locators.clone();
            if let Some(LocatorSegment::FileByteRange { start, .. }) = segs.last_mut() {
                let abs_base = base_offset.unwrap_or(*start);
                *segs.last_mut().unwrap() = LocatorSegment::FileByteRange {
                    start: abs_base + f.start as u64,
                    end: abs_base + f.end as u64,
                };
            }
            hits.push((text[f.start..f.end].to_owned(), segs));
        }
    }
    hits
}

#[test]
fn zip_overlap_bomb_zbsm_rejected_before_decompression() {
    // Construct a synthetic ZIP with two Central Directory entries whose physical ranges overlap:
    // Entry A at LFH offset 0 (compressed_size = 100), Entry B pointing to LFH offset 0 (same offset)
    // OR Entry B pointing to LFH offset 40 (inside Entry A's compressed range!).
    // Crucially, put INVALID deflate bytes in the data area: if ZipArchive tried to decompress,
    // it would return Corrupt instead of ArchiveBombSuspected!
    let mut zip = Vec::new();
    let invalid_deflate = [0xFFu8; 64]; // invalid deflate stream

    // Entry A at offset 0
    let lfh_a_off = 0u32;
    zip.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&8u16.to_le_bytes()); // Deflate
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&(invalid_deflate.len() as u32).to_le_bytes());
    zip.extend_from_slice(&1_000_000u32.to_le_bytes());
    zip.extend_from_slice(&5u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(b"a.txt");
    zip.extend_from_slice(&invalid_deflate);

    // Entry B at offset 40 (overlaps inside Entry A!)
    let lfh_b_off = 40u32;
    zip[lfh_b_off as usize..lfh_b_off as usize + 4].copy_from_slice(&0x0403_4B50u32.to_le_bytes());
    zip[lfh_b_off as usize + 4..lfh_b_off as usize + 6].copy_from_slice(&20u16.to_le_bytes());
    zip[lfh_b_off as usize + 8..lfh_b_off as usize + 10].copy_from_slice(&8u16.to_le_bytes());
    zip[lfh_b_off as usize + 18..lfh_b_off as usize + 22].copy_from_slice(&20u32.to_le_bytes());
    zip[lfh_b_off as usize + 22..lfh_b_off as usize + 26]
        .copy_from_slice(&1_000_000u32.to_le_bytes());
    zip[lfh_b_off as usize + 26..lfh_b_off as usize + 28].copy_from_slice(&5u16.to_le_bytes());
    zip[lfh_b_off as usize + 28..lfh_b_off as usize + 30].copy_from_slice(&0u16.to_le_bytes());
    zip[lfh_b_off as usize + 30..lfh_b_off as usize + 35].copy_from_slice(b"b.txt");

    let cd_offset = zip.len() as u32;
    for (name, lfh_off, comp_sz) in [("a.txt", lfh_a_off, 64u32), ("b.txt", lfh_b_off, 20u32)] {
        zip.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&comp_sz.to_le_bytes());
        zip.extend_from_slice(&1_000_000u32.to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&lfh_off.to_le_bytes());
        zip.extend_from_slice(name.as_bytes());
    }
    let cd_size = zip.len() as u32 - cd_offset;
    zip.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&2u16.to_le_bytes());
    zip.extend_from_slice(&2u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    let res = ZipArchive::open(Arc::new(zip.clone()));
    assert!(
        matches!(
            res,
            Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
        ),
        "expected ArchiveBombSuspected from ZipArchive::open, got {res:?}"
    );

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&zip);
    let route_res = registry.extract_recursive(
        &ProbeInfo::new(&zip).with_file_name("bomb.zip"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(
        matches!(
            route_res,
            Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
        ),
        "expected ArchiveBombSuspected from extract_recursive, got {route_res:?}"
    );
    assert_eq!(
        sink.child_streams.len(),
        0,
        "0 bytes/entries must be decompressed on overlap bomb"
    );
    assert_eq!(sink.chunks.len(), 0);
}

#[test]
fn nested_zip_in_zip_bomb_aborts_with_quota_error_without_deadlock() {
    // Inner ZIP contains 256 KiB of zeros compressed tightly (~300 bytes)
    let big_zeros = vec![0u8; 256 * 1024];
    let inner_zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "bomb.txt",
            data: &big_zeros,
            deflate: true,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let outer_zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "inner.zip",
            data: &inner_zip,
            deflate: true,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );

    // Strictly 1 admission permit! Nested depth=1 MUST NOT wait on ContainerAdmissionGate.
    let limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 512 * 1024 * 1024,
        min_ratio_check_bytes: 32 * 1024,
        max_expansion_ratio: 10,
    };
    let gov = governor_with_slots(1, 2 * 1024 * 1024, limits);
    let ctx = ExtractContext::new(Arc::clone(&gov)).with_container_limits(limits);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&outer_zip);

    let res = registry.extract_recursive(
        &ProbeInfo::new(&outer_zip[..outer_zip.len().min(8192)]).with_file_name("outer.zip"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(
        matches!(
            res,
            Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
        ),
        "expected ArchiveBombSuspected for nested zip bomb, got {res:?}"
    );
    // Gate permit must have been released cleanly after abort
    assert_eq!(gov.admission_stats().active, 0);
    assert_eq!(gov.admission_stats().available, 1);

    // Also verify MaxExpandedBytesExceeded path on nested bomb
    let byte_limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 64 * 1024,
        min_ratio_check_bytes: 512 * 1024 * 1024,
        max_expansion_ratio: 100_000,
    };
    let gov2 = governor_with_slots(1, 2 * 1024 * 1024, byte_limits);
    let ctx2 = ExtractContext::new(Arc::clone(&gov2)).with_container_limits(byte_limits);
    let mut sink2 = CapturingSink::default();
    let mut input2 = ExtractInput::from_slice(&outer_zip);
    let res2 = registry.extract_recursive(
        &ProbeInfo::new(&outer_zip[..outer_zip.len().min(8192)]).with_file_name("outer.zip"),
        &mut input2,
        &ctx2,
        &mut sink2,
    );
    assert!(
        matches!(
            res2,
            Err(ExtractError::Quota(
                QuotaError::MaxExpandedBytesExceeded { .. }
            ))
        ),
        "expected MaxExpandedBytesExceeded, got {res2:?}"
    );
    assert_eq!(gov2.admission_stats().active, 0);
}

#[test]
fn zip_multifile_zip64_encrypted_and_parallel_pread_decompression() {
    let entries = vec![
        ZipInputEntry {
            name: "dir/",
            data: b"",
            deflate: false,
            encrypted: false,
            force_zip64: true,
            is_dir: true,
        },
        ZipInputEntry {
            name: "stored.txt",
            data: b"contact=alice.stored@example.com\n",
            deflate: false,
            encrypted: false,
            force_zip64: true,
            is_dir: false,
        },
        ZipInputEntry {
            name: "deflated.txt",
            data: b"owner=bob.deflate@example.org\n",
            deflate: true,
            encrypted: false,
            force_zip64: true,
            is_dir: false,
        },
        ZipInputEntry {
            name: "secret.enc",
            data: b"encrypted payload",
            deflate: false,
            encrypted: true,
            force_zip64: false,
            is_dir: false,
        },
    ];
    let zip64 = build_zip_bytes(&entries, true);

    // 1. Direct ZipArchive API + parallel pread decompression from multiple threads
    let archive = Arc::new(ZipArchive::open(Arc::new(zip64.clone())).unwrap());
    assert_eq!(archive.entries().len(), 4);
    assert!(archive.find_entry("stored.txt").is_some());
    assert!(archive.find_entry("deflated.txt").is_some());

    let session = Arc::new(Mutex::new(
        ads_mem::ContainerQuotaGuard::new(AntiBombLimits::default()).session(),
    ));
    let tripwire = Arc::new(QuotaTripwire::new());

    let (stored_res, deflated_res) = thread::scope(|s| {
        let a1 = Arc::clone(&archive);
        let s1 = Arc::clone(&session);
        let t1 = Arc::clone(&tripwire);
        let h1 = s.spawn(move || {
            let meta = a1.find_entry("stored.txt").unwrap();
            let mut r = a1
                .open_quota_entry_reader(meta, 0, s1, None, t1, None)
                .unwrap();
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).unwrap();
            buf
        });

        let a2 = Arc::clone(&archive);
        let s2 = Arc::clone(&session);
        let t2 = Arc::clone(&tripwire);
        let h2 = s.spawn(move || {
            let meta = a2.find_entry("deflated.txt").unwrap();
            let mut r = a2
                .open_quota_entry_reader(meta, 0, s2, None, t2, None)
                .unwrap();
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).unwrap();
            buf
        });

        (h1.join().unwrap(), h2.join().unwrap())
    });
    assert_eq!(stored_res, b"contact=alice.stored@example.com\n");
    assert_eq!(deflated_res, b"owner=bob.deflate@example.org\n");
    assert!(!tripwire.is_triggered());

    // 2. Recursive extraction skips encrypted entry and extracts both plaintext entries with PII
    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_random_access(Arc::new(zip64.clone()));
    let outcome = registry
        .extract_recursive(
            &ProbeInfo::new(&zip64[..zip64.len().min(8192)]).with_file_name("archive.zip"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));

    let hits = scan_chunks_for_emails(&sink.chunks);
    assert_eq!(hits.len(), 2, "expected 2 email hits, got {hits:?}");
    assert!(hits.iter().any(|(val, segs)| {
        val == "alice.stored@example.com"
            && segs
                == &[
                    LocatorSegment::ArchiveEntry {
                        path: String::from("stored.txt"),
                    },
                    LocatorSegment::FileByteRange { start: 8, end: 32 },
                ]
    }));
    assert!(hits.iter().any(|(val, segs)| {
        val == "bob.deflate@example.org"
            && segs
                == &[
                    LocatorSegment::ArchiveEntry {
                        path: String::from("deflated.txt"),
                    },
                    LocatorSegment::FileByteRange { start: 6, end: 29 },
                ]
    }));

    // 3. All-encrypted ZIP returns Skipped(SkipReason::Encrypted)
    let enc_only = build_zip_bytes(
        &[ZipInputEntry {
            name: "only.enc",
            data: b"cipher",
            deflate: false,
            encrypted: true,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let mut enc_sink = CapturingSink::default();
    let mut enc_input = ExtractInput::from_slice(&enc_only);
    let enc_outcome = registry
        .extract_recursive(
            &ProbeInfo::new(&enc_only).with_file_name("locked.zip"),
            &mut enc_input,
            &ctx,
            &mut enc_sink,
        )
        .unwrap();
    assert_eq!(
        enc_outcome,
        ExtractRouteOutcome::Skipped(SkipReason::Encrypted)
    );
}

#[test]
fn tar_gz_zst_bz2_recursive_extraction_with_pii_and_archive_entry_locators() {
    let inner_zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "deep/nested.txt",
            data: b"nested=carol.zip@example.net\n",
            deflate: true,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let tar_bytes = build_tar_bytes(&[
        ("users/admin.txt", b"admin=dave.tar@example.com\n"),
        ("bundle.zip", &inner_zip),
    ]);

    let tgz = gzip_bytes(&tar_bytes);
    let tzst = zstd_bytes(&tar_bytes);
    let tbz2 = build_minimal_bzip2_bytes(&tar_bytes);

    let registry = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());

    for (name, bytes, outer_prefix_label) in [
        ("bundle.tar.gz", tgz.as_slice(), "gzip"),
        ("bundle.tar.zst", tzst.as_slice(), "zstd"),
        ("bundle.tar.bz2", tbz2.as_slice(), "bzip2"),
    ] {
        let mut sink = CapturingSink::default();
        let mut input = ExtractInput::from_slice(bytes);
        let outcome = registry
            .extract_recursive(
                &ProbeInfo::new(&bytes[..bytes.len().min(8192)]).with_file_name(name),
                &mut input,
                &ctx,
                &mut sink,
            )
            .unwrap();
        assert!(
            matches!(outcome, ExtractRouteOutcome::Completed { .. }),
            "failed for {name}: {outcome:?}"
        );

        let hits = scan_chunks_for_emails(&sink.chunks);
        assert_eq!(
            hits.len(),
            2,
            "expected 2 PII hits for {name}, got {hits:?}"
        );

        let tar_hit = hits
            .iter()
            .find(|(v, _)| v == "dave.tar@example.com")
            .expect("missing tar entry PII");
        assert_eq!(
            tar_hit.1.len(),
            3,
            "expected [outer, tar, range], got {:?}",
            tar_hit.1
        );
        assert!(
            matches!(
                &tar_hit.1[0],
                LocatorSegment::ArchiveEntry { path } if !path.is_empty()
            ),
            "unexpected outer segment for {outer_prefix_label}: {:?}",
            tar_hit.1
        );
        assert_eq!(
            tar_hit.1[1],
            LocatorSegment::ArchiveEntry {
                path: String::from("users/admin.txt")
            }
        );
        assert_eq!(
            tar_hit.1[2],
            LocatorSegment::FileByteRange { start: 6, end: 26 }
        );

        let zip_hit = hits
            .iter()
            .find(|(v, _)| v == "carol.zip@example.net")
            .expect("missing nested zip PII");
        assert_eq!(
            zip_hit.1.len(),
            4,
            "expected [outer, bundle.zip, deep/nested.txt, range], got {:?}",
            zip_hit.1
        );
        assert_eq!(
            zip_hit.1[1],
            LocatorSegment::ArchiveEntry {
                path: String::from("bundle.zip")
            }
        );
        assert_eq!(
            zip_hit.1[2],
            LocatorSegment::ArchiveEntry {
                path: String::from("deep/nested.txt")
            }
        );
        assert_eq!(
            zip_hit.1[3],
            LocatorSegment::FileByteRange { start: 7, end: 28 }
        );
    }
}

#[test]
fn nested_container_exceeding_max_depth_returns_max_depth_exceeded() {
    // depth 0 -> depth 1 -> depth 2 (exceeds max_depth = 1)
    let depth2_zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "too_deep.txt",
            data: b"deep@example.com",
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let depth1_zip = build_zip_bytes(
        &[
            ZipInputEntry {
                name: "ok.txt",
                data: b"ok@example.com",
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
            ZipInputEntry {
                name: "d2.zip",
                data: &depth2_zip,
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
        ],
        false,
    );
    let depth0_zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "d1.zip",
            data: &depth1_zip,
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );

    let limits = AntiBombLimits {
        max_depth: 1,
        ..AntiBombLimits::default()
    };
    let gov = governor_with_slots(2, 2 * 1024 * 1024, limits);
    let ctx = ExtractContext::new(gov).with_container_limits(limits);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&depth0_zip);

    let res = registry.extract_recursive(
        &ProbeInfo::new(&depth0_zip).with_file_name("root.zip"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert_eq!(
        res,
        Err(ExtractError::Quota(QuotaError::MaxDepthExceeded {
            depth: 2,
            max_depth: 1,
        }))
    );
}

#[test]
fn child_budget_exhaustion_spills_large_entries_to_disk() {
    // ContainerState pool is tiny (16 KiB), while entry is 128 KiB -> must SpillToDisk without OOM!
    let mut payload = b"header\n".to_vec();
    payload.resize(128 * 1024, b'x');
    payload.extend_from_slice(b"\nemail=spilled@example.com\n");

    let zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "large.txt",
            data: &payload,
            deflate: true,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );

    let gov = governor_with_slots(2, 16 * 1024, AntiBombLimits::default());
    let ctx = ExtractContext::new(gov);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = CapturingSink::default();

    // Test both RandomAccess and Sequential ZIP inputs under tight ChildBudget
    let mut ra_input = ExtractInput::from_slice(&zip);
    let outcome = registry
        .extract_recursive(
            &ProbeInfo::new(&zip[..zip.len().min(8192)]).with_file_name("large.zip"),
            &mut ra_input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));
    let hits = scan_chunks_for_emails(&sink.chunks);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "spilled@example.com");

    let mut seq_cursor = Cursor::new(zip.clone());
    let mut seq_input = ExtractInput::from_sequential(&mut seq_cursor, None);
    let mut seq_sink = CapturingSink::default();
    let seq_outcome = registry
        .extract_recursive(
            &ProbeInfo::new(&zip[..zip.len().min(8192)]).with_file_name("large.zip"),
            &mut seq_input,
            &ctx,
            &mut seq_sink,
        )
        .unwrap();
    assert!(matches!(seq_outcome, ExtractRouteOutcome::Completed { .. }));
    let seq_hits = scan_chunks_for_emails(&seq_sink.chunks);
    assert_eq!(seq_hits.len(), 1);
    assert_eq!(seq_hits[0].0, "spilled@example.com");
}

struct TrackingSink {
    inner: CapturingSink,
    gov: Arc<MemoryGovernor>,
    active_roots: Arc<AtomicUsize>,
    max_concurrent_roots: Arc<AtomicUsize>,
    entered: bool,
}

impl ExtractSink for TrackingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        if !self.entered {
            self.entered = true;
            // Measure concurrency strictly while the root admission slot is held;
            // decrementing after `extract_recursive` returns races with another
            // thread acquiring the freshly released slot.
            assert_eq!(self.gov.admission_stats().active, 1);
            let now = self.active_roots.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent_roots.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(20));
            assert_eq!(self.gov.admission_stats().active, 1);
            self.active_roots.fetch_sub(1, Ordering::SeqCst);
        }
        self.inner.on_event(event)
    }
}

#[test]
fn container_admission_gate_limits_root_concurrency_without_deadlocking_nested_archives() {
    let inner = build_zip_bytes(
        &[ZipInputEntry {
            name: "leaf.txt",
            data: b"nested=gate@example.com",
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let outer = build_zip_bytes(
        &[ZipInputEntry {
            name: "inner.zip",
            data: &inner,
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );

    let gov = governor_with_slots(1, 2 * 1024 * 1024, AntiBombLimits::default());
    let registry = Arc::new(ExtractorRegistry::with_builtin_extractors());
    let active_roots = Arc::new(AtomicUsize::new(0));
    let max_concurrent_roots = Arc::new(AtomicUsize::new(0));

    thread::scope(|s| {
        for _ in 0..3 {
            let gov_c = Arc::clone(&gov);
            let reg_c = Arc::clone(&registry);
            let outer_c = outer.clone();
            let active_c = Arc::clone(&active_roots);
            let max_c = Arc::clone(&max_concurrent_roots);
            s.spawn(move || {
                let ctx = ExtractContext::new(Arc::clone(&gov_c));
                let mut sink = TrackingSink {
                    inner: CapturingSink::default(),
                    gov: gov_c,
                    active_roots: Arc::clone(&active_c),
                    max_concurrent_roots: max_c,
                    entered: false,
                };
                let mut input = ExtractInput::from_slice(&outer_c);
                let res = reg_c
                    .extract_recursive(
                        &ProbeInfo::new(&outer_c).with_file_name("outer.zip"),
                        &mut input,
                        &ctx,
                        &mut sink,
                    )
                    .unwrap();
                assert!(sink.entered);
                assert!(matches!(res, ExtractRouteOutcome::Completed { .. }));
                assert_eq!(scan_chunks_for_emails(&sink.inner.chunks).len(), 1);
            });
        }
    });

    assert_eq!(max_concurrent_roots.load(Ordering::SeqCst), 1);
    assert_eq!(gov.admission_stats().active, 0);
}

#[test]
fn cooperative_cancellation_and_probe_smoke_for_all_five_containers() {
    let reg = ExtractorRegistry::with_builtin_extractors();
    assert_eq!(
        ZipExtractor::new().probe(&ProbeInfo::new(b"PK\x03\x04rest")),
        ProbeMatch::Magic
    );
    assert_eq!(
        ZipExtractor::new().probe(&ProbeInfo::new(b"").with_extension("zip")),
        ProbeMatch::ExtensionOnly
    );
    let mut tar_head = [0u8; 265];
    tar_head[257..262].copy_from_slice(b"ustar");
    assert_eq!(
        TarExtractor::new().probe(&ProbeInfo::new(&tar_head)),
        ProbeMatch::Magic
    );
    assert_eq!(
        GzipExtractor::new().probe(&ProbeInfo::new(&[0x1F, 0x8B, 0x08, 0x00])),
        ProbeMatch::Magic
    );
    assert_eq!(
        ZstdExtractor::new().probe(&ProbeInfo::new(&[0x28, 0xB5, 0x2F, 0xFD])),
        ProbeMatch::Magic
    );
    assert_eq!(
        Bzip2Extractor::new().probe(&ProbeInfo::new(b"BZh91AY&SY")),
        ProbeMatch::Magic
    );

    let zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "a.txt",
            data: b"hello",
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let cancel = AtomicBool::new(true);
    let ctx = ExtractContext::new(default_governor()).with_cancel_flag(&cancel);
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&zip);
    let res = reg.extract_recursive(
        &ProbeInfo::new(&zip).with_file_name("a.zip"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert_eq!(res, Err(ExtractError::Cancelled));

    // Verify ChildStreamData::Reader routing through extract_recursive and ContainerSpecialized precedence.
    let mut reg_specialized = ExtractorRegistry::with_builtin_extractors();
    reg_specialized.register(Arc::new(ReaderParentExtractor));
    reg_specialized.register(Arc::new(SpecializedZipExtractor));
    let chain = reg_specialized.escalation_chain(&ProbeInfo::new(&zip));
    assert_eq!(chain[0].capabilities.id, "test.specialized_zip");

    let active_ctx = ExtractContext::new(default_governor());
    let mut reader_sink = CapturingSink::default();
    let mut reader_input = ExtractInput::from_slice(b"RPARENT");
    let reader_outcome = reg_specialized
        .extract_recursive(
            &ProbeInfo::new(b"RPARENT"),
            &mut reader_input,
            &active_ctx,
            &mut reader_sink,
        )
        .unwrap();
    assert!(matches!(
        reader_outcome,
        ExtractRouteOutcome::Completed { .. }
    ));
    let reader_hits = scan_chunks_for_emails(&reader_sink.chunks);
    assert_eq!(reader_hits.len(), 1);
    assert_eq!(reader_hits[0].0, "streamed@example.com");
}

struct ReaderParentExtractor;
impl FormatExtractor for ReaderParentExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new(
            "test.reader_parent",
            "reader_parent",
            ExtractorTier::BuiltinStandard,
        )
        .with_container(true)
    }
    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head == b"RPARENT" {
            ProbeMatch::Magic
        } else {
            ProbeMatch::None
        }
    }
    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        emitter.mark_committed()?;
        let payload = b"reader=streamed@example.com".to_vec();
        emitter.emit(ExtractEvent::ChildStream {
            entry_path: String::from("streamed.txt"),
            data: ChildStreamData::Reader(Box::new(Cursor::new(payload))),
            known_len: Some(27),
            locator_segment: LocatorSegment::ArchiveEntry {
                path: String::from("streamed.txt"),
            },
        })?;
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

struct SpecializedZipExtractor;
impl FormatExtractor for SpecializedZipExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new(
            "test.specialized_zip",
            "xlsx",
            ExtractorTier::BuiltinStandard,
        )
    }
    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head.starts_with(b"PK\x03\x04") {
            ProbeMatch::ContainerSpecialized
        } else {
            ProbeMatch::None
        }
    }
    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        _emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        Ok(ExtractOutcome::Completed {
            estimated: false,
            encoding: None,
            detected_format: None,
        })
    }
}

struct PostCommitEscalateExtractor;
impl FormatExtractor for PostCommitEscalateExtractor {
    fn capabilities(&self) -> ExtractorCapabilities {
        ExtractorCapabilities::new("test.post_escalate", "postesc", ExtractorTier::BuiltinFast)
    }
    fn probe(&self, info: &ProbeInfo<'_>) -> ProbeMatch {
        if info.head == b"POSTESC" {
            ProbeMatch::Magic
        } else {
            ProbeMatch::None
        }
    }
    fn extract(
        &self,
        _input: &mut ExtractInput<'_>,
        _ctx: &ExtractContext<'_>,
        emitter: &mut AttemptEmitter<'_>,
    ) -> Result<ExtractOutcome, ExtractError> {
        emitter.mark_committed()?;
        Ok(ExtractOutcome::Escalate(EscalateReason::CorruptStructure(
            String::from("late failure"),
        )))
    }
}

struct DiscardTrackingSink {
    inner: CapturingSink,
    discard_calls: usize,
}
impl ExtractSink for DiscardTrackingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        self.inner.on_event(event)
    }
    fn on_discard_committed(&mut self) -> Result<(), ExtractError> {
        self.discard_calls += 1;
        self.inner.on_discard_committed()
    }
}

struct LeaseObservingSink {
    inner: CapturingSink,
    gov: Arc<MemoryGovernor>,
    peak_container_used: u64,
}
impl ExtractSink for LeaseObservingSink {
    fn on_event(&mut self, event: ExtractEvent<'_>) -> Result<(), ExtractError> {
        let used = self.gov.pool_stats(PoolKind::ContainerState).used_bytes;
        self.peak_container_used = self.peak_container_used.max(used);
        self.inner.on_event(event)
    }
}

struct FailingEntrySource {
    zip: Vec<u8>,
    fail_from: u64,
}
impl RandomAccessSource for FailingEntrySource {
    fn len(&self) -> u64 {
        self.zip.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.fail_from && offset < self.fail_from + 64 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated permission denied on entry payload",
            ));
        }
        self.zip.read_at(offset, buf)
    }
}

#[test]
fn parallel_zip_pread_trips_shared_atomic_tripwire_across_threads() {
    let bomb_data = vec![0u8; 2 * 1024 * 1024];
    let normal_data = vec![b'A'; 128 * 1024];
    let zip = build_zip_bytes(
        &[
            ZipInputEntry {
                name: "bomb.bin",
                data: &bomb_data,
                deflate: true,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
            ZipInputEntry {
                name: "normal.bin",
                data: &normal_data,
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
        ],
        false,
    );

    let limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 512 * 1024 * 1024,
        min_ratio_check_bytes: 32 * 1024,
        max_expansion_ratio: 10,
    };
    let archive = Arc::new(ZipArchive::open_with_limits(Arc::new(zip), limits).unwrap());
    let session = Arc::new(Mutex::new(
        ads_mem::ContainerQuotaGuard::new(limits).session(),
    ));
    let tripwire = Arc::new(QuotaTripwire::new());

    let (res1, res2) = thread::scope(|s| {
        let a1 = Arc::clone(&archive);
        let s1 = Arc::clone(&session);
        let t1 = Arc::clone(&tripwire);
        let h1 = s.spawn(move || {
            let meta = a1.find_entry("bomb.bin").unwrap();
            let mut r = a1
                .open_quota_entry_reader(meta, 0, s1, None, t1, None)
                .unwrap();
            let mut buf = [0u8; 8192];
            loop {
                match r.read(&mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(_) => {}
                    Err(err) => return Err(r.classify_error(&err)),
                }
            }
        });

        let a2 = Arc::clone(&archive);
        let s2 = Arc::clone(&session);
        let t2 = Arc::clone(&tripwire);
        let h2 = s.spawn(move || {
            let meta = a2.find_entry("normal.bin").unwrap();
            let mut r = a2
                .open_quota_entry_reader(meta, 0, s2, None, t2, None)
                .unwrap();
            let mut buf = [0u8; 4096];
            loop {
                thread::yield_now();
                match r.read(&mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(_) => {}
                    Err(err) => return Err(r.classify_error(&err)),
                }
            }
        });

        (h1.join().unwrap(), h2.join().unwrap())
    });

    assert!(tripwire.is_triggered());
    assert!(matches!(
        res1,
        Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
    ));
    assert!(
        res2.is_ok()
            || matches!(
                res2,
                Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
            )
    );
}

#[test]
fn review_f1_multi_entry_nested_bomb_and_ratio_dilution_blocked() {
    // (a) Multi-entry nested ZIP where each individual entry (96 KiB) is below min_ratio_check_bytes (128 KiB),
    //     so only sharing one local_session across all entries of the nested ZIP catches the bomb.
    let chunk_zeros = vec![0u8; 96 * 1024];
    let inner_entries: Vec<ZipInputEntry<'_>> = (0..4)
        .map(|i| ZipInputEntry {
            name: match i {
                0 => "p0.txt",
                1 => "p1.txt",
                2 => "p2.txt",
                _ => "p3.txt",
            },
            data: &chunk_zeros,
            deflate: true,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        })
        .collect();
    let inner_zip = build_zip_bytes(&inner_entries, false);
    let padding_150k = vec![b'P'; 150 * 1024];
    let outer_zip = build_zip_bytes(
        &[
            ZipInputEntry {
                name: "pad.bin",
                data: &padding_150k,
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
            ZipInputEntry {
                name: "inner.zip",
                data: &inner_zip,
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
        ],
        false,
    );

    let limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 512 * 1024 * 1024,
        min_ratio_check_bytes: 128 * 1024,
        max_expansion_ratio: 10,
    };
    let gov = governor_with_slots(2, 4 * 1024 * 1024, limits);
    let ctx = ExtractContext::new(gov).with_container_limits(limits);
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&outer_zip);

    let res = registry.extract_recursive(
        &ProbeInfo::new(&outer_zip[..outer_zip.len().min(8192)]).with_file_name("outer.zip"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert!(
        matches!(
            res,
            Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
        ),
        "expected ArchiveBombSuspected on multi-entry nested ZIP, got {res:?}"
    );

    // (b) Ratio dilution attempt via .tar.gz with an uncompressed padding file + multiple small .gz entries.
    //     Intermediate .tar bytes at depth=1 must NOT inflate shared_session.total_compressed_bytes!
    let tar_pad = vec![b'X'; 64 * 1024];
    let gz_part = gzip_bytes(&vec![0u8; 96 * 1024]);
    let tar_bytes = build_tar_bytes(&[
        ("pad.bin", &tar_pad),
        ("g1.gz", &gz_part),
        ("g2.gz", &gz_part),
    ]);
    let tgz = gzip_bytes(&tar_bytes);

    let tgz_limits = AntiBombLimits {
        max_depth: 8,
        max_expanded_bytes: 512 * 1024 * 1024,
        min_ratio_check_bytes: 128 * 1024,
        max_expansion_ratio: 10,
    };
    let tgz_gov = governor_with_slots(2, 4 * 1024 * 1024, tgz_limits);
    let tgz_ctx = ExtractContext::new(tgz_gov).with_container_limits(tgz_limits);
    let mut tgz_sink = CapturingSink::default();
    let mut tgz_input = ExtractInput::from_slice(&tgz);
    let tgz_res = registry.extract_recursive(
        &ProbeInfo::new(&tgz[..tgz.len().min(8192)]).with_file_name("bomb.tar.gz"),
        &mut tgz_input,
        &tgz_ctx,
        &mut tgz_sink,
    );
    assert!(
        matches!(
            tgz_res,
            Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
        ),
        "expected ArchiveBombSuspected when .tar padding cannot dilute root ratio, got {tgz_res:?}"
    );
}

#[test]
fn review_f2_zip_entry_overlapping_central_directory_rejected() {
    // Build a valid single-entry ZIP, then extend the entry's compressed_size in CD
    // so data_end lands inside [cd_offset, cd_end) while remaining <= file_len!
    let mut zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "a.txt",
            data: b"hello",
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    // Standard EOCD is the last 22 bytes; cd_offset is at eocd+16..eocd+20, cd_size at eocd+12..eocd+16
    let eocd_off = zip.len() - 22;
    let cd_offset =
        u32::from_le_bytes(zip[eocd_off + 16..eocd_off + 20].try_into().unwrap()) as usize;
    // Patch CD entry's compressed_size (cd_offset + 20..24) and uncompressed_size (cd_offset + 24..28)
    // to overlap 10 bytes into Central Directory (still < file_len!)
    let inflated_size = 20u32;
    zip[cd_offset + 20..cd_offset + 24].copy_from_slice(&inflated_size.to_le_bytes());
    zip[cd_offset + 24..cd_offset + 28].copy_from_slice(&inflated_size.to_le_bytes());

    let res = ZipArchive::open(Arc::new(zip));
    assert!(
        matches!(
            res,
            Err(ExtractError::Quota(QuotaError::ArchiveBombSuspected { .. }))
        ),
        "expected ArchiveBombSuspected for entry overlapping Central Directory, got {res:?}"
    );
}

#[test]
fn review_f3_nested_child_budget_holds_lease_and_spills_when_combined_ram_exceeded() {
    // ContainerState pool = 24 KiB.
    // Outer TAR holds a 16 KiB inner ZIP (leasing 16 KiB from ContainerState while inner ZIP runs!).
    // Inside inner ZIP is a 16 KiB stored entry: 16 KiB + 16 KiB = 32 KiB > 24 KiB,
    // so inner entry MUST spill to disk (`SpilledTempFileSource`) without OOM!
    let mut inner_payload = vec![b'A'; 16 * 1024];
    inner_payload[..21].copy_from_slice(b"hit=spill@example.ru\n");
    let mut inner_zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "doc.txt",
            data: &inner_payload,
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    // Pad inner_zip comment or keep > 16 KiB so outer lease is ~16-17 KiB
    assert!(inner_zip.len() > 16 * 1024);
    let _ = &mut inner_zip;
    let tar = build_tar_bytes(&[("inner.zip", &inner_zip)]);

    let gov = governor_with_slots(2, 24 * 1024, AntiBombLimits::default());
    let ctx = ExtractContext::new(Arc::clone(&gov));
    let registry = ExtractorRegistry::with_builtin_extractors();
    let mut sink = LeaseObservingSink {
        inner: CapturingSink::default(),
        gov: Arc::clone(&gov),
        peak_container_used: 0,
    };
    let mut input = ExtractInput::from_slice(&tar);

    let outcome = registry
        .extract_recursive(
            &ProbeInfo::new(&tar[..tar.len().min(8192)]).with_file_name("outer.tar"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));
    // Outer TAR held the 16+ KiB inner.zip lease in ContainerState while inner doc.txt extracted via SpillToDisk.
    assert!(
        sink.peak_container_used >= 16 * 1024 && sink.peak_container_used <= 24 * 1024,
        "unexpected peak_container_used={}",
        sink.peak_container_used
    );
    assert_eq!(gov.pool_stats(PoolKind::ContainerState).used_bytes, 0);
    let hits = scan_chunks_for_emails(&sink.inner.chunks);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "spill@example.ru");
}

#[test]
fn review_f4_post_commit_child_escalation_does_not_discard_root_sink() {
    let zip = build_zip_bytes(
        &[
            ZipInputEntry {
                name: "good.txt",
                data: b"ok=keep@example.com",
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
            ZipInputEntry {
                name: "bad.postesc",
                data: b"POSTESC",
                deflate: false,
                encrypted: false,
                force_zip64: false,
                is_dir: false,
            },
        ],
        false,
    );

    let mut reg = ExtractorRegistry::with_builtin_extractors();
    reg.register(Arc::new(PostCommitEscalateExtractor));
    let ctx = ExtractContext::new(default_governor());
    let mut sink = DiscardTrackingSink {
        inner: CapturingSink::default(),
        discard_calls: 0,
    };
    let mut input = ExtractInput::from_slice(&zip);
    let outcome = reg
        .extract_recursive(
            &ProbeInfo::new(&zip).with_file_name("mixed.zip"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));
    assert_eq!(sink.discard_calls, 0);
    assert_eq!(scan_chunks_for_emails(&sink.inner.chunks).len(), 1);
}

#[test]
fn review_f5_zip_preserves_underlying_io_and_permission_denied_errors() {
    let zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "secret.txt",
            data: b"some payload data that is deflated here",
            deflate: true,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let archive_probe = ZipArchive::open(Arc::new(zip.clone())).unwrap();
    let data_start = archive_probe.entries()[0].data_start;

    let failing_source: Arc<dyn RandomAccessSource> = Arc::new(FailingEntrySource {
        zip: zip.clone(),
        fail_from: data_start,
    });
    let reg = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_random_access(failing_source);
    let res = reg.extract_recursive(
        &ProbeInfo::new(&zip[..zip.len().min(8192)]).with_file_name("denied.zip"),
        &mut input,
        &ctx,
        &mut sink,
    );
    assert_eq!(res, Err(ExtractError::Aborted(ErrorKind::PermissionDenied)));
}

#[test]
fn review_f6_zstd_multiframe_empty_read_and_header_accounting() {
    let mut multi_zst = zstd_bytes(b"first=one@example.com\n");
    multi_zst.extend_from_slice(&zstd_bytes(b"second=two@example.org\n"));

    let reg = ExtractorRegistry::with_builtin_extractors();
    let ctx = ExtractContext::new(default_governor());
    let mut sink = CapturingSink::default();
    let mut input = ExtractInput::from_slice(&multi_zst);
    let outcome = reg
        .extract_recursive(
            &ProbeInfo::new(&multi_zst).with_file_name("multi.zst"),
            &mut input,
            &ctx,
            &mut sink,
        )
        .unwrap();
    assert!(matches!(outcome, ExtractRouteOutcome::Completed { .. }));
    let hits = scan_chunks_for_emails(&sink.chunks);
    assert_eq!(hits.len(), 2);

    // Also verify small Zstd stream records full compressed frame bytes including frame header
    let small_zst = zstd_bytes(b"hello zstd quota");
    let session = Arc::new(Mutex::new(
        ads_mem::ContainerQuotaGuard::new(AntiBombLimits::default()).session(),
    ));
    let ctx_with_session =
        ExtractContext::new(default_governor()).with_quota_session(Arc::clone(&session));
    let mut zst_sink = CapturingSink::default();
    let mut zst_input = ExtractInput::from_slice(&small_zst);
    let zst_out = ZstdExtractor::new()
        .extract(
            &mut zst_input,
            &ctx_with_session,
            &mut AttemptEmitter::new(&mut zst_sink, None),
        )
        .unwrap();
    assert!(matches!(zst_out, ExtractOutcome::Completed { .. }));
    assert_eq!(
        session.lock().unwrap().total_compressed_bytes(),
        small_zst.len() as u64
    );
}

#[test]
fn review_f8_zip_open_with_cancel_aborts_during_cd_parse() {
    let zip = build_zip_bytes(
        &[ZipInputEntry {
            name: "a.txt",
            data: b"abc",
            deflate: false,
            encrypted: false,
            force_zip64: false,
            is_dir: false,
        }],
        false,
    );
    let cancel = AtomicBool::new(true);
    let res = ZipArchive::open_with_cancel(
        Arc::new(zip),
        AntiBombLimits::default(),
        Some(CancelToken::Flag(&cancel)),
    );
    assert_eq!(res.unwrap_err(), ExtractError::Cancelled);
}

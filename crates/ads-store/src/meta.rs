//! Scan directory metadata (`meta.json`), atomic persistence, and ULID generation.

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ads_sink::{ScanLifecycleState, ScanTrigger, SinkError};
use ads_types::{DetectorId, Normalizer, ReadPlan, Severity};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

/// Current schema version for `meta.json`.
pub const SCAN_META_SCHEMA_VERSION: u32 = 1;

/// Default per-worker in-memory distinct-value buffer threshold (`1 MiB`) before spilling to `runs/`.
pub const DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES: usize = 1024 * 1024;

const fn default_distinct_spill_threshold_bytes() -> usize {
    DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES
}

#[must_use]
pub(crate) const fn normalize_distinct_spill_threshold(bytes: usize) -> usize {
    if bytes == 0 {
        DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES
    } else {
        bytes
    }
}

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static ULID_FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Detector metadata snapshot persisted in `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorManifestEntry {
    /// Dense 16-bit detector identifier within the scan plan.
    pub detector_id: DetectorId,
    /// Canonical detector key (e.g. `"ru.inn.12"`).
    pub key: String,
    /// Logical detector category (e.g. `"pii"`, `"secret"`).
    pub category: String,
    /// Configured severity of the detector.
    pub severity: Severity,
    /// Optional jurisdiction tag.
    #[serde(default)]
    pub jurisdiction: Option<String>,
    /// Normalizer applied before computing `value_hmac`.
    #[serde(default)]
    pub normalizer: Normalizer,
    /// Normalizer schema version.
    #[serde(default)]
    pub normalizer_version: u16,
}

/// Metadata describing an active external `Analyzer` plugin recorded in `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveAnalyzerMeta {
    /// Canonical plugin identifier (e.g. `"org.angryscan.onnx_ner"`).
    pub plugin_id: String,
    /// Semantic version of the analyzer plugin.
    pub version: String,
    /// Hex-encoded SHA-256 digest of the effective analyzer configuration.
    pub config_sha256: String,
    /// Hex-encoded SHA-256 digest of the verified companion artifact(s).
    pub companion_digest_sha256: String,
}

/// Metadata describing an active external `Engine` plugin recorded in `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveEngineMeta {
    /// Canonical plugin identifier (e.g. `"org.angryscan.vectorscan"`).
    pub plugin_id: String,
    /// Semantic version of the engine plugin.
    pub version: String,
    /// Backend engine identifier (e.g. `"vectorscan-5.4.11"`).
    pub backend_id: String,
    /// Total number of rules claimed by this engine plugin.
    pub rules_claimed: u32,
    /// Number of claimed rules using start-of-match (`SOM`) mode.
    pub som_rules: u32,
    /// Number of claimed rules using end-only mode.
    pub end_only_rules: u32,
    /// Number of rules that fell back to the built-in Rust engine.
    pub fallback_rules: u32,
}

/// Top-level scan metadata persisted atomically in `scans/<scan_ulid>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanMeta {
    /// Metadata schema version (`SCAN_META_SCHEMA_VERSION = 1`).
    pub schema_version: u32,
    /// Unique scan ULID identifier.
    pub scan_ulid: String,
    /// Scan start timestamp in nanoseconds since Unix epoch.
    pub started_at_ns: u64,
    /// Terminal scan completion timestamp in nanoseconds since Unix epoch, if finished.
    #[serde(default)]
    pub finished_at_ns: Option<u64>,
    /// Current lifecycle status of the scan.
    pub status: ScanLifecycleState,
    /// Active store epoch (`0` on creation, incremented on each `open_for_resume`).
    pub epoch: u32,
    /// Keyed 32-byte `key_id` derived from the master key (`compute_key_id`).
    pub key_id: [u8; 32],
    /// 32-byte fingerprint of the detection plan and scan profile.
    pub plan_fingerprint: [u8; 32],
    /// Read strategy (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Scan profile identifier (e.g. `"default"`, `"high-recall"`).
    pub scan_profile: String,
    /// Whether raw matched values were retained.
    pub include_raw_values: bool,
    /// Snapshot of active detectors for self-contained reporting and Stage A analytics.
    #[serde(default)]
    pub detector_manifest: Vec<DetectorManifestEntry>,
    /// Per-worker memory threshold in bytes before spilling distinct-value buffers to `runs/`.
    #[serde(default = "default_distinct_spill_threshold_bytes")]
    pub distinct_spill_threshold_bytes: usize,
    /// Whether untrusted packs were explicitly allowed for this scan.
    #[serde(default)]
    pub untrusted_packs_allowed: bool,
    /// Identifiers of untrusted packs loaded during this scan.
    #[serde(default)]
    pub untrusted_pack_ids: Vec<String>,
    /// Target paths or URIs recorded for this scan.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Optional job identifier if launched from a configured job.
    #[serde(default)]
    pub job_id: Option<String>,
    /// Origin trigger that initiated this scan run.
    #[serde(default)]
    pub trigger: ScanTrigger,
    /// Active external `Analyzer` plugins that participated in this scan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_analyzers: Vec<ActiveAnalyzerMeta>,
    /// Active external `Engine` plugins that participated in this scan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_engines: Vec<ActiveEngineMeta>,
    /// Optional human-readable display name for this scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Optional ULID of the prior scan that this scan is retrying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_of_scan_ulid: Option<String>,
}

/// Configuration for creating a new [`crate::ScanStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanStoreConfig {
    /// Optional explicit scan ULID (generated automatically when `None`).
    pub scan_ulid: Option<String>,
    /// Scan start timestamp in nanoseconds since Unix epoch.
    pub started_at_ns: u64,
    /// Keyed 32-byte `key_id` from `compute_key_id`.
    pub key_id: [u8; 32],
    /// 32-byte fingerprint of the detection plan and scan profile.
    pub plan_fingerprint: [u8; 32],
    /// Read strategy (`Full` or `FastScan`).
    pub read_plan: ReadPlan,
    /// Scan profile identifier.
    pub scan_profile: String,
    /// Whether raw matched values are persisted.
    pub include_raw_values: bool,
    /// Per-worker memory threshold in bytes before spilling distinct-value buffers to `runs/`.
    pub distinct_spill_threshold_bytes: usize,
    /// Detector manifest snapshot for the scan.
    pub detector_manifest: Vec<DetectorManifestEntry>,
    /// Whether untrusted packs were explicitly allowed for this scan.
    pub untrusted_packs_allowed: bool,
    /// Identifiers of untrusted packs loaded during this scan.
    pub untrusted_pack_ids: Vec<String>,
    /// Target paths or URIs recorded for this scan.
    pub targets: Vec<String>,
    /// Optional job identifier if launched from a configured job.
    pub job_id: Option<String>,
    /// Origin trigger that initiated this scan run.
    pub trigger: ScanTrigger,
    /// Active external `Analyzer` plugins that participated in this scan.
    pub active_analyzers: Vec<ActiveAnalyzerMeta>,
    /// Active external `Engine` plugins that participated in this scan.
    pub active_engines: Vec<ActiveEngineMeta>,
    /// Optional human-readable display name for this scan.
    pub display_name: Option<String>,
    /// Optional ULID of the prior scan that this scan is retrying.
    pub retry_of_scan_ulid: Option<String>,
}

impl Default for ScanStoreConfig {
    fn default() -> Self {
        Self {
            scan_ulid: None,
            started_at_ns: 0,
            key_id: [0u8; 32],
            plan_fingerprint: [0u8; 32],
            read_plan: ReadPlan::Full,
            scan_profile: String::new(),
            include_raw_values: false,
            distinct_spill_threshold_bytes: DEFAULT_DISTINCT_SPILL_THRESHOLD_BYTES,
            detector_manifest: Vec::new(),
            untrusted_packs_allowed: false,
            untrusted_pack_ids: Vec::new(),
            targets: Vec::new(),
            job_id: None,
            trigger: ScanTrigger::default(),
            active_analyzers: Vec::new(),
            active_engines: Vec::new(),
            display_name: None,
            retry_of_scan_ulid: None,
        }
    }
}

impl ScanMeta {
    /// Atomically writes `meta.json` in `scan_dir` via `tempfile` -> `sync_all` -> `persist`.
    pub fn write_atomic(scan_dir: &Path, meta: &Self) -> Result<(), SinkError> {
        let json = serde_json::to_vec_pretty(meta).map_err(|err| SinkError::Io(err.to_string()))?;
        let mut tmp = NamedTempFile::new_in(scan_dir)?;
        tmp.write_all(&json)?;
        tmp.as_file().sync_all()?;
        tmp.persist(scan_dir.join("meta.json"))
            .map_err(|err| SinkError::Io(err.error.to_string()))?;

        #[cfg(unix)]
        if let Ok(dir) = File::open(scan_dir) {
            let _ = dir.sync_all();
        }

        Ok(())
    }

    /// Reads and validates `meta.json` from `scan_dir`.
    pub fn read(scan_dir: &Path) -> Result<Self, SinkError> {
        let bytes = fs::read(scan_dir.join("meta.json"))?;
        let meta: Self =
            serde_json::from_slice(&bytes).map_err(|err| SinkError::Io(err.to_string()))?;
        if meta.schema_version != SCAN_META_SCHEMA_VERSION {
            return Err(SinkError::Io(format!(
                "unsupported ScanMeta schema_version {}, expected {SCAN_META_SCHEMA_VERSION}",
                meta.schema_version
            )));
        }
        Ok(meta)
    }
}

/// Returns wall-clock time in nanoseconds since `UNIX_EPOCH`.
#[must_use]
pub(crate) fn now_unix_ns() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// Generates a 26-character Crockford Base32 ULID string (48-bit ms timestamp + 80-bit entropy).
#[must_use]
pub fn generate_scan_ulid() -> String {
    let ts_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
        & ((1u64 << 48) - 1);

    let mut rand_bytes = [0u8; 10];
    if getrandom::fill(&mut rand_bytes).is_err() {
        let seq = ULID_FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ns = now_unix_ns();
        rand_bytes[..8].copy_from_slice(&(ns ^ seq.rotate_left(17)).to_le_bytes());
        rand_bytes[8..].copy_from_slice(&seq.to_le_bytes()[..2]);
    }

    let mut raw = [0u8; 16];
    let ts_be = ts_ms.to_be_bytes();
    raw[..6].copy_from_slice(&ts_be[2..8]);
    raw[6..16].copy_from_slice(&rand_bytes);

    let mut value = u128::from_be_bytes(raw);
    let mut chars = [b'0'; 26];
    for slot in chars.iter_mut().rev() {
        let idx = (value & 0x1F) as usize;
        *slot = CROCKFORD_ALPHABET[idx];
        value >>= 5;
    }

    // `CROCKFORD_ALPHABET` contains strictly ASCII bytes.
    String::from_utf8(chars.to_vec()).expect("Crockford alphabet is valid UTF-8")
}

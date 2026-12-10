//! `clap` command definitions and handlers for `angryscan pack ...`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ads_detect::{DetectionPlan, DetectionScratch, PlanOptions, ScratchBudget, scan_text_striped};
use ads_pack::compiler::{
    BuildOptions, PackCompileOptions, SigningSource, build_pack_to_file,
    load_pack_source_with_options, read_signing_key_file,
};
use ads_pack::{
    OverlayDiagnostic, Pack, PackLoadLimits, PackSourceKind, RecognizerSpec, TrustStore,
    compute_pack_key_id, parse_pubkeys_text,
};
use ads_pattern::{BoundarySpec, Dialect};
use ads_types::Severity;
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use rand::Rng;
use semver::Version;
use serde::Serialize;

use crate::corpus::{DetectorMetrics, run_corpus};
use crate::l1_gate::run_l1_gate;

/// Top-level `angryscan` CLI parser.
#[derive(Debug, Parser)]
#[command(name = "angryscan", version, about = "Angry Data Scanner CLI")]
pub struct Cli {
    /// Top-level command.
    #[command(subcommand)]
    pub command: TopCommand,
}

/// Top-level command namespaces.
#[derive(Debug, Subcommand)]
pub enum TopCommand {
    /// Manage, validate, build, test, inspect, export, and benchmark `.adspack` bundles.
    Pack(PackArgs),
}

/// `angryscan pack` subcommand container.
#[derive(Debug, Args)]
pub struct PackArgs {
    /// Pack operation to execute.
    #[command(subcommand)]
    pub command: PackCommand,
}

/// Supported output formats for `inspect` and `export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable text tables.
    Text,
    /// Structured JSON output.
    Json,
}

/// Supported target dialects for `angryscan pack export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportDialect {
    /// Rust `regex` crate dialect.
    #[value(name = "rust_regex")]
    RustRegex,
    /// Vectorscan / Hyperscan dialect.
    #[value(name = "vectorscan")]
    Vectorscan,
    /// Google RE2 dialect.
    #[value(name = "re2")]
    Re2,
    /// PCRE2 dialect.
    #[value(name = "pcre2")]
    Pcre2,
    /// PostgreSQL ARE dialect.
    #[value(name = "postgresql")]
    PostgreSql,
    /// `ClickHouse` dialect.
    #[value(name = "clickhouse")]
    ClickHouse,
}

impl From<ExportDialect> for Dialect {
    fn from(value: ExportDialect) -> Self {
        match value {
            ExportDialect::RustRegex => Self::RustRegex,
            ExportDialect::Vectorscan => Self::Vectorscan,
            ExportDialect::Re2 => Self::RE2,
            ExportDialect::Pcre2 => Self::PCRE2,
            ExportDialect::PostgreSql => Self::PostgreSQL,
            ExportDialect::ClickHouse => Self::ClickHouse,
        }
    }
}

/// Signing key selection arguments for `angryscan pack build`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("signing_key_source")
        .required(true)
        .multiple(false)
        .args(["ephemeral_dev_key", "signing_key"])
))]
pub struct BuildKeyArgs {
    /// Generate a fresh ephemeral Ed25519 keypair for local development builds.
    #[arg(long)]
    pub ephemeral_dev_key: bool,
    /// Path to a file containing a 64-character hex UTF-8 Ed25519 signing seed.
    #[arg(long)]
    pub signing_key: Option<PathBuf>,
}

/// Subcommands under `angryscan pack`.
#[derive(Debug, Subcommand)]
pub enum PackCommand {
    /// Generate a new Ed25519 signing seed and public key pair.
    Keygen {
        /// Output path for the 64-char lowercase hex Ed25519 private seed (mode 0600 on Unix).
        #[arg(long)]
        signing_key_out: PathBuf,
        /// Output path for the 64-char lowercase hex Ed25519 public key.
        #[arg(long)]
        pubkey_out: PathBuf,
    },
    /// Validate one pack directory or auto-discover `<DIR>/*/pack.toml` with L0 + L1 gates.
    Validate {
        /// Pack source root or workspace directory containing `<pack>/pack.toml`.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Run L0 + L1 gates and compile/sign a pack source directory into `.adspack`.
    Build {
        /// Pack source directory containing `pack.toml`.
        #[arg(long)]
        dir: PathBuf,
        /// Output `.adspack` file path.
        #[arg(long)]
        out: PathBuf,
        /// Signing key source.
        #[command(flatten)]
        key_opts: BuildKeyArgs,
        /// Optional path to write the 64-char lowercase hex Ed25519 public key.
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
        /// Optional `SemVer` override for `pack_version` in `pack.toml`.
        #[arg(long)]
        pack_version: Option<Version>,
    },
    /// Verify signed `.adspack` files, compile multi-pack plan, and optionally run a JSONL corpus.
    Test {
        /// One or more signed `.adspack` files.
        #[arg(long, num_args = 1.., required = true)]
        packs: Vec<PathBuf>,
        /// Path to a 64-char hex Ed25519 public key file or directory of `*.pub` files.
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        pubkey: Vec<PathBuf>,
        /// Optional `.jsonl` file or directory containing `*.jsonl` test cases.
        #[arg(long)]
        corpus: Option<PathBuf>,
        /// Require every active detector in the compiled `DetectionPlan` to have >= 1 `expected` corpus case.
        #[arg(long, requires = "corpus")]
        require_full_coverage: bool,
    },
    /// Verify and inspect metadata and detectors of a signed `.adspack`.
    Inspect {
        /// Path to the `.adspack` file.
        pack: PathBuf,
        /// Path to a 64-char hex Ed25519 public key file or directory of `*.pub` files.
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        pubkey: Vec<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Verify and export detector patterns of a signed `.adspack` to a target regex dialect.
    Export {
        /// Path to the `.adspack` file.
        pack: PathBuf,
        /// Path to a 64-char hex Ed25519 public key file or directory of `*.pub` files.
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        pubkey: Vec<PathBuf>,
        /// Target regex dialect.
        #[arg(long, value_enum)]
        dialect: ExportDialect,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Benchmark multi-pack `DetectionPlan` compilation and `scan_text_striped` throughput on an input file.
    Bench {
        /// One or more signed `.adspack` files.
        #[arg(long, num_args = 1.., required = true)]
        packs: Vec<PathBuf>,
        /// Path to a 64-char hex Ed25519 public key file or directory of `*.pub` files.
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        pubkey: Vec<PathBuf>,
        /// Input file path to scan.
        #[arg(long)]
        input: PathBuf,
        /// Number of timed iterations (>= 1).
        #[arg(long, default_value_t = 5)]
        iterations: usize,
    },
}

#[derive(Debug)]
struct SimpleError(String);

impl fmt::Display for SimpleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for SimpleError {}

/// Executes the parsed CLI command.
pub fn execute(cli: Cli) -> Result<(), Box<dyn Error>> {
    match cli.command {
        TopCommand::Pack(pack_args) => match pack_args.command {
            PackCommand::Keygen {
                signing_key_out,
                pubkey_out,
            } => cmd_keygen(&signing_key_out, &pubkey_out),
            PackCommand::Validate { dir } => cmd_validate(&dir),
            PackCommand::Build {
                dir,
                out,
                key_opts,
                pubkey_out,
                pack_version,
            } => cmd_build(
                &dir,
                &out,
                key_opts,
                pubkey_out.as_deref(),
                pack_version.as_ref(),
            ),
            PackCommand::Test {
                packs,
                pubkey,
                corpus,
                require_full_coverage,
            } => cmd_test(&packs, &pubkey, corpus.as_deref(), require_full_coverage),
            PackCommand::Inspect {
                pack,
                pubkey,
                format,
            } => cmd_inspect(&pack, &pubkey, format),
            PackCommand::Export {
                pack,
                pubkey,
                dialect,
                format,
            } => cmd_export(&pack, &pubkey, dialect.into(), format),
            PackCommand::Bench {
                packs,
                pubkey,
                input,
                iterations,
            } => cmd_bench(&packs, &pubkey, &input, iterations),
        },
    }
}

fn cmd_keygen(signing_key_out: &Path, pubkey_out: &Path) -> Result<(), Box<dyn Error>> {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let mut sk_hex = hex::encode(seed).into_bytes();
    seed.fill(0);

    let pubkey = signing_key.verifying_key().to_bytes();
    let pk_hex = hex::encode(pubkey);
    let key_id = hex::encode(compute_pack_key_id(&pubkey));

    let write_res = write_secret_hex_file(signing_key_out, &sk_hex);
    sk_hex.fill(0);
    std::hint::black_box(&sk_hex);
    write_res?;
    write_public_file(pubkey_out, &pk_hex)?;

    println!(
        "generated Ed25519 keypair: key_id={key_id}, signing_key={}, pubkey={}",
        signing_key_out.display(),
        pubkey_out.display()
    );
    Ok(())
}

fn cmd_validate(dir: &Path) -> Result<(), Box<dyn Error>> {
    let pack_dirs = discover_pack_dirs(dir).map_err(SimpleError)?;
    let mut total_detectors = 0usize;
    let mut total_warnings = 0usize;

    for pack_dir in &pack_dirs {
        let source = load_pack_source_with_options(
            pack_dir,
            PackCompileOptions {
                require_locales: true,
            },
        )?;
        let l1 = run_l1_gate(&source)?;

        for warning in &source.warnings {
            eprintln!("warning: {warning}");
        }
        for warning in &l1.warnings {
            eprintln!("warning: {warning}");
        }

        let warnings_count = source.warnings.len() + l1.warnings.len();
        total_detectors += source.detectors.len();
        total_warnings += warnings_count;

        let id_label = if source.pack_id.is_empty() {
            "<unnamed>"
        } else {
            source.pack_id.as_str()
        };
        println!(
            "validated {} (pack_id={id_label}, v{}, {} detectors, {} L1-checked, {} warnings)",
            pack_dir.display(),
            source.pack_version,
            source.detectors.len(),
            l1.checked_detectors,
            warnings_count,
        );
    }

    if pack_dirs.len() > 1 {
        println!(
            "validated {} packs ({total_detectors} detectors total, {total_warnings} warnings)",
            pack_dirs.len()
        );
    }
    Ok(())
}

fn cmd_build(
    dir: &Path,
    out: &Path,
    key_opts: BuildKeyArgs,
    pubkey_out: Option<&Path>,
    pack_version: Option<&Version>,
) -> Result<(), Box<dyn Error>> {
    // Run mandatory L0 + L1 gates BEFORE signing or writing any output file.
    let source = load_pack_source_with_options(
        dir,
        PackCompileOptions {
            require_locales: true,
        },
    )?;
    let l1 = run_l1_gate(&source)?;

    let signing_source = if key_opts.ephemeral_dev_key {
        SigningSource::Ephemeral
    } else if let Some(key_path) = key_opts.signing_key {
        let sk = read_signing_key_file(&key_path)?;
        SigningSource::Key(Box::new(sk))
    } else {
        return Err(Box::new(SimpleError(String::from(
            "either --signing-key or --ephemeral-dev-key must be specified",
        ))));
    };

    let result = build_pack_to_file(
        dir,
        out,
        &BuildOptions {
            pack_version_override: pack_version,
            signing_source,
            pubkey_out,
            require_locales: true,
        },
    )?;

    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    for warning in &l1.warnings {
        eprintln!("warning: {warning}");
    }

    let id_label = if result.pack_id.is_empty() {
        "<unnamed>"
    } else {
        result.pack_id.as_str()
    };
    println!(
        "built {} (pack_id={id_label}, pack_version={}, detectors_count={}, key_id={}, uncompressed_bytes={}, compressed_bytes={})",
        out.display(),
        result.pack_version,
        result.detectors_count,
        hex::encode(result.key_id),
        result.uncompressed_bytes,
        result.compressed_bytes,
    );
    Ok(())
}

fn cmd_test(
    packs: &[PathBuf],
    pubkeys: &[PathBuf],
    corpus: Option<&Path>,
    require_full_coverage: bool,
) -> Result<(), Box<dyn Error>> {
    let loaded = load_verified_packs(packs, pubkeys)?;
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = loaded
        .iter()
        .cloned()
        .map(|p| (PackSourceKind::External, p))
        .collect();

    let plan = DetectionPlan::from_sources_with_options(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
    )?;
    for diag in plan.diagnostics() {
        match diag {
            OverlayDiagnostic::DetectorSkippedUnsupportedCapabilities {
                detector_key,
                version,
                missing_capabilities,
                source,
            } => {
                eprintln!(
                    "warning: [{detector_key}] v{version} ({source:?}) skipped due to missing capabilities {missing_capabilities:?}"
                );
            }
        }
    }

    if let Some(corpus_path) = corpus {
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default())?;
        let report = run_corpus(&plan, &mut scratch, corpus_path).map_err(SimpleError)?;
        println!(
            "corpus: {} files, {} cases, {} active detectors",
            report.files_count,
            report.cases_count,
            plan.detector_count()
        );
        print_metrics_table(&report.per_detector, report.summary);

        if !report.is_pass() {
            eprintln!(
                "corpus gate failed: {} false negatives, {} blocking false positives",
                report.summary.fn_count, report.blocking_fp
            );
            for miss in &report.misses {
                eprintln!("  MISS: {miss}");
            }
            return Err(Box::new(SimpleError(format!(
                "corpus assertions failed (FN={}, blocking_FP={})",
                report.summary.fn_count, report.blocking_fp
            ))));
        }

        if require_full_coverage {
            let mut uncovered: Vec<&str> = plan
                .detectors()
                .iter()
                .map(|d| d.detector.key.as_str())
                .filter(|key| !report.expected_detectors.contains(*key))
                .collect();
            uncovered.sort_unstable();
            if !uncovered.is_empty() {
                eprintln!(
                    "corpus coverage gate failed: {} uncovered active detector(s): {}",
                    uncovered.len(),
                    uncovered.join(", ")
                );
                return Err(Box::new(SimpleError(format!(
                    "corpus full coverage gate failed: uncovered active detectors: {}",
                    uncovered.join(", ")
                ))));
            }
        }
    } else {
        println!(
            "verified {} pack(s), compiled DetectionPlan with {} active detectors:",
            loaded.len(),
            plan.detector_count()
        );
        for det in plan.detectors() {
            let d = &det.detector;
            println!(
                "  id={} key={} version={} category={} jurisdiction={} recognizer={}",
                det.id,
                d.key,
                d.version,
                d.category,
                d.jurisdiction,
                recognizer_name(&d.recognizer)
            );
        }
    }

    Ok(())
}

#[derive(Debug, Serialize)]
struct InspectDetectorReport<'a> {
    id: u16,
    key: &'a str,
    version: String,
    severity: &'static str,
    category: &'a str,
    jurisdiction: &'a str,
    recognizer: &'static str,
    requires_context: bool,
    tags: &'a [String],
}

#[derive(Debug, Serialize)]
struct InspectPackReport<'a> {
    pack_id: &'a str,
    pack_version: String,
    min_engine_abi: u16,
    key_id: String,
    detectors: Vec<InspectDetectorReport<'a>>,
}

fn cmd_inspect(
    pack_path: &Path,
    pubkeys: &[PathBuf],
    format: OutputFormat,
) -> Result<(), Box<dyn Error>> {
    let trust = build_trust_store(pubkeys)?;
    let pack = Pack::load_file(pack_path, &trust, &PackLoadLimits::default())?;
    let key_id = hex::encode(pack.key_id());

    let detectors: Vec<InspectDetectorReport<'_>> = pack
        .detectors()
        .iter()
        .map(|d| InspectDetectorReport {
            id: d.id.as_u16(),
            key: d.key.as_str(),
            version: d.version.to_string(),
            severity: severity_name(d.severity),
            category: d.category.as_str(),
            jurisdiction: d.jurisdiction.as_str(),
            recognizer: recognizer_name(&d.recognizer),
            requires_context: d.requires_context(),
            tags: &d.tags,
        })
        .collect();

    let report = InspectPackReport {
        pack_id: pack.pack_id(),
        pack_version: pack.pack_version().to_string(),
        min_engine_abi: pack.min_engine_abi(),
        key_id,
        detectors,
    };

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Text => {
            println!("pack_id: {}", report.pack_id);
            println!("pack_version: {}", report.pack_version);
            println!("min_engine_abi: {}", report.min_engine_abi);
            println!("key_id: {}", report.key_id);
            println!("detectors ({}):", report.detectors.len());
            println!(
                "{:<4} {:<28} {:<9} {:<8} {:<12} {:<12} {:<18} {:<16} TAGS",
                "ID",
                "KEY",
                "VERSION",
                "SEVERITY",
                "CATEGORY",
                "JURISDICTION",
                "RECOGNIZER",
                "REQUIRES_CONTEXT",
            );
            for d in &report.detectors {
                println!(
                    "{:<4} {:<28} {:<9} {:<8} {:<12} {:<12} {:<18} {:<16} {}",
                    d.id,
                    d.key,
                    d.version,
                    d.severity,
                    d.category,
                    d.jurisdiction,
                    d.recognizer,
                    d.requires_context,
                    d.tags.join(",")
                );
            }
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct ExportDetectorReport {
    key: String,
    status: &'static str,
    pattern: Option<String>,
    max_match_bytes: usize,
    left_boundary: String,
    right_boundary: String,
    requires_context: bool,
    diagnostic: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExportPackReport {
    pack_id: String,
    pack_version: String,
    dialect: String,
    detectors: Vec<ExportDetectorReport>,
}

fn cmd_export(
    pack_path: &Path,
    pubkeys: &[PathBuf],
    dialect: Dialect,
    format: OutputFormat,
) -> Result<(), Box<dyn Error>> {
    let trust = build_trust_store(pubkeys)?;
    let pack = Pack::load_file(pack_path, &trust, &PackLoadLimits::default())?;

    let mut entries = Vec::with_capacity(pack.detector_count());
    for det in pack.detectors() {
        let left_boundary = boundary_name(&det.boundary.left);
        let right_boundary = boundary_name(&det.boundary.right);
        let requires_context = det.requires_context();

        let entry = match det.pattern.export(dialect, det.boundary.clone()) {
            Ok(exported) => ExportDetectorReport {
                key: det.key.clone(),
                status: "ok",
                pattern: Some(exported.core_pattern),
                max_match_bytes: exported.max_match_bytes,
                left_boundary,
                right_boundary,
                requires_context,
                diagnostic: None,
            },
            Err(err) => ExportDetectorReport {
                key: det.key.clone(),
                status: "unsupported",
                pattern: None,
                max_match_bytes: det.pattern.max_match_bytes(),
                left_boundary,
                right_boundary,
                requires_context,
                diagnostic: Some(err.to_string()),
            },
        };
        entries.push(entry);
    }

    let report = ExportPackReport {
        pack_id: pack.pack_id().to_owned(),
        pack_version: pack.pack_version().to_string(),
        dialect: dialect.to_string(),
        detectors: entries,
    };

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Text => {
            println!(
                "pack_id={} pack_version={} dialect={} detectors={}",
                report.pack_id,
                report.pack_version,
                report.dialect,
                report.detectors.len()
            );
            for d in &report.detectors {
                println!(
                    "key={} status={} max_match_bytes={} left_boundary={} right_boundary={} requires_context={} pattern={} diagnostic={}",
                    d.key,
                    d.status,
                    d.max_match_bytes,
                    d.left_boundary,
                    d.right_boundary,
                    d.requires_context,
                    d.pattern.as_deref().unwrap_or("<none>"),
                    d.diagnostic.as_deref().unwrap_or("-")
                );
            }
        }
    }
    Ok(())
}

fn cmd_bench(
    packs: &[PathBuf],
    pubkeys: &[PathBuf],
    input: &Path,
    iterations: usize,
) -> Result<(), Box<dyn Error>> {
    const BENCH_STRIPE_BYTES: usize = 64 * 1024;

    if iterations < 1 {
        return Err(Box::new(SimpleError(String::from(
            "--iterations must be >= 1",
        ))));
    }

    let loaded = load_verified_packs(packs, pubkeys)?;
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = loaded
        .iter()
        .cloned()
        .map(|p| (PackSourceKind::External, p))
        .collect();

    let compile_start = Instant::now();
    let plan = DetectionPlan::from_sources_with_options(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
    )?;
    let compile_elapsed = compile_start.elapsed();
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default())?;

    let raw_bytes = fs::read(input)?;
    let input_cow = String::from_utf8_lossy(&raw_bytes);
    let text = input_cow.as_ref();
    let input_bytes = text.len();

    // Warmup iteration
    let warmup = scan_text_striped(&plan, &mut scratch, text, BENCH_STRIPE_BYTES, None)?;
    let findings_count = warmup.findings.len();

    let mut durations = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let out = scan_text_striped(&plan, &mut scratch, text, BENCH_STRIPE_BYTES, None)?;
        std::hint::black_box(out.findings.len());
        durations.push(start.elapsed());
    }

    durations.sort();
    let median = median_duration(&durations);
    let total: Duration = durations.iter().copied().sum();
    let mean = total / u32::try_from(iterations).unwrap_or(u32::MAX);

    let median_secs = median.as_secs_f64().max(1e-9);
    #[allow(clippy::cast_precision_loss)]
    let bytes_f64 = input_bytes as f64;
    let decimal_mb_per_sec = (bytes_f64 / 1_000_000.0) / median_secs;
    let binary_mib_per_sec = (bytes_f64 / (1024.0 * 1024.0)) / median_secs;
    let peak_rss = read_peak_rss_display();

    println!("packs={}", loaded.len());
    println!("detectors={}", plan.detector_count());
    println!("input_bytes={input_bytes}");
    println!("compile_ms={:.3}", compile_elapsed.as_secs_f64() * 1000.0);
    println!("findings={findings_count}");
    println!("iterations={iterations}");
    println!("median_ms={:.3}", median.as_secs_f64() * 1000.0);
    println!("mean_ms={:.3}", mean.as_secs_f64() * 1000.0);
    println!("throughput_mb_s={decimal_mb_per_sec:.2} MB/s");
    println!("throughput_mib_s={binary_mib_per_sec:.2} MiB/s");
    println!("peak_rss={peak_rss}");
    Ok(())
}

fn median_duration(sorted: &[Duration]) -> Duration {
    let n = sorted.len();
    if n == 0 {
        return Duration::ZERO;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2
    }
}

fn read_peak_rss_display() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    return rest.trim().to_owned();
                }
            }
        }
        String::from("N/A")
    }
    #[cfg(not(target_os = "linux"))]
    {
        String::from("N/A")
    }
}

fn read_pubkey_file_keys(path: &Path) -> Result<Vec<[u8; 32]>, Box<dyn Error>> {
    let raw = fs::read_to_string(path).map_err(|err| {
        SimpleError(format!(
            "failed to read public key file '{}': {err}",
            path.display()
        ))
    })?;
    parse_pubkeys_text(&raw).map_err(|err| -> Box<dyn Error> {
        Box::new(SimpleError(format!(
            "invalid public key file '{}': {err}",
            path.display()
        )))
    })
}

fn build_trust_store(pubkey_paths: &[PathBuf]) -> Result<TrustStore, Box<dyn Error>> {
    if pubkey_paths.is_empty() {
        return Err(Box::new(SimpleError(String::from(
            "at least one --pubkey path is required",
        ))));
    }

    let mut all_keys = Vec::new();
    for path in pubkey_paths {
        if path.is_dir() {
            let mut pub_files = Vec::new();
            for entry in fs::read_dir(path).map_err(|err| {
                SimpleError(format!(
                    "failed to read public key directory '{}': {err}",
                    path.display()
                ))
            })? {
                let entry = entry.map_err(|err| {
                    SimpleError(format!(
                        "failed to read entry in public key directory '{}': {err}",
                        path.display()
                    ))
                })?;
                let entry_path = entry.path();
                if entry_path.is_file()
                    && entry_path.extension().and_then(|ext| ext.to_str()) == Some("pub")
                {
                    pub_files.push(entry_path);
                }
            }
            pub_files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
            if pub_files.is_empty() {
                return Err(Box::new(SimpleError(format!(
                    "no *.pub files found in public key directory '{}'",
                    path.display()
                ))));
            }
            for pub_file in pub_files {
                all_keys.extend(read_pubkey_file_keys(&pub_file)?);
            }
        } else {
            all_keys.extend(read_pubkey_file_keys(path)?);
        }
    }

    Ok(TrustStore::new(false, &all_keys)?)
}

fn load_verified_packs(
    packs: &[PathBuf],
    pubkey_paths: &[PathBuf],
) -> Result<Vec<Arc<Pack>>, Box<dyn Error>> {
    let trust = build_trust_store(pubkey_paths)?;
    let limits = PackLoadLimits::default();
    let mut loaded = Vec::with_capacity(packs.len());
    for path in packs {
        let pack = Pack::load_file(path, &trust, &limits)?;
        loaded.push(Arc::new(pack));
    }
    Ok(loaded)
}

/// Discovers either a single `<DIR>/pack.toml` or all sorted `<DIR>/*/pack.toml` subdirectories.
pub fn discover_pack_dirs(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Err(format!("path '{}' is not a directory", dir.display()));
    }
    if dir.join("pack.toml").is_file() {
        return Ok(vec![dir.to_path_buf()]);
    }
    let mut pack_dirs = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))? {
        let entry = entry
            .map_err(|e| format!("failed to read directory entry in {}: {e}", dir.display()))?;
        let sub = entry.path();
        if sub.is_dir() && sub.join("pack.toml").is_file() {
            pack_dirs.push(sub);
        }
    }
    pack_dirs.sort();
    if pack_dirs.is_empty() {
        return Err(format!(
            "no pack.toml found in '{}' or its immediate subdirectories",
            dir.display()
        ));
    }
    Ok(pack_dirs)
}

fn print_metrics_table(
    per_detector: &std::collections::BTreeMap<String, DetectorMetrics>,
    summary: DetectorMetrics,
) {
    println!(
        "{:<32} {:>6} {:>6} {:>6} {:>10} {:>10} {:>10}",
        "Detector", "TP", "FP", "FN", "Precision", "Recall", "F1"
    );
    println!("{}", "-".repeat(86));
    for (key, m) in per_detector {
        println!(
            "{:<32} {:>6} {:>6} {:>6} {:>10.3} {:>10.3} {:>10.3}",
            key,
            m.tp,
            m.fp,
            m.fn_count,
            m.precision(),
            m.recall(),
            m.f1()
        );
    }
    println!("{}", "-".repeat(86));
    println!(
        "{:<32} {:>6} {:>6} {:>6} {:>10.3} {:>10.3} {:>10.3}",
        "TOTAL",
        summary.tp,
        summary.fp,
        summary.fn_count,
        summary.precision(),
        summary.recall(),
        summary.f1()
    );
}

fn write_public_file(path: &Path, content: &str) -> Result<(), io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)
}

#[cfg(unix)]
fn write_secret_hex_file(path: &Path, content: &[u8]) -> Result<(), io::Error> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.set_len(0)?;
    file.write_all(content)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_secret_hex_file(path: &Path, content: &[u8]) -> Result<(), io::Error> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)
}

const fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

const fn recognizer_name(rec: &RecognizerSpec) -> &'static str {
    match rec {
        RecognizerSpec::Regex => "regex",
        RecognizerSpec::PrefixAnchored { .. } => "prefix_anchored",
        RecognizerSpec::LiteralSet { .. } => "literal_set",
        RecognizerSpec::TokenSequence { .. } => "token_sequence",
        RecognizerSpec::KeyValueAssign { .. } => "key_value_assign",
        RecognizerSpec::DelimitedPair { .. } => "delimited_pair",
        RecognizerSpec::CellValueOnly => "cell_value_only",
        RecognizerSpec::AnchoredWindow { .. } => "anchored_window",
    }
}

fn boundary_name(spec: &BoundarySpec) -> String {
    match spec {
        BoundarySpec::None => String::from("None"),
        BoundarySpec::Digit => String::from("Digit"),
        BoundarySpec::Alnum => String::from("Alnum"),
        BoundarySpec::WordAscii => String::from("WordAscii"),
        BoundarySpec::WordUnicode => String::from("WordUnicode"),
        BoundarySpec::CustomClass(chars) => {
            let s: String = chars.iter().collect();
            format!("CustomClass({s})")
        }
    }
}

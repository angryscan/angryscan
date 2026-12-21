//! `clap` command definitions and handlers for `angryscan pack ...`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ads_app::PluginLoadWarning;
use ads_detect::{
    DetectionPlan, DetectionPlanDiagnostics, DetectionScratch, PlanOptions, ReferencePlan,
    ReferenceScratch, ScratchBudget, scan_text_striped,
};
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
use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use rand::Rng;
use semver::Version;
use serde::Serialize;

use crate::commands::common::{CmdResult, SimpleError};
use crate::commands::plugin_loader::{load_ephemeral_plugins, read_peak_rss_kib};
use crate::corpus::{
    CorpusMiss, CorpusReport, CorpusRunOptions, CorpusSplit, DetectorMetrics, ParityMismatch,
    run_corpus_with_parity,
};
use crate::l1_gate::run_l1_gate;

/// `angryscan pack` subcommand container.
#[derive(Debug, Args)]
pub struct PackArgs {
    /// Pack operation to execute.
    #[command(subcommand)]
    pub command: PackCommand,
}

/// Supported output formats for `test`, `inspect`, and `export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable text tables.
    Text,
    /// Structured JSON output.
    Json,
}

/// Supported dataset splits for `angryscan pack test --split`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CorpusSplitArg {
    /// Training split.
    #[value(name = "train")]
    Train,
    /// Development / validation split.
    #[value(name = "dev")]
    Dev,
    /// Held-out evaluation split.
    #[value(name = "holdout")]
    Holdout,
}

impl From<CorpusSplitArg> for CorpusSplit {
    fn from(value: CorpusSplitArg) -> Self {
        match value {
            CorpusSplitArg::Train => Self::Train,
            CorpusSplitArg::Dev => Self::Dev,
            CorpusSplitArg::Holdout => Self::Holdout,
        }
    }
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
        /// Fail on any unmatched finding unless `allow_extra_findings: true` is set on the case.
        #[arg(long, requires = "corpus")]
        strict_fp: bool,
        /// Minimum required overall precision in `0.0..=1.0`.
        #[arg(long, requires = "corpus")]
        min_precision: Option<f64>,
        /// Minimum required overall recall in `0.0..=1.0`.
        #[arg(long, requires = "corpus")]
        min_recall: Option<f64>,
        /// Minimum required overall F1 score in `0.0..=1.0`.
        #[arg(long, requires = "corpus")]
        min_f1: Option<f64>,
        /// Maximum allowed false positives per MiB on purely negative cases (`>= 0.0`).
        #[arg(long, requires = "corpus")]
        max_fp_per_mib: Option<f64>,
        /// Maximum allowed 10-bin Expected Calibration Error (`0.0..=1.0`).
        #[arg(long, requires = "corpus")]
        max_ece: Option<f64>,
        /// Filter corpus cases by dataset split (`train`, `dev`, `holdout`); repeatable.
        #[arg(long = "split", value_enum, action = clap::ArgAction::Append, requires = "corpus")]
        splits: Vec<CorpusSplitArg>,
        /// Filter corpus cases by tag (case matches if any tag overlaps); repeatable.
        #[arg(long = "tag", action = clap::ArgAction::Append, requires = "corpus")]
        tags: Vec<String>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Optional path to write the structured JSON evaluation report.
        #[arg(long, requires = "corpus")]
        report_out: Option<PathBuf>,
        /// Optional path to stream per-finding JSONL score records.
        #[arg(long, requires = "corpus")]
        dump_scores: Option<PathBuf>,
        /// Verify 100% parity between `RustEngine`, `ReferenceEngine`, and 64-byte striped scanning.
        #[arg(long, requires = "corpus")]
        check_parity: bool,
        /// Run additional corpus checks on pack subsets (`single` or comma-separated `pack_id` list); repeatable.
        #[arg(long = "pack-subsets", value_name = "SPEC", action = clap::ArgAction::Append, requires = "corpus")]
        pack_subsets: Vec<String>,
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
        /// Unpacked installed plugin module directory (or parent directory of module directories).
        #[arg(long = "plugin-dir", action = clap::ArgAction::Append, value_name = "DIR")]
        plugin_dirs: Vec<PathBuf>,
        /// Ed25519 public key (64-hex string, `.pub` file, or directory of `.pub` files) for plugins.
        #[arg(long = "plugin-pubkey", action = clap::ArgAction::Append, value_name = "PATH_OR_HEX")]
        plugin_pubkeys: Vec<String>,
        /// Disable loading external `Engine` plugins (pure-Rust engine only).
        #[arg(long)]
        no_engines: bool,
        /// Number of concurrent worker threads (>= 1).
        #[arg(long, default_value_t = 1)]
        threads: usize,
        /// Stripe chunk size in bytes passed to `scan_text_striped` (> 0).
        #[arg(long, default_value_t = 65_536)]
        stripe_bytes: usize,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

/// Executes `angryscan pack <subcommand>`.
pub fn execute_pack(pack_args: PackArgs) -> CmdResult {
    match pack_args.command {
        PackCommand::Keygen {
            signing_key_out,
            pubkey_out,
        } => cmd_keygen(&signing_key_out, &pubkey_out)?,
        PackCommand::Validate { dir } => cmd_validate(&dir)?,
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
        )?,
        PackCommand::Test {
            packs,
            pubkey,
            corpus,
            require_full_coverage,
            strict_fp,
            min_precision,
            min_recall,
            min_f1,
            max_fp_per_mib,
            max_ece,
            splits,
            tags,
            format,
            report_out,
            dump_scores,
            check_parity,
            pack_subsets,
        } => cmd_test(&PackTestOptions {
            packs: &packs,
            pubkeys: &pubkey,
            corpus: corpus.as_deref(),
            require_full_coverage,
            strict_fp,
            min_precision,
            min_recall,
            min_f1,
            max_fp_per_mib,
            max_ece,
            splits: splits.into_iter().map(CorpusSplit::from).collect(),
            tags,
            format,
            report_out: report_out.as_deref(),
            dump_scores: dump_scores.as_deref(),
            check_parity,
            pack_subsets,
        })?,
        PackCommand::Inspect {
            pack,
            pubkey,
            format,
        } => cmd_inspect(&pack, &pubkey, format)?,
        PackCommand::Export {
            pack,
            pubkey,
            dialect,
            format,
        } => cmd_export(&pack, &pubkey, dialect.into(), format)?,
        PackCommand::Bench {
            packs,
            pubkey,
            input,
            iterations,
            plugin_dirs,
            plugin_pubkeys,
            no_engines,
            threads,
            stripe_bytes,
            format,
        } => cmd_bench(&PackBenchOptions {
            packs: &packs,
            pubkeys: &pubkey,
            input: &input,
            iterations,
            plugin_dirs: &plugin_dirs,
            plugin_pubkeys: &plugin_pubkeys,
            no_engines,
            threads,
            stripe_bytes,
            format,
        })?,
    }
    Ok(ExitCode::SUCCESS)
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

struct PackTestOptions<'a> {
    packs: &'a [PathBuf],
    pubkeys: &'a [PathBuf],
    corpus: Option<&'a Path>,
    require_full_coverage: bool,
    strict_fp: bool,
    min_precision: Option<f64>,
    min_recall: Option<f64>,
    min_f1: Option<f64>,
    max_fp_per_mib: Option<f64>,
    max_ece: Option<f64>,
    splits: Vec<CorpusSplit>,
    tags: Vec<String>,
    format: OutputFormat,
    report_out: Option<&'a Path>,
    dump_scores: Option<&'a Path>,
    check_parity: bool,
    pack_subsets: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CliDetectorMetrics {
    tp: usize,
    fp: usize,
    fn_count: usize,
    precision: f64,
    recall: f64,
    f1: f64,
}

#[derive(Debug, Serialize)]
struct CliSummaryMetrics {
    tp: usize,
    fp: usize,
    fn_count: usize,
    precision: f64,
    recall: f64,
    f1: f64,
    blocking_fp: usize,
}

#[derive(Debug, Serialize)]
struct SubsetCliReport {
    name: String,
    pack_ids: Vec<String>,
    cases_count: usize,
    active_detectors: usize,
    skipped: bool,
    passed: bool,
    summary: CliSummaryMetrics,
    misses: Vec<CorpusMiss>,
    parity_mismatches: Vec<ParityMismatch>,
    uncovered_detectors: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CorpusCliReport {
    files_count: usize,
    cases_count: usize,
    active_detectors: usize,
    summary: CliSummaryMetrics,
    per_detector: BTreeMap<String, CliDetectorMetrics>,
    ece: f64,
    brier_score: f64,
    negative_bytes: usize,
    negative_fp: usize,
    negative_fp_per_mib: Option<f64>,
    misses: Vec<CorpusMiss>,
    parity_mismatches: Vec<ParityMismatch>,
    subsets: Vec<SubsetCliReport>,
    passed: bool,
}

#[derive(Debug, Serialize)]
struct PackTestDetectorSummary<'a> {
    id: u16,
    key: &'a str,
    version: String,
    category: &'a str,
    jurisdiction: &'a str,
    recognizer: &'static str,
}

#[derive(Debug, Serialize)]
struct PackTestPlanSummary<'a> {
    packs_count: usize,
    pack_ids: Vec<&'a str>,
    active_detectors: usize,
    detectors: Vec<PackTestDetectorSummary<'a>>,
}

#[derive(Debug)]
struct ResolvedSubset {
    name: String,
    pack_ids: Vec<String>,
    packs: Vec<Arc<Pack>>,
}

fn build_no_corpus_summary<'a>(
    loaded: &'a [Arc<Pack>],
    plan: &'a DetectionPlan,
) -> PackTestPlanSummary<'a> {
    let pack_ids = loaded.iter().map(|p| p.pack_id()).collect();
    let detectors = plan
        .detectors()
        .iter()
        .map(|det| {
            let d = &det.detector;
            PackTestDetectorSummary {
                id: det.id.as_u16(),
                key: d.key.as_str(),
                version: d.version.to_string(),
                category: d.category.as_str(),
                jurisdiction: d.jurisdiction.as_str(),
                recognizer: recognizer_name(&d.recognizer),
            }
        })
        .collect();
    PackTestPlanSummary {
        packs_count: loaded.len(),
        pack_ids,
        active_detectors: plan.detector_count(),
        detectors,
    }
}

fn resolve_pack_subsets(
    specs: &[String],
    loaded: &[Arc<Pack>],
) -> Result<Vec<ResolvedSubset>, String> {
    let mut subsets = Vec::new();
    for spec in specs {
        if spec.trim() == "single" {
            for pack in loaded {
                let id = pack.pack_id().to_owned();
                subsets.push(ResolvedSubset {
                    name: id.clone(),
                    pack_ids: vec![id],
                    packs: vec![Arc::clone(pack)],
                });
            }
            continue;
        }

        let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
            return Err(format!(
                "invalid --pack-subsets specification '{spec}': empty pack_id element"
            ));
        }

        let mut selected_indices = Vec::new();
        let mut pack_ids = Vec::with_capacity(parts.len());
        for part in parts {
            let mut matched_any = false;
            for (idx, pack) in loaded.iter().enumerate() {
                if pack.pack_id() == part {
                    matched_any = true;
                    if !selected_indices.contains(&idx) {
                        selected_indices.push(idx);
                    }
                }
            }
            if !matched_any {
                let available: Vec<&str> = loaded.iter().map(|p| p.pack_id()).collect();
                return Err(format!(
                    "unknown pack_id '{part}' in --pack-subsets (loaded packs: {})",
                    available.join(", ")
                ));
            }
            if !pack_ids.iter().any(|existing: &String| existing == part) {
                pack_ids.push(part.to_owned());
            }
        }

        let packs = selected_indices
            .into_iter()
            .map(|idx| Arc::clone(&loaded[idx]))
            .collect();
        subsets.push(ResolvedSubset {
            name: pack_ids.join(","),
            pack_ids,
            packs,
        });
    }
    Ok(subsets)
}

fn validate_unit_threshold(flag: &str, value: Option<f64>) -> Result<(), Box<dyn Error>> {
    if let Some(v) = value
        && (!v.is_finite() || !(0.0..=1.0).contains(&v))
    {
        return Err(Box::new(SimpleError(format!(
            "{flag} must be a finite number in 0.0..=1.0, got {v}"
        ))));
    }
    Ok(())
}

fn validate_non_negative_threshold(flag: &str, value: Option<f64>) -> Result<(), Box<dyn Error>> {
    if let Some(v) = value
        && (!v.is_finite() || v < 0.0)
    {
        return Err(Box::new(SimpleError(format!(
            "{flag} must be a finite number >= 0.0, got {v}"
        ))));
    }
    Ok(())
}

fn build_cli_summary(summary: DetectorMetrics, blocking_fp: usize) -> CliSummaryMetrics {
    CliSummaryMetrics {
        tp: summary.tp,
        fp: summary.fp,
        fn_count: summary.fn_count,
        precision: summary.precision(),
        recall: summary.recall(),
        f1: summary.f1(),
        blocking_fp,
    }
}

fn build_cli_report(
    report: &CorpusReport,
    active_detectors: usize,
    subsets: Vec<SubsetCliReport>,
    passed: bool,
) -> CorpusCliReport {
    let per_detector = report
        .per_detector
        .iter()
        .map(|(k, m)| {
            (
                k.clone(),
                CliDetectorMetrics {
                    tp: m.tp,
                    fp: m.fp,
                    fn_count: m.fn_count,
                    precision: m.precision(),
                    recall: m.recall(),
                    f1: m.f1(),
                },
            )
        })
        .collect();
    CorpusCliReport {
        files_count: report.files_count,
        cases_count: report.cases_count,
        active_detectors,
        summary: build_cli_summary(report.summary, report.blocking_fp),
        per_detector,
        ece: report.ece,
        brier_score: report.brier_score,
        negative_bytes: report.negative_bytes,
        negative_fp: report.negative_fp,
        negative_fp_per_mib: report.negative_fp_per_mib,
        misses: report.misses.clone(),
        parity_mismatches: report.parity_mismatches.clone(),
        subsets,
        passed,
    }
}

fn collect_uncovered_detectors(plan: &DetectionPlan, report: &CorpusReport) -> Vec<String> {
    let mut uncovered: Vec<String> = plan
        .detectors()
        .iter()
        .map(|d| d.detector.key.clone())
        .filter(|key| !report.expected_detectors.contains(key))
        .collect();
    uncovered.sort_unstable();
    uncovered
}

#[derive(Clone, Copy)]
enum BlockingFpPolicy {
    All,
    ForbiddenAndNegativeTraps,
    ForbiddenOnly,
}

#[derive(Clone, Copy)]
struct CoreGatePolicy {
    require_full_coverage: bool,
    enforce_zero_fn: bool,
    blocking_fp: BlockingFpPolicy,
}

fn evaluate_core_corpus_gates(
    label: &str,
    plan: &DetectionPlan,
    report: &CorpusReport,
    policy: CoreGatePolicy,
) -> (Vec<String>, Vec<String>) {
    let mut errors = Vec::new();
    let fn_failed = policy.enforce_zero_fn && report.summary.fn_count > 0;
    let effective_blocking_fp = match policy.blocking_fp {
        BlockingFpPolicy::All => report.blocking_fp,
        BlockingFpPolicy::ForbiddenAndNegativeTraps => {
            report.forbidden_fp + report.negative_trap_fp
        }
        BlockingFpPolicy::ForbiddenOnly => report.forbidden_fp,
    };

    if fn_failed || effective_blocking_fp > 0 {
        let failed_fn = if policy.enforce_zero_fn {
            report.summary.fn_count
        } else {
            0
        };
        eprintln!(
            "{label} gate failed: {failed_fn} false negatives, {effective_blocking_fp} blocking false positives"
        );
        for miss in &report.misses {
            let is_blocking_miss = match miss.kind {
                "FN" => policy.enforce_zero_fn,
                "FP" => match policy.blocking_fp {
                    BlockingFpPolicy::All | BlockingFpPolicy::ForbiddenAndNegativeTraps => true,
                    BlockingFpPolicy::ForbiddenOnly => {
                        miss.details.starts_with("forbidden detector triggered")
                    }
                },
                _ => true,
            };
            if is_blocking_miss {
                eprintln!("  MISS: {miss}");
            }
        }
        errors.push(format!(
            "{label} assertions failed (FN={failed_fn}, blocking_FP={effective_blocking_fp})"
        ));
    }

    if !report.parity_mismatches.is_empty() {
        eprintln!(
            "{label} parity gate failed: {} mismatch(es)",
            report.parity_mismatches.len()
        );
        for mismatch in &report.parity_mismatches {
            eprintln!("  PARITY MISMATCH: {mismatch}");
        }
        errors.push(format!(
            "{label} parity check failed ({} mismatch(es))",
            report.parity_mismatches.len()
        ));
    }

    let uncovered = collect_uncovered_detectors(plan, report);
    if policy.require_full_coverage && !uncovered.is_empty() {
        eprintln!(
            "{label} coverage gate failed: {} uncovered active detector(s): {}",
            uncovered.len(),
            uncovered.join(", ")
        );
        errors.push(format!(
            "{label} full coverage gate failed: uncovered active detectors: {}",
            uncovered.join(", ")
        ));
    }

    (errors, uncovered)
}

fn evaluate_corpus_gates(
    plan: &DetectionPlan,
    report: &CorpusReport,
    opts: &PackTestOptions<'_>,
) -> Vec<String> {
    let blocking_fp = if opts.strict_fp {
        BlockingFpPolicy::All
    } else if opts.max_fp_per_mib.is_some() {
        BlockingFpPolicy::ForbiddenOnly
    } else {
        BlockingFpPolicy::ForbiddenAndNegativeTraps
    };
    let policy = CoreGatePolicy {
        require_full_coverage: opts.require_full_coverage,
        enforce_zero_fn: opts.min_recall.is_none() && opts.min_f1.is_none(),
        blocking_fp,
    };
    let (mut errors, _) = evaluate_core_corpus_gates("corpus", plan, report, policy);

    if let Some(min_p) = opts.min_precision {
        let p = report.summary.precision();
        if p < min_p {
            errors.push(format!("precision gate failed: {p:.4} < {min_p:.4}"));
        }
    }
    if let Some(min_r) = opts.min_recall {
        let r = report.summary.recall();
        if r < min_r {
            errors.push(format!("recall gate failed: {r:.4} < {min_r:.4}"));
        }
    }
    if let Some(min_f1) = opts.min_f1 {
        let f1 = report.summary.f1();
        if f1 < min_f1 {
            errors.push(format!("F1 gate failed: {f1:.4} < {min_f1:.4}"));
        }
    }
    if let Some(max_ece) = opts.max_ece
        && report.ece > max_ece
    {
        errors.push(format!("ECE gate failed: {:.4} > {max_ece:.4}", report.ece));
    }
    if let Some(max_fp_mib) = opts.max_fp_per_mib {
        match report.negative_fp_per_mib {
            None => errors.push(String::from("no negative cases to compute FP/MiB")),
            Some(fp_mib) if fp_mib > max_fp_mib => {
                errors.push(format!("FP/MiB gate failed: {fp_mib:.4} > {max_fp_mib:.4}"));
            }
            Some(_) => {}
        }
    }
    errors
}

fn build_reference_pair(
    check_parity: bool,
    sources: Vec<(PackSourceKind, Arc<Pack>)>,
) -> Result<Option<(ReferencePlan, ReferenceScratch)>, Box<dyn Error>> {
    if !check_parity {
        return Ok(None);
    }
    let ref_plan = ReferencePlan::from_sources_with_options(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
    )?;
    let ref_scratch = ReferenceScratch::new(&ref_plan, ScratchBudget::default())?;
    Ok(Some((ref_plan, ref_scratch)))
}

fn run_pack_subset(
    subset: ResolvedSubset,
    corpus_path: &Path,
    opts: &PackTestOptions<'_>,
) -> Result<(SubsetCliReport, Vec<String>), Box<dyn Error>> {
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = subset
        .packs
        .iter()
        .cloned()
        .map(|p| (PackSourceKind::External, p))
        .collect();
    let plan = DetectionPlan::from_sources_with_options(
        sources.clone(),
        &BTreeSet::new(),
        &PlanOptions::default(),
    )?;
    let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default())?;

    let mut ref_pair = build_reference_pair(opts.check_parity, sources)?;

    let active_set: BTreeSet<String> = plan
        .detectors()
        .iter()
        .map(|d| d.detector.key.clone())
        .collect();
    let run_opts = CorpusRunOptions {
        strict_fp: opts.strict_fp,
        splits: opts.splits.clone(),
        tags: opts.tags.clone(),
        dump_scores: None,
        active_detectors: Some(active_set),
        allow_empty: true,
    };

    let report = run_corpus_with_parity(
        &plan,
        &mut scratch,
        ref_pair.as_mut().map(|(rp, rs)| (&*rp, rs)),
        corpus_path,
        &run_opts,
    )
    .map_err(SimpleError)?;

    if report.cases_count == 0 {
        eprintln!(
            "warning: pack subset '{}' had 0 applicable corpus cases; skipping",
            subset.name
        );
        return Ok((
            SubsetCliReport {
                name: subset.name,
                pack_ids: subset.pack_ids,
                cases_count: 0,
                active_detectors: plan.detector_count(),
                skipped: true,
                passed: true,
                summary: build_cli_summary(report.summary, report.blocking_fp),
                misses: Vec::new(),
                parity_mismatches: Vec::new(),
                uncovered_detectors: Vec::new(),
            },
            Vec::new(),
        ));
    }

    let label = format!("subset '{}'", subset.name);
    let policy = CoreGatePolicy {
        require_full_coverage: opts.require_full_coverage,
        enforce_zero_fn: true,
        blocking_fp: BlockingFpPolicy::All,
    };
    let (errors, uncovered_detectors) = evaluate_core_corpus_gates(&label, &plan, &report, policy);
    let passed = errors.is_empty();

    Ok((
        SubsetCliReport {
            name: subset.name,
            pack_ids: subset.pack_ids,
            cases_count: report.cases_count,
            active_detectors: plan.detector_count(),
            skipped: false,
            passed,
            summary: build_cli_summary(report.summary, report.blocking_fp),
            misses: report.misses,
            parity_mismatches: report.parity_mismatches,
            uncovered_detectors,
        },
        errors,
    ))
}

fn print_corpus_text_report(
    report: &CorpusReport,
    active_detectors: usize,
    subsets: &[SubsetCliReport],
) {
    println!(
        "corpus: {} files, {} cases, {} active detectors",
        report.files_count, report.cases_count, active_detectors
    );
    print_metrics_table(&report.per_detector, report.summary);
    let fp_mib_str = report
        .negative_fp_per_mib
        .map_or_else(|| String::from("n/a"), |v| format!("{v:.3}"));
    println!(
        "calibration: ECE={:.4}, Brier={:.4}, negative_fp_per_mib={fp_mib_str} (negative_fp={}, negative_bytes={})",
        report.ece, report.brier_score, report.negative_fp, report.negative_bytes
    );
    for subset in subsets {
        if subset.skipped {
            println!(
                "subset '{}' (packs={}): skipped (0 applicable cases)",
                subset.name,
                subset.pack_ids.join(",")
            );
        } else {
            println!(
                "subset '{}' (packs={}): {} cases, {} active detectors, TP={} FP={} FN={} blocking_FP={} passed={}",
                subset.name,
                subset.pack_ids.join(","),
                subset.cases_count,
                subset.active_detectors,
                subset.summary.tp,
                subset.summary.fp,
                subset.summary.fn_count,
                subset.summary.blocking_fp,
                subset.passed
            );
        }
    }
}

fn run_corpus_test_suite(
    sources: Vec<(PackSourceKind, Arc<Pack>)>,
    plan: &DetectionPlan,
    resolved_subsets: Vec<ResolvedSubset>,
    corpus_path: &Path,
    opts: &PackTestOptions<'_>,
) -> Result<(), Box<dyn Error>> {
    let mut scratch = DetectionScratch::new(plan, ScratchBudget::default())?;
    let mut ref_pair = build_reference_pair(opts.check_parity, sources)?;
    let run_opts = CorpusRunOptions {
        strict_fp: opts.strict_fp,
        splits: opts.splits.clone(),
        tags: opts.tags.clone(),
        dump_scores: opts.dump_scores.map(Path::to_path_buf),
        active_detectors: None,
        allow_empty: false,
    };
    let report = run_corpus_with_parity(
        plan,
        &mut scratch,
        ref_pair.as_mut().map(|(rp, rs)| (&*rp, rs)),
        corpus_path,
        &run_opts,
    )
    .map_err(SimpleError)?;

    let mut gate_errors = evaluate_corpus_gates(plan, &report, opts);
    let mut subset_reports = Vec::with_capacity(resolved_subsets.len());
    for subset in resolved_subsets {
        let (subset_report, subset_errors) = run_pack_subset(subset, corpus_path, opts)?;
        gate_errors.extend(subset_errors);
        subset_reports.push(subset_report);
    }

    let cli_report = build_cli_report(
        &report,
        plan.detector_count(),
        subset_reports,
        gate_errors.is_empty(),
    );

    let report_json = if opts.report_out.is_some() || matches!(opts.format, OutputFormat::Json) {
        Some(serde_json::to_string_pretty(&cli_report)?)
    } else {
        None
    };

    if let Some(report_path) = opts.report_out
        && let Some(json) = report_json.as_deref()
    {
        write_public_file(report_path, json)?;
    }

    match opts.format {
        OutputFormat::Json => {
            if let Some(json) = report_json.as_deref() {
                println!("{json}");
            }
        }
        OutputFormat::Text => {
            print_corpus_text_report(&report, plan.detector_count(), &cli_report.subsets);
        }
    }

    if !gate_errors.is_empty() {
        return Err(Box::new(SimpleError(gate_errors.join("; "))));
    }
    Ok(())
}

fn cmd_test(opts: &PackTestOptions<'_>) -> Result<(), Box<dyn Error>> {
    validate_unit_threshold("--min-precision", opts.min_precision)?;
    validate_unit_threshold("--min-recall", opts.min_recall)?;
    validate_unit_threshold("--min-f1", opts.min_f1)?;
    validate_unit_threshold("--max-ece", opts.max_ece)?;
    validate_non_negative_threshold("--max-fp-per-mib", opts.max_fp_per_mib)?;

    let loaded = load_verified_packs(opts.packs, opts.pubkeys)?;
    let resolved_subsets = if opts.corpus.is_some() && !opts.pack_subsets.is_empty() {
        resolve_pack_subsets(&opts.pack_subsets, &loaded).map_err(SimpleError)?
    } else {
        Vec::new()
    };

    let sources: Vec<(PackSourceKind, Arc<Pack>)> = loaded
        .iter()
        .cloned()
        .map(|p| (PackSourceKind::External, p))
        .collect();

    let plan = DetectionPlan::from_sources_with_options(
        sources.clone(),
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

    if let Some(corpus_path) = opts.corpus {
        return run_corpus_test_suite(sources, &plan, resolved_subsets, corpus_path, opts);
    }

    match opts.format {
        OutputFormat::Json => {
            let summary = build_no_corpus_summary(&loaded, &plan);
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        OutputFormat::Text => {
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

struct PackBenchOptions<'a> {
    packs: &'a [PathBuf],
    pubkeys: &'a [PathBuf],
    input: &'a Path,
    iterations: usize,
    plugin_dirs: &'a [PathBuf],
    plugin_pubkeys: &'a [String],
    no_engines: bool,
    threads: usize,
    stripe_bytes: usize,
    format: OutputFormat,
}

#[derive(Debug, Serialize)]
struct PackBenchJsonReport {
    packs: usize,
    detectors: usize,
    input_bytes: usize,
    threads: usize,
    stripe_bytes: usize,
    aggregate_bytes: usize,
    iterations: usize,
    warmup: usize,
    findings: usize,
    compile_ms: f64,
    median_ms: f64,
    mean_ms: f64,
    throughput_mb_s: f64,
    throughput_mib_s: f64,
    peak_rss: String,
    peak_rss_bytes: Option<u64>,
    hybrid_gave_up_count: u64,
    engine_diagnostics: DetectionPlanDiagnostics,
    plugin_warnings: Vec<PluginLoadWarning>,
}

struct BarrierState {
    arrived: usize,
    generation: usize,
    aborted: bool,
}

/// Reusable multi-thread barrier that immediately unblocks waiting threads if any worker
/// exits early or panics (preventing `std::sync::Barrier` deadlocks in `std::thread::scope`).
struct AbortableBarrier {
    total: usize,
    state: Mutex<BarrierState>,
    condvar: Condvar,
}

impl AbortableBarrier {
    fn new(total: usize) -> Self {
        Self {
            total,
            state: Mutex::new(BarrierState {
                arrived: 0,
                generation: 0,
                aborted: false,
            }),
            condvar: Condvar::new(),
        }
    }

    fn abort(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.aborted = true;
        self.condvar.notify_all();
    }

    fn wait(&self) -> Result<(), String> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.aborted {
            return Err(String::from("benchmark aborted due to worker failure"));
        }
        let generation = guard.generation;
        guard.arrived += 1;
        if guard.arrived == self.total {
            guard.arrived = 0;
            guard.generation = guard.generation.wrapping_add(1);
            self.condvar.notify_all();
            return Ok(());
        }
        while !guard.aborted && guard.generation == generation {
            guard = self
                .condvar
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if guard.aborted {
            Err(String::from("benchmark aborted due to worker failure"))
        } else {
            Ok(())
        }
    }
}

struct BarrierAbortGuard<'a> {
    barrier: &'a AbortableBarrier,
    disarmed: bool,
}

impl<'a> BarrierAbortGuard<'a> {
    const fn new(barrier: &'a AbortableBarrier) -> Self {
        Self {
            barrier,
            disarmed: false,
        }
    }

    const fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for BarrierAbortGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.barrier.abort();
        }
    }
}

#[allow(clippy::too_many_lines)]
fn cmd_bench(opts: &PackBenchOptions<'_>) -> Result<(), Box<dyn Error>> {
    const WARMUP_ITERATIONS: usize = 1;

    if opts.iterations < 1 {
        return Err(Box::new(SimpleError(String::from(
            "--iterations must be >= 1",
        ))));
    }
    if opts.threads < 1 {
        return Err(Box::new(SimpleError(String::from(
            "--threads must be >= 1",
        ))));
    }
    if opts.stripe_bytes == 0 {
        return Err(Box::new(SimpleError(String::from(
            "--stripe-bytes must be > 0",
        ))));
    }

    let loaded = load_verified_packs(opts.packs, opts.pubkeys)?;
    let sources: Vec<(PackSourceKind, Arc<Pack>)> = loaded
        .iter()
        .cloned()
        .map(|p| (PackSourceKind::External, p))
        .collect();

    let loaded_plugins = load_ephemeral_plugins(
        opts.plugin_dirs,
        opts.plugin_pubkeys,
        &BTreeMap::new(),
        false,
        !opts.no_engines,
        true,
    )?;

    let compile_start = Instant::now();
    let plan = Arc::new(DetectionPlan::from_sources_with_backends(
        sources,
        &BTreeSet::new(),
        &PlanOptions::default(),
        &loaded_plugins.engines,
    )?);
    let compile_elapsed = compile_start.elapsed();

    let mut plugin_warnings = loaded_plugins.warnings;
    for warning in plan.compile_warnings() {
        plugin_warnings.push(ads_app::map_compile_warning(warning));
    }

    let raw_bytes = fs::read(opts.input)?;
    let input_cow = String::from_utf8_lossy(&raw_bytes);
    let text = input_cow.as_ref();
    let input_bytes = text.len();
    let aggregate_bytes = opts.threads.saturating_mul(input_bytes);
    let stripe_bytes = opts.stripe_bytes;
    let iterations = opts.iterations;
    let threads = opts.threads;

    let barrier = Arc::new(AbortableBarrier::new(threads));
    let mut durations = Vec::with_capacity(iterations);
    let mut findings_count = 0usize;
    let mut total_hybrid_gave_up: u64 = 0;

    std::thread::scope(|scope| -> Result<(), Box<dyn Error>> {
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let plan_ref = Arc::clone(&plan);
            let barrier_ref = Arc::clone(&barrier);
            handles.push(
                scope.spawn(move || -> Result<(usize, u64, Vec<Duration>), String> {
                    let mut abort_guard = BarrierAbortGuard::new(&barrier_ref);
                    let mut scratch = DetectionScratch::new(&plan_ref, ScratchBudget::default())
                        .map_err(|e| e.to_string())?;
                    // Warmup iteration (excluded from hybrid_gave_up_count delta)
                    let warmup_out =
                        scan_text_striped(&plan_ref, &mut scratch, text, stripe_bytes, None)
                            .map_err(|e| e.to_string())?;
                    let warmup_findings = warmup_out.findings.len();
                    let after_warmup_gave_up = scratch.hybrid_gave_up_count();

                    let mut thread_durations = if tid == 0 {
                        Vec::with_capacity(iterations)
                    } else {
                        Vec::new()
                    };

                    for _ in 0..iterations {
                        barrier_ref.wait()?;
                        let start = (tid == 0).then(Instant::now);
                        let out =
                            scan_text_striped(&plan_ref, &mut scratch, text, stripe_bytes, None)
                                .map_err(|e| e.to_string())?;
                        std::hint::black_box(out.findings.len());
                        barrier_ref.wait()?;
                        if let Some(s) = start {
                            thread_durations.push(s.elapsed());
                        }
                    }

                    abort_guard.disarm();
                    let post_warmup_gave_up = scratch
                        .hybrid_gave_up_count()
                        .saturating_sub(after_warmup_gave_up);
                    Ok((warmup_findings, post_warmup_gave_up, thread_durations))
                }),
            );
        }

        for (tid, handle) in handles.into_iter().enumerate() {
            let (wf, gave_up, td) = handle
                .join()
                .map_err(|_| SimpleError(String::from("bench worker thread panicked")))?
                .map_err(SimpleError)?;
            if tid == 0 {
                findings_count = wf;
                durations = td;
            }
            total_hybrid_gave_up = total_hybrid_gave_up.saturating_add(gave_up);
        }
        Ok(())
    })?;

    durations.sort();
    let median = median_duration(&durations);
    let total: Duration = durations.iter().copied().sum();
    let mean = total / u32::try_from(iterations).unwrap_or(u32::MAX);

    let median_secs = median.as_secs_f64().max(1e-9);
    #[allow(clippy::cast_precision_loss)]
    let bytes_f64 = aggregate_bytes as f64;
    let decimal_mb_per_sec = (bytes_f64 / 1_000_000.0) / median_secs;
    let binary_mib_per_sec = (bytes_f64 / (1024.0 * 1024.0)) / median_secs;
    let peak_rss_kib = read_peak_rss_kib();
    let peak_rss_bytes = peak_rss_kib.map(|kib| kib.saturating_mul(1024));
    let peak_rss = peak_rss_kib.map_or_else(|| String::from("N/A"), |kib| format!("{kib} kB"));
    let engine_diagnostics = plan.plan_diagnostics(ScratchBudget::default());

    match opts.format {
        OutputFormat::Json => {
            let report = PackBenchJsonReport {
                packs: loaded.len(),
                detectors: plan.detector_count(),
                input_bytes,
                threads,
                stripe_bytes,
                aggregate_bytes,
                iterations,
                warmup: WARMUP_ITERATIONS,
                findings: findings_count,
                compile_ms: compile_elapsed.as_secs_f64() * 1000.0,
                median_ms: median.as_secs_f64() * 1000.0,
                mean_ms: mean.as_secs_f64() * 1000.0,
                throughput_mb_s: decimal_mb_per_sec,
                throughput_mib_s: binary_mib_per_sec,
                peak_rss,
                peak_rss_bytes,
                hybrid_gave_up_count: total_hybrid_gave_up,
                engine_diagnostics,
                plugin_warnings,
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Text => {
            for warning in &plugin_warnings {
                eprintln!("warning: {warning}");
            }
            println!("packs={}", loaded.len());
            println!("detectors={}", plan.detector_count());
            println!("input_bytes={input_bytes}");
            println!("threads={threads}");
            println!("stripe_bytes={stripe_bytes}");
            println!("aggregate_bytes={aggregate_bytes}");
            println!("compile_ms={:.3}", compile_elapsed.as_secs_f64() * 1000.0);
            println!("findings={findings_count}");
            println!("iterations={iterations}");
            println!("warmup={WARMUP_ITERATIONS}");
            println!("median_ms={:.3}", median.as_secs_f64() * 1000.0);
            println!("mean_ms={:.3}", mean.as_secs_f64() * 1000.0);
            println!("throughput_mb_s={decimal_mb_per_sec:.2} MB/s");
            println!("throughput_mib_s={binary_mib_per_sec:.2} MiB/s");
            println!("peak_rss={peak_rss}");
            println!("hybrid_gave_up_count={total_hybrid_gave_up}");
            println!("rust_tier={:?}", engine_diagnostics.rust_tier);
        }
    }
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use ads_pack::compiler::{BuildOptions, SigningSource, build_pack_to_file};
    use clap::Parser;
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    use crate::commands::CorpusSplitArg;

    use super::{
        CorpusSplit, OutputFormat, PackArgs, PackCommand, PackTestOptions, cmd_test,
        validate_non_negative_threshold, validate_unit_threshold,
    };

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        pack: PackArgs,
    }

    const TEST_INN_YAML: &str = r#"key: "ru.inn.12"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "ru"
tags: ["tax", "id"]
pattern: '\d{12}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
  - WeightedMod:
      weights: [7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 10
  - WeightedMod:
      weights: [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, 0]
      modulus: 11
      secondary_mod: 10
      check_digit_index: 11
scoring:
  prior: -1.5
  report_threshold: 0.70
  high_recall_threshold: 0.35
  pattern_llr: 1.0
  full_cell_llr: 3.8
  field_weights:
    inn: 4.5
  field_token_weights:
    inn: 4.5
  context_weights:
    инн: 4.5
  left_ctx: 48
  right_ctx: 48
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "500100732259"
      field: "inn"
  fp:
    - text: "500100732250"
"#;

    fn build_signed_inn_pack(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        build_signed_pack_with_key(
            dir,
            "ads.test.inn",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
            [9u8; 32],
        )
    }

    #[test]
    fn pack_test_cli_parses_all_new_flags() {
        let parsed = TestCli::try_parse_from([
            "pack",
            "test",
            "--packs",
            "a.adspack",
            "--pubkey",
            "a.pub",
            "--corpus",
            "c.jsonl",
            "--strict-fp",
            "--min-precision",
            "0.95",
            "--min-recall",
            "0.90",
            "--min-f1",
            "0.92",
            "--max-fp-per-mib",
            "0.5",
            "--max-ece",
            "0.08",
            "--split",
            "train",
            "--split",
            "holdout",
            "--tag",
            "tier1",
            "--tag",
            "ru",
            "--format",
            "json",
            "--report-out",
            "report.json",
            "--dump-scores",
            "scores.jsonl",
        ])
        .unwrap();

        match parsed.pack.command {
            PackCommand::Test {
                strict_fp,
                min_precision,
                min_recall,
                min_f1,
                max_fp_per_mib,
                max_ece,
                splits,
                tags,
                format,
                report_out,
                dump_scores,
                ..
            } => {
                assert!(strict_fp);
                assert_eq!(min_precision, Some(0.95));
                assert_eq!(min_recall, Some(0.90));
                assert_eq!(min_f1, Some(0.92));
                assert_eq!(max_fp_per_mib, Some(0.5));
                assert_eq!(max_ece, Some(0.08));
                assert_eq!(splits, vec![CorpusSplitArg::Train, CorpusSplitArg::Holdout]);
                assert_eq!(tags, vec!["tier1".to_owned(), "ru".to_owned()]);
                assert_eq!(format, OutputFormat::Json);
                assert_eq!(report_out.as_deref(), Some(Path::new("report.json")));
                assert_eq!(dump_scores.as_deref(), Some(Path::new("scores.jsonl")));
            }
            _ => panic!("expected PackCommand::Test"),
        }

        // Corpus-gated flags without --corpus fail clap parsing
        assert!(
            TestCli::try_parse_from([
                "pack",
                "test",
                "--packs",
                "a.adspack",
                "--pubkey",
                "a.pub",
                "--strict-fp",
            ])
            .is_err()
        );
        assert!(
            TestCli::try_parse_from([
                "pack",
                "test",
                "--packs",
                "a.adspack",
                "--pubkey",
                "a.pub",
                "--max-ece",
                "0.1",
            ])
            .is_err()
        );
    }

    #[test]
    fn abortable_barrier_unblocks_waiting_threads_when_worker_exits_early() {
        let barrier = std::sync::Arc::new(super::AbortableBarrier::new(2));
        let res = std::thread::scope(|scope| {
            let b0 = std::sync::Arc::clone(&barrier);
            let h0 = scope.spawn(move || -> Result<(), String> {
                let mut guard = super::BarrierAbortGuard::new(&b0);
                b0.wait()?;
                guard.disarm();
                Ok(())
            });

            let b1 = std::sync::Arc::clone(&barrier);
            let h1 = scope.spawn(move || -> Result<(), String> {
                let _guard = super::BarrierAbortGuard::new(&b1);
                Err(String::from("simulated worker failure"))
            });

            (h0.join().unwrap(), h1.join().unwrap())
        });
        assert!(res.0.is_err(), "waiting thread must unblock with Err");
        assert!(res.1.is_err());
    }

    #[test]
    fn threshold_validators_reject_non_finite_and_out_of_range() {
        assert!(validate_unit_threshold("--min-precision", Some(0.0)).is_ok());
        assert!(validate_unit_threshold("--min-precision", Some(1.0)).is_ok());
        assert!(validate_unit_threshold("--min-precision", Some(-0.01)).is_err());
        assert!(validate_unit_threshold("--min-precision", Some(1.01)).is_err());
        assert!(validate_unit_threshold("--max-ece", Some(f64::NAN)).is_err());
        assert!(validate_unit_threshold("--min-f1", Some(f64::INFINITY)).is_err());

        assert!(validate_non_negative_threshold("--max-fp-per-mib", Some(0.0)).is_ok());
        assert!(validate_non_negative_threshold("--max-fp-per-mib", Some(2.5)).is_ok());
        assert!(validate_non_negative_threshold("--max-fp-per-mib", Some(-0.1)).is_err());
        assert!(validate_non_negative_threshold("--max-fp-per-mib", Some(f64::NAN)).is_err());
        assert!(validate_non_negative_threshold("--max-fp-per-mib", Some(f64::INFINITY)).is_err());
    }

    #[test]
    fn cmd_test_writes_report_out_before_failing_gates_and_checks_fp_per_mib() {
        let tmp = TempDir::new().unwrap();
        let (pack_path, pub_path) = build_signed_inn_pack(tmp.path());

        // Positive case with extra unmatched FP -> precision = 0.5, negative_bytes = 0
        let pos_corpus = tmp.path().join("pos_extra.jsonl");
        fs::write(
            &pos_corpus,
            r#"{"id":"p1","medium":"text","split":"train","text":"инн 500100732259 и 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
        )
        .unwrap();

        let report_out = tmp.path().join("out/report.json");
        let dump_scores = tmp.path().join("out/scores.jsonl");
        let opts = PackTestOptions {
            packs: std::slice::from_ref(&pack_path),
            pubkeys: std::slice::from_ref(&pub_path),
            corpus: Some(&pos_corpus),
            require_full_coverage: false,
            strict_fp: true,
            min_precision: Some(0.95),
            min_recall: None,
            min_f1: None,
            max_fp_per_mib: Some(0.5),
            max_ece: Some(0.01),
            splits: vec![CorpusSplit::Train],
            tags: Vec::new(),
            format: OutputFormat::Json,
            report_out: Some(&report_out),
            dump_scores: Some(&dump_scores),
            check_parity: false,
            pack_subsets: Vec::new(),
        };
        let err = cmd_test(&opts).expect_err("gates should fail");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("no negative cases to compute FP/MiB"),
            "expected missing negative cases error in '{err_msg}'"
        );
        assert!(
            err_msg.contains("precision gate failed"),
            "expected precision gate error in '{err_msg}'"
        );

        // --report-out must be written even when gates fail
        let report_raw = fs::read_to_string(&report_out).unwrap();
        let report_json: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
        assert_eq!(report_json["passed"], false);
        assert_eq!(report_json["files_count"], 1);
        assert_eq!(report_json["cases_count"], 1);
        assert_eq!(report_json["active_detectors"], 1);
        assert_eq!(report_json["summary"]["tp"], 1);
        assert_eq!(report_json["summary"]["fp"], 1);
        assert_eq!(report_json["summary"]["fn_count"], 0);
        assert_eq!(report_json["summary"]["blocking_fp"], 1);
        assert_eq!(report_json["negative_bytes"], 0);
        assert_eq!(report_json["negative_fp"], 0);
        assert!(report_json["negative_fp_per_mib"].is_null());
        assert_eq!(report_json["subsets"], serde_json::json!([]));
        assert!(report_json["ece"].as_f64().is_some());
        assert!(report_json["brier_score"].as_f64().is_some());
        assert_eq!(report_json["misses"].as_array().unwrap().len(), 1);
        assert!(
            report_json["per_detector"]["ru.inn.12"]["precision"]
                .as_f64()
                .is_some()
        );

        // --dump-scores must also be populated
        let scores_raw = fs::read_to_string(&dump_scores).unwrap();
        assert_eq!(scores_raw.lines().count(), 2);

        // Passing run with negative case and loose gates sets passed = true
        let pass_corpus = tmp.path().join("pass.jsonl");
        fs::write(
            &pass_corpus,
            concat!(
                r#"{"id":"p1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
                "\n",
                r#"{"id":"n1","medium":"text","text":"чистый текст без совпадений","expected":[]}"#,
                "\n"
            ),
        )
        .unwrap();
        let pass_report_out = tmp.path().join("out/pass_report.json");
        let pass_opts = PackTestOptions {
            packs: std::slice::from_ref(&pack_path),
            pubkeys: std::slice::from_ref(&pub_path),
            corpus: Some(&pass_corpus),
            require_full_coverage: true,
            strict_fp: true,
            min_precision: Some(0.95),
            min_recall: Some(0.95),
            min_f1: Some(0.95),
            max_fp_per_mib: Some(0.5),
            max_ece: Some(0.5),
            splits: Vec::new(),
            tags: Vec::new(),
            format: OutputFormat::Text,
            report_out: Some(&pass_report_out),
            dump_scores: None,
            check_parity: false,
            pack_subsets: Vec::new(),
        };
        cmd_test(&pass_opts).unwrap();
        let pass_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&pass_report_out).unwrap()).unwrap();
        assert_eq!(pass_json["passed"], true);
        assert_eq!(pass_json["negative_fp"], 0);
        assert_eq!(pass_json["negative_fp_per_mib"], 0.0);
    }

    const TEST_TOKEN_YAML: &str = r#"key: "sec.api_token"
version: "1.0.0"
severity: "critical"
category: "secret"
jurisdiction: "global"
tags: ["token"]
pattern: 'TOK-[A-Z0-9]{8}'
boundary: "WordAscii"
normalizer: "Raw"
normalizer_version: 1
validators:
  - ShannonEntropy:
      min_bits_per_char: 2.5
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.0
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "PreserveFormat"
  keep_first: 4
  keep_last: 2
  mask_char: "*"
tests:
  tp:
    - text: "TOK-A1B2C3D4"
  fp:
    - text: "TOK-11111111"
"#;

    const TEST_SSN_YAML: &str = r#"key: "us.ssn"
version: "1.0.0"
severity: "high"
category: "pii"
jurisdiction: "us"
tags: ["ssn"]
pattern: '\d{3}-\d{2}-\d{4}'
boundary: "Digit"
normalizer: "DigitsOnly"
normalizer_version: 1
validators:
  - "NotDegenerate"
scoring:
  prior: -1.0
  report_threshold: 0.7
  pattern_llr: 2.5
  field_weights: {}
  context_weights: {}
  left_ctx: 16
  right_ctx: 16
mask_default:
  strategy: "KeepLast"
  keep_first: 0
  keep_last: 4
  mask_char: "*"
tests:
  tp:
    - text: "412-58-7391"
  fp:
    - text: "000-00-0000"
"#;

    fn build_signed_pack_with_key(
        dir: &Path,
        pack_id: &str,
        file_name: &str,
        yaml: &str,
        signing_key_seed: [u8; 32],
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let src_dir = dir.join(format!("{pack_id}_src"));
        fs::create_dir_all(src_dir.join("detectors")).unwrap();
        fs::create_dir_all(src_dir.join("locales")).unwrap();
        fs::write(
            src_dir.join("pack.toml"),
            format!("pack_id = \"{pack_id}\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n"),
        )
        .unwrap();
        fs::write(src_dir.join("detectors").join(file_name), yaml).unwrap();
        let slug = yaml
            .lines()
            .find_map(|l| l.strip_prefix("key:"))
            .map(|s| s.trim().trim_matches('"').replace(['.', '_'], "-"))
            .unwrap();
        fs::write(
            src_dir.join("locales/en.ftl"),
            format!("detector-{slug}-name = Test\ndetector-{slug}-description = Test desc\n"),
        )
        .unwrap();
        fs::write(
            src_dir.join("locales/ru.ftl"),
            format!("detector-{slug}-name = Тест\ndetector-{slug}-description = Тест опис\n"),
        )
        .unwrap();

        let pack_out = dir.join(format!("{pack_id}.adspack"));
        let pub_out = dir.join(format!("{pack_id}.pub"));
        let sk = SigningKey::from_bytes(&signing_key_seed);
        build_pack_to_file(
            &src_dir,
            &pack_out,
            &BuildOptions {
                pack_version_override: None,
                signing_source: SigningSource::Key(Box::new(sk)),
                pubkey_out: Some(&pub_out),
                require_locales: true,
            },
        )
        .unwrap();
        (pack_out, pub_out)
    }

    #[test]
    fn pack_test_cli_parses_check_parity_and_pack_subsets() {
        let parsed = TestCli::try_parse_from([
            "pack",
            "test",
            "--packs",
            "a.adspack",
            "b.adspack",
            "--pubkey",
            "a.pub",
            "--corpus",
            "c.jsonl",
            "--check-parity",
            "--pack-subsets",
            "single",
            "--pack-subsets",
            "ads.pii.us,ads.finance",
        ])
        .unwrap();

        match parsed.pack.command {
            PackCommand::Test {
                check_parity,
                pack_subsets,
                ..
            } => {
                assert!(check_parity);
                assert_eq!(
                    pack_subsets,
                    vec![
                        String::from("single"),
                        String::from("ads.pii.us,ads.finance")
                    ]
                );
            }
            _ => panic!("expected PackCommand::Test"),
        }

        // Both flags require --corpus
        assert!(
            TestCli::try_parse_from([
                "pack",
                "test",
                "--packs",
                "a.adspack",
                "--pubkey",
                "a.pub",
                "--check-parity",
            ])
            .is_err()
        );
        assert!(
            TestCli::try_parse_from([
                "pack",
                "test",
                "--packs",
                "a.adspack",
                "--pubkey",
                "a.pub",
                "--pack-subsets",
                "single",
            ])
            .is_err()
        );
    }

    #[test]
    fn resolve_pack_subsets_parses_single_comma_lists_and_rejects_invalid_or_unknown() {
        let tmp = TempDir::new().unwrap();
        let (pack_a, pub_a) = build_signed_pack_with_key(
            tmp.path(),
            "ads.pii.ru",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
            [9u8; 32],
        );
        let (pack_b, _) = build_signed_pack_with_key(
            tmp.path(),
            "ads.secrets",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
            [9u8; 32],
        );
        let loaded = super::load_verified_packs(&[pack_a, pack_b], &[pub_a]).unwrap();

        let specs = vec![
            String::from("single"),
            String::from(" ads.pii.ru , ads.secrets "),
        ];
        let subsets = super::resolve_pack_subsets(&specs, &loaded).unwrap();
        assert_eq!(subsets.len(), 3);
        assert_eq!(subsets[0].name, "ads.pii.ru");
        assert_eq!(subsets[0].pack_ids, vec!["ads.pii.ru"]);
        assert_eq!(subsets[0].packs.len(), 1);
        assert_eq!(subsets[1].name, "ads.secrets");
        assert_eq!(subsets[1].pack_ids, vec!["ads.secrets"]);
        assert_eq!(subsets[1].packs.len(), 1);
        assert_eq!(subsets[2].name, "ads.pii.ru,ads.secrets");
        assert_eq!(subsets[2].pack_ids, vec!["ads.pii.ru", "ads.secrets"]);
        assert_eq!(subsets[2].packs.len(), 2);

        for bad_spec in [
            "",
            "   ",
            "ads.pii.ru,",
            ",ads.secrets",
            "ads.pii.ru,,ads.secrets",
        ] {
            let err = super::resolve_pack_subsets(&[String::from(bad_spec)], &loaded)
                .expect_err("empty subset element must be rejected");
            assert!(
                err.contains("empty") || err.contains("invalid"),
                "unexpected error for '{bad_spec}': {err}"
            );
        }

        let unknown_err = super::resolve_pack_subsets(&[String::from("ads.unknown")], &loaded)
            .expect_err("unknown pack_id must be rejected");
        assert!(
            unknown_err.contains("ads.unknown"),
            "error must name unknown pack_id: {unknown_err}"
        );
    }

    #[test]
    fn cmd_test_pack_subsets_and_check_parity_populate_report_and_skip_empty_subsets() {
        let tmp = TempDir::new().unwrap();
        let (pack_inn, pub_key) = build_signed_pack_with_key(
            tmp.path(),
            "ads.pii.ru",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
            [9u8; 32],
        );
        let (pack_tok, _) = build_signed_pack_with_key(
            tmp.path(),
            "ads.secrets",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
            [9u8; 32],
        );
        let (pack_ssn, _) = build_signed_pack_with_key(
            tmp.path(),
            "ads.pii.us",
            "us_ssn.yaml",
            TEST_SSN_YAML,
            [9u8; 32],
        );

        // Corpus has positive cases for inn + tok, NO cases for us.ssn, and NO negative cases.
        // Using --split train so that only the train row matches; us.ssn gets 0 cases and must be skipped!
        let corpus = tmp.path().join("subsets.jsonl");
        fs::write(
            &corpus,
            concat!(
                r#"{"id":"c1","medium":"text","split":"train","text":"инн 500100732259 и TOK-A1B2C3D4","expected":[{"detector_key":"ru.inn.12","value":"500100732259"},{"detector_key":"sec.api_token","value":"TOK-A1B2C3D4"}]}"#,
                "\n",
                r#"{"id":"c2_holdout","medium":"text","split":"holdout","text":"412-58-7391","expected":[{"detector_key":"us.ssn","value":"412-58-7391"}]}"#,
                "\n"
            ),
        )
        .unwrap();

        let report_path = tmp.path().join("subset_report.json");
        let opts = PackTestOptions {
            packs: &[pack_inn.clone(), pack_tok.clone(), pack_ssn],
            pubkeys: std::slice::from_ref(&pub_key),
            corpus: Some(&corpus),
            require_full_coverage: false,
            strict_fp: true,
            min_precision: Some(0.95),
            min_recall: None,
            min_f1: None,
            max_fp_per_mib: None,
            max_ece: None,
            splits: vec![CorpusSplit::Train],
            tags: Vec::new(),
            format: OutputFormat::Json,
            report_out: Some(&report_path),
            dump_scores: None,
            check_parity: true,
            pack_subsets: vec![
                String::from("single"),
                String::from("ads.pii.ru,ads.secrets"),
            ],
        };
        cmd_test(&opts).unwrap();

        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(json["passed"], true);
        assert_eq!(json["parity_mismatches"], serde_json::json!([]));
        let subsets = json["subsets"].as_array().unwrap();
        assert_eq!(subsets.len(), 4);

        assert_eq!(subsets[0]["name"], "ads.pii.ru");
        assert_eq!(subsets[0]["skipped"], false);
        assert_eq!(subsets[0]["cases_count"], 1);
        assert_eq!(subsets[0]["active_detectors"], 1);
        assert_eq!(subsets[0]["passed"], true);
        assert_eq!(subsets[0]["summary"]["tp"], 1);
        assert_eq!(subsets[0]["uncovered_detectors"], serde_json::json!([]));

        assert_eq!(subsets[1]["name"], "ads.secrets");
        assert_eq!(subsets[1]["skipped"], false);
        assert_eq!(subsets[1]["cases_count"], 1);
        assert_eq!(subsets[1]["passed"], true);

        assert_eq!(subsets[2]["name"], "ads.pii.us");
        assert_eq!(subsets[2]["skipped"], true);
        assert_eq!(subsets[2]["cases_count"], 0);
        assert_eq!(subsets[2]["passed"], true);

        assert_eq!(subsets[3]["name"], "ads.pii.ru,ads.secrets");
        assert_eq!(
            subsets[3]["pack_ids"],
            serde_json::json!(["ads.pii.ru", "ads.secrets"])
        );
        assert_eq!(subsets[3]["skipped"], false);
        assert_eq!(subsets[3]["cases_count"], 1);
        assert_eq!(subsets[3]["active_detectors"], 2);
        assert_eq!(subsets[3]["passed"], true);
    }

    #[test]
    fn cmd_test_rejects_unknown_pack_subset_before_running_corpus() {
        let tmp = TempDir::new().unwrap();
        let (pack_inn, pub_key) = build_signed_pack_with_key(
            tmp.path(),
            "ads.pii.ru",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
            [9u8; 32],
        );
        let corpus = tmp.path().join("c.jsonl");
        fs::write(
            &corpus,
            r#"{"id":"c1","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
        )
        .unwrap();
        let missing_report = tmp.path().join("should_not_exist.json");
        let unknown_opts = PackTestOptions {
            packs: &[pack_inn],
            pubkeys: &[pub_key],
            corpus: Some(&corpus),
            require_full_coverage: false,
            strict_fp: false,
            min_precision: None,
            min_recall: None,
            min_f1: None,
            max_fp_per_mib: None,
            max_ece: None,
            splits: Vec::new(),
            tags: Vec::new(),
            format: OutputFormat::Text,
            report_out: Some(&missing_report),
            dump_scores: None,
            check_parity: false,
            pack_subsets: vec![String::from("ads.nonexistent")],
        };
        let err = cmd_test(&unknown_opts).expect_err("unknown pack_id must fail before running");
        assert!(err.to_string().contains("ads.nonexistent"));
        assert!(!missing_report.exists());
    }

    #[test]
    fn cmd_test_pack_subsets_isolates_aggregate_thresholds_and_enforces_strict_fp() {
        let tmp = TempDir::new().unwrap();
        let (pack_inn, pub_key) = build_signed_pack_with_key(
            tmp.path(),
            "ads.pii.ru",
            "ru_inn_12.yaml",
            TEST_INN_YAML,
            [9u8; 32],
        );
        let (pack_tok, _) = build_signed_pack_with_key(
            tmp.path(),
            "ads.secrets",
            "sec_token.yaml",
            TEST_TOKEN_YAML,
            [9u8; 32],
        );

        let agg_corpus = tmp.path().join("agg_threshold.jsonl");
        fs::write(
            &agg_corpus,
            concat!(
                r#"{"id":"c1","medium":"text","text":"инн 500100732259 и 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259","start":7,"end":19}]}"#,
                "\n",
                r#"{"id":"c2","medium":"text","text":"TOK-A1B2C3D4 TOK-B2C3D4E5 TOK-C3D4E5F6 TOK-D4E5F6A7","expected":[{"detector_key":"sec.api_token","value":"TOK-A1B2C3D4"},{"detector_key":"sec.api_token","value":"TOK-B2C3D4E5"},{"detector_key":"sec.api_token","value":"TOK-C3D4E5F6"},{"detector_key":"sec.api_token","value":"TOK-D4E5F6A7"}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let agg_report = tmp.path().join("agg_report.json");
        let agg_opts = PackTestOptions {
            packs: &[pack_inn, pack_tok],
            pubkeys: std::slice::from_ref(&pub_key),
            corpus: Some(&agg_corpus),
            require_full_coverage: true,
            strict_fp: false,
            min_precision: Some(0.8),
            min_recall: None,
            min_f1: None,
            max_fp_per_mib: None,
            max_ece: None,
            splits: Vec::new(),
            tags: Vec::new(),
            format: OutputFormat::Text,
            report_out: Some(&agg_report),
            dump_scores: None,
            check_parity: false,
            pack_subsets: vec![String::from("single")],
        };
        cmd_test(&agg_opts).unwrap();
        let agg_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&agg_report).unwrap()).unwrap();
        assert_eq!(agg_json["passed"], true);
        // ads.pii.ru subset has precision 0.5 < 0.8, yet passed = true because min_precision applies only to main!
        assert_eq!(agg_json["subsets"][0]["summary"]["tp"], 1);
        assert_eq!(agg_json["subsets"][0]["summary"]["fp"], 1);
        assert_eq!(agg_json["subsets"][0]["passed"], true);

        let strict_fail_report = tmp.path().join("strict_fail.json");
        let strict_fail_opts = PackTestOptions {
            strict_fp: true,
            min_precision: None,
            report_out: Some(&strict_fail_report),
            ..agg_opts
        };
        assert!(cmd_test(&strict_fail_opts).is_err());
        let sf_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&strict_fail_report).unwrap()).unwrap();
        assert_eq!(sf_json["passed"], false);
        assert_eq!(sf_json["subsets"][0]["passed"], false);
        assert_eq!(sf_json["subsets"][1]["passed"], true);
    }

    #[test]
    fn cmd_test_without_corpus_supports_json_format() {
        let tmp = TempDir::new().unwrap();
        let (pack_path, pub_path) = build_signed_inn_pack(tmp.path());
        let loaded = super::load_verified_packs(
            std::slice::from_ref(&pack_path),
            std::slice::from_ref(&pub_path),
        )
        .unwrap();
        let sources: Vec<_> = loaded
            .iter()
            .cloned()
            .map(|p| (ads_pack::PackSourceKind::External, p))
            .collect();
        let plan = ads_detect::DetectionPlan::from_sources_with_options(
            sources,
            &std::collections::BTreeSet::new(),
            &ads_detect::PlanOptions::default(),
        )
        .unwrap();

        let summary = super::build_no_corpus_summary(&loaded, &plan);
        let json: serde_json::Value = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["packs_count"], 1);
        assert_eq!(json["pack_ids"], serde_json::json!(["ads.test.inn"]));
        assert_eq!(json["active_detectors"], 1);
        assert_eq!(json["detectors"][0]["key"], "ru.inn.12");

        let opts = PackTestOptions {
            packs: std::slice::from_ref(&pack_path),
            pubkeys: std::slice::from_ref(&pub_path),
            corpus: None,
            require_full_coverage: false,
            strict_fp: false,
            min_precision: None,
            min_recall: None,
            min_f1: None,
            max_fp_per_mib: None,
            max_ece: None,
            splits: Vec::new(),
            tags: Vec::new(),
            format: OutputFormat::Json,
            report_out: None,
            dump_scores: None,
            check_parity: false,
            pack_subsets: Vec::new(),
        };
        cmd_test(&opts).unwrap();
    }

    fn base_pack_test_opts<'a>(
        packs: &'a [std::path::PathBuf],
        pubkeys: &'a [std::path::PathBuf],
        corpus: &'a Path,
    ) -> PackTestOptions<'a> {
        PackTestOptions {
            packs,
            pubkeys,
            corpus: Some(corpus),
            require_full_coverage: false,
            strict_fp: false,
            min_precision: None,
            min_recall: None,
            min_f1: None,
            max_fp_per_mib: None,
            max_ece: None,
            splits: Vec::new(),
            tags: Vec::new(),
            format: OutputFormat::Text,
            report_out: None,
            dump_scores: None,
            check_parity: false,
            pack_subsets: Vec::new(),
        }
    }

    #[test]
    fn cmd_test_min_recall_and_min_f1_allow_nonzero_fn_above_threshold_and_fail_below() {
        let tmp = TempDir::new().unwrap();
        let (pack_path, pub_path) = build_signed_inn_pack(tmp.path());
        let packs = std::slice::from_ref(&pack_path);
        let pubkeys = std::slice::from_ref(&pub_path);

        // Case 1 matches (TP=1), Case 2 misses (FN=1) -> recall=0.5, precision=1.0, F1=2/3.
        let corpus_path = tmp.path().join("recall_f1.jsonl");
        fs::write(
            &corpus_path,
            concat!(
                r#"{"id":"hit","medium":"text","text":"инн 500100732259","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
                "\n",
                r#"{"id":"miss","medium":"text","text":"простой текст без номера","expected":[{"detector_key":"ru.inn.12","value":"500100732259"}]}"#,
                "\n"
            ),
        )
        .unwrap();

        let recall_pass_opts = PackTestOptions {
            min_recall: Some(0.5),
            ..base_pack_test_opts(packs, pubkeys, &corpus_path)
        };
        cmd_test(&recall_pass_opts).unwrap();

        let recall_fail_opts = PackTestOptions {
            min_recall: Some(0.6),
            ..base_pack_test_opts(packs, pubkeys, &corpus_path)
        };
        let recall_err = cmd_test(&recall_fail_opts)
            .expect_err("recall 0.5 < 0.6 must fail recall gate")
            .to_string();
        assert!(
            recall_err.contains("recall gate failed"),
            "unexpected error: {recall_err}"
        );

        let f1_pass_opts = PackTestOptions {
            min_f1: Some(0.5),
            ..base_pack_test_opts(packs, pubkeys, &corpus_path)
        };
        cmd_test(&f1_pass_opts).unwrap();

        let f1_fail_opts = PackTestOptions {
            min_f1: Some(0.8),
            ..base_pack_test_opts(packs, pubkeys, &corpus_path)
        };
        let f1_err = cmd_test(&f1_fail_opts)
            .expect_err("F1 0.6667 < 0.8 must fail F1 gate")
            .to_string();
        assert!(
            f1_err.contains("F1 gate failed"),
            "unexpected error: {f1_err}"
        );

        // Subsets keep strict mode (FN == 0) even when main run uses --min-recall 0.5.
        let subset_strict_opts = PackTestOptions {
            min_recall: Some(0.5),
            pack_subsets: vec![String::from("single")],
            ..base_pack_test_opts(packs, pubkeys, &corpus_path)
        };
        let subset_err = cmd_test(&subset_strict_opts)
            .expect_err("subset run must still require FN == 0")
            .to_string();
        assert!(
            subset_err.contains("subset 'ads.test.inn' assertions failed"),
            "unexpected subset error: {subset_err}"
        );
    }

    #[test]
    fn cmd_test_max_fp_per_mib_allows_negative_fp_below_threshold_unless_strict_fp_or_forbidden() {
        let tmp = TempDir::new().unwrap();
        let (pack_path, pub_path) = build_signed_inn_pack(tmp.path());
        let packs = std::slice::from_ref(&pack_path);
        let pubkeys = std::slice::from_ref(&pub_path);

        // Pure negative corpus with 1 FP on 19 bytes -> ~55188.21 FP/MiB.
        let neg_corpus = tmp.path().join("neg_noise.jsonl");
        fs::write(
            &neg_corpus,
            r#"{"id":"neg_1","medium":"text","text":"инн 500100732259","expected":[]}"#,
        )
        .unwrap();

        let pass_opts = PackTestOptions {
            max_fp_per_mib: Some(60_000.0),
            ..base_pack_test_opts(packs, pubkeys, &neg_corpus)
        };
        cmd_test(&pass_opts).unwrap();

        let exceed_opts = PackTestOptions {
            max_fp_per_mib: Some(50_000.0),
            ..base_pack_test_opts(packs, pubkeys, &neg_corpus)
        };
        let exceed_err = cmd_test(&exceed_opts)
            .expect_err("exceeding max_fp_per_mib must fail")
            .to_string();
        assert!(
            exceed_err.contains("FP/MiB gate failed"),
            "unexpected error: {exceed_err}"
        );

        let strict_opts = PackTestOptions {
            strict_fp: true,
            max_fp_per_mib: Some(60_000.0),
            ..base_pack_test_opts(packs, pubkeys, &neg_corpus)
        };
        assert!(
            cmd_test(&strict_opts).is_err(),
            "--strict-fp must fail on negative FP even when --max-fp-per-mib is generous"
        );

        let forbidden_corpus = tmp.path().join("neg_forbidden.jsonl");
        fs::write(
            &forbidden_corpus,
            r#"{"id":"neg_forb","medium":"text","text":"инн 500100732259","expected":[],"forbidden_detectors":["ru.inn.12"]}"#,
        )
        .unwrap();
        let forbidden_opts = PackTestOptions {
            max_fp_per_mib: Some(1_000_000.0),
            ..base_pack_test_opts(packs, pubkeys, &forbidden_corpus)
        };
        assert!(
            cmd_test(&forbidden_opts).is_err(),
            "forbidden_detectors hit must always fail"
        );
    }
}

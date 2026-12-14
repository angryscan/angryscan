//! `clap` command definitions and handlers for `angryscan pack ...`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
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
use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use rand::Rng;
use semver::Version;
use serde::Serialize;

use crate::commands::common::{CmdResult, SimpleError};
use crate::corpus::{
    CorpusMiss, CorpusReport, CorpusRunOptions, CorpusSplit, DetectorMetrics,
    run_corpus_with_options,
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
        } => cmd_bench(&packs, &pubkey, &input, iterations)?,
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
    subsets: Vec<serde_json::Value>,
    passed: bool,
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

fn build_cli_report(
    report: &CorpusReport,
    active_detectors: usize,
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
        summary: CliSummaryMetrics {
            tp: report.summary.tp,
            fp: report.summary.fp,
            fn_count: report.summary.fn_count,
            precision: report.summary.precision(),
            recall: report.summary.recall(),
            f1: report.summary.f1(),
            blocking_fp: report.blocking_fp,
        },
        per_detector,
        ece: report.ece,
        brier_score: report.brier_score,
        negative_bytes: report.negative_bytes,
        negative_fp: report.negative_fp,
        negative_fp_per_mib: report.negative_fp_per_mib,
        misses: report.misses.clone(),
        subsets: Vec::new(),
        passed,
    }
}

fn evaluate_corpus_gates(
    plan: &DetectionPlan,
    report: &CorpusReport,
    opts: &PackTestOptions<'_>,
) -> Vec<String> {
    let mut errors = Vec::new();
    if !report.is_pass() {
        eprintln!(
            "corpus gate failed: {} false negatives, {} blocking false positives",
            report.summary.fn_count, report.blocking_fp
        );
        for miss in &report.misses {
            eprintln!("  MISS: {miss}");
        }
        errors.push(format!(
            "corpus assertions failed (FN={}, blocking_FP={})",
            report.summary.fn_count, report.blocking_fp
        ));
    }

    if opts.require_full_coverage {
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
            errors.push(format!(
                "corpus full coverage gate failed: uncovered active detectors: {}",
                uncovered.join(", ")
            ));
        }
    }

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
        errors.push(format!(
            "ECE gate failed: {:.4} > {max_ece:.4}",
            report.ece
        ));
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

fn cmd_test(opts: &PackTestOptions<'_>) -> Result<(), Box<dyn Error>> {
    validate_unit_threshold("--min-precision", opts.min_precision)?;
    validate_unit_threshold("--min-recall", opts.min_recall)?;
    validate_unit_threshold("--min-f1", opts.min_f1)?;
    validate_unit_threshold("--max-ece", opts.max_ece)?;
    validate_non_negative_threshold("--max-fp-per-mib", opts.max_fp_per_mib)?;

    let loaded = load_verified_packs(opts.packs, opts.pubkeys)?;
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

    if let Some(corpus_path) = opts.corpus {
        let mut scratch = DetectionScratch::new(&plan, ScratchBudget::default())?;
        let run_opts = CorpusRunOptions {
            strict_fp: opts.strict_fp,
            splits: opts.splits.clone(),
            tags: opts.tags.clone(),
            dump_scores: opts.dump_scores.map(Path::to_path_buf),
        };
        let report = run_corpus_with_options(&plan, &mut scratch, corpus_path, &run_opts)
            .map_err(SimpleError)?;

        let gate_errors = evaluate_corpus_gates(&plan, &report, opts);
        let cli_report = build_cli_report(&report, plan.detector_count(), gate_errors.is_empty());

        if let Some(report_path) = opts.report_out {
            let json = serde_json::to_string_pretty(&cli_report)?;
            write_public_file(report_path, &json)?;
        }

        match opts.format {
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&cli_report)?);
            }
            OutputFormat::Text => {
                println!(
                    "corpus: {} files, {} cases, {} active detectors",
                    report.files_count,
                    report.cases_count,
                    plan.detector_count()
                );
                print_metrics_table(&report.per_detector, report.summary);
                let fp_mib_str = report
                    .negative_fp_per_mib
                    .map_or_else(|| String::from("n/a"), |v| format!("{v:.3}"));
                println!(
                    "calibration: ECE={:.4}, Brier={:.4}, negative_fp_per_mib={fp_mib_str} (negative_fp={}, negative_bytes={})",
                    report.ece, report.brier_score, report.negative_fp, report.negative_bytes
                );
            }
        }

        if !gate_errors.is_empty() {
            return Err(Box::new(SimpleError(gate_errors.join("; "))));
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use ads_pack::compiler::{BuildOptions, SigningSource, build_pack_to_file};
    use clap::Parser;
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    use super::{
        CorpusSplit, CorpusSplitArg, OutputFormat, PackArgs, PackCommand, PackTestOptions,
        cmd_test, validate_non_negative_threshold, validate_unit_threshold,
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
        let src_dir = dir.join("pack_src");
        fs::create_dir_all(src_dir.join("detectors")).unwrap();
        fs::create_dir_all(src_dir.join("locales")).unwrap();
        fs::write(
            src_dir.join("pack.toml"),
            "pack_id = \"ads.test.inn\"\npack_version = \"1.0.0\"\nmin_engine_abi = 1\n",
        )
        .unwrap();
        fs::write(src_dir.join("detectors/ru_inn_12.yaml"), TEST_INN_YAML).unwrap();
        fs::write(
            src_dir.join("locales/en.ftl"),
            "detector-ru-inn-12-name = INN 12\ndetector-ru-inn-12-description = Test INN 12\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("locales/ru.ftl"),
            "detector-ru-inn-12-name = ИНН 12\ndetector-ru-inn-12-description = Тестовый ИНН 12\n",
        )
        .unwrap();

        let pack_out = dir.join("inn.adspack");
        let pub_out = dir.join("inn.pub");
        let sk = SigningKey::from_bytes(&[9u8; 32]);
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
        };
        cmd_test(&pass_opts).unwrap();
        let pass_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&pass_report_out).unwrap()).unwrap();
        assert_eq!(pass_json["passed"], true);
        assert_eq!(pass_json["negative_fp"], 0);
        assert_eq!(pass_json["negative_fp_per_mib"], 0.0);
    }
}

//! Developer CLI for validating and compiling signed `.adspack` detector bundles.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use ads_pack::compiler::{
    BuildOptions, SigningSource, build_pack_to_file, read_signing_key_file, validate_pack_dir,
};
use clap::{ArgGroup, Parser, Subcommand};
use semver::Version;

#[derive(Debug, Parser)]
#[command(
    name = "ads-pack-dev",
    version,
    about = "Validate and build signed .adspack detector packs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate pack.toml, detector schemas, Pattern IR, dictionaries, locales, and L0 test vectors.
    Validate {
        /// Path to the detector pack source root containing pack.toml.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Compile, validate, and sign an .adspack binary container.
    Build {
        /// Path to the detector pack source root containing pack.toml.
        #[arg(long)]
        dir: PathBuf,
        /// Output .adspack file path.
        #[arg(long)]
        out: PathBuf,
        /// Optional `SemVer` override for `pack_version` in pack.toml.
        #[arg(long)]
        pack_version: Option<Version>,
        #[command(flatten)]
        key_opts: KeyArgs,
        /// Optional output path to write the 64-char lowercase hex Ed25519 public key.
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
    },
}

#[derive(Debug, clap::Args)]
#[command(group(
    ArgGroup::new("signing_key_source")
        .required(true)
        .multiple(false)
        .args(["ephemeral_dev_key", "signing_key"])
))]
struct KeyArgs {
    /// Generate a fresh ephemeral Ed25519 keypair for local development builds.
    #[arg(long)]
    ephemeral_dev_key: bool,
    /// Path to a file containing a 64-character hex UTF-8 Ed25519 signing seed.
    #[arg(long)]
    signing_key: Option<PathBuf>,
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Validate { dir } => {
            let summary = validate_pack_dir(&dir)?;
            for warning in &summary.warnings {
                eprintln!("warning: {warning}");
            }
            println!(
                "validated pack v{} ({} detectors, {} warnings)",
                summary.pack_version,
                summary.detectors_count,
                summary.warnings.len()
            );
        }
        Commands::Build {
            dir,
            out,
            pack_version,
            key_opts,
            pubkey_out,
        } => {
            let signing_source = if key_opts.ephemeral_dev_key {
                SigningSource::Ephemeral
            } else if let Some(key_path) = key_opts.signing_key {
                let sk = read_signing_key_file(&key_path)?;
                SigningSource::Key(Box::new(sk))
            } else {
                unreachable!("clap ArgGroup enforces either --ephemeral-dev-key or --signing-key");
            };

            let result = build_pack_to_file(
                &dir,
                &out,
                &BuildOptions {
                    pack_version_override: pack_version.as_ref(),
                    signing_source,
                    pubkey_out: pubkey_out.as_deref(),
                },
            )?;

            for warning in &result.warnings {
                eprintln!("warning: {warning}");
            }
            println!(
                "built {} (pack v{}, {} detectors, {} -> {} bytes, key_id={})",
                out.display(),
                result.pack_version,
                result.detectors_count,
                result.uncompressed_bytes,
                result.compressed_bytes,
                hex::encode(result.key_id),
            );
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

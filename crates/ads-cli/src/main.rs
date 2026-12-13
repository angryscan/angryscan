#![forbid(unsafe_code)]

use std::process::ExitCode;

use ads_cli::commands::scan::{EXIT_ERROR, EXIT_INTERRUPTED};
use ads_cli::commands::{Cli, execute};
use ads_cli::signals::SignalController;
use clap::Parser;

fn main() -> ExitCode {
    let signals = SignalController::global();
    if let Err(err) = signals.install_global_handler() {
        eprintln!("warning: failed to install signal handler: {err}");
    }

    let cli = Cli::parse();
    let result = execute(cli);
    if signals.was_interrupted() {
        return ExitCode::from(EXIT_INTERRUPTED);
    }

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

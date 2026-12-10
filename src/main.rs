use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use flakeaudit::cli::{run, Args, EXIT_USAGE};
use flakeaudit::report::sanitize;

fn main() -> ExitCode {
    // On bad arguments clap prints the problem and exits with status 2.
    let args = Args::parse();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            // {:#} prints the whole chain: "could not list hosts: nix ...".
            // The chain can contain Nix error text written by the flake, so
            // control characters are escaped like in the terminal report.
            let _ = writeln!(
                io::stderr(),
                "flakeaudit: {}",
                sanitize(&format!("{error:#}"))
            );
            // Fail closed: a run that audited nothing must not look like success.
            ExitCode::from(EXIT_USAGE)
        }
    }
}

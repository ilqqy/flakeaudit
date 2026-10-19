use std::process::ExitCode;

use clap::Parser;
use flakeaudit::cli::{run, Args, EXIT_USAGE};

fn main() -> ExitCode {
    // On bad arguments clap prints the problem and exits with status 2.
    let args = Args::parse();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            // {:#} prints the whole chain: "could not list hosts: nix ...".
            eprintln!("flakeaudit: {error:#}");
            // Fail closed: a run that audited nothing must not look like success.
            ExitCode::from(EXIT_USAGE)
        }
    }
}

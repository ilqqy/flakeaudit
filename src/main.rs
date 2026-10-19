use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("flakeaudit: the command-line interface is not implemented yet");
    // Fail closed: a run that audited nothing must not report success to CI.
    ExitCode::FAILURE
}

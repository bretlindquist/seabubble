use agent_launcher::{launch, Options};
use std::process::ExitCode;

const USAGE: &str = "\
Usage: security-island [--pass-env NAME]... <agent> [args...]

Starts an agent whose cmux requests go through Security Island.

  --pass-env NAME   Also give the agent this environment variable. Most are
                    left out, because they often hold keys and tokens.";

fn main() -> ExitCode {
    let options = match Options::parse(std::env::args_os().skip(1)) {
        Some(options) => options,
        None => {
            eprintln!("{USAGE}");
            return ExitCode::from(64);
        }
    };
    match launch(&options) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("security-island: {error:#}");
            ExitCode::FAILURE
        }
    }
}

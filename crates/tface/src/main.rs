//! `tface` — TreasureFace CLI entry point.
//!
//! W0 ships `--version` and `--help` with a clean exit; subcommands arrive
//! with the workstreams that back them (SPEC v3.0.3 §12.2).

use std::env;
use std::process::ExitCode;

const HELP: &str = "\
TreasureFace CLI (W0 stub)

Usage:
  tface [--help | -h | --version | -V]

Options:
  -h, --help     Print this help
  -V, --version  Print the tface version
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(text) => {
            eprintln!("{text}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(args: &[String]) -> Result<String, String> {
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help") => Ok(HELP.trim_end().to_string()),
        Some("-V" | "--version") => Ok(format!("tface {}", env!("CARGO_PKG_VERSION"))),
        Some(other) => Err(format!("unknown argument: {other}\n\n{}", HELP.trim_end())),
    }
}

#[cfg(test)]
mod tests {
    use super::dispatch;

    #[test]
    fn help_and_version_are_clean() {
        let none: Vec<String> = Vec::new();
        assert!(dispatch(&none).is_ok());
        assert!(
            dispatch(&["--help".to_string()])
                .unwrap()
                .contains("Usage:")
        );
        assert_eq!(dispatch(&["--version".to_string()]).unwrap(), "tface 0.1.0");
    }

    #[test]
    fn unknown_argument_is_an_error() {
        let err = dispatch(&["bogus".to_string()]).unwrap_err();
        assert!(err.contains("unknown argument: bogus"));
    }
}

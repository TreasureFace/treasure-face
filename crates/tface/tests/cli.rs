//! Integration checks for the `tface` CLI entry point.

use std::process::Command;

fn tface(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tface"))
        .args(args)
        .output()
        .expect("spawn tface")
}

#[test]
fn help_and_version_exit_zero() {
    for args in [&["--help"][..], &["-h"][..], &[][..]] {
        let out = tface(args);
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("Usage:"));
    }
    for args in [&["--version"][..], &["-V"][..]] {
        let out = tface(args);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "tface 0.1.0");
    }
}

#[test]
fn unknown_argument_exits_two() {
    let out = tface(&["bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown argument: bogus"));
}

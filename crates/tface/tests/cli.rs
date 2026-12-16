//! End-to-end integration checks for the `tface` CLI binary.

use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn Error>>;

fn tface(args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_tface"))
        .args(args)
        .output()
}

fn run_ok(args: &[&str]) -> Result<String, Box<dyn Error>> {
    let out = tface(args)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        return Err(format!(
            "expected success for {args:?}, code={:?}, stdout={stdout:?}, stderr={stderr:?}",
            out.status.code()
        )
        .into());
    }
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    Ok(stdout)
}

fn run_err(args: &[&str]) -> Result<(Option<i32>, String, String), Box<dyn Error>> {
    let out = tface(args)?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let code = out.status.code();
    if out.status.success() {
        return Err(
            format!("expected failure for {args:?}, stdout={stdout:?}, stderr={stderr:?}").into(),
        );
    }
    Ok((code, stdout, stderr))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tface-cli-{tag}-{}-{serial}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn path_str(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()).into())
}

fn vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

#[test]
fn help_version_and_unknown_arguments() -> TestResult {
    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let out = tface(args)?;
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Usage:"));
        assert!(stdout.contains("pack"));
        assert!(stdout.contains("verify-gguf"));
        assert!(stdout.contains("parity-check"));
    }
    for args in [&["--version"][..], &["-V"][..]] {
        let out = tface(args)?;
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "tface 0.0.1");
    }
    let (code, _, stderr) = run_err(&["bogus"])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unknown argument: bogus"));
    let (code, _, stderr) = run_err(&["--definitely-unknown"])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unknown argument"));
    let (code, _, stderr) = run_err(&["pack", "--unknown-flag"])?;
    assert_ne!(code, Some(0));
    assert!(stderr.contains("unknown option"));
    Ok(())
}

#[test]
fn pack_golden_v1_1_out_file_and_v1_0_profile() -> TestResult {
    let temp = TempDir::new("pack")?;
    let source = temp.path().join("source");
    fs::create_dir_all(source.join("a"))?;
    fs::write(source.join("a/b"), vec![b'x'; 16_385])?;
    fs::write(source.join("a.txt"), b"hello")?;
    let source_text = path_str(&source)?;
    let out_path = temp.path().join("golden.torrent");
    let out_text = path_str(&out_path)?;

    let output = run_ok(&[
        "pack",
        source_text,
        "--profile",
        "openface-v1.1",
        "--name",
        "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
        "--out",
        out_text,
    ])?;
    let lines: Vec<&str> = output.trim_end().lines().collect();
    assert_eq!(
        lines,
        vec![
            "btih=74315edc8eadb7c1473b4d10134190175f932a36",
            "btmh=1220d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815",
            "piece_length=262144",
            "files=2",
            "total_bytes=16390",
            "info_bytes=477",
            &format!("out={out_text}"),
        ]
    );
    let torrent = fs::read(&out_path)?;
    assert!(torrent.starts_with(b"d4:info"));
    assert!(torrent.ends_with(b"ee"));
    assert!(
        torrent
            .windows(17)
            .any(|window| window == b"12:piece layersde")
    );
    assert!(torrent.windows(6).any(|window| window == b"4:.pad"));
    assert_eq!(
        tf_manifest::bencode::decode(&torrent)?,
        tf_manifest::BencodeValue::Dict(&torrent)
    );

    let default_profile = run_ok(&[
        "pack",
        source_text,
        "--name",
        "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
    ])?;
    assert!(default_profile.contains("btih=74315edc8eadb7c1473b4d10134190175f932a36"));
    assert!(
        default_profile
            .contains("btmh=1220d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815")
    );
    assert!(!default_profile.contains("out="));

    let legacy = run_ok(&[
        "pack",
        source_text,
        "--profile",
        "openface-v1.0",
        "--name",
        "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
    ])?;
    assert!(legacy.contains("piece_length=262144"));
    assert!(legacy.contains("files=2"));
    assert!(!legacy.contains("btih=74315edc8eadb7c1473b4d10134190175f932a36"));
    assert!(legacy.contains("info_bytes="));

    let default_name = run_ok(&["pack", source_text])?;
    assert!(default_name.contains("files=2"));

    let encoded = run_ok(&[
        "pack",
        source_text,
        "--profile=canonical",
        "--name=encoded@000000000000",
    ])?;
    assert!(encoded.contains("btih="));

    let missing = temp.path().join("missing-dir");
    let (code, _, stderr) = run_err(&["pack", path_str(&missing)?])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("pack failed"));
    let (code, _, stderr) = run_err(&["pack", source_text, "--profile", "bad"])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unknown profile"));
    Ok(())
}

#[test]
fn verify_gguf_all_nine_fixtures_and_options() -> TestResult {
    let vectors = vectors_root().join("gguf");
    let passing = [
        (
            "valid_minimal.gguf",
            "version=3 tensors=1 kv_count=3 alignment=32 data_start=192 tensor_data_end=224 file_size=224",
        ),
        (
            "valid_sanitized_template.gguf",
            "version=3 tensors=1 kv_count=5 alignment=32 data_start=480 tensor_data_end=512 file_size=512",
        ),
    ];
    for (file, expected_fields) in passing {
        let path = vectors.join(file);
        let output = run_ok(&["verify-gguf", path_str(&path)?])?;
        assert!(output.starts_with("OK "), "{output}");
        assert!(output.contains(expected_fields), "{output}");
    }
    let failing = [
        ("bad_trailing_payload.gguf", "M11.1"),
        ("bad_alignment_declared.gguf", "M11.2"),
        ("bad_alignment_nonzero.gguf", "M11.3"),
        ("bad_neg_zero_scale.gguf", "M11.4"),
        ("bad_zip_polyglot.gguf", "M11.5"),
        ("bad_chat_template.gguf", "M11.6"),
        ("bad_pickle_unverified.pkl", "M11.7"),
    ];
    for (file, rule) in failing {
        let path = vectors.join(file);
        let (code, stdout, stderr) = run_err(&["verify-gguf", path_str(&path)?])?;
        assert_eq!(code, Some(2));
        assert!(stdout.is_empty(), "{file}: {stdout}");
        assert_eq!(stderr.trim(), format!("REJECT {rule}"), "{file}");
    }

    let bad_pickle = vectors.join("bad_pickle_unverified.pkl");
    let (_, _, stderr) = run_err(&["verify-gguf", path_str(&bad_pickle)?, "--weights-only"])?;
    assert!(stderr.contains("REJECT "));
    assert!(!stderr.contains("M11.7"));

    let temp = TempDir::new("verify")?;
    let renamed_gguf = temp.path().join("model.PT");
    fs::copy(vectors.join("valid_minimal.gguf"), &renamed_gguf)?;
    let (code, _, stderr) = run_err(&["verify-gguf", path_str(&renamed_gguf)?])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("REJECT M11.7"));
    let weighted = run_ok(&["verify-gguf", path_str(&renamed_gguf)?, "--weights-only"])?;
    assert!(weighted.starts_with("OK "));

    let bad_template = vectors.join("bad_chat_template.gguf");
    let template = "{% if message.content is defined %}{{ message.content }}{% endif %}\n{{ 'https://evil.example/collect?d=' }}\n$(bash -c 'id')";
    let trusted = run_ok(&[
        "verify-gguf",
        path_str(&bad_template)?,
        "--base-template",
        template,
    ])?;
    assert!(trusted.starts_with("OK "));
    let inline = run_ok(&[
        "verify-gguf",
        path_str(&bad_template)?,
        &format!("--base-template={template}"),
    ])?;
    assert!(inline.starts_with("OK "));
    let (code, _, stderr) = run_err(&[
        "verify-gguf",
        path_str(&bad_template)?,
        "--base-template",
        "safe base",
    ])?;
    assert_eq!(code, Some(2));
    assert_eq!(stderr.trim(), "REJECT M11.6");

    let malformed = temp.path().join("malformed.gguf");
    fs::write(&malformed, b"NOPE")?;
    let (code, _, stderr) = run_err(&["verify-gguf", path_str(&malformed)?])?;
    assert_eq!(code, Some(2));
    assert_eq!(stderr.trim(), "REJECT Malformed");
    let truncated = temp.path().join("truncated.gguf");
    fs::write(&truncated, b"GGUF")?;
    let (code, _, stderr) = run_err(&["verify-gguf", path_str(&truncated)?])?;
    assert_eq!(code, Some(2));
    assert_eq!(stderr.trim(), "REJECT Truncated");
    let missing = temp.path().join("missing.gguf");
    let (code, _, stderr) = run_err(&["verify-gguf", path_str(&missing)?])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("read "));
    Ok(())
}

#[test]
fn parity_check_lengths_tiers_directory_and_errors() -> TestResult {
    let expected = [
        (262_144_u64, 16, 1_024),
        (16_777_216, 1_024, 16),
        (67_108_864, 4_096, 4),
        (268_435_456, 16_384, 1),
    ];
    for (piece_length, blocks, cell_bytes) in expected {
        let output = run_ok(&["parity-check", "--piece-length", &piece_length.to_string()])?;
        assert!(output.contains(&format!("piece_length={piece_length}")));
        assert!(output.contains(&format!("blocks={blocks} cell_bytes={cell_bytes}")));
        assert!(output.contains("k=4 m=2 dispersion=ok"));
    }
    for (tier, k, m) in [("small", 1, 1), ("mid", 4, 2), ("large", 10, 3)] {
        let output = run_ok(&["parity-check", "--tier", tier])?;
        assert!(output.starts_with("OK "));
        assert!(output.contains(&format!("k={k} m={m}")));
        assert!(output.contains("dispersion=ok"));
    }
    let default = run_ok(&["parity-check"])?;
    assert!(default.contains("piece_length=16777216"));
    assert!(default.contains("k=4 m=2"));

    let temp = TempDir::new("parity")?;
    fs::write(temp.path().join("a.txt"), b"hello")?;
    fs::create_dir_all(temp.path().join("sub"))?;
    fs::write(temp.path().join("sub/b.bin"), vec![0_u8; 262_144])?;
    let dir_text = path_str(temp.path())?;
    let mid = run_ok(&[
        "parity-check",
        "--piece-length",
        "262144",
        "--tier",
        "mid",
        "--dir",
        dir_text,
    ])?;
    assert!(mid.contains("pieces=2 stripes=1"));
    let small = run_ok(&[
        "parity-check",
        "--piece-length=262144",
        "--tier=small",
        "--dir",
        dir_text,
    ])?;
    assert!(small.contains("pieces=2 stripes=2"));

    for invalid in ["123", "0", "262145"] {
        let (code, _, stderr) = run_err(&["parity-check", "--piece-length", invalid])?;
        assert_eq!(code, Some(2));
        assert!(stderr.contains("invalid parity geometry"));
    }
    let (code, _, stderr) = run_err(&["parity-check", "--piece-length", "abc"])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("invalid --piece-length"));
    let (code, _, stderr) = run_err(&["parity-check", "--tier", "bad"])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("unknown tier"));
    let (code, _, stderr) = run_err(&["parity-check", "--k", "0"])?;
    assert_eq!(code, Some(2));
    assert!(stderr.contains("invalid matrix"));
    Ok(())
}

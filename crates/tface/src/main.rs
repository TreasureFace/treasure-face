//! `tface` — TreasureFace pure-`std` command-line interface.
//!
//! Subcommands cover canonical hybrid packing (`pack`), the `M11` GGUF
//! structural gate (`verify-gguf`), `M14′`/`D45` parity checks
//! (`parity-check`), local scanning/classification (`scan`), probe schedule
//! and transcript verification (`probe`), dry-run settlement (`pay`), and
//! local cold-custody/rescue rehearsal (`lazarus`, `rescue`).
//! Argument parsing is hand-rolled in pure standard Rust.

use serde::Serialize;
use serde_json::Value;
use std::cmp::Ordering;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::slice::Iter;
use tf_manifest::{
    CauchyMatrix, FileSpan, GateOptions, GateRejection, PackedManifest, PackingProfile, Provenance,
    StripePlan, Tier, pack_directory, tier_shards, verify_artifact,
    verify_full_dispersion_geometry,
};

mod lazarus;
mod pay;
mod probe;
mod rescue;
mod scan;

const DEFAULT_PIECE_LENGTH: u64 = 16 * 1024 * 1024;
const LEAF_BYTES: u64 = 16_384;

const HELP: &str = "\
TreasureFace CLI

Usage:
  tface [--help | -h | --version | -V]
  tface pack <dir> [--profile canonical|openface-v1.0|openface-v1.1] [--name <name>] [--out <torrent_path>]
  tface verify-gguf <file> [--weights-only] [--base-template <text>]
  tface parity-check [--piece-length <bytes>] [--k <k>] [--m <m>] [--tier small|mid|large] [--dir <dir>]
  tface scan <dir> [--index <db_path>] [--classify <observations.json>]
  tface probe schedule --beacon <json> --manifest <json>
  tface probe verify-claim <json>
  tface probe verify-attestation <json>
  tface pay --claims <json> --facts <json> --policy <json> --xmr-rate-usd <decimal> [--network stagenet|testnet|mainnet] [--maintainers <json>] [--rpc <host:port>] [--dry-run]
  tface lazarus seal <dir> --name <name> --replica-a <dir> --replica-b <dir> --key-file <path> --state <json> [--erase-count <n>]
  tface lazarus restore --state <json> --source-dir <dir> --replica-a <dir> --replica-b <dir> --key-file <path> --staging-parent <dir>
  tface lazarus sla-check --events <json>
  tface rescue blob-hashes <dir> [--name <name>]
  tface rescue fetch-402 --manifest-dir <dir> [--name <name>] --file-index <n> --piece-index <n> --authority <host> --now <secs> --dry-run --loopback-http <127.0.0.1:port> (--lightning-preimage <hex> | --cashu-token <str>) --out <path>

Commands:
  pack          Pack a directory into a canonical hybrid v1+v2 manifest
  verify-gguf   Run the M11 seven-rule GGUF v3 structural gate
  parity-check  Validate M14' Cauchy parity geometry and optional D45 layout
  scan          Scan a local directory and optionally classify observations
  probe         Derive schedules or verify signed claims/attestations
  pay           Build a dry-run Monero batch (requires --dry-run)
  lazarus       Seal/restore D44 cold custody or replay M12 SLA events
  rescue        Compute flat Blossom blob hashes or rehearse BUD-07 fetch-402

Options:
  -h, --help     Print this help
  -V, --version  Print the tface version
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CliError {
    Usage(String),
    Runtime(String),
}

impl CliError {
    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    pub(crate) fn runtime(message: impl Into<String>) -> Self {
        Self::Runtime(message.into())
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) | Self::Runtime(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CliError {}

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

fn help_text() -> String {
    HELP.trim_end().to_string()
}

fn version_text() -> String {
    format!("tface {}", env!("CARGO_PKG_VERSION"))
}

fn dispatch(args: &[String]) -> Result<String, CliError> {
    let Some(command) = args.first().map(String::as_str) else {
        return Ok(help_text());
    };
    dispatch_command(command, &args[1..])
}

fn dispatch_command(command: &str, args: &[String]) -> Result<String, CliError> {
    match command {
        "pack" => pack_command(args),
        "verify-gguf" => verify_gguf_command(args),
        "parity-check" => parity_check_command(args),
        _ => dispatch_extension(command, args),
    }
}

fn dispatch_core(command: &str, args: &[String]) -> Option<Result<String, CliError>> {
    match command {
        "scan" => Some(scan::scan_command(args)),
        "probe" => Some(probe::probe_command(args)),
        "pay" => Some(pay::pay_command(args)),
        _ => None,
    }
}

fn dispatch_extension(command: &str, args: &[String]) -> Result<String, CliError> {
    if let Some(result) = dispatch_core(command, args) {
        return result;
    }
    dispatch_extension_tail(command, args)
}

fn dispatch_extension_tail(command: &str, args: &[String]) -> Result<String, CliError> {
    match command {
        "lazarus" => lazarus::lazarus_command(args),
        "rescue" => rescue::rescue_command(args),
        _ => dispatch_global(command),
    }
}

fn dispatch_global(command: &str) -> Result<String, CliError> {
    match command {
        "-h" | "--help" => Ok(help_text()),
        "-V" | "--version" => Ok(version_text()),
        other => Err(CliError::usage(format!(
            "unknown argument: {other}\n\n{}",
            HELP.trim_end()
        ))),
    }
}

pub(crate) fn split_option(arg: &str) -> Option<(&str, Option<&str>)> {
    let rest = arg.strip_prefix("--")?;
    match rest.split_once('=') {
        Some((name, value)) => Some((name, Some(value))),
        None => Some((rest, None)),
    }
}

pub(crate) fn option_value<'a>(
    iter: &mut Iter<'a, String>,
    inline: Option<&'a str>,
    name: &str,
) -> Result<&'a str, CliError> {
    if let Some(value) = inline {
        return Ok(value);
    }
    match iter.next() {
        Some(value) => Ok(value.as_str()),
        None => Err(CliError::usage(format!("missing value for --{name}"))),
    }
}

pub(crate) fn reject_inline(inline: Option<&str>, name: &str) -> Result<(), CliError> {
    if inline.is_some() {
        return Err(CliError::usage(format!("--{name} does not take a value")));
    }
    Ok(())
}

pub(crate) fn read_json_file(path: &str, label: &str) -> Result<Value, CliError> {
    let text = fs::read_to_string(path)
        .map_err(|error| CliError::runtime(format!("read {label} {path}: {error}")))?;
    serde_json::from_str(&text)
        .map_err(|error| CliError::runtime(format!("parse {label} {path}: {error}")))
}

pub(crate) fn format_json<T: Serialize>(value: &T) -> Result<String, CliError> {
    serde_json::to_string_pretty(value)
        .map_err(|error| CliError::runtime(format!("serialize output: {error}")))
}

fn parse_profile(value: &str) -> Result<PackingProfile, CliError> {
    match value {
        "canonical" | "openface-v1.1" => Ok(PackingProfile::CanonicalV1_1),
        "openface-v1.0" => Ok(PackingProfile::OpenFaceV1_0),
        other => Err(CliError::usage(format!("unknown profile: {other}"))),
    }
}

fn parse_tier(value: &str) -> Result<Tier, CliError> {
    match value {
        "small" => Ok(Tier::Small),
        "mid" => Ok(Tier::Mid),
        "large" => Ok(Tier::Large),
        other => Err(CliError::usage(format!("unknown tier: {other}"))),
    }
}

fn parse_u64(value: &str, name: &str) -> Result<u64, CliError> {
    value
        .parse::<u64>()
        .map_err(|_| CliError::usage(format!("invalid --{name}: {value}")))
}

fn parse_usize(value: &str, name: &str) -> Result<usize, CliError> {
    value
        .parse::<usize>()
        .map_err(|_| CliError::usage(format!("invalid --{name}: {value}")))
}

pub(crate) fn default_archive_name(dir: &str) -> String {
    if let Some(name) = Path::new(dir).file_name().and_then(|name| name.to_str())
        && !name.is_empty()
    {
        return name.to_owned();
    }
    "archive".to_owned()
}

fn put_bencode_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(bytes);
}

fn encode_torrent(manifest: &PackedManifest) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"d4:info");
    out.extend_from_slice(&manifest.info);
    put_bencode_bytes(&mut out, b"piece layers");
    out.push(b'd');
    for (root, layer) in &manifest.piece_layers {
        put_bencode_bytes(&mut out, root);
        put_bencode_bytes(&mut out, layer);
    }
    out.push(b'e');
    out.push(b'e');
    out
}

fn format_pack_summary(manifest: &PackedManifest, out: Option<&str>) -> String {
    let mut lines = [
        format!("btih={}", manifest.btih),
        format!("btmh={}", manifest.btmh),
        format!("piece_length={}", manifest.piece_length),
        format!("files={}", manifest.files.len()),
        format!("total_bytes={}", manifest.total_bytes),
        format!("info_bytes={}", manifest.info.len()),
    ]
    .to_vec();
    if let Some(path) = out {
        lines.push(format!("out={path}"));
    }
    lines.join("\n")
}

#[derive(Default)]
struct PackArgs {
    profile: Option<PackingProfile>,
    name: Option<String>,
    out: Option<String>,
    dir: Option<String>,
}

fn set_pack_positional(parsed: &mut PackArgs, arg: &str) -> Result<(), CliError> {
    if parsed.dir.is_some() {
        return Err(CliError::usage(format!("unexpected argument: {arg}")));
    }
    parsed.dir = Some(arg.to_owned());
    Ok(())
}

fn apply_pack_option<'a>(
    parsed: &mut PackArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    match option {
        "profile" => {
            let value = option_value(iter, inline, option)?;
            parsed.profile = Some(parse_profile(value)?);
        }
        "name" => {
            parsed.name = Some(option_value(iter, inline, option)?.to_owned());
        }
        "out" => {
            parsed.out = Some(option_value(iter, inline, option)?.to_owned());
        }
        _ => {
            return Err(CliError::usage(format!(
                "unknown option for pack: --{option}"
            )));
        }
    }
    Ok(())
}

fn parse_pack_args(args: &[String]) -> Result<PackArgs, CliError> {
    let mut parsed = PackArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            apply_pack_option(&mut parsed, option, inline, &mut iter)?;
        } else {
            set_pack_positional(&mut parsed, arg)?;
        }
    }
    Ok(parsed)
}

fn pack_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_pack_args(args)?;
    let dir = parsed
        .dir
        .ok_or_else(|| CliError::usage("pack: missing <dir>"))?;
    let profile = match parsed.profile {
        Some(value) => value,
        None => PackingProfile::CanonicalV1_1,
    };
    let name = match parsed.name {
        Some(value) => value,
        None => default_archive_name(&dir),
    };
    let manifest = pack_directory(profile, &name, Path::new(&dir))
        .map_err(|error| CliError::runtime(format!("pack failed: {error}")))?;
    if let Some(path) = &parsed.out {
        let bytes = encode_torrent(&manifest);
        fs::write(path, bytes)
            .map_err(|error| CliError::runtime(format!("write {path}: {error}")))?;
    }
    Ok(format_pack_summary(&manifest, parsed.out.as_deref()))
}

fn rejection_label(rejection: GateRejection) -> &'static str {
    match rejection.rule_code() {
        Some(code) => code,
        None if rejection == GateRejection::Truncated => "Truncated",
        None => "Malformed",
    }
}

fn format_gguf_ok(summary: &tf_manifest::GgufSummary) -> String {
    format!(
        "OK version={} tensors={} kv_count={} alignment={} data_start={} tensor_data_end={} file_size={}",
        summary.version,
        summary.tensor_count,
        summary.metadata_kv_count,
        summary.declared_alignment,
        summary.data_start,
        summary.tensor_data_end,
        summary.file_size
    )
}

#[derive(Default)]
struct VerifyArgs {
    file: Option<String>,
    weights_only: bool,
    base_template: Option<String>,
}

fn set_verify_positional(parsed: &mut VerifyArgs, arg: &str) -> Result<(), CliError> {
    if parsed.file.is_some() {
        return Err(CliError::usage(format!("unexpected argument: {arg}")));
    }
    parsed.file = Some(arg.to_owned());
    Ok(())
}

fn apply_verify_option<'a>(
    parsed: &mut VerifyArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    match option {
        "weights-only" => {
            reject_inline(inline, option)?;
            parsed.weights_only = true;
        }
        "base-template" => {
            parsed.base_template = Some(option_value(iter, inline, option)?.to_owned());
        }
        _ => {
            return Err(CliError::usage(format!(
                "unknown option for verify-gguf: --{option}"
            )));
        }
    }
    Ok(())
}

fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, CliError> {
    let mut parsed = VerifyArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            apply_verify_option(&mut parsed, option, inline, &mut iter)?;
        } else {
            set_verify_positional(&mut parsed, arg)?;
        }
    }
    Ok(parsed)
}

fn verify_gguf_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_verify_args(args)?;
    let file = parsed
        .file
        .ok_or_else(|| CliError::usage("verify-gguf: missing <file>"))?;
    let bytes =
        fs::read(&file).map_err(|error| CliError::runtime(format!("read {file}: {error}")))?;
    let options = GateOptions {
        base_chat_template: parsed.base_template.as_deref(),
        provenance: Provenance {
            weights_only: parsed.weights_only,
        },
    };
    match verify_artifact(&file, &bytes, &options) {
        Ok(summary) => Ok(format_gguf_ok(&summary)),
        Err(rejection) => Err(CliError::runtime(format!(
            "REJECT {}",
            rejection_label(rejection)
        ))),
    }
}

struct ParityArgs {
    piece_length: u64,
    k: Option<usize>,
    m: Option<usize>,
    tier: Option<Tier>,
    dir: Option<String>,
}

impl ParityArgs {
    fn new() -> Self {
        Self {
            piece_length: DEFAULT_PIECE_LENGTH,
            k: None,
            m: None,
            tier: None,
            dir: None,
        }
    }
}

fn apply_parity_schedule_option<'a>(
    parsed: &mut ParityArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<bool, CliError> {
    match option {
        "piece-length" => {
            let value = option_value(iter, inline, option)?;
            parsed.piece_length = parse_u64(value, option)?;
            Ok(true)
        }
        "tier" => {
            let value = option_value(iter, inline, option)?;
            parsed.tier = Some(parse_tier(value)?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn apply_parity_layout_option<'a>(
    parsed: &mut ParityArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<bool, CliError> {
    match option {
        "k" => {
            let value = option_value(iter, inline, option)?;
            parsed.k = Some(parse_usize(value, option)?);
            Ok(true)
        }
        "m" => {
            let value = option_value(iter, inline, option)?;
            parsed.m = Some(parse_usize(value, option)?);
            Ok(true)
        }
        "dir" => {
            parsed.dir = Some(option_value(iter, inline, option)?.to_owned());
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn apply_parity_option<'a>(
    parsed: &mut ParityArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    if apply_parity_schedule_option(parsed, option, inline, iter)? {
        return Ok(());
    }
    if apply_parity_layout_option(parsed, option, inline, iter)? {
        return Ok(());
    }
    Err(CliError::usage(format!(
        "unknown option for parity-check: --{option}"
    )))
}

fn parse_parity_args(args: &[String]) -> Result<ParityArgs, CliError> {
    let mut parsed = ParityArgs::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            apply_parity_option(&mut parsed, option, inline, &mut iter)?;
        } else {
            return Err(CliError::usage(format!("unexpected argument: {arg}")));
        }
    }
    Ok(parsed)
}

fn value_or<T>(value: Option<T>, fallback: T) -> T {
    match value {
        Some(value) => value,
        None => fallback,
    }
}

fn resolve_tier_and_shards(args: &ParityArgs) -> Result<(usize, usize), CliError> {
    let base_tier = value_or(args.tier, Tier::Mid);
    let (base_k, base_m) = tier_shards(base_tier);
    let k = value_or(args.k, base_k);
    let m = value_or(args.m, base_m);
    if args.tier.is_some() && (k, m) != (base_k, base_m) {
        return Err(CliError::usage("--tier conflicts with --k/--m"));
    }
    Ok((k, m))
}

fn tier_matching(k: usize, m: usize) -> Option<Tier> {
    [Tier::Small, Tier::Mid, Tier::Large]
        .into_iter()
        .find(|&tier| tier_shards(tier) == (k, m))
}

fn choose_plan_tier(tier: Option<Tier>, k: usize, m: usize) -> Result<Tier, CliError> {
    match tier {
        Some(value) => Ok(value),
        None => match tier_matching(k, m) {
            Some(value) => Ok(value),
            None => Err(CliError::usage(
                "--dir requires a tier-matching (--k, --m) pair",
            )),
        },
    }
}

fn compare_paths(left: &str, right: &str) -> Ordering {
    left.split('/').cmp(right.split('/'))
}

pub(crate) fn collect_directory_files(root: &Path) -> Result<Vec<(String, u64)>, CliError> {
    let mut files = Vec::new();
    walk_directory_files(root, Path::new(""), &mut files)?;
    files.sort_by(|left, right| compare_paths(&left.0, &right.0));
    Ok(files)
}

fn walk_directory_files(
    directory: &Path,
    prefix: &Path,
    files: &mut Vec<(String, u64)>,
) -> Result<(), CliError> {
    let entries = fs::read_dir(directory)
        .map_err(|error| CliError::runtime(format!("read dir {}: {error}", directory.display())))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            CliError::runtime(format!("read dir {}: {error}", directory.display()))
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            return Err(CliError::runtime("non-UTF-8 filename"));
        };
        let relative = if prefix.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            prefix.join(name)
        };
        let path = entry.path();
        let metadata = fs::metadata(&path)
            .map_err(|error| CliError::runtime(format!("metadata {}: {error}", path.display())))?;
        if metadata.is_dir() {
            walk_directory_files(&path, &relative, files)?;
        } else if metadata.is_file() {
            let Some(text) = relative.to_str() else {
                return Err(CliError::runtime("non-UTF-8 path"));
            };
            files.push((text.replace(std::path::MAIN_SEPARATOR, "/"), metadata.len()));
        }
    }
    Ok(())
}

fn build_parity_plan(
    args: &ParityArgs,
    piece_length: u64,
    k: usize,
    m: usize,
) -> Result<Option<(usize, usize)>, CliError> {
    let Some(directory) = args.dir.as_deref() else {
        return Ok(None);
    };
    let plan_tier = choose_plan_tier(args.tier, k, m)?;
    let files = collect_directory_files(Path::new(directory))?;
    let spans: Vec<FileSpan<'_>> = files
        .iter()
        .map(|(path, length)| FileSpan {
            path: path.as_str(),
            length: *length,
        })
        .collect();
    let plan = StripePlan::new(piece_length, plan_tier, &spans)
        .map_err(|error| CliError::runtime(format!("stripe plan failed: {error}")))?;
    Ok(Some((plan.piece_count(), plan.stripe_count())))
}

fn format_parity_ok(
    piece_length: u64,
    blocks: u64,
    cell_bytes: u64,
    k: usize,
    m: usize,
    plan: Option<(usize, usize)>,
) -> String {
    let mut text = format!(
        "OK piece_length={piece_length} blocks={blocks} cell_bytes={cell_bytes} k={k} m={m} dispersion=ok"
    );
    if let Some((pieces, stripes)) = plan {
        text.push_str(&format!(" pieces={pieces} stripes={stripes}"));
    }
    text
}

fn parity_check_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_parity_args(args)?;
    let (k, m) = resolve_tier_and_shards(&parsed)?;
    let matrix = CauchyMatrix::new(k, m)
        .map_err(|error| CliError::runtime(format!("invalid matrix: {error}")))?;
    verify_full_dispersion_geometry(parsed.piece_length, &matrix)
        .map_err(|error| CliError::runtime(format!("invalid parity geometry: {error}")))?;
    let blocks = parsed.piece_length / LEAF_BYTES;
    let cell_bytes = LEAF_BYTES / blocks;
    let plan = build_parity_plan(&parsed, parsed.piece_length, k, m)?;
    Ok(format_parity_ok(
        parsed.piece_length,
        blocks,
        cell_bytes,
        k,
        m,
        plan,
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        CliError, DEFAULT_PIECE_LENGTH, HELP, collect_directory_files, default_archive_name,
        dispatch, encode_torrent, format_gguf_ok, format_pack_summary, option_value, parse_profile,
        parse_tier, parse_u64, parse_usize, reject_inline, rejection_label, split_option,
        tier_matching, verify_gguf_command,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tf_manifest::packer::pack_entries;
    use tf_manifest::{
        Entry, GateRejection, GgufSummary, PackedFile, PackedManifest, PackingProfile, Tier,
    };

    trait OsWrite {
        type Output;

        fn os_write(self) -> Self::Output;
    }

    impl<T, E: std::fmt::Debug> OsWrite for Result<T, E> {
        type Output = T;

        fn os_write(self) -> T {
            match self {
                Ok(value) => value,
                Err(error) => panic!("filesystem setup failed: {error:?}"),
            }
        }
    }

    impl<T> OsWrite for Option<T> {
        type Output = T;

        fn os_write(self) -> T {
            match self {
                Some(value) => value,
                None => panic!("expected Some value"),
            }
        }
    }

    fn ok<T>(result: Result<T, CliError>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected ok, got {error}"),
        }
    }

    fn err(result: Result<String, CliError>) -> String {
        match result {
            Err(error) => error.to_string(),
            Ok(value) => panic!("expected error, got {value}"),
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|value| (*value).to_owned()).collect()
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("tface-{tag}-{}-{serial}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).os_write();
            Self { path }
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

    fn fake_manifest() -> PackedManifest {
        PackedManifest {
            info: b"de".to_vec(),
            piece_layers: BTreeMap::from([([0xab_u8; 32], vec![1, 2, 3])]),
            btih: "btih".to_string(),
            btmh: "btmh".to_string(),
            piece_length: 262_144,
            total_bytes: 3,
            files: vec![PackedFile {
                path: "a".to_string(),
                length: 3,
                sha256: [0_u8; 32],
                pieces_root: None,
            }],
        }
    }

    #[test]
    fn top_level_help_version_and_errors_work() {
        assert!(ok(dispatch(&[])).contains("Usage:"));
        assert!(ok(dispatch(&strings(&["--help"]))).contains("Usage:"));
        assert!(ok(dispatch(&strings(&["-h"]))).contains("Usage:"));
        assert_eq!(ok(dispatch(&strings(&["--version"]))), "tface 0.0.1");
        assert_eq!(ok(dispatch(&strings(&["-V"]))), "tface 0.0.1");
        let error = err(dispatch(&strings(&["bogus"])));
        assert!(error.contains("unknown argument: bogus"));
        assert!(error.contains("Usage:"));
        assert_eq!(HELP.matches("Usage:").count(), 1);
    }

    #[test]
    fn option_and_value_helpers_cover_forms_and_errors() {
        assert_eq!(split_option("--flag"), Some(("flag", None)));
        assert_eq!(split_option("--key=value"), Some(("key", Some("value"))));
        assert_eq!(split_option("--key=a=b"), Some(("key", Some("a=b"))));
        assert_eq!(split_option("-x"), None);
        assert_eq!(split_option("plain"), None);
        let args = strings(&["--name", "value"]);
        let mut iter = args.iter();
        let first = iter.next().os_write();
        assert_eq!(split_option(first), Some(("name", None)));
        assert_eq!(ok(option_value(&mut iter, None, "name")), "value");
        let mut iter = args.iter();
        assert_eq!(
            ok(option_value(&mut iter, Some("inline"), "name")),
            "inline"
        );
        let empty = strings(&[]);
        let mut iter = empty.iter();
        assert!(option_value(&mut iter, None, "missing").is_err());
        assert_eq!(reject_inline(None, "flag"), Ok(()));
        assert_eq!(
            reject_inline(Some("x"), "flag"),
            Err(CliError::usage("--flag does not take a value"))
        );
        assert_eq!(
            parse_profile("canonical"),
            Ok(PackingProfile::CanonicalV1_1)
        );
        assert_eq!(
            parse_profile("openface-v1.1"),
            Ok(PackingProfile::CanonicalV1_1)
        );
        assert_eq!(
            parse_profile("openface-v1.0"),
            Ok(PackingProfile::OpenFaceV1_0)
        );
        assert!(parse_profile("bad").is_err());
        assert_eq!(parse_tier("small"), Ok(Tier::Small));
        assert_eq!(parse_tier("mid"), Ok(Tier::Mid));
        assert_eq!(parse_tier("large"), Ok(Tier::Large));
        assert!(parse_tier("huge").is_err());
        assert_eq!(parse_u64("42", "piece-length"), Ok(42));
        assert!(parse_u64("nope", "piece-length").is_err());
        assert_eq!(parse_usize("4", "k"), Ok(4));
        assert!(parse_usize("-1", "k").is_err());
        assert_eq!(default_archive_name("a/b/"), "b");
        assert_eq!(default_archive_name("/"), "archive");
        assert_eq!(default_archive_name("."), "archive");
        assert_eq!(tier_matching(1, 1), Some(Tier::Small));
        assert_eq!(tier_matching(4, 2), Some(Tier::Mid));
        assert_eq!(tier_matching(10, 3), Some(Tier::Large));
        assert_eq!(tier_matching(2, 2), None);
        let error = CliError::runtime("oops");
        assert_eq!(error.to_string(), "oops");
        let _: &dyn std::error::Error = &error;
        let _ = format!("{error:?}");
    }

    #[test]
    fn torrent_encoding_and_summary_have_canonical_shape() {
        let manifest = fake_manifest();
        let torrent = encode_torrent(&manifest);
        let expected = {
            let mut bytes = b"d4:infode12:piece layersd32:".to_vec();
            bytes.extend_from_slice(&[0xab_u8; 32]);
            bytes.extend_from_slice(b"3:\x01\x02\x03ee");
            bytes
        };
        assert_eq!(torrent, expected);
        let no_layers = PackedManifest {
            piece_layers: BTreeMap::new(),
            ..fake_manifest()
        };
        assert_eq!(encode_torrent(&no_layers), b"d4:infode12:piece layersdee");
        let summary = format_pack_summary(&manifest, Some("out.torrent"));
        assert!(summary.contains("btih=btih"));
        assert!(summary.contains("btmh=btmh"));
        assert!(summary.contains("piece_length=262144"));
        assert!(summary.contains("files=1"));
        assert!(summary.contains("total_bytes=3"));
        assert!(summary.contains("info_bytes=2"));
        assert!(summary.contains("out=out.torrent"));
        assert!(!format_pack_summary(&manifest, None).contains("out="));
    }

    #[test]
    fn pack_command_packs_default_profile_name_and_out() {
        let temp = TempDir::new("pack");
        let root = temp.path();
        let source = root.join("src");
        fs::create_dir_all(source.join("a")).os_write();
        fs::write(source.join("a/b"), vec![b'x'; 16_385]).os_write();
        fs::write(source.join("a.txt"), b"hello").os_write();
        let source_text = source.to_str().os_write();
        let out = root.join("out.torrent");
        let out_text = out.to_str().os_write();
        let args = strings(&[
            "pack",
            source_text,
            "--profile=canonical",
            "--name",
            "unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0",
            "--out",
            out_text,
        ]);
        let result = ok(dispatch(&args));
        assert!(result.contains("btih=74315edc8eadb7c1473b4d10134190175f932a36"));
        assert!(
            result.contains(
                "btmh=1220d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815"
            )
        );
        assert!(result.contains("info_bytes=477"));
        assert!(result.contains(&format!("out={out_text}")));
        let written = fs::read(&out).os_write();
        assert!(written.starts_with(b"d4:info"));
        assert!(written.ends_with(b"ee"));
        assert_eq!(
            tf_manifest::bencode::decode(&written),
            Ok(tf_manifest::BencodeValue::Dict(&written))
        );

        let legacy_out = root.join("legacy.torrent");
        let legacy = ok(dispatch(&strings(&[
            "pack",
            source_text,
            "--profile",
            "openface-v1.0",
            "--name",
            "legacy@000000000000",
            "--out",
            legacy_out.to_str().os_write(),
        ])));
        assert!(legacy.contains("btih="));
        assert!(legacy.contains("files=2"));
        assert!(fs::metadata(&legacy_out).os_write().len() > 0);

        let default_name = ok(dispatch(&strings(&[
            "pack",
            source_text,
            "--profile",
            "openface-v1.1",
        ])));
        assert!(default_name.contains("files=2"));

        let encoded_name = ok(dispatch(&strings(&[
            "pack",
            source_text,
            "--profile",
            "openface-v1.1",
            "--name=encoded@000000000000",
        ])));
        assert!(encoded_name.contains("btih="));
    }

    #[test]
    fn pack_command_reports_usage_runtime_and_write_errors() {
        assert!(err(dispatch(&strings(&["pack"]))).contains("missing <dir>"));
        assert!(err(dispatch(&strings(&["pack", "a", "b"]))).contains("unexpected argument"));
        assert!(err(dispatch(&strings(&["pack", "a", "--profile"]))).contains("missing value"));
        assert!(
            err(dispatch(&strings(&["pack", "a", "--profile", "bad"]))).contains("unknown profile")
        );
        assert!(err(dispatch(&strings(&["pack", "a", "--bogus"]))).contains("unknown option"));
        assert!(err(dispatch(&strings(&["pack", "a", "--name"]))).contains("missing value"));
        assert!(err(dispatch(&strings(&["pack", "a", "--out"]))).contains("missing value"));
        let missing = TempDir::new("missing").path().join("nope");
        let missing_text = missing.to_str().os_write();
        assert!(err(dispatch(&strings(&["pack", missing_text]))).contains("pack failed"));
        let temp = TempDir::new("pack-out-error");
        fs::write(temp.path().join("f"), b"x").os_write();
        let bad_out = temp.path().join("missing-dir/out.torrent");
        let bad_out_text = bad_out.to_str().os_write();
        let result = dispatch(&strings(&[
            "pack",
            temp.path().to_str().os_write(),
            "--out",
            bad_out_text,
        ]));
        assert!(err(result).contains("write "));
        let empty = TempDir::new("pack-empty");
        assert!(
            err(dispatch(&strings(&[
                "pack",
                empty.path().to_str().os_write()
            ])))
            .contains("pack failed")
        );
    }

    #[test]
    fn verify_gguf_command_handles_local_inputs_and_options() {
        // All nine workspace fixtures run through the binary in tests/cli.rs.
        // Use a standalone, tensor-free v3 header for the packaged unit test.
        let temp = TempDir::new("gguf");
        let path = temp.path().join("model.bin");
        let mut header = [0_u8; 32];
        header[..4].copy_from_slice(b"GGUF");
        header[4..8].copy_from_slice(&3_u32.to_le_bytes());
        fs::write(&path, header).os_write();
        let name = path.to_str().os_write();
        assert_eq!(
            err(dispatch(&strings(&["verify-gguf", name]))),
            "REJECT M11.7"
        );
        let summary = ok(dispatch(&strings(&["verify-gguf", name, "--weights-only"])));
        assert_eq!(
            summary,
            "OK version=3 tensors=0 kv_count=0 alignment=32 data_start=32 tensor_data_end=32 file_size=32"
        );

        let malformed_path = temp.path().join("bad.gguf");
        fs::write(&malformed_path, b"NOPE").os_write();
        assert!(
            err(dispatch(&strings(&[
                "verify-gguf",
                malformed_path.to_str().os_write(),
            ])))
            .contains("REJECT Malformed")
        );
        let truncated_path = temp.path().join("short.gguf");
        fs::write(&truncated_path, b"GGUF").os_write();
        assert!(
            err(dispatch(&strings(&[
                "verify-gguf",
                truncated_path.to_str().os_write(),
            ])))
            .contains("REJECT Truncated")
        );
        assert_eq!(rejection_label(GateRejection::Malformed), "Malformed");
        assert_eq!(rejection_label(GateRejection::Truncated), "Truncated");
        assert_eq!(
            format_gguf_ok(&GgufSummary {
                version: 3,
                tensor_count: 1,
                metadata_kv_count: 2,
                declared_alignment: 32,
                padding_bytes: 1,
                data_start: 2,
                tensor_data_end: 3,
                file_size: 3,
            }),
            "OK version=3 tensors=1 kv_count=2 alignment=32 data_start=2 tensor_data_end=3 file_size=3"
        );
    }

    #[test]
    fn verify_gguf_command_reports_usage_and_io_errors() {
        assert!(err(dispatch(&strings(&["verify-gguf"]))).contains("missing <file>"));
        assert!(
            err(dispatch(&strings(&["verify-gguf", "a", "b"]))).contains("unexpected argument")
        );
        assert!(
            err(dispatch(&strings(&["verify-gguf", "a", "--base-template"])))
                .contains("missing value")
        );
        assert!(
            err(dispatch(&strings(&[
                "verify-gguf",
                "a",
                "--weights-only=1"
            ])))
            .contains("does not take a value")
        );
        assert!(
            err(dispatch(&strings(&["verify-gguf", "a", "--bogus"]))).contains("unknown option")
        );
        let missing = TempDir::new("verify-missing").path().join("nope.gguf");
        assert!(
            err(dispatch(&strings(&[
                "verify-gguf",
                missing.to_str().os_write()
            ])))
            .contains("read ")
        );
        let temp = TempDir::new("verify-directory");
        let dir_text = temp.path().to_str().os_write();
        assert!(err(verify_gguf_command(&strings(&[dir_text]))).contains("read "));
    }

    #[test]
    fn parity_check_command_handles_all_tiers_lengths_and_dirs() {
        let default = ok(dispatch(&strings(&["parity-check"])));
        assert_eq!(
            default,
            format!(
                "OK piece_length={DEFAULT_PIECE_LENGTH} blocks=1024 cell_bytes=16 k=4 m=2 dispersion=ok"
            )
        );
        for length in [262_144_u64, 16_777_216, 67_108_864, 268_435_456] {
            let text = ok(dispatch(&strings(&[
                "parity-check",
                "--piece-length",
                &length.to_string(),
            ])));
            assert!(text.contains(&format!("piece_length={length}")));
            assert!(text.contains("dispersion=ok"));
        }
        for (tier, k, m) in [("small", 1, 1), ("mid", 4, 2), ("large", 10, 3)] {
            let text = ok(dispatch(&strings(&[
                "parity-check",
                "--tier",
                tier,
                "--piece-length=262144",
            ])));
            assert!(text.contains(&format!("k={k} m={m}")));
            let matching = ok(dispatch(&strings(&[
                "parity-check",
                "--k",
                &k.to_string(),
                "--m",
                &m.to_string(),
            ])));
            assert!(matching.contains(&format!("k={k} m={m}")));
        }
        let custom = ok(dispatch(&strings(&[
            "parity-check",
            "--k",
            "5",
            "--m",
            "2",
        ])));
        assert!(custom.contains("k=5 m=2"));
        let temp = TempDir::new("parity-dir");
        fs::create_dir_all(temp.path().join("sub")).os_write();
        fs::write(temp.path().join("a.txt"), b"hello").os_write();
        fs::write(temp.path().join("sub/b.bin"), vec![0_u8; 262_144]).os_write();
        let dir_text = temp.path().to_str().os_write();
        let dir_result = ok(dispatch(&strings(&[
            "parity-check",
            "--piece-length",
            "262144",
            "--tier",
            "mid",
            "--dir",
            dir_text,
        ])));
        assert!(dir_result.contains("pieces=2 stripes=1"));
        let dir_large = ok(dispatch(&strings(&[
            "parity-check",
            "--piece-length",
            "262144",
            "--tier",
            "large",
            "--dir",
            dir_text,
        ])));
        assert!(dir_large.contains("pieces=2 stripes=1"));
        let dir_implicit = ok(dispatch(&strings(&[
            "parity-check",
            "--piece-length",
            "262144",
            "--k",
            "4",
            "--m",
            "2",
            "--dir",
            dir_text,
        ])));
        assert!(dir_implicit.contains("pieces=2 stripes=1"));
        let nested_files = ok(collect_directory_files(temp.path()));
        assert_eq!(nested_files.len(), 2);
        assert_eq!(nested_files[0].0, "a.txt");
        assert_eq!(nested_files[1].0, "sub/b.bin");
        let empty = TempDir::new("parity-empty");
        let empty_result = ok(dispatch(&strings(&[
            "parity-check",
            "--dir",
            empty.path().to_str().os_write(),
        ])));
        assert!(empty_result.contains("pieces=0 stripes=0"));
    }

    #[test]
    fn parity_check_command_reports_invalid_arguments_and_geometry() {
        assert!(
            err(dispatch(&strings(&["parity-check", "extra"]))).contains("unexpected argument")
        );
        assert!(
            err(dispatch(&strings(&["parity-check", "--piece-length"]))).contains("missing value")
        );
        assert!(
            err(dispatch(&strings(&[
                "parity-check",
                "--piece-length",
                "abc"
            ])))
            .contains("invalid --piece-length")
        );
        assert!(
            err(dispatch(&strings(&[
                "parity-check",
                "--piece-length",
                "123"
            ])))
            .contains("invalid parity geometry")
        );
        assert!(
            err(dispatch(&strings(&["parity-check", "--piece-length", "0"])))
                .contains("invalid parity geometry")
        );
        assert!(err(dispatch(&strings(&["parity-check", "--k", "0"]))).contains("invalid matrix"));
        assert!(
            err(dispatch(&strings(&["parity-check", "--k", "300"]))).contains("invalid matrix")
        );
        assert!(err(dispatch(&strings(&["parity-check", "--m", "x"]))).contains("invalid --m"));
        assert!(
            err(dispatch(&strings(&["parity-check", "--tier", "bad"]))).contains("unknown tier")
        );
        assert!(
            err(dispatch(&strings(&[
                "parity-check",
                "--tier",
                "small",
                "--k",
                "4"
            ])))
            .contains("conflicts")
        );
        assert!(err(dispatch(&strings(&["parity-check", "--bogus"]))).contains("unknown option"));
        assert!(
            err(dispatch(&strings(&[
                "parity-check",
                "--dir",
                "a",
                "--k",
                "5",
                "--m",
                "2"
            ])))
            .contains("tier-matching")
        );
        let missing = TempDir::new("parity-missing").path().join("nope");
        assert!(
            err(dispatch(&strings(&[
                "parity-check",
                "--dir",
                missing.to_str().os_write()
            ])))
            .contains("read dir")
        );
        assert!(
            err(dispatch(&strings(&[
                "parity-check",
                "--dir",
                "x",
                "--k",
                "5"
            ])))
            .contains("tier-matching")
        );
    }

    #[test]
    fn w6_subcommands_dispatch_help_and_usage_errors() {
        let help = ok(dispatch(&strings(&["--help"])));
        assert!(help.contains("tface scan <dir>"));
        assert!(help.contains("tface probe schedule"));
        assert!(help.contains("tface pay --claims"));
        assert!(help.contains("tface lazarus seal"));
        assert!(help.contains("tface rescue blob-hashes"));
        assert!(err(dispatch(&strings(&["scan"]))).contains("missing <dir>"));
        assert!(err(dispatch(&strings(&["probe"]))).contains("missing subcommand"));
        assert!(err(dispatch(&strings(&["pay"]))).contains("pay requires --dry-run"));
        assert!(err(dispatch(&strings(&["lazarus"]))).contains("missing subcommand"));
        assert!(err(dispatch(&strings(&["rescue"]))).contains("missing subcommand"));
        assert!(err(dispatch(&strings(&["unknown"]))).contains("unknown argument"));
    }

    #[test]
    fn pack_entries_reexport_and_summary_helpers_are_used() {
        let packed = match pack_entries(
            PackingProfile::CanonicalV1_1,
            "reexport@000000000000",
            &[Entry {
                path: "a.txt",
                data: b"hello",
            }],
        ) {
            Ok(value) => value,
            Err(error) => panic!("pack failed: {error:?}"),
        };
        assert_eq!(packed.files.len(), 1);
        assert!(format_pack_summary(&packed, None).starts_with("btih="));
    }
}

//! `tface rescue` — pure-`std` Blossom BUD-01/BUD-07 rescue rehearsal commands.

use crate::{CliError, format_json, option_value, reject_inline, split_option};
use serde::Serialize;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::slice::Iter;
use std::time::Duration;
use tf_manifest::{
    CauchyMatrix, FileSpan, PackedManifest, PackingProfile, StripePlan, encode_stripe,
    pack_directory, parity_piece_root, read_padded_piece, tier_for_bytes,
};
use tf_rescue::{
    Piece,
    download::{Authority, Proof, Request, Response, fetch},
    file_pieces,
};

const BLOB_SCHEMA: &str = "treasureface.rescue.blob-hashes.v1";
const FETCH_SCHEMA: &str = "treasureface.rescue.fetch-402.v1";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_HEAD_MARGIN: u64 = 65_536;

pub(crate) fn rescue_command(args: &[String]) -> Result<String, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "rescue: missing subcommand (blob-hashes|fetch-402)",
        ));
    };
    match subcommand.as_str() {
        "blob-hashes" => blob_hashes_command(rest),
        "fetch-402" => fetch_402_command(rest),
        other => Err(CliError::usage(format!(
            "unknown rescue subcommand: {other}"
        ))),
    }
}

#[derive(Default)]
struct BlobArgs {
    dir: Option<String>,
    name: Option<String>,
}

fn parse_blob_args(args: &[String]) -> Result<BlobArgs, CliError> {
    let mut parsed = BlobArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            match option {
                "name" => parsed.name = Some(option_value(&mut iter, inline, option)?.to_owned()),
                _ => {
                    return Err(CliError::usage(format!(
                        "unknown option for rescue blob-hashes: --{option}"
                    )));
                }
            }
        } else if parsed.dir.is_some() {
            return Err(CliError::usage(format!(
                "rescue blob-hashes: unexpected argument: {arg}"
            )));
        } else {
            parsed.dir = Some(arg.clone());
        }
    }
    Ok(parsed)
}

#[derive(Default)]
struct FetchArgs {
    manifest_dir: Option<String>,
    name: Option<String>,
    file_index: Option<usize>,
    piece_index: Option<usize>,
    authority: Option<String>,
    now: Option<u64>,
    dry_run: bool,
    loopback_http: Option<String>,
    lightning_preimage: Option<String>,
    cashu_token: Option<String>,
    out: Option<String>,
}

struct FetchRequest {
    manifest_dir: String,
    name: String,
    file_index: usize,
    piece_index: usize,
    authority: Authority,
    now: Duration,
    loopback: SocketAddr,
    proof: ProofChoice,
    out: String,
}

enum ProofChoice {
    Lightning([u8; 32]),
    Cashu(String),
}

#[derive(Serialize)]
struct BlobHashesOutput {
    schema: &'static str,
    name: String,
    btih: String,
    btmh: String,
    piece_length: u64,
    real_blob_hashes: usize,
    parity_blob_hashes: usize,
    blob_hashes: Vec<String>,
}

#[derive(Serialize)]
struct FetchOutput {
    schema: &'static str,
    authority: String,
    loopback_http: String,
    file_index: usize,
    piece_index: usize,
    blob_hash: String,
    bytes: usize,
    out: String,
    verified: bool,
}

fn parse_fetch_args(args: &[String]) -> Result<FetchArgs, CliError> {
    let mut parsed = FetchArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some((option, inline)) = split_option(arg) else {
            return Err(CliError::usage(format!(
                "rescue fetch-402: unexpected argument: {arg}"
            )));
        };
        if option == "dry-run" {
            reject_inline(inline, option)?;
            parsed.dry_run = true;
            continue;
        }
        apply_fetch_option(&mut parsed, option, inline, &mut iter)?;
    }
    Ok(parsed)
}

fn fetch_slot_first<'a>(parsed: &'a mut FetchArgs, option: &str) -> Option<&'a mut Option<String>> {
    match option {
        "manifest-dir" => Some(&mut parsed.manifest_dir),
        "name" => Some(&mut parsed.name),
        "authority" => Some(&mut parsed.authority),
        "loopback-http" => Some(&mut parsed.loopback_http),
        _ => None,
    }
}

fn fetch_slot_tail<'a>(parsed: &'a mut FetchArgs, option: &str) -> Option<&'a mut Option<String>> {
    match option {
        "lightning-preimage" => Some(&mut parsed.lightning_preimage),
        "cashu-token" => Some(&mut parsed.cashu_token),
        "out" => Some(&mut parsed.out),
        _ => None,
    }
}

fn preserve_fetch_numeric(
    parsed: &mut FetchArgs,
    option: &str,
    value: &str,
) -> Result<bool, CliError> {
    match option {
        "file-index" => {
            parsed.file_index = Some(parse_usize(value, option)?);
            Ok(true)
        }
        "piece-index" => {
            parsed.piece_index = Some(parse_usize(value, option)?);
            Ok(true)
        }
        "now" => {
            parsed.now =
                Some(value.parse::<u64>().map_err(|error| {
                    CliError::usage(format!("invalid --now: {value}: {error}"))
                })?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn apply_fetch_option<'a>(
    parsed: &mut FetchArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    let value = option_value(iter, inline, option)?;
    if let Some(slot) = fetch_slot_first(parsed, option) {
        *slot = Some(value.to_owned());
        return Ok(());
    }
    if let Some(slot) = fetch_slot_tail(parsed, option) {
        *slot = Some(value.to_owned());
        return Ok(());
    }
    if preserve_fetch_numeric(parsed, option, value)? {
        return Ok(());
    }
    Err(CliError::usage(format!(
        "unknown option for rescue fetch-402: --{option}"
    )))
}

fn parse_usize(value: &str, name: &str) -> Result<usize, CliError> {
    value
        .parse::<usize>()
        .map_err(|error| CliError::usage(format!("invalid --{name}: {value}: {error}")))
}

fn usize_from(value: u64, label: &str) -> Result<usize, CliError> {
    usize::try_from(value)
        .map_err(|error| CliError::runtime(format!("{label} exceeds platform size: {error}")))
}

fn validate_loopback(value: &str) -> Result<SocketAddr, CliError> {
    let address = value
        .parse::<SocketAddr>()
        .map_err(|error| CliError::usage(format!("invalid --loopback-http: {value}: {error}")))?;
    let allowed = matches!(
        address.ip(),
        IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST
    ) || matches!(
        address.ip(),
        IpAddr::V6(ip) if ip == Ipv6Addr::LOCALHOST
    );
    if !allowed {
        return Err(CliError::usage(
            "--loopback-http must be 127.0.0.1 or [::1]",
        ));
    }
    Ok(address)
}

fn required<'a>(value: Option<&'a str>, message: &str) -> Result<&'a str, CliError> {
    value.ok_or_else(|| CliError::usage(message))
}

fn validate_fetch_args(parsed: FetchArgs) -> Result<FetchRequest, CliError> {
    if !parsed.dry_run {
        return Err(CliError::usage("rescue fetch-402 requires --dry-run"));
    }
    let manifest_dir = required(
        parsed.manifest_dir.as_deref(),
        "rescue fetch-402: missing --manifest-dir",
    )?
    .to_owned();
    let name = parsed
        .name
        .unwrap_or_else(|| crate::default_archive_name(&manifest_dir));
    let file_index = parsed
        .file_index
        .ok_or_else(|| CliError::usage("rescue fetch-402: missing --file-index"))?;
    let piece_index = parsed
        .piece_index
        .ok_or_else(|| CliError::usage("rescue fetch-402: missing --piece-index"))?;
    let authority_text = required(
        parsed.authority.as_deref(),
        "rescue fetch-402: missing --authority",
    )?;
    let authority = authority_text.parse::<Authority>().map_err(|error| {
        CliError::usage(format!("invalid --authority: {authority_text}: {error}"))
    })?;
    let now_secs = parsed
        .now
        .ok_or_else(|| CliError::usage("rescue fetch-402: missing --now"))?;
    let loopback_text = required(
        parsed.loopback_http.as_deref(),
        "rescue fetch-402 requires --loopback-http",
    )?;
    let loopback = validate_loopback(loopback_text)?;
    let out = required(parsed.out.as_deref(), "rescue fetch-402: missing --out")?.to_owned();
    let proof = match (
        parsed.lightning_preimage.as_deref(),
        parsed.cashu_token.as_deref(),
    ) {
        (Some(hex), None) => {
            ProofChoice::Lightning(crate::lazarus::decode_hex::<32>(hex, "lightning preimage")?)
        }
        (None, Some(token)) => ProofChoice::Cashu(token.to_owned()),
        (Some(_), Some(_)) | (None, None) => {
            return Err(CliError::usage(
                "rescue fetch-402 requires exactly one of --lightning-preimage or --cashu-token",
            ));
        }
    };
    Ok(FetchRequest {
        manifest_dir,
        name,
        file_index,
        piece_index,
        authority,
        now: Duration::from_secs(now_secs),
        loopback,
        proof,
        out,
    })
}

fn pack_source(name: &str, dir: &str) -> Result<PackedManifest, CliError> {
    pack_directory(PackingProfile::CanonicalV1_1, name, Path::new(dir))
        .map_err(|error| CliError::runtime(format!("pack {dir}: {error}")))
}

fn load_file_bytes(dir: &str, manifest: &PackedManifest) -> Result<Vec<Vec<u8>>, CliError> {
    let root = Path::new(dir);
    manifest
        .files
        .iter()
        .map(|file| {
            fs::read(root.join(&file.path)).map_err(|error| {
                CliError::runtime(format!("read source file {}/{}: {error}", dir, file.path))
            })
        })
        .collect()
}

fn file_index_for_path(manifest: &PackedManifest, path: &str) -> Result<usize, CliError> {
    manifest
        .files
        .iter()
        .position(|file| file.path == path)
        .ok_or_else(|| CliError::runtime(format!("missing manifest file {path}")))
}

fn plan_for(manifest: &PackedManifest) -> Result<StripePlan, CliError> {
    let spans: Vec<FileSpan<'_>> = manifest
        .files
        .iter()
        .map(|file| FileSpan {
            path: &file.path,
            length: file.length,
        })
        .collect();
    StripePlan::new(
        manifest.piece_length,
        tier_for_bytes(manifest.total_bytes),
        &spans,
    )
    .map_err(|error| CliError::runtime(format!("stripe plan: {error}")))
}

fn padded_pieces(
    plan: &StripePlan,
    manifest: &PackedManifest,
    files: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, CliError> {
    plan.pieces()
        .iter()
        .map(|piece| {
            let file_index = file_index_for_path(manifest, &piece.file_path)?;
            let data = files
                .get(file_index)
                .ok_or_else(|| CliError::runtime(format!("missing bytes for file {file_index}")))?;
            read_padded_piece(data, piece.file_offset, plan.piece_length())
                .map_err(|error| CliError::runtime(format!("read padded piece: {error}")))
        })
        .collect()
}

fn encode_stripe_parities(
    plan: &StripePlan,
    matrix: &CauchyMatrix,
    padded: &[Vec<u8>],
) -> Result<Vec<Vec<Vec<u8>>>, CliError> {
    let zero = vec![0_u8; usize_from(plan.piece_length(), "piece length")?];
    let mut parities = Vec::with_capacity(plan.stripe_count());
    for stripe in 0..plan.stripe_count() {
        let Some(slots) = plan.stripe_slots(stripe) else {
            return Err(CliError::runtime("missing stripe slots"));
        };
        let mut shards = Vec::with_capacity(plan.k());
        for slot in slots {
            let shard = match slot {
                Some(index) => padded
                    .get(*index)
                    .cloned()
                    .ok_or_else(|| CliError::runtime("missing systematic piece"))?,
                None => zero.clone(),
            };
            shards.push(shard);
        }
        let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let encoded = encode_stripe(matrix, &refs)
            .map_err(|error| CliError::runtime(format!("encode stripe {stripe}: {error}")))?;
        parities.push(encoded);
    }
    Ok(parities)
}

fn real_blob_hashes(manifest: &PackedManifest, files: &[Vec<u8>]) -> Result<Vec<String>, CliError> {
    let mut hashes = Vec::new();
    for (index, file) in manifest.files.iter().enumerate() {
        let data = files
            .get(index)
            .ok_or_else(|| CliError::runtime(format!("missing bytes for file {index}")))?;
        let mut offset = 0_usize;
        for piece in file_pieces(manifest, index)
            .map_err(|error| CliError::runtime(format!("file pieces {index}: {error}")))?
        {
            let len = usize_from(piece.length(), "piece length")?;
            let end = offset
                .checked_add(len)
                .ok_or_else(|| CliError::runtime("piece slice overflow"))?;
            let bytes = data
                .get(offset..end)
                .ok_or_else(|| CliError::runtime(format!("piece outside {}", file.path)))?;
            let hash = piece
                .blob_hash(bytes)
                .map_err(|error| CliError::runtime(format!("blob hash {}: {error}", file.path)))?;
            hashes.push(hash.to_string());
            offset = end;
        }
    }
    Ok(hashes)
}

fn parity_blob_hashes(
    plan: &StripePlan,
    matrix: &CauchyMatrix,
    padded: &[Vec<u8>],
) -> Result<Vec<String>, CliError> {
    let parities = encode_stripe_parities(plan, matrix, padded)?;
    let mut hashes = Vec::new();
    for stripe in parities {
        for parity in stripe {
            let root = parity_piece_root(plan.piece_length(), &parity)
                .map_err(|error| CliError::runtime(format!("parity root: {error}")))?;
            let piece = Piece::parity(plan.piece_length(), root)
                .map_err(|error| CliError::runtime(format!("parity piece: {error}")))?;
            let hash = piece
                .blob_hash(&parity)
                .map_err(|error| CliError::runtime(format!("parity blob hash: {error}")))?;
            hashes.push(hash.to_string());
        }
    }
    Ok(hashes)
}

fn blob_hashes_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_blob_args(args)?;
    let dir = parsed
        .dir
        .as_deref()
        .ok_or_else(|| CliError::usage("rescue blob-hashes: missing <dir>"))?;
    let name = parsed
        .name
        .unwrap_or_else(|| crate::default_archive_name(dir));
    let manifest = pack_source(&name, dir)?;
    let files = load_file_bytes(dir, &manifest)?;
    let plan = plan_for(&manifest)?;
    let matrix = CauchyMatrix::new(plan.k(), plan.m())
        .map_err(|error| CliError::runtime(format!("invalid matrix: {error}")))?;
    let padded = padded_pieces(&plan, &manifest, &files)?;
    let real = real_blob_hashes(&manifest, &files)?;
    let parity = parity_blob_hashes(&plan, &matrix, &padded)?;
    let output = BlobHashesOutput {
        schema: BLOB_SCHEMA,
        name,
        btih: manifest.btih,
        btmh: manifest.btmh,
        piece_length: manifest.piece_length,
        real_blob_hashes: real.len(),
        parity_blob_hashes: parity.len(),
        blob_hashes: real.into_iter().chain(parity).collect(),
    };
    format_json(&output)
}

fn fetch_402_command(args: &[String]) -> Result<String, CliError> {
    let request = validate_fetch_args(parse_fetch_args(args)?)?;
    let manifest = pack_source(&request.name, &request.manifest_dir)?;
    let file = manifest.files.get(request.file_index).ok_or_else(|| {
        CliError::usage(format!("file index {} out of range", request.file_index))
    })?;
    let data = fs::read(Path::new(&request.manifest_dir).join(&file.path))
        .map_err(|error| CliError::runtime(format!("read piece source {}: {error}", file.path)))?;
    let piece = file_pieces(&manifest, request.file_index)
        .map_err(|error| CliError::runtime(format!("file pieces {}: {error}", request.file_index)))?
        .nth(request.piece_index)
        .ok_or_else(|| {
            CliError::usage(format!("piece index {} out of range", request.piece_index))
        })?;
    let offset = request
        .piece_index
        .checked_mul(usize_from(manifest.piece_length, "piece length")?)
        .ok_or_else(|| CliError::runtime("piece offset overflow"))?;
    let end = offset
        .checked_add(usize_from(piece.length(), "piece length")?)
        .ok_or_else(|| CliError::runtime("piece end overflow"))?;
    let expected = data
        .get(offset..end)
        .ok_or_else(|| CliError::runtime("piece outside source file"))?;
    let address = piece
        .blob_hash(expected)
        .map_err(|error| CliError::runtime(format!("piece hash: {error}")))?;
    let authority = request.authority;
    let loopback = request.loopback;
    let max_response = piece.length().saturating_add(RESPONSE_HEAD_MARGIN);
    let proof_choice = request.proof;
    let returned = fetch(
        &authority,
        piece,
        address,
        request.now,
        |request_http| loopback_http_get(loopback, &authority, &request_http, max_response),
        move |_offers| {
            Some(match proof_choice {
                ProofChoice::Lightning(bytes) => Proof::Lightning(bytes),
                ProofChoice::Cashu(token) => Proof::Cashu(token),
            })
        },
    )
    .map_err(|error| CliError::runtime(format!("fetch-402 failed: {error}")))?;
    fs::write(&request.out, &returned)
        .map_err(|error| CliError::runtime(format!("write out {}: {error}", request.out)))?;
    let output = FetchOutput {
        schema: FETCH_SCHEMA,
        authority: authority.to_string(),
        loopback_http: loopback.to_string(),
        file_index: request.file_index,
        piece_index: request.piece_index,
        blob_hash: address.to_string(),
        bytes: returned.len(),
        out: request.out,
        verified: true,
    };
    format_json(&output)
}

fn validate_loopback_request(request: &Request<()>, authority: &Authority) -> io::Result<()> {
    if request.method() != "GET" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "loopback transport only supports GET",
        ));
    }
    if request.uri().scheme_str() != Some("https") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request URI must stay https",
        ));
    }
    if request.uri().authority() != Some(authority) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request authority mismatch",
        ));
    }
    Ok(())
}

fn loopback_http_get(
    loopback: SocketAddr,
    authority: &Authority,
    request: &Request<()>,
    max_response: u64,
) -> io::Result<Response<Cursor<Vec<u8>>>> {
    validate_loopback_request(request, authority)?;
    let mut stream = TcpStream::connect_timeout(&loopback, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        request.uri().path(),
        authority.as_str()
    )
    .into_bytes();
    for (name, value) in request.headers() {
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head)?;
    stream.flush()?;
    let mut raw = Vec::new();
    stream
        .take(max_response.saturating_add(1))
        .read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).map_err(io::Error::other)? > max_response {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP response exceeds bound",
        ));
    }
    parse_loopback_response(&raw)
}

fn split_http_head(raw: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let Some(index) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP response missing header terminator",
        ));
    };
    let head = raw
        .get(..index)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HTTP head offset"))?;
    let body = raw
        .get(index + 4..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HTTP body offset"))?;
    Ok((head, body))
}

fn parse_http_status(line: &str) -> io::Result<u16> {
    let mut parts = line.split_whitespace();
    if parts.next().unwrap_or("") != "HTTP/1.1" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP response must be HTTP/1.1",
        ));
    }
    let code = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;
    code.parse::<u16>().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid HTTP status code: {error}"),
        )
    })
}

fn parse_loopback_response(raw: &[u8]) -> io::Result<Response<Cursor<Vec<u8>>>> {
    let (head_bytes, body) = split_http_head(raw)?;
    let head = std::str::from_utf8(head_bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let status = parse_http_status(status_line)?;
    let mut builder = Response::builder().status(status);
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP header"))?;
        builder = builder.header(name.trim(), value.trim());
    }
    builder
        .body(Cursor::new(body.to_vec()))
        .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const NOW_SECS: u64 = 1_700_000_000;
    const INVOICE: &str = "lntb100n1pj48ugqdqvdanxvmrfdejspp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjeraz7ty4w2ly2f34l27p9xutngukyvu50lqmxc7qk96ykmx36usx5n2pyqmr8p8eav7tkppqvw9j486kxu4y5ew4y6age835ekyjyzgq590ya8";
    const CASHU_REQUEST: &str = "creqAo2FhAWF1Y3NhdGFtgXFodHRwczovL21pbnQudGVzdA";
    const CASHU_TOKEN: &str = "cashuBo2FtcWh0dHBzOi8vbWludC50ZXN0YXVjc2F0YXSBomFpSAAAAAAAAAAAYXCBo2FhAWFzbG9mZmxpbmUtb25seWFjWCECAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";

    trait TestValue {
        type Output;
        fn test(self) -> Self::Output;
    }

    impl<T, E: std::fmt::Debug> TestValue for Result<T, E> {
        type Output = T;
        fn test(self) -> Self::Output {
            match self {
                Ok(value) => value,
                Err(error) => panic!("test value failed: {error:?}"),
            }
        }
    }

    impl<T> TestValue for Option<T> {
        type Output = T;
        fn test(self) -> Self::Output {
            match self {
                Some(value) => value,
                None => panic!("expected Some value"),
            }
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|value| (*value).to_owned()).collect()
    }

    fn ok<T>(result: Result<T, CliError>) -> T {
        result.test()
    }

    fn err(result: Result<String, CliError>) -> String {
        match result {
            Err(error) => error.to_string(),
            Ok(value) => panic!("expected error, got {value}"),
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "tface-rescue-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).test();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn path_text(path: &Path) -> String {
        path.to_str().map(str::to_owned).test()
    }

    fn fixture_dir(temp: &TempDir) -> String {
        let dir = temp.path().join("source");
        fs::create_dir_all(&dir).test();
        fs::write(dir.join("a.bin"), b"alpha-piece").test();
        fs::write(dir.join("b.txt"), b"beta").test();
        path_text(&dir)
    }

    struct MockBlossom {
        address: SocketAddr,
        handle: JoinHandle<Result<(), String>>,
    }

    impl MockBlossom {
        fn start(
            offer_name: &'static str,
            offer_value: String,
            retry_value: String,
            body: Vec<u8>,
        ) -> TestResult<Self> {
            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let address = listener.local_addr().map_err(|e| e.to_string())?;
            let handle = thread::spawn(move || -> Result<(), String> {
                for call in 0..2 {
                    let mut stream = accept_with_timeout(&listener)?;
                    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .map_err(|e| e.to_string())?;
                    let request = read_http_head(&mut stream)?;
                    if call == 0 {
                        if !request.contains("GET /") {
                            return Err("missing GET path".to_string());
                        }
                        let response = format!(
                            "HTTP/1.1 402 Payment Required\r\n{offer_name}: {offer_value}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        stream
                            .write_all(response.as_bytes())
                            .map_err(|e| e.to_string())?;
                    } else {
                        let retry_name = offer_name.to_ascii_lowercase();
                        let expected = format!("\r\n{retry_name}: {retry_value}\r\n");
                        if !request.contains(&expected) {
                            return Err("missing retry proof header".to_string());
                        }
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream
                            .write_all(head.as_bytes())
                            .map_err(|e| e.to_string())?;
                        stream.write_all(&body).map_err(|e| e.to_string())?;
                    }
                    stream.flush().map_err(|e| e.to_string())?;
                }
                Ok(())
            });
            Ok(Self { address, handle })
        }

        fn finish(self) -> TestResult<()> {
            match self.handle.join() {
                Ok(result) => result.map_err(Into::into),
                Err(_) => Err("mock blossom thread panicked".into()),
            }
        }
    }

    fn accept_with_timeout(listener: &TcpListener) -> Result<std::net::TcpStream, String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err("mock accept timeout".to_string());
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error.to_string()),
            }
        }
    }

    fn read_http_head(stream: &mut TcpStream) -> Result<String, String> {
        let mut raw = Vec::new();
        let mut buffer = [0_u8; 1024];
        loop {
            let read = stream.read(&mut buffer).map_err(|e| e.to_string())?;
            if read == 0 {
                return Err("request ended before headers".to_string());
            }
            raw.extend_from_slice(buffer.get(..read).ok_or("read slice")?);
            if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                return String::from_utf8(raw).map_err(|e| e.to_string());
            }
        }
    }

    fn fetch_args(
        dir: &str,
        loopback: &str,
        proof_flag: &str,
        proof_value: &str,
        out: &str,
    ) -> Vec<String> {
        strings(&[
            "fetch-402",
            "--manifest-dir",
            dir,
            "--name",
            "fixture",
            "--file-index",
            "0",
            "--piece-index",
            "0",
            "--authority",
            "blossom.test:8443",
            "--now",
            "1700000000",
            "--dry-run",
            "--loopback-http",
            loopback,
            proof_flag,
            proof_value,
            "--out",
            out,
        ])
    }

    fn remove_option(args: &mut Vec<String>, name: &str) {
        if let Some(index) = args.iter().position(|arg| arg == name) {
            args.remove(index);
            if args
                .get(index)
                .is_some_and(|value| !value.starts_with("--"))
            {
                args.remove(index);
            }
        }
    }

    fn set_option_value(args: &mut [String], name: &str, value: &str) -> TestResult<()> {
        let index = args
            .iter()
            .position(|arg| arg == name)
            .ok_or("option missing")?;
        let slot = index.checked_add(1).ok_or("option index overflow")?;
        *args.get_mut(slot).ok_or("option value missing")? = value.to_string();
        Ok(())
    }

    #[test]
    fn blob_hashes_and_parsers_cover_success_and_errors() -> TestResult {
        let temp = TempDir::new("blob");
        let dir = fixture_dir(&temp);
        let output = ok(rescue_command(&strings(&[
            "blob-hashes",
            &dir,
            "--name=fixture",
        ])));
        let parsed: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(
            parsed.get("schema").and_then(|v| v.as_str()),
            Some("treasureface.rescue.blob-hashes.v1")
        );
        assert_eq!(
            parsed.get("real_blob_hashes").and_then(|v| v.as_u64()),
            Some(2)
        );
        assert_eq!(
            parsed.get("parity_blob_hashes").and_then(|v| v.as_u64()),
            Some(2)
        );
        let hashes = parsed
            .get("blob_hashes")
            .and_then(|v| v.as_array())
            .ok_or("missing blob hashes")?;
        assert_eq!(hashes.len(), 4);
        assert!(
            hashes
                .iter()
                .all(|value| value.as_str().is_some_and(|text| text.len() == 64))
        );
        let default = ok(rescue_command(&strings(&["blob-hashes", &dir])));
        assert!(default.contains("blob_hashes"));
        assert!(rescue_command(&strings(&["rescue"])).is_err());
        assert!(rescue_command(&strings(&["bad"])).is_err());
        assert!(rescue_command(&strings(&["blob-hashes"])).is_err());
        assert!(rescue_command(&strings(&["blob-hashes", &dir, "extra"])).is_err());
        assert!(rescue_command(&strings(&["blob-hashes", &dir, "--bogus", "x"])).is_err());
        let missing = path_text(&temp.path().join("missing"));
        assert!(rescue_command(&strings(&["blob-hashes", &missing])).is_err());
        assert!(parse_blob_args(&strings(&["dir", "--name"])).is_err());
        Ok(())
    }

    #[test]
    fn blob_hash_helpers_cover_synthetic_bad_shapes() -> TestResult {
        let manifest = PackedManifest {
            info: Vec::new(),
            piece_layers: Default::default(),
            btih: "btih".to_string(),
            btmh: "btmh".to_string(),
            piece_length: 262_144,
            total_bytes: 1,
            files: vec![tf_manifest::PackedFile {
                path: "a".to_string(),
                length: 1,
                sha256: [0; 32],
                pieces_root: None,
            }],
        };
        assert!(file_index_for_path(&manifest, "missing").is_err());
        assert!(load_file_bytes("/definitely/missing", &manifest).is_err());
        let empty_files = vec![Vec::new()];
        assert!(real_blob_hashes(&manifest, &empty_files).is_err());
        assert!(padded_pieces(&plan_for(&manifest).test(), &manifest, &empty_files).is_err());
        assert!(usize_from(1, "x").is_ok());
        Ok(())
    }

    #[test]
    fn fetch_402_validates_all_arguments_fail_closed() -> TestResult {
        let temp = TempDir::new("args");
        let dir = fixture_dir(&temp);
        let out = path_text(&temp.path().join("out.bin"));
        let preimage = "ab".repeat(32);
        let valid = fetch_args(
            &dir,
            "127.0.0.1:1234",
            "--lightning-preimage",
            &preimage,
            &out,
        );
        let parsed = parse_fetch_args(valid.get(1..).ok_or("missing args")?).test();
        assert!(parsed.dry_run);
        assert_eq!(parsed.manifest_dir.as_deref(), Some(dir.as_str()));
        assert_eq!(parsed.name.as_deref(), Some("fixture"));
        assert_eq!(parsed.file_index, Some(0));
        assert_eq!(parsed.piece_index, Some(0));
        assert_eq!(parsed.authority.as_deref(), Some("blossom.test:8443"));
        assert_eq!(parsed.now, Some(1_700_000_000));
        assert_eq!(parsed.loopback_http.as_deref(), Some("127.0.0.1:1234"));
        assert_eq!(
            parsed.lightning_preimage.as_deref(),
            Some(preimage.as_str())
        );
        assert!(parsed.cashu_token.is_none());
        assert_eq!(parsed.out.as_deref(), Some(out.as_str()));
        let cashu_valid = fetch_args(&dir, "[::1]:1234", "--cashu-token", CASHU_TOKEN, &out);
        let cashu_parsed = parse_fetch_args(cashu_valid.get(1..).ok_or("missing args")?).test();
        assert_eq!(cashu_parsed.cashu_token.as_deref(), Some(CASHU_TOKEN));
        assert!(cashu_parsed.lightning_preimage.is_none());

        let mut no_name = valid.clone();
        remove_option(&mut no_name, "--name");
        let request =
            validate_fetch_args(parse_fetch_args(no_name.get(1..).ok_or("missing args")?).test())
                .test();
        assert_eq!(request.name, "source");

        assert!(err(rescue_command(&strings(&[]))).contains("missing subcommand"));
        assert!(err(rescue_command(&strings(&["bad"]))).contains("unknown rescue subcommand"));
        assert!(err(rescue_command(&strings(&["fetch-402"]))).contains("requires --dry-run"));
        let mut without_dry = valid.clone();
        remove_option(&mut without_dry, "--dry-run");
        assert!(err(rescue_command(&without_dry)).contains("requires --dry-run"));
        let mut missing_loop = valid.clone();
        remove_option(&mut missing_loop, "--loopback-http");
        assert!(err(rescue_command(&missing_loop)).contains("loopback-http"));
        let mut non_loop = valid.clone();
        set_option_value(&mut non_loop, "--loopback-http", "192.0.2.1:1234")?;
        assert!(err(rescue_command(&non_loop)).contains("127.0.0.1 or [::1]"));
        let mut other_v4 = valid.clone();
        set_option_value(&mut other_v4, "--loopback-http", "127.0.0.2:1234")?;
        assert!(err(rescue_command(&other_v4)).contains("127.0.0.1 or [::1]"));
        let mut bad_loop = valid.clone();
        set_option_value(&mut bad_loop, "--loopback-http", "localhost:1234")?;
        assert!(err(rescue_command(&bad_loop)).contains("invalid --loopback-http"));
        assert!(validate_loopback("[::1]:1234").is_ok());
        assert!(validate_loopback("[::2]:1234").is_err());
        let mut both = valid.clone();
        both.push("--cashu-token".to_string());
        both.push(CASHU_TOKEN.to_string());
        assert!(err(rescue_command(&both)).contains("exactly one"));
        let mut neither = valid.clone();
        remove_option(&mut neither, "--lightning-preimage");
        assert!(err(rescue_command(&neither)).contains("exactly one"));
        let mut bad_hex = valid.clone();
        set_option_value(&mut bad_hex, "--lightning-preimage", "zz")?;
        assert!(rescue_command(&bad_hex).is_err());
        let mut bad_authority = valid.clone();
        set_option_value(&mut bad_authority, "--authority", "bad authority")?;
        assert!(err(rescue_command(&bad_authority)).contains("invalid --authority"));
        let mut bad_now = valid.clone();
        set_option_value(&mut bad_now, "--now", "nope")?;
        assert!(err(rescue_command(&bad_now)).contains("invalid --now"));
        let mut bad_file = valid.clone();
        set_option_value(&mut bad_file, "--file-index", "x")?;
        assert!(err(rescue_command(&bad_file)).contains("invalid --file-index"));
        let mut bad_piece = valid.clone();
        set_option_value(&mut bad_piece, "--piece-index", "x")?;
        assert!(err(rescue_command(&bad_piece)).contains("invalid --piece-index"));
        let mut unknown = valid.clone();
        unknown.push("--bogus".to_string());
        unknown.push("x".to_string());
        assert!(err(rescue_command(&unknown)).contains("unknown option"));
        let mut positional = vec!["fetch-402".to_string(), "stray".to_string()];
        positional.extend_from_slice(valid.get(1..).ok_or("missing args")?);
        assert!(err(rescue_command(&positional)).contains("unexpected argument"));
        let mut dry_value = valid.clone();
        dry_value.insert(1, "--dry-run=1".to_string());
        assert!(err(rescue_command(&dry_value)).contains("does not take a value"));
        assert!(parse_fetch_args(&strings(&["--manifest-dir"])).is_err());
        for (option, expected) in [
            ("--manifest-dir", "missing --manifest-dir"),
            ("--out", "missing --out"),
            ("--now", "missing --now"),
            ("--authority", "missing --authority"),
            ("--file-index", "missing --file-index"),
            ("--piece-index", "missing --piece-index"),
        ] {
            let mut missing = valid.clone();
            remove_option(&mut missing, option);
            assert!(
                err(rescue_command(&missing)).contains(expected),
                "missing option {option}"
            );
        }
        let mut missing_manifest = valid.clone();
        remove_option(&mut missing_manifest, "--manifest-dir");
        assert!(err(rescue_command(&missing_manifest)).contains("missing --manifest-dir"));
        Ok(())
    }

    #[test]
    fn fetch_402_lightning_cashu_and_write_error_over_loopback() -> TestResult {
        let temp = TempDir::new("fetch");
        let dir = fixture_dir(&temp);
        let body = fs::read(temp.path().join("source/a.bin"))?;
        let preimage = "ab".repeat(32);
        let lightning_server = MockBlossom::start(
            "X-Lightning",
            INVOICE.to_string(),
            "ab".repeat(32),
            body.clone(),
        )?;
        let out_lightning = path_text(&temp.path().join("lightning.bin"));
        let loopback = lightning_server.address.to_string();
        let output = ok(rescue_command(&fetch_args(
            &dir,
            &loopback,
            "--lightning-preimage",
            &preimage,
            &out_lightning,
        )));
        lightning_server.finish()?;
        assert_eq!(fs::read(&out_lightning)?, body);
        assert!(!output.contains(&preimage));
        let parsed: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(parsed.get("verified").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(parsed.get("bytes").and_then(|v| v.as_u64()), Some(11));

        let cashu_server = MockBlossom::start(
            "X-Cashu",
            CASHU_REQUEST.to_string(),
            CASHU_TOKEN.to_string(),
            body.clone(),
        )?;
        let out_cashu = path_text(&temp.path().join("cashu.bin"));
        let cashu_loopback = cashu_server.address.to_string();
        let output = ok(rescue_command(&fetch_args(
            &dir,
            &cashu_loopback,
            "--cashu-token",
            CASHU_TOKEN,
            &out_cashu,
        )));
        cashu_server.finish()?;
        assert_eq!(fs::read(&out_cashu)?, body);
        assert!(!output.contains(CASHU_TOKEN));
        assert!(output.contains("\"verified\": true"));

        let write_server =
            MockBlossom::start("X-Lightning", INVOICE.to_string(), "ab".repeat(32), body)?;
        let bad_out = path_text(&temp.path().join("missing-dir/out.bin"));
        let write_loopback = write_server.address.to_string();
        let write_error = err(rescue_command(&fetch_args(
            &dir,
            &write_loopback,
            "--lightning-preimage",
            &preimage,
            &bad_out,
        )));
        write_server.finish()?;
        assert!(write_error.contains("write out"));

        let mut bad_file = fetch_args(
            &dir,
            &loopback,
            "--lightning-preimage",
            &preimage,
            &out_lightning,
        );
        set_option_value(&mut bad_file, "--file-index", "99")?;
        assert!(err(rescue_command(&bad_file)).contains("file index"));
        let mut bad_piece = fetch_args(
            &dir,
            &loopback,
            "--lightning-preimage",
            &preimage,
            &out_lightning,
        );
        set_option_value(&mut bad_piece, "--piece-index", "99")?;
        assert!(err(rescue_command(&bad_piece)).contains("piece index"));
        let missing_dir = path_text(&temp.path().join("missing-source"));
        let missing_args = fetch_args(
            &missing_dir,
            &loopback,
            "--lightning-preimage",
            &preimage,
            &out_lightning,
        );
        assert!(err(rescue_command(&missing_args)).contains("pack"));
        Ok(())
    }

    fn serve_once(response: &[u8]) -> TestResult<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let response = response.to_vec();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buffer = [0_u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        Ok((address, handle))
    }

    #[test]
    fn parse_loopback_response_and_request_validation_cover_errors() -> TestResult {
        let response = parse_loopback_response(b"HTTP/1.1 204 No Content\r\nX-Test: ok\r\n\r\n")?;
        assert_eq!(response.status(), 204);
        assert_eq!(
            response
                .headers()
                .get("X-Test")
                .and_then(|value| value.to_str().ok()),
            Some("ok")
        );
        let error_cases: [&[u8]; 7] = [
            b"HTTP/1.1 200 OK\r\n",
            b"HTTP/1.0 200 OK\r\n\r\n",
            b"HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 nope Bad\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n",
            b"\xff\xfe\r\n\r\n",
        ];
        for (index, raw) in error_cases.iter().enumerate() {
            assert!(parse_loopback_response(raw).is_err(), "case {index}");
        }
        let authority: Authority = "blossom.test:8443".parse()?;
        let loopback: SocketAddr = "127.0.0.1:1".parse()?;
        let post = Request::builder()
            .method("POST")
            .uri("https://blossom.test:8443/x")
            .body(())?;
        let post_error = validate_loopback_request(&post, &authority)
            .err()
            .ok_or("post accepted")?;
        assert!(post_error.to_string().contains("only supports GET"));
        let http = Request::builder()
            .method("GET")
            .uri("http://blossom.test:8443/x")
            .body(())?;
        let http_error = validate_loopback_request(&http, &authority)
            .err()
            .ok_or("http accepted")?;
        assert!(http_error.to_string().contains("stay https"));
        let wrong = Request::builder()
            .method("GET")
            .uri("https://other.test:8443/x")
            .body(())?;
        let wrong_error = validate_loopback_request(&wrong, &authority)
            .err()
            .ok_or("wrong authority accepted")?;
        assert!(wrong_error.to_string().contains("authority mismatch"));
        let syntax = Request::builder()
            .method("GET")
            .uri("https://blossom.test:8443/x")
            .body(())?;
        validate_loopback_request(&syntax, &authority)?;
        assert_eq!(syntax.method(), "GET");
        assert_eq!(loopback.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        let boundary_raw = b"HTTP/1.1 200 OK\r\n\r\nxx".to_vec();
        let bound = u64::try_from(boundary_raw.len())?;
        let (small_addr, small_handle) = serve_once(&boundary_raw)?;
        assert!(loopback_http_get(small_addr, &authority, &syntax, bound - 1).is_err());
        small_handle
            .join()
            .map_err(|error| format!("serve once join: {error:?}"))?;
        let (boundary_addr, boundary_handle) = serve_once(&boundary_raw)?;
        let boundary = loopback_http_get(boundary_addr, &authority, &syntax, bound)?;
        assert_eq!(boundary.status(), 200);
        boundary_handle
            .join()
            .map_err(|error| format!("serve once join: {error:?}"))?;
        assert_eq!(NOW_SECS, 1_700_000_000);
        Ok(())
    }
}

//! Connected six-crate G5 live-socket dry-run for the `tface` binary.
//!
//! This single test drives the compiled CLI against real loopback TCP sockets
//! for all six workspace crates: `tf-manifest`, `tf-scanner`, `tf-probe`,
//! `tf-lazarus`, `tf-rescue`, and `tface` itself. It also serves a pure-`std`
//! NIP-01 WebSocket relay and validates every fetched event in pure Rust
//! against the repository governance schemas.

use k256::schnorr::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tf_manifest::{
    CauchyMatrix, FileSpan, LEAF_BYTES, PackingProfile, ProofTarget, StripePlan, blocks_per_piece,
    encode_stripe, pack_directory, parity_piece_root, prove_file_block, read_padded_piece,
    tier_for_bytes,
};
use tf_probe::{
    ATTESTATION_SCHEMA, Challenge, ChallengeKind, ClientConfig, DEFAULT_PROBE_TIMEOUT, DrandBeacon,
    MoneroNetwork, ProbeExpectation, ProbeRequest, ProbeResponse, ProbeServer, ProbeTask,
    ResponseStatus, ScheduleState, ServerConfig, TranscriptChallenge, TranscriptContent,
    build_attestation_event, derive_seed, pieces_from_files, run_probe_round, validate_subaddress,
};
use tf_rescue::file_pieces;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const L: u64 = 262_144;
const ROUND: u64 = 100_000;
const CREATED_AT: u64 = 1_693_103_364;
const NOW_SECS: u64 = 1_700_000_000;
const DAY_SECS: u64 = 86_400;
const WEEK_SECS: u64 = 604_800;
const DRAND_SIGNATURE_HEX: &str = "b389ee950d02e062419be63c5c71aecc7b2751edb81743927488bc74738af69e84d9d13b4b87e09e39ec97ec35f98968";
const INVOICE: &str = "lntb100n1pj48ugqdqvdanxvmrfdejspp5ngkm9c3lz5zv6ptxqe2n4szfchn3368ee6fr8pmd7xn6rqs6lzzssp5q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs2pg9q5zs9qrsgqcqpjeraz7ty4w2ly2f34l27p9xutngukyvu50lqmxc7qk96ykmx36usx5n2pyqmr8p8eav7tkppqvw9j486kxu4y5ew4y6age835ekyjyzgq590ya8";
const CASHU_REQUEST: &str = "creqAo2FhAWF1Y3NhdGFtgXFodHRwczovL21pbnQudGVzdA";
const CASHU_TOKEN: &str = "cashuBo2FtcWh0dHBzOi8vbWludC50ZXN0YXVjc2F0YXSBomFpSAAAAAAAAAAAYXCBo2FhAWFzbG9mZmxpbmUtb25seWFjWCECAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

type BlockKey = (u32, u64, u64);
type SeededBlock = (Vec<u8>, Vec<[u8; 32]>);
type ResponseTable = BTreeMap<BlockKey, SeededBlock>;

fn field<'a>(value: &'a Value, key: &str) -> TestResult<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| format!("missing JSON field {key}").into())
}

fn field_str<'a>(value: &'a Value, key: &str) -> TestResult<&'a str> {
    field(value, key)?
        .as_str()
        .ok_or_else(|| format!("JSON field {key} is not a string").into())
}

fn field_u64(value: &Value, key: &str) -> TestResult<u64> {
    field(value, key)?
        .as_u64()
        .ok_or_else(|| format!("JSON field {key} is not an unsigned integer").into())
}

fn field_bool(value: &Value, key: &str) -> TestResult<bool> {
    field(value, key)?
        .as_bool()
        .ok_or_else(|| format!("JSON field {key} is not a boolean").into())
}

fn field_array<'a>(value: &'a Value, key: &str) -> TestResult<&'a Vec<Value>> {
    field(value, key)?
        .as_array()
        .ok_or_else(|| format!("JSON field {key} is not an array").into())
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|value| (*value).to_owned()).collect()
}

fn path_text(path: &Path) -> TestResult<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()).into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex32(text: &str) -> TestResult<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", bytes.len()).into());
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let [high, low] = *pair;
        let high = hex_nibble(high).ok_or("invalid high hex nibble")?;
        let low = hex_nibble(low).ok_or("invalid low hex nibble")?;
        *slot = (high << 4) + low;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn btmh_digest_bytes(btmh: &str) -> TestResult<[u8; 32]> {
    let body = btmh
        .strip_prefix("1220")
        .ok_or_else(|| format!("btmh lacks 1220 prefix: {btmh}"))?;
    decode_hex32(body)
}

fn patterned(length: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut value = seed.wrapping_mul(53).wrapping_add(17);
    for _ in 0..length {
        out.push(value);
        value = value.wrapping_mul(37).wrapping_add(101);
    }
    out
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tface-g5-{tag}-{}-{serial}", std::process::id()));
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

fn tface(args: &[String]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_tface"))
        .args(args)
        .output()
}

fn run_ok(args: &[String]) -> TestResult<String> {
    let out = tface(args)?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    if !out.status.success() {
        return Err(format!(
            "expected success for {args:?}, code={:?}, stdout={stdout:?}, stderr={stderr:?}",
            out.status.code()
        )
        .into());
    }
    assert!(
        stderr.is_empty(),
        "unexpected stderr for {args:?}: {stderr}"
    );
    Ok(stdout)
}

fn run_err(args: &[String]) -> TestResult<(Option<i32>, String, String)> {
    let out = tface(args)?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    if out.status.success() {
        return Err(
            format!("expected failure for {args:?}, stdout={stdout:?}, stderr={stderr:?}").into(),
        );
    }
    Ok((out.status.code(), stdout, stderr))
}

fn make_fixture(temp: &TempDir) -> TestResult<PathBuf> {
    let fixture = temp.path().join("fixture");
    fs::create_dir_all(&fixture)?;
    let gguf_source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("spec/vectors/gguf/valid_minimal.gguf");
    fs::copy(&gguf_source, fixture.join("model.gguf"))?;
    fs::write(
        fixture.join("tokenizer.json"),
        br#"{"version":"1.0","model":{"type":"BPE"}}"#,
    )?;
    fs::write(fixture.join("README.md"), b"# G5 E2E dry-run fixture\n")?;
    let weights_len = usize::try_from(L)?
        .checked_add(4_097)
        .ok_or("fixture weights length overflow")?;
    fs::write(fixture.join("weights.bin"), patterned(weights_len, 0x31))?;
    Ok(fixture)
}

fn parse_key_values(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            line.split_once('=')
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
        })
        .collect()
}

fn sign_nip01(
    signing_key: &SigningKey,
    aux: &[u8; 32],
    created_at: u64,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
) -> TestResult<Value> {
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let pubkey = hex(pubkey_bytes.as_slice());
    let payload = (
        0_u8,
        pubkey.as_str(),
        created_at,
        kind,
        tags.as_slice(),
        content.as_str(),
    );
    let encoded = serde_json::to_vec(&payload)?;
    let digest = Sha256::digest(&encoded);
    let mut id = [0_u8; 32];
    id.copy_from_slice(digest.as_slice());
    let signature = signing_key
        .sign_raw(&id, aux)
        .map_err(|error| format!("sign event: {error}"))?;
    let sig = hex(signature.to_bytes().as_slice());
    Ok(json!({
        "id": hex(&id),
        "pubkey": pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": sig,
    }))
}

fn signing_key_for(byte: u8) -> TestResult<SigningKey> {
    let secret = [byte; 32];
    SigningKey::from_slice(&secret).map_err(|error| format!("signing key {byte}: {error}").into())
}

fn pubkey_hex_for(byte: u8) -> TestResult<String> {
    let key = signing_key_for(byte)?;
    Ok(hex(key.verifying_key().to_bytes().as_slice()))
}

fn encode_stagenet_subaddress(seed: u8) -> TestResult<String> {
    let mut bytes = [0_u8; tf_probe::ADDRESS_BYTES_LEN];
    if let Some(first) = bytes.first_mut() {
        *first = 36;
    }
    for (index, byte) in bytes.iter_mut().skip(1).take(64).enumerate() {
        let index_u8 = u8::try_from(index)?;
        *byte = seed ^ index_u8.wrapping_mul(13);
    }
    let payload = bytes.get(..65).ok_or("address payload slice")?;
    let checksum = tf_probe::keccak256(payload);
    let tail = bytes.get_mut(65..).ok_or("address checksum slice")?;
    for (slot, byte) in tail.iter_mut().zip(checksum.iter()) {
        *slot = *byte;
    }
    let mut encoded = String::new();
    for chunk in bytes.chunks(8) {
        let mut value = 0_u128;
        for &byte in chunk {
            value = value * 256 + u128::from(byte);
        }
        let characters = if chunk.len() == 8 { 11 } else { 7 };
        let mut digits = Vec::with_capacity(characters);
        for _ in 0..characters {
            let remainder = usize::try_from(value % 58)?;
            let character = *BASE58_ALPHABET
                .get(remainder)
                .ok_or("base58 alphabet index")?;
            digits.push(char::from(character));
            value /= 58;
        }
        for digit in digits.iter().rev() {
            encoded.push(*digit);
        }
    }
    Ok(encoded)
}

fn build_settlement_claims(archive_btmh: &str, count: u8) -> TestResult<Vec<Value>> {
    let mut claims = Vec::new();
    for shard in 0..count {
        let key_byte = 0x40_u8
            .checked_add(shard)
            .ok_or("claim signing key overflow")?;
        let signing_key = signing_key_for(key_byte)?;
        let address = encode_stagenet_subaddress(shard)?;
        validate_subaddress(&address, MoneroNetwork::Stagenet)?;
        let tags = vec![
            vec!["d".to_string(), format!("{archive_btmh}:0:{shard}")],
            vec!["archive".to_string(), archive_btmh.to_string()],
            vec!["superblock".to_string(), "0".to_string()],
            vec!["shard".to_string(), shard.to_string()],
            vec!["piece_range".to_string(), "0-5".to_string()],
            vec!["commitment_root".to_string(), "a3".repeat(32)],
            vec!["payout".to_string(), format!("monero:{address}")],
            vec!["rate_accepted".to_string(), "2".to_string()],
            vec!["funded_through_round".to_string(), "99600".to_string()],
            vec!["t".to_string(), "claim".to_string()],
        ];
        let event = sign_nip01(
            &signing_key,
            &[0x44; 32],
            CREATED_AT,
            32_031,
            tags,
            String::new(),
        )?;
        claims.push(event);
    }
    Ok(claims)
}

fn fixture_parity_roots(
    manifest: &tf_manifest::PackedManifest,
    fixture: &Path,
) -> TestResult<Vec<[u8; 32]>> {
    let files = manifest
        .files
        .iter()
        .map(|file| {
            fs::read(fixture.join(&file.path))
                .map_err(|error| format!("read fixture {}: {error}", file.path).into())
        })
        .collect::<TestResult<Vec<Vec<u8>>>>()?;
    let spans: Vec<FileSpan<'_>> = manifest
        .files
        .iter()
        .map(|file| FileSpan {
            path: file.path.as_str(),
            length: file.length,
        })
        .collect();
    let plan = StripePlan::new(
        manifest.piece_length,
        tier_for_bytes(manifest.total_bytes),
        &spans,
    )?;
    let matrix = CauchyMatrix::new(plan.k(), plan.m())?;
    let mut padded = Vec::new();
    for piece in plan.pieces() {
        let file_index = manifest
            .files
            .iter()
            .position(|file| file.path == piece.file_path)
            .ok_or_else(|| format!("missing manifest file {}", piece.file_path))?;
        let data = files
            .get(file_index)
            .ok_or_else(|| format!("missing fixture bytes {file_index}"))?;
        padded.push(read_padded_piece(
            data,
            piece.file_offset,
            plan.piece_length(),
        )?);
    }
    let zero = vec![0_u8; usize::try_from(plan.piece_length())?];
    let mut roots = Vec::new();
    for stripe in 0..plan.stripe_count() {
        let slots = plan
            .stripe_slots(stripe)
            .ok_or_else(|| format!("missing stripe slots {stripe}"))?;
        let mut shards = Vec::with_capacity(plan.k());
        for slot in slots {
            let shard = match slot {
                Some(index) => padded
                    .get(*index)
                    .cloned()
                    .ok_or_else(|| format!("missing systematic piece {index}"))?,
                None => zero.clone(),
            };
            shards.push(shard);
        }
        let refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
        let encoded = encode_stripe(&matrix, &refs)?;
        for parity in encoded {
            roots.push(parity_piece_root(plan.piece_length(), &parity)?);
        }
    }
    Ok(roots)
}

fn build_parity_sidecar_event(
    manifest: &tf_manifest::PackedManifest,
    fixture: &Path,
) -> TestResult<Value> {
    let roots = fixture_parity_roots(manifest, fixture)?;
    let first_root = roots.first().copied().ok_or("missing parity root")?;
    let witness_key = signing_key_for(0x30)?;
    let witness_pubkey = hex(witness_key.verifying_key().to_bytes().as_slice());
    let content_value = json!({
        "schema": "treasureface.parity-sidecar.v1",
        "btmh": manifest.btmh,
        "parity_matrix": {
            "field": "GF(2^8)",
            "form": "block-transposed Cauchy (M14\u{2032})",
            "primitive_polynomial": "0x11d",
            "k": 1,
            "m": 1,
            "cell_bytes_by_L": {"262144": 1024}
        },
        "parity_piece_layers": {"entries": 0, "piece_length": L},
        "parity_roots": [hex(&first_root)],
        "piece_layout": "per-file piece-aligned sequence (D45); final partial piece of each file zero-padded to L before RS encode"
    });
    let content = serde_json::to_string(&content_value)?;
    let tags = vec![
        vec![
            "d".to_string(),
            format!("{}:{witness_pubkey}", manifest.btmh),
        ],
        vec!["archive".to_string(), manifest.btmh.clone()],
        vec!["witness".to_string(), witness_pubkey],
        vec!["t".to_string(), "parity-sidecar".to_string()],
    ];
    sign_nip01(&witness_key, &[0x31; 32], CREATED_AT, 32_030, tags, content)
}

fn build_operator_policy_event(manifest: &tf_manifest::PackedManifest) -> TestResult<Value> {
    let operator_key = signing_key_for(0x45)?;
    let tags = vec![
        vec!["L".to_string(), "treasureface.operator-policy".to_string()],
        vec![
            "l".to_string(),
            "store".to_string(),
            "treasureface.operator-policy".to_string(),
        ],
        vec!["btmh".to_string(), manifest.btmh.clone()],
    ];
    sign_nip01(
        &operator_key,
        &[0x46; 32],
        CREATED_AT,
        1_985,
        tags,
        String::new(),
    )
}

struct ProbeFixture {
    challenges: Vec<Challenge>,
    tasks: Vec<ProbeTask>,
    table: ResponseTable,
    seed: [u8; 32],
}

fn build_probe_fixture(
    manifest: &tf_manifest::PackedManifest,
    fixture: &Path,
) -> TestResult<ProbeFixture> {
    let files: Vec<(&str, u64)> = manifest
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.length))
        .collect();
    let pieces = pieces_from_files(manifest.piece_length, &files)?;
    let beacon = DrandBeacon::from_hex(ROUND, DRAND_SIGNATURE_HEX)?;
    let seed = derive_seed(&beacon.signature);
    let mut state = ScheduleState::new(manifest.piece_length, pieces)?;
    let challenges = state.derive_round(&seed)?;
    assert_eq!(
        challenges.len(),
        40,
        "probe round must derive 40 challenges"
    );
    let data_files = manifest
        .files
        .iter()
        .map(|file| {
            fs::read(fixture.join(&file.path))
                .map_err(|error| format!("read probe fixture {}: {error}", file.path).into())
        })
        .collect::<TestResult<Vec<Vec<u8>>>>()?;
    let mut tasks = Vec::with_capacity(challenges.len());
    for challenge in &challenges {
        let file_index = usize::try_from(challenge.file_index)?;
        let file = manifest
            .files
            .get(file_index)
            .ok_or_else(|| format!("missing challenge file {file_index}"))?;
        let root = match file.pieces_root {
            Some(root) => root,
            None => return Err(format!("missing pieces root for {}", file.path).into()),
        };
        let target = if file.length <= manifest.piece_length {
            ProofTarget::PiecesRoot(root)
        } else {
            let layer = manifest
                .piece_layers
                .get(&root)
                .ok_or_else(|| format!("missing piece layer for {}", file.path))?;
            let piece_index = usize::try_from(challenge.piece_index)?;
            let start = piece_index
                .checked_mul(32)
                .ok_or("piece layer offset overflow")?;
            let end = start.checked_add(32).ok_or("piece layer end overflow")?;
            let bytes = layer.get(start..end).ok_or("piece layer hash missing")?;
            let mut hash = [0_u8; 32];
            hash.copy_from_slice(bytes);
            ProofTarget::PieceLayerHash(hash)
        };
        tasks.push(ProbeTask {
            challenge: *challenge,
            expectation: ProbeExpectation {
                file_len: file.length,
                piece_length: manifest.piece_length,
                target,
            },
        });
    }
    let per_piece = blocks_per_piece(manifest.piece_length).ok_or("invalid piece length")?;
    let mut table: ResponseTable = BTreeMap::new();
    for challenge in &challenges {
        let key = (
            challenge.file_index,
            challenge.piece_index,
            challenge.block_index,
        );
        if table.contains_key(&key) {
            continue;
        }
        let file_index = usize::try_from(challenge.file_index)?;
        let data = data_files
            .get(file_index)
            .ok_or_else(|| format!("missing probe data {file_index}"))?;
        let global_block = challenge
            .piece_index
            .checked_mul(per_piece)
            .and_then(|base| base.checked_add(challenge.block_index))
            .ok_or("challenge block overflow")?;
        let block_start = global_block
            .checked_mul(LEAF_BYTES)
            .ok_or("block start overflow")?;
        let block_end = block_start
            .checked_add(LEAF_BYTES)
            .ok_or("block end overflow")?;
        let start = usize::try_from(block_start)?;
        let end = usize::try_from(block_end)?.min(data.len());
        let block = data
            .get(start..end)
            .ok_or("probe block slice missing")?
            .to_vec();
        let proof = prove_file_block(
            data,
            manifest.piece_length,
            challenge.piece_index,
            challenge.block_index,
        )?;
        table.insert(key, (block, proof.branch));
    }
    Ok(ProbeFixture {
        challenges,
        tasks,
        table,
        seed,
    })
}

fn duration_ms_u64(duration: Duration) -> TestResult<u64> {
    let millis = u64::try_from(duration.as_millis())
        .map_err(|error| format!("probe elapsed milliseconds overflow: {error}"))?;
    Ok(millis.clamp(1, 5_000))
}

fn build_attestation_value(
    manifest: &tf_manifest::PackedManifest,
    challenges: &[Challenge],
    result: &tf_probe::RoundResult,
    seed: &[u8; 32],
    elapsed: Duration,
) -> TestResult<Value> {
    if challenges.len() != result.results.len() {
        return Err("challenge result length mismatch".into());
    }
    let response_time_ms = duration_ms_u64(elapsed)?;
    let mut entries = Vec::with_capacity(challenges.len());
    for (challenge, outcome) in challenges.iter().zip(&result.results) {
        if challenge.index != outcome.challenge_index {
            return Err("challenge result order mismatch".into());
        }
        entries.push(TranscriptChallenge {
            block: challenge.block_index,
            index: challenge.index,
            kind: match challenge.kind {
                ChallengeKind::Sweep => "sweep".to_string(),
                ChallengeKind::Spot => "spot".to_string(),
            },
            passed: outcome.passed,
            piece: challenge.piece_index,
            response_time_ms,
        });
    }
    let content = TranscriptContent {
        archive_btmh: manifest.btmh.clone(),
        challenge_count: 40,
        challenges: entries,
        drand_round: ROUND,
        operator_signature: "00".repeat(64),
        passed_challenges: u64::try_from(result.passed_count())?,
        round: ROUND,
        round_passed: result.passed(),
        schema: ATTESTATION_SCHEMA.to_string(),
        seed_sha256_hex: hex(seed),
        shard_index: 0,
    };
    let key = signing_key_for(0x11)?;
    let event = build_attestation_event(&key, &[0x22; 32], CREATED_AT, &content)?;
    Ok(serde_json::to_value(event)?)
}

fn run_probe_attestation(
    manifest: &tf_manifest::PackedManifest,
    fixture: &Path,
) -> TestResult<Value> {
    let probe = build_probe_fixture(manifest, fixture)?;
    let response_table = Arc::new(probe.table);
    let responder = Arc::new(move |request: &ProbeRequest| {
        match response_table.get(&(request.file_index, request.piece_index, request.block_index)) {
            Some((block, branch)) => ProbeResponse {
                status: ResponseStatus::Ok,
                challenge_index: request.challenge_index,
                retry_token: None,
                block: block.clone(),
                branch: branch.clone(),
            },
            None => ProbeResponse {
                status: ResponseStatus::Rejected,
                challenge_index: request.challenge_index,
                retry_token: None,
                block: Vec::new(),
                branch: Vec::new(),
            },
        }
    });
    let config = ServerConfig {
        retry: tf_probe::RetryConfig::new([0x5A; 32], 1_000, 10_000)?,
        bucket: tf_probe::BucketConfig::new(256, 1, 64)?,
        read_timeout: Duration::from_secs(2),
        write_timeout: Duration::from_secs(2),
    };
    let mut server = ProbeServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), config, responder)?;
    let client = ClientConfig {
        probe_timeout: DEFAULT_PROBE_TIMEOUT,
        archive_btmh: btmh_digest_bytes(&manifest.btmh)?,
        round: ROUND,
        nonce_base: 77,
    };
    let started = Instant::now();
    let result = run_probe_round(server.local_addr(), &client, &probe.tasks)?;
    let elapsed = started.elapsed();
    server.shutdown();
    assert_eq!(result.passed_count(), 40, "all 40 challenges pass");
    assert_eq!(result.failed_count(), 0, "no failed challenges");
    assert!(result.passed(), "probe round passed");
    assert!(
        elapsed <= DEFAULT_PROBE_TIMEOUT,
        "probe round exceeded deadline: {elapsed:?}"
    );
    build_attestation_value(manifest, &probe.challenges, &result, &probe.seed, elapsed)
}

fn ws_read_exact<const N: usize>(stream: &mut TcpStream) -> io::Result<[u8; N]> {
    let mut buffer = [0_u8; N];
    stream.read_exact(&mut buffer)?;
    Ok(buffer)
}

fn ws_write_frame(
    stream: &mut TcpStream,
    opcode: u8,
    payload: &[u8],
    masked: bool,
) -> io::Result<()> {
    let mut frame = Vec::new();
    frame.push(0x80 | opcode);
    let len = payload.len();
    let mask_bit = if masked { 0x80_u8 } else { 0 };
    if len <= 125 {
        let short = u8::try_from(len).map_err(io::Error::other)?;
        frame.push(mask_bit | short);
    } else if len <= usize::from(u16::MAX) {
        frame.push(mask_bit | 126);
        let extended = u16::try_from(len).map_err(io::Error::other)?;
        frame.extend_from_slice(&extended.to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        let extended = u64::try_from(len).map_err(io::Error::other)?;
        frame.extend_from_slice(&extended.to_be_bytes());
    }
    if masked {
        let mask = [0x12_u8, 0x34, 0x56, 0x78];
        frame.extend_from_slice(&mask);
        for (byte, key) in payload.iter().zip(mask.iter().cycle()) {
            frame.push(byte ^ key);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    stream.write_all(&frame)?;
    stream.flush()
}

fn ws_read_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let [first, second] = ws_read_exact::<2>(stream)?;
    let opcode = first & 0x0f;
    let masked = (second & 0x80) != 0;
    let length_code = second & 0x7f;
    let length = match length_code {
        0..=125 => u64::from(length_code),
        126 => {
            let [high, low] = ws_read_exact::<2>(stream)?;
            u64::from(u16::from_be_bytes([high, low]))
        }
        127 => u64::from_be_bytes(ws_read_exact::<8>(stream)?),
        _ => return Err(io::Error::new(ErrorKind::InvalidData, "bad WS length")),
    };
    if length > 16 * 1024 * 1024 {
        return Err(io::Error::new(ErrorKind::InvalidData, "WS frame too large"));
    }
    let mask = if masked {
        Some(ws_read_exact::<4>(stream)?)
    } else {
        None
    };
    let mut payload = vec![0_u8; usize::try_from(length).map_err(io::Error::other)?];
    stream.read_exact(&mut payload)?;
    if let Some(mask) = mask {
        for (byte, key) in payload.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= *key;
        }
    }
    Ok((opcode, payload))
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "HTTP request ended before headers",
            ));
        }
        let chunk = buffer
            .get(..read)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "HTTP request read slice"))?;
        raw.extend_from_slice(chunk);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            return String::from_utf8(raw)
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error));
        }
    }
}

fn serve_relay(listener: TcpListener) -> Result<Vec<String>, String> {
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(connection) => break connection,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("relay accept timeout".to_string());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error.to_string()),
        }
    };
    stream
        .set_nonblocking(false)
        .map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    let head = read_http_head(&mut stream).map_err(|error| error.to_string())?;
    if !head.starts_with("GET / HTTP/1.1\r\n")
        || !head.contains("\r\nUpgrade: websocket\r\n")
        || !head.contains(&format!("\r\nSec-WebSocket-Key: {WS_KEY}\r\n"))
    {
        return Err(format!("bad websocket handshake: {head:?}"));
    }
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {WS_ACCEPT}\r\n\r\n"
    );
    stream
        .write_all(response.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())?;
    let mut stored: BTreeMap<String, Value> = BTreeMap::new();
    loop {
        let (opcode, payload) = ws_read_frame(&mut stream).map_err(|error| error.to_string())?;
        match opcode {
            0x8 => {
                let _ = ws_write_frame(&mut stream, 0x8, &[], false);
                break;
            }
            0x9 => {
                ws_write_frame(&mut stream, 0xA, &payload, false)
                    .map_err(|error| error.to_string())?;
            }
            0x1 => {
                let text = String::from_utf8(payload).map_err(|error| error.to_string())?;
                let message: Value =
                    serde_json::from_str(&text).map_err(|error| error.to_string())?;
                let command = message
                    .get(0)
                    .and_then(Value::as_str)
                    .ok_or_else(|| "NIP-01 message missing command".to_string())?;
                match command {
                    "EVENT" => {
                        let event = message
                            .get(1)
                            .ok_or_else(|| "EVENT missing event".to_string())?
                            .clone();
                        let id = event
                            .get("id")
                            .and_then(Value::as_str)
                            .ok_or_else(|| "EVENT missing id".to_string())?
                            .to_owned();
                        stored.insert(id.clone(), event);
                        let ok = json!(["OK", id, true, ""]).to_string();
                        ws_write_frame(&mut stream, 0x1, ok.as_bytes(), false)
                            .map_err(|error| error.to_string())?;
                    }
                    "REQ" => {
                        let subscription = message
                            .get(1)
                            .and_then(Value::as_str)
                            .ok_or_else(|| "REQ missing subscription".to_string())?
                            .to_owned();
                        let filter_id = message
                            .get(2)
                            .and_then(|filter| filter.get("ids"))
                            .and_then(Value::as_array)
                            .and_then(|ids| ids.first())
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        for (id, event) in &stored {
                            if filter_id
                                .as_deref()
                                .is_some_and(|wanted| wanted != id.as_str())
                            {
                                continue;
                            }
                            let update = json!(["EVENT", subscription, event]).to_string();
                            ws_write_frame(&mut stream, 0x1, update.as_bytes(), false)
                                .map_err(|error| error.to_string())?;
                        }
                        let eose = json!(["EOSE", subscription]).to_string();
                        ws_write_frame(&mut stream, 0x1, eose.as_bytes(), false)
                            .map_err(|error| error.to_string())?;
                    }
                    "CLOSE" => {
                        let _ = ws_write_frame(&mut stream, 0x8, &[], false);
                        break;
                    }
                    other => {
                        return Err(format!("unsupported NIP-01 command {other}"));
                    }
                }
            }
            0xA => {}
            other => return Err(format!("unsupported websocket opcode {other}")),
        }
    }
    Ok(stored.into_keys().collect())
}

struct MockRelay {
    endpoint: String,
    handle: JoinHandle<Result<Vec<String>, String>>,
}

impl MockRelay {
    fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint = listener.local_addr()?.to_string();
        let handle = thread::spawn(move || serve_relay(listener));
        Ok(Self { endpoint, handle })
    }

    fn finish(self) -> TestResult<Vec<String>> {
        let joined = self
            .handle
            .join()
            .map_err(|error| format!("relay thread join failed: {error:?}"))?;
        match joined {
            Ok(ids) => Ok(ids),
            Err(message) => Err(io::Error::other(message).into()),
        }
    }
}

fn ws_connect(endpoint: &str) -> TestResult<TcpStream> {
    let mut stream = TcpStream::connect(endpoint)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {endpoint}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let head = read_http_head(&mut stream)?;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "unexpected handshake response: {head:?}"
    );
    assert!(
        head.contains(&format!("Sec-WebSocket-Accept: {WS_ACCEPT}\r\n")),
        "missing websocket accept: {head:?}"
    );
    Ok(stream)
}

fn ws_send_json(stream: &mut TcpStream, value: &Value) -> TestResult<()> {
    let text = serde_json::to_string(value)?;
    ws_write_frame(stream, 0x1, text.as_bytes(), true)?;
    Ok(())
}

fn ws_recv_json(stream: &mut TcpStream) -> TestResult<Value> {
    let (opcode, payload) = ws_read_frame(stream)?;
    assert_eq!(opcode, 0x1, "expected websocket text frame");
    let text = String::from_utf8(payload)?;
    Ok(serde_json::from_str(&text)?)
}

fn relay_round_trip(events: &[Value]) -> TestResult<Vec<Value>> {
    let relay = MockRelay::start()?;
    let mut stream = ws_connect(&relay.endpoint)?;
    let mut published_ids = Vec::new();
    for event in events {
        ws_send_json(&mut stream, &json!(["EVENT", event]))?;
        let reply = ws_recv_json(&mut stream)?;
        let id = field_str(event, "id")?.to_owned();
        assert_eq!(
            reply,
            json!(["OK", id.clone(), true, ""]),
            "publish OK for {id}"
        );
        published_ids.push(id);
    }
    let mut fetched = Vec::new();
    for (index, id) in published_ids.iter().enumerate() {
        let subscription = format!("g5-{index}");
        ws_send_json(&mut stream, &json!(["REQ", subscription, {"ids": [id]}]))?;
        let update = ws_recv_json(&mut stream)?;
        let update_command = update
            .get(0)
            .and_then(Value::as_str)
            .ok_or("EVENT update missing command")?;
        assert_eq!(update_command, "EVENT", "relay update for {id}");
        assert_eq!(
            update.get(1).and_then(Value::as_str),
            Some(subscription.as_str()),
            "relay update subscription"
        );
        let fetched_event = update
            .get(2)
            .ok_or("relay EVENT update missing event")?
            .clone();
        assert_eq!(
            field_str(&fetched_event, "id")?,
            id.as_str(),
            "fetched event id"
        );
        let eose = ws_recv_json(&mut stream)?;
        assert_eq!(eose, json!(["EOSE", subscription]), "EOSE for {id}");
        fetched.push(fetched_event);
    }
    ws_write_frame(&mut stream, 0x8, &[], true)?;
    drop(stream);
    let stored_ids = relay.finish()?;
    assert_eq!(stored_ids.len(), events.len(), "relay stored event count");
    Ok(fetched)
}

fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_canonical_uint(text: &str) -> bool {
    if text == "0" {
        return true;
    }
    let mut bytes = text.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (b'1'..=b'9').contains(&first) && bytes.all(|byte| byte.is_ascii_digit())
}

fn is_positive_decimal(text: &str) -> bool {
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (text, None),
    };
    if !is_canonical_uint(whole) {
        return false;
    }
    match fraction {
        Some(part) => {
            if part.is_empty() || part.len() > 6 || !part.bytes().all(|byte| byte.is_ascii_digit())
            {
                return false;
            }
            if whole == "0" && part.bytes().all(|byte| byte == b'0') {
                return false;
            }
        }
        None if whole == "0" => return false,
        None => {}
    }
    true
}

fn rail_pattern_matches(text: &str) -> bool {
    let payload = text
        .strip_prefix("monero:")
        .or_else(|| text.strip_prefix("lightning:lno1"))
        .or_else(|| text.strip_prefix("lno1"));
    payload.is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace))
}

fn pattern_matches(pattern: &str, text: &str) -> TestResult<bool> {
    if pattern.contains("monero:") {
        return Ok(rail_pattern_matches(text));
    }
    if pattern.contains("{1,6}") {
        return Ok(is_positive_decimal(text));
    }
    match pattern {
        "^[0-9a-f]{64}$" => Ok(is_lower_hex(text, 64)),
        "^[0-9a-f]{128}$" => Ok(is_lower_hex(text, 128)),
        "^1220[0-9a-f]{64}$" => Ok(text
            .strip_prefix("1220")
            .is_some_and(|rest| is_lower_hex(rest, 64))),
        "^1220[0-9a-f]{64}:[0-9a-f]{64}$" => {
            Ok(text.split_once(':').is_some_and(|(left, right)| {
                left.strip_prefix("1220")
                    .is_some_and(|rest| is_lower_hex(rest, 64))
                    && is_lower_hex(right, 64)
            }))
        }
        "^1220[0-9a-f]{64}:(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)$" => {
            let parts: Vec<&str> = text.split(':').collect();
            Ok(match parts.as_slice() {
                [archive, superblock, shard] => {
                    archive
                        .strip_prefix("1220")
                        .is_some_and(|rest| is_lower_hex(rest, 64))
                        && is_canonical_uint(superblock)
                        && is_canonical_uint(shard)
                }
                _ => false,
            })
        }
        "^(?:0|[1-9][0-9]*)$" => Ok(is_canonical_uint(text)),
        "^(?:0|[1-9][0-9]*)-(?:0|[1-9][0-9]*)$" => Ok(text
            .split_once('-')
            .is_some_and(|(left, right)| is_canonical_uint(left) && is_canonical_uint(right))),
        other => Err(format!("unsupported governance schema pattern: {other}").into()),
    }
}

fn value_type_matches(value: &Value, expected: &str, path: &str) -> TestResult<()> {
    let matched = match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        other => return Err(format!("{path}: unsupported schema type {other}").into()),
    };
    if !matched {
        return Err(format!("{path}: expected type {expected}, got {value}").into());
    }
    Ok(())
}

fn schema_integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

fn resolve_schema_ref<'a>(root: &'a Value, reference: &str) -> TestResult<&'a Value> {
    let pointer = reference
        .strip_prefix("#/")
        .ok_or_else(|| format!("unsupported $ref {reference}"))?;
    let mut current = root;
    for segment in pointer.split('/') {
        current = current
            .get(segment)
            .ok_or_else(|| format!("unresolved $ref {reference}"))?;
    }
    Ok(current)
}

fn validate_schema_value(
    value: &Value,
    schema: &Value,
    root: &Value,
    path: &str,
) -> TestResult<()> {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let target = resolve_schema_ref(root, reference)?;
        validate_schema_value(value, target, root, path)?;
    }
    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        value_type_matches(value, expected, path)?;
    }
    if let Some(expected) = schema.get("const")
        && value != expected
    {
        return Err(format!("{path}: const mismatch: expected {expected}, got {value}").into());
    }
    if let Some(options) = schema.get("enum").and_then(Value::as_array)
        && !options.contains(value)
    {
        return Err(format!("{path}: value {value} not in enum {options:?}").into());
    }
    if let Some(text) = value.as_str() {
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str)
            && !pattern_matches(pattern, text)?
        {
            return Err(format!("{path}: string {text:?} does not match {pattern}").into());
        }
        if let Some(min_length) = schema.get("minLength").and_then(Value::as_u64)
            && u64::try_from(text.chars().count())? < min_length
        {
            return Err(format!("{path}: string shorter than minLength {min_length}").into());
        }
    }
    if let Some(actual) = schema_integer(value) {
        if let Some(minimum) = schema.get("minimum").and_then(schema_integer)
            && actual < minimum
        {
            return Err(format!("{path}: {actual} below minimum {minimum}").into());
        }
        if let Some(maximum) = schema.get("maximum").and_then(schema_integer)
            && actual > maximum
        {
            return Err(format!("{path}: {actual} above maximum {maximum}").into());
        }
    }
    if let Some(object) = value.as_object() {
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for key in required {
                let key = key
                    .as_str()
                    .ok_or_else(|| format!("{path}: non-string required key"))?;
                if !object.contains_key(key) {
                    return Err(format!("{path}: missing required property {key}").into());
                }
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        if let Some(properties) = properties {
            for (key, property_schema) in properties {
                if let Some(property_value) = object.get(key) {
                    validate_schema_value(
                        property_value,
                        property_schema,
                        root,
                        &format!("{path}.{key}"),
                    )?;
                }
            }
        }
        if schema.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
            for key in object.keys() {
                let allowed = properties.is_some_and(|props| props.contains_key(key));
                if !allowed {
                    return Err(format!("{path}: unexpected property {key}").into());
                }
            }
        }
        if let Some(min_properties) = schema.get("minProperties").and_then(Value::as_u64)
            && u64::try_from(object.len())? < min_properties
        {
            return Err(format!("{path}: fewer than {min_properties} properties").into());
        }
    }
    if let Some(array) = value.as_array() {
        if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
            && u64::try_from(array.len())? < min_items
        {
            return Err(format!("{path}: fewer than {min_items} items").into());
        }
        if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64)
            && u64::try_from(array.len())? > max_items
        {
            return Err(format!("{path}: more than {max_items} items").into());
        }
        if let Some(prefix) = schema.get("prefixItems").and_then(Value::as_array) {
            for (index, item_schema) in prefix.iter().enumerate() {
                if let Some(item) = array.get(index) {
                    validate_schema_value(item, item_schema, root, &format!("{path}[{index}]"))?;
                }
            }
            if let Some(items_schema) = schema.get("items") {
                for (index, item) in array.iter().enumerate().skip(prefix.len()) {
                    validate_schema_value(item, items_schema, root, &format!("{path}[{index}]"))?;
                }
            }
        } else if let Some(items_schema) = schema.get("items") {
            for (index, item) in array.iter().enumerate() {
                validate_schema_value(item, items_schema, root, &format!("{path}[{index}]"))?;
            }
        }
        if let Some(contains) = schema.get("contains") {
            let found = array.iter().enumerate().any(|(index, item)| {
                validate_schema_value(item, contains, root, &format!("{path}[{index}]")).is_ok()
            });
            if !found {
                return Err(format!("{path}: array has no item matching contains").into());
            }
        }
        if schema.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            let mut seen = BTreeSet::new();
            for item in array {
                let rendered = serde_json::to_string(item)?;
                if !seen.insert(rendered) {
                    return Err(format!("{path}: duplicate array item").into());
                }
            }
        }
    }
    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for sub_schema in all_of {
            validate_schema_value(value, sub_schema, root, path)?;
        }
    }
    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
        let matched = any_of
            .iter()
            .any(|sub_schema| validate_schema_value(value, sub_schema, root, path).is_ok());
        if !matched {
            return Err(format!("{path}: value matches no anyOf schema").into());
        }
    }
    Ok(())
}

fn validate_governance_event(schema: &Value, event: &Value) -> TestResult<()> {
    validate_schema_value(event, schema, schema, "$")?;
    if let Some(content_schema) = schema.get("$defs").and_then(|defs| defs.get("content"))
        && content_schema.get("type").and_then(Value::as_str) == Some("object")
    {
        let content = event
            .get("content")
            .and_then(Value::as_str)
            .ok_or("event content missing for nested schema")?;
        let parsed: Value = serde_json::from_str(content)
            .map_err(|error| format!("event content JSON parse: {error}"))?;
        validate_schema_value(&parsed, content_schema, schema, "$.content")?;
    }
    Ok(())
}

fn schema_file_for_kind(kind: u32) -> TestResult<&'static str> {
    match kind {
        32_030 => Ok("parity-sidecar-32030.schema.json"),
        32_031 => Ok("claim-32031.schema.json"),
        2_032 => Ok("attestation-2032.schema.json"),
        1_985 => Ok("operator-policy-1985.schema.json"),
        other => Err(format!("unexpected governance event kind {other}").into()),
    }
}

fn validate_relay_events(fetched: &[Value]) -> TestResult<()> {
    let schema_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("governance/schemas");
    for event in fetched {
        let kind = field_u64(event, "kind")?;
        let kind_u32 = u32::try_from(kind)?;
        let schema_path = schema_dir.join(schema_file_for_kind(kind_u32)?);
        let schema: Value = serde_json::from_str(&fs::read_to_string(&schema_path)?)
            .map_err(|error| format!("parse schema {}: {error}", schema_path.display()))?;
        validate_governance_event(&schema, event)
            .map_err(|error| format!("schema rejection kind {kind_u32}: {error}"))?;
    }
    if let Some(first) = fetched.first() {
        let mut tampered = first.clone();
        if let Some(object) = tampered.as_object_mut() {
            object.insert("unexpected".to_string(), Value::Bool(true));
        }
        let kind = field_u64(&tampered, "kind")?;
        let schema_path = schema_dir.join(schema_file_for_kind(u32::try_from(kind)?)?);
        let schema: Value = serde_json::from_str(&fs::read_to_string(&schema_path)?)?;
        assert!(
            validate_governance_event(&schema, &tampered).is_err(),
            "schema validator accepted an unexpected top-level property"
        );
    }
    Ok(())
}

fn event_by_kind(events: &[Value], kind: u32) -> TestResult<&Value> {
    events
        .iter()
        .find(|event| event.get("kind").and_then(Value::as_u64) == Some(u64::from(kind)))
        .ok_or_else(|| format!("missing relayed event kind {kind}").into())
}

fn find_manifest_file(manifest: &tf_manifest::PackedManifest, path: &str) -> TestResult<usize> {
    manifest
        .files
        .iter()
        .position(|file| file.path == path)
        .ok_or_else(|| format!("manifest missing file {path}").into())
}

fn read_piece_fixture(
    manifest: &tf_manifest::PackedManifest,
    staged: &Path,
    file_index: usize,
) -> TestResult<(Vec<u8>, Vec<u8>, String)> {
    let file = manifest
        .files
        .get(file_index)
        .ok_or("manifest file index missing")?;
    let data = fs::read(staged.join(&file.path))?;
    let mut pieces = file_pieces(manifest, file_index)?;
    let piece = pieces.next().ok_or("missing first file piece")?;
    let length = usize::try_from(piece.length())?;
    let bytes = data
        .get(..length)
        .ok_or("first piece slice missing")?
        .to_vec();
    let hash = piece.blob_hash(&bytes)?.to_string();
    Ok((data, bytes, hash))
}

struct MockBlossom {
    address: SocketAddr,
    handle: JoinHandle<Result<Vec<String>, String>>,
}

impl MockBlossom {
    fn start(
        offer_name: &'static str,
        offer_value: String,
        retry_value: String,
        body: Vec<u8>,
    ) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let handle = thread::spawn(move || -> Result<Vec<String>, String> {
            let mut captured = Vec::with_capacity(2);
            for call in 0..2_u8 {
                let mut stream = accept_with_timeout(&listener)?;
                stream
                    .set_nonblocking(false)
                    .map_err(|error| error.to_string())?;
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|error| error.to_string())?;
                let request = read_http_head(&mut stream).map_err(|error| error.to_string())?;
                captured.push(request.clone());
                if call == 0 {
                    if request.contains("\r\nx-lightning:") || request.contains("\r\nx-cashu:") {
                        return Err("challenge request carried a proof header".to_string());
                    }
                    let response = format!(
                        "HTTP/1.1 402 Payment Required\r\n{offer_name}: {offer_value}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    stream
                        .write_all(response.as_bytes())
                        .map_err(|error| error.to_string())?;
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
                        .map_err(|error| error.to_string())?;
                    stream.write_all(&body).map_err(|error| error.to_string())?;
                }
                stream.flush().map_err(|error| error.to_string())?;
            }
            Ok(captured)
        });
        Ok(Self { address, handle })
    }

    fn finish(self) -> TestResult<Vec<String>> {
        match self.handle.join() {
            Ok(Ok(requests)) => Ok(requests),
            Ok(Err(message)) => Err(io::Error::other(message).into()),
            Err(_) => Err(io::Error::other("mock blossom thread panicked").into()),
        }
    }
}

fn accept_with_timeout(listener: &TcpListener) -> Result<TcpStream, String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("mock accept timeout".to_string());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(error.to_string()),
        }
    }
}

struct FetchSpec<'a> {
    staged: &'a str,
    loopback: &'a str,
    proof_flag: &'a str,
    proof_value: &'a str,
    file_index: usize,
    piece_index: usize,
    out: &'a str,
}

fn fetch_args(spec: FetchSpec<'_>) -> Vec<String> {
    vec![
        "rescue".to_string(),
        "fetch-402".to_string(),
        "--manifest-dir".to_string(),
        spec.staged.to_string(),
        "--name".to_string(),
        "dryrun".to_string(),
        "--file-index".to_string(),
        spec.file_index.to_string(),
        "--piece-index".to_string(),
        spec.piece_index.to_string(),
        "--authority".to_string(),
        "blossom.test:8443".to_string(),
        "--now".to_string(),
        NOW_SECS.to_string(),
        "--dry-run".to_string(),
        "--loopback-http".to_string(),
        spec.loopback.to_string(),
        spec.proof_flag.to_string(),
        spec.proof_value.to_string(),
        "--out".to_string(),
        spec.out.to_string(),
    ]
}

fn read_json_request(stream: &mut TcpStream) -> Result<Value, String> {
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut bounds = None;
    loop {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("request ended before body".to_string());
        }
        let chunk = buffer.get(..read).ok_or("request read slice")?;
        raw.extend_from_slice(chunk);
        if bounds.is_none()
            && let Some(separator) = raw.windows(4).position(|window| window == b"\r\n\r\n")
        {
            let head_bytes = raw.get(..separator).ok_or("request head slice")?;
            let head = std::str::from_utf8(head_bytes).map_err(|error| error.to_string())?;
            let mut content_length = None;
            for line in head.split("\r\n").skip(1) {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = Some(
                        value
                            .trim()
                            .parse::<usize>()
                            .map_err(|error| error.to_string())?,
                    );
                }
            }
            let length = content_length.ok_or("missing request content-length")?;
            let start = separator
                .checked_add(4)
                .ok_or("request body start overflow")?;
            let end = start
                .checked_add(length)
                .ok_or("request body end overflow")?;
            bounds = Some((start, end));
        }
        if let Some((start, end)) = bounds
            && raw.len() >= end
        {
            let body = raw.get(start..end).ok_or("missing request body")?;
            return serde_json::from_slice(body).map_err(|error| error.to_string());
        }
    }
}

struct MockMoneroRpc {
    endpoint: String,
    handle: JoinHandle<Result<Vec<Value>, String>>,
}

impl MockMoneroRpc {
    fn start(hashes: Vec<String>, fees: Vec<u64>) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let endpoint = listener.local_addr()?.to_string();
        let handle = thread::spawn(move || -> Result<Vec<Value>, String> {
            let mut captured = Vec::with_capacity(hashes.len());
            for (hash, fee) in hashes.iter().zip(&fees) {
                let mut stream = accept_with_timeout(&listener)?;
                stream
                    .set_nonblocking(false)
                    .map_err(|error| error.to_string())?;
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|error| error.to_string())?;
                let request = read_json_request(&mut stream)?;
                let id = request
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("mock RPC request missing id")?;
                let response = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tx_hash": hash,
                        "fee": fee
                    }
                });
                let body = serde_json::to_vec(&response).map_err(|error| error.to_string())?;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(head.as_bytes())
                    .map_err(|error| error.to_string())?;
                stream.write_all(&body).map_err(|error| error.to_string())?;
                stream.flush().map_err(|error| error.to_string())?;
                captured.push(request);
            }
            Ok(captured)
        });
        Ok(Self { endpoint, handle })
    }

    fn finish(self) -> TestResult<Vec<Value>> {
        match self.handle.join() {
            Ok(Ok(requests)) => Ok(requests),
            Ok(Err(message)) => Err(io::Error::other(message).into()),
            Err(_) => Err(io::Error::other("mock RPC thread panicked").into()),
        }
    }
}

fn maintainer_entry(pubkey_hex: &str, npub: &str) -> Value {
    json!({
        "legal_or_public_name": "Synthetic Maintainer",
        "github_handle": "synthetic-maintainer",
        "pubkey_hex": pubkey_hex,
        "npub": npub,
        "contact": "synthetic@example.invalid",
        "effective_date": "2026-12-20"
    })
}

fn active_maintainers(entries: Value) -> Value {
    json!({
        "schema": "treasureface.maintainers.v1",
        "status": "active",
        "publish_ready": true,
        "maintainers": entries,
        "d43_nip_pr_url": "https://example.invalid/nips/pr/1",
        "protocol_fee_bps": 0,
        "hard_gate_rule_3": {
            "requires_named_maintainer": true,
            "requires_d43_nip_pr": true
        }
    })
}

fn write_text(path: &Path, text: &str) -> TestResult<()> {
    fs::write(path, text)?;
    Ok(())
}

fn build_policy(archive_btmh: &str, claims: &[Value]) -> TestResult<Value> {
    let mut pairings = Vec::new();
    for claim in claims {
        let pubkey = field_str(claim, "pubkey")?;
        pairings.push(json!([archive_btmh, pubkey]));
    }
    let mut quorum = serde_json::Map::new();
    quorum.insert(
        archive_btmh.to_string(),
        json!({
            "min_distinct_asns": 1,
            "min_distinct_providers": 1
        }),
    );
    Ok(json!({
        "monthly_spend_cap_micro_usd": 10_000_000_u64,
        "min_rate_micro_usd": 1_000_000_u64,
        "max_rate_micro_usd": 3_000_000_u64,
        "approved_pairings": pairings,
        "quorum": Value::Object(quorum),
        "sub_minimum_policy": "round-up-within-cap"
    }))
}

fn build_facts(count: usize, passed_rounds: u64, total_rounds: u64) -> Value {
    let facts: Vec<Value> = (0..count)
        .map(|_| {
            json!({
                "shard_bytes": 4_000_000_000_u64,
                "passed_rounds": passed_rounds,
                "total_rounds": total_rounds,
                "asn": 64_500_u32,
                "provider_id": 1
            })
        })
        .collect();
    Value::Array(facts)
}

fn build_sla_events() -> Value {
    let mut events = Vec::new();
    for cycle in 0..4_u64 {
        let at = 8 * DAY_SECS * cycle;
        events.push(json!({
            "kind": "wake",
            "at_secs": at,
            "decision": {"tier": "DEAD", "wake_allowed": true},
            "excess": "pending"
        }));
        events.push(json!({
            "kind": "observe",
            "start_secs": at,
            "end_secs": at + WEEK_SECS,
            "minimum": 2
        }));
    }
    let fifth = 32 * DAY_SECS;
    events.push(json!({
        "kind": "wake",
        "at_secs": fifth,
        "decision": {"tier": "DEAD", "wake_allowed": true},
        "excess": "decline"
    }));
    events.push(json!({
        "kind": "observe",
        "start_secs": fifth,
        "end_secs": fifth + WEEK_SECS - 1,
        "minimum": 2
    }));
    events.push(json!({
        "kind": "observe",
        "start_secs": fifth + WEEK_SECS - 1,
        "end_secs": fifth + WEEK_SECS,
        "minimum": 2
    }));
    events.push(json!({
        "kind": "wake",
        "at_secs": fifth + WEEK_SECS + DAY_SECS,
        "decision": {"tier": "DEAD", "wake_allowed": true},
        "excess": "funded"
    }));
    json!({"year": 2026, "target": 4, "events": events})
}

#[test]
fn g5_six_crate_live_socket_dry_run() -> TestResult {
    let started = Instant::now();
    let temp = TempDir::new("e2e")?;
    let fixture = make_fixture(&temp)?;
    let fixture_text = path_text(&fixture)?;
    let source_manifest = pack_directory(PackingProfile::CanonicalV1_1, "dryrun", &fixture)?;
    assert_eq!(source_manifest.piece_length, L, "fixture piece length");
    assert_eq!(source_manifest.files.len(), 4, "fixture file count");
    let file_spans: Vec<(&str, u64)> = source_manifest
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.length))
        .collect();
    let fixture_piece_count = pieces_from_files(L, &file_spans)?.len();
    assert_eq!(fixture_piece_count, 5, "fixture piece count");
    let btih = source_manifest.btih.clone();
    let btmh = source_manifest.btmh.clone();

    // (a) tf-manifest: real GGUF gate, canonical hybrid pack, and D45 small tier.
    let gguf_path = fixture.join("model.gguf");
    let gguf_text = path_text(&gguf_path)?;
    let gguf = run_ok(&strings(&["verify-gguf", &gguf_text]))?;
    assert_eq!(
        gguf.trim_end(),
        "OK version=3 tensors=1 kv_count=3 alignment=32 data_start=192 tensor_data_end=224 file_size=224",
        "GGUF summary"
    );
    let torrent_path = temp.path().join("dryrun.torrent");
    let torrent_text = path_text(&torrent_path)?;
    let pack_output = run_ok(&strings(&[
        "pack",
        &fixture_text,
        "--name",
        "dryrun",
        "--out",
        &torrent_text,
    ]))?;
    let pack_fields = parse_key_values(&pack_output);
    assert_eq!(
        pack_fields.get("btih").map(String::as_str),
        Some(btih.as_str()),
        "packed btih"
    );
    assert_eq!(
        pack_fields.get("btmh").map(String::as_str),
        Some(btmh.as_str()),
        "packed btmh"
    );
    assert_eq!(
        pack_fields.get("piece_length").map(String::as_str),
        Some("262144"),
        "packed piece length"
    );
    assert_eq!(
        pack_fields.get("files").map(String::as_str),
        Some("4"),
        "packed file count"
    );
    assert_eq!(
        pack_fields
            .get("total_bytes")
            .and_then(|value| value.parse::<u64>().ok()),
        Some(source_manifest.total_bytes),
        "packed total bytes"
    );
    let torrent_bytes = fs::read(&torrent_path)?;
    assert!(torrent_bytes.starts_with(b"d4:info"), "torrent prefix");
    assert!(torrent_bytes.ends_with(b"ee"), "torrent suffix");
    let parity_output = run_ok(&strings(&[
        "parity-check",
        "--piece-length",
        "262144",
        "--tier",
        "small",
        "--dir",
        &fixture_text,
    ]))?;
    assert_eq!(
        parity_output.trim_end(),
        "OK piece_length=262144 blocks=16 cell_bytes=1024 k=1 m=1 dispersion=ok pieces=5 stripes=5",
        "parity-check summary"
    );

    // (b) tf-scanner: persistent index plus 3-ASN DEAD and IMMORTAL observations.
    let dead_observations = json!({"rounds": [
        {
            "round": 10,
            "reports": [
                {"observer": 1, "asn": 64500, "count": 0, "webseed": "missing", "independent": false},
                {"observer": 2, "asn": 64501, "count": 0, "webseed": "missing", "independent": false},
                {"observer": 3, "asn": 64502, "count": 0, "webseed": "missing", "independent": false}
            ]
        },
        {
            "round": 11,
            "reports": [
                {"observer": 1, "asn": 64500, "count": 0, "webseed": "missing", "independent": false},
                {"observer": 2, "asn": 64501, "count": 0, "webseed": "missing", "independent": false},
                {"observer": 3, "asn": 64502, "count": 0, "webseed": "missing", "independent": false}
            ]
        }
    ]});
    let immortal_observations = json!({"rounds": [{
        "round": 30,
        "reports": [
            {"observer": 1, "asn": 64500, "count": 6, "webseed": "alive", "independent": true},
            {"observer": 2, "asn": 64501, "count": 6, "webseed": "alive", "independent": true},
            {"observer": 3, "asn": 64502, "count": 6, "webseed": "alive", "independent": true}
        ]
    }]});
    let dead_path = temp.path().join("observations-dead.json");
    let immortal_path = temp.path().join("observations-immortal.json");
    write_text(&dead_path, &dead_observations.to_string())?;
    write_text(&immortal_path, &immortal_observations.to_string())?;
    let index_path = temp.path().join("scan-index.redb");
    let index_text = path_text(&index_path)?;
    let dead_text = path_text(&dead_path)?;
    let immortal_text = path_text(&immortal_path)?;
    let dead_scan = run_ok(&strings(&[
        "scan",
        &fixture_text,
        "--index",
        &index_text,
        "--classify",
        &dead_text,
    ]))?;
    let dead_json: Value = serde_json::from_str(&dead_scan)?;
    assert_eq!(field_str(&dead_json, "schema")?, "treasureface.scan.v1");
    assert_eq!(field_u64(&dead_json, "total_files")?, 4);
    assert_eq!(
        field_u64(&dead_json, "total_bytes")?,
        source_manifest.total_bytes
    );
    let dead_class = field(&dead_json, "classification")?;
    assert_eq!(field_str(dead_class, "tier")?, "DEAD");
    assert!(field_bool(dead_class, "wake_allowed")?, "DEAD wake allowed");
    let immortal_scan = run_ok(&strings(&[
        "scan",
        &fixture_text,
        "--index",
        &index_text,
        "--classify",
        &immortal_text,
    ]))?;
    let immortal_json: Value = serde_json::from_str(&immortal_scan)?;
    let immortal_class = field(&immortal_json, "classification")?;
    assert_eq!(field_str(immortal_class, "tier")?, "IMMORTAL");
    assert!(
        !field_bool(immortal_class, "wake_allowed")?,
        "IMMORTAL wake blocked"
    );
    assert!(fs::metadata(&index_path)?.len() > 0, "persistent index");

    // (c) tf-probe: live 40-challenge round, signed events, loopback NIP-01 relay.
    let claims = build_settlement_claims(&btmh, 16)?;
    let relay_claim = claims.first().ok_or("missing settlement claim")?.clone();
    let attestation_event = run_probe_attestation(&source_manifest, &fixture)?;
    let parity_event = build_parity_sidecar_event(&source_manifest, &fixture)?;
    let policy_event = build_operator_policy_event(&source_manifest)?;
    let relay_input = vec![parity_event, relay_claim, attestation_event, policy_event];
    let fetched_events = relay_round_trip(&relay_input)?;
    assert_eq!(fetched_events.len(), 4, "relay fetched four events");
    validate_relay_events(&fetched_events)?;
    let fetched_claim = event_by_kind(&fetched_events, 32_031)?;
    let fetched_attestation = event_by_kind(&fetched_events, 2_032)?;
    let claim_path = temp.path().join("relay-claim.json");
    let attestation_path = temp.path().join("relay-attestation.json");
    write_text(&claim_path, &serde_json::to_string(fetched_claim)?)?;
    write_text(
        &attestation_path,
        &serde_json::to_string(fetched_attestation)?,
    )?;
    let claim_text = path_text(&claim_path)?;
    let attestation_text = path_text(&attestation_path)?;
    let claim_verify = run_ok(&strings(&["probe", "verify-claim", &claim_text]))?;
    let claim_summary: Value = serde_json::from_str(&claim_verify)?;
    assert_eq!(
        field_str(&claim_summary, "schema")?,
        "treasureface.probe.claim.v1"
    );
    assert!(field_bool(&claim_summary, "valid")?, "claim valid");
    assert_eq!(
        field_str(&claim_summary, "event_id")?,
        field_str(fetched_claim, "id")?
    );
    assert_eq!(field_str(&claim_summary, "archive_btmh")?, btmh.as_str());
    assert_eq!(field_str(&claim_summary, "rail")?, "xmr");
    let attestation_verify = run_ok(&strings(&[
        "probe",
        "verify-attestation",
        &attestation_text,
    ]))?;
    let attestation_summary: Value = serde_json::from_str(&attestation_verify)?;
    assert_eq!(
        field_str(&attestation_summary, "schema")?,
        "treasureface.probe.attestation.v1"
    );
    assert!(
        field_bool(&attestation_summary, "valid")?,
        "attestation valid"
    );
    assert_eq!(field_u64(&attestation_summary, "passed_challenges")?, 40);
    assert!(
        field_bool(&attestation_summary, "round_passed")?,
        "attestation round passed"
    );
    assert_eq!(field_u64(&attestation_summary, "challenges")?, 40);
    assert_eq!(field_u64(&attestation_summary, "drand_round")?, ROUND);
    assert_eq!(
        field_str(&attestation_summary, "archive_btmh")?,
        btmh.as_str()
    );

    // (d) tf-lazarus: paid D44 seal, proof-checked restore, pack identity, M12 SLA.
    let key_dir = temp.path().join("isolated-key");
    fs::create_dir_all(&key_dir)?;
    let key_path = key_dir.join("master.key");
    let key_bytes = [0x47_u8; 32];
    fs::write(&key_path, key_bytes)?;
    let key_text = path_text(&key_path)?;
    let key_hex = hex(&key_bytes);
    let replica_a = temp.path().join("replica-a");
    let replica_b = temp.path().join("replica-b");
    let state_path = temp.path().join("lazarus-state.json");
    let replica_a_text = path_text(&replica_a)?;
    let replica_b_text = path_text(&replica_b)?;
    let state_text = path_text(&state_path)?;
    let seal_output = run_ok(&strings(&[
        "lazarus",
        "seal",
        &fixture_text,
        "--name",
        "dryrun",
        "--replica-a",
        &replica_a_text,
        "--replica-b",
        &replica_b_text,
        "--key-file",
        &key_text,
        "--state",
        &state_text,
        "--erase-count",
        "2",
    ]))?;
    let seal_json: Value = serde_json::from_str(&seal_output)?;
    assert_eq!(
        field_str(&seal_json, "schema")?,
        "treasureface.lazarus.seal.v1"
    );
    assert_eq!(field_str(&seal_json, "name")?, "dryrun");
    assert_eq!(field_str(&seal_json, "profile")?, "canonical");
    assert_eq!(field_str(&seal_json, "btih")?, btih.as_str());
    assert_eq!(field_str(&seal_json, "btmh")?, btmh.as_str());
    assert_eq!(field_u64(&seal_json, "piece_length")?, L);
    assert_eq!(
        field_u64(&seal_json, "total_bytes")?,
        source_manifest.total_bytes
    );
    assert_eq!(field_u64(&seal_json, "files")?, 4);
    assert_eq!(field_u64(&seal_json, "pieces")?, 5);
    let parity_pieces = field_u64(&seal_json, "parity_pieces")?;
    assert_eq!(parity_pieces, 5);
    let lazarus_erased = field_u64(&seal_json, "erased")?;
    assert_eq!(lazarus_erased, 2);
    let seal_archive_bytes = field_u64(&seal_json, "archive_bytes")?;
    assert!(seal_archive_bytes > 0, "sealed cold layout bytes");
    let state_raw = fs::read(&state_path)?;
    let state_raw_text = String::from_utf8(state_raw.clone())?;
    assert!(!state_raw_text.contains(&key_hex), "state leaked key hex");
    assert!(
        !seal_output.contains(&key_hex),
        "seal stdout leaked key hex"
    );
    assert!(
        !state_raw
            .windows(key_bytes.len())
            .any(|window| window == key_bytes),
        "state leaked raw key bytes"
    );
    let state_json: Value = serde_json::from_str(&state_raw_text)?;
    assert_eq!(
        field_str(&state_json, "schema")?,
        "treasureface.lazarus.state.v1"
    );
    assert_eq!(
        field_array(&state_json, "parity_roots")?.len(),
        usize::try_from(parity_pieces)?
    );
    assert!(!field_array(&state_json, "slots")?.is_empty());
    assert!(fs::read_dir(&replica_a)?.count() > 0, "replica A objects");
    assert!(fs::read_dir(&replica_b)?.count() > 0, "replica B objects");
    let staging_parent = temp.path().join("staging-parent");
    let staging_parent_text = path_text(&staging_parent)?;
    let restore_output = run_ok(&strings(&[
        "lazarus",
        "restore",
        "--state",
        &state_text,
        "--source-dir",
        &fixture_text,
        "--replica-a",
        &replica_a_text,
        "--replica-b",
        &replica_b_text,
        "--key-file",
        &key_text,
        "--staging-parent",
        &staging_parent_text,
    ]))?;
    assert!(
        !restore_output.contains(&key_hex),
        "restore stdout leaked key hex"
    );
    let restore_json: Value = serde_json::from_str(&restore_output)?;
    assert_eq!(
        field_str(&restore_json, "schema")?,
        "treasureface.lazarus.restore.v1"
    );
    assert_eq!(field_str(&restore_json, "btih")?, btih.as_str());
    assert_eq!(field_str(&restore_json, "btmh")?, btmh.as_str());
    assert_eq!(field_u64(&restore_json, "files")?, 4);
    let staged_dir_text = field_str(&restore_json, "staged_dir")?.to_owned();
    let staged_dir = PathBuf::from(&staged_dir_text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&staged_dir)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "staging directory mode");
    }
    let staged_pack = run_ok(&strings(&["pack", &staged_dir_text, "--name", "dryrun"]))?;
    let staged_pack_fields = parse_key_values(&staged_pack);
    assert_eq!(
        staged_pack_fields.get("btih").map(String::as_str),
        Some(btih.as_str()),
        "staged pack btih"
    );
    assert_eq!(
        staged_pack_fields.get("btmh").map(String::as_str),
        Some(btmh.as_str()),
        "staged pack btmh"
    );
    let sla_path = temp.path().join("sla-events.json");
    write_text(&sla_path, &build_sla_events().to_string())?;
    let sla_text = path_text(&sla_path)?;
    let sla_output = run_ok(&strings(&["lazarus", "sla-check", "--events", &sla_text]))?;
    let sla_json: Value = serde_json::from_str(&sla_output)?;
    assert_eq!(
        field_str(&sla_json, "schema")?,
        "treasureface.lazarus.sla.v1"
    );
    assert_eq!(field_u64(&sla_json, "included_used")?, 4);
    assert_eq!(field_str(&sla_json, "window")?, "Serving");
    assert!(
        !field_bool(&sla_json, "retainer_suspended")?,
        "retainer not suspended"
    );
    let sla_events = field_array(&sla_json, "events")?;
    assert_eq!(sla_events.len(), 12);
    for index in [0_usize, 2, 4, 6] {
        let outcome = sla_events.get(index).ok_or("missing sla wake event")?;
        assert_eq!(field_str(outcome, "wake")?, "Included");
    }
    let decline = sla_events.get(8).ok_or("missing decline event")?;
    assert_eq!(field_str(decline, "wake")?, "Requorum");
    assert!(
        field_bool(decline, "retainer_suspended")?,
        "decline suspends retainer"
    );
    let suspended_hold = sla_events.get(9).ok_or("missing suspended hold")?;
    assert_eq!(field_str(suspended_hold, "window")?, "Requorum");
    assert!(
        field_bool(suspended_hold, "retainer_suspended")?,
        "suspended hold remains suspended"
    );
    let released_hold = sla_events.get(10).ok_or("missing released hold")?;
    assert_eq!(field_str(released_hold, "window")?, "Idle");
    assert!(
        !field_bool(released_hold, "retainer_suspended")?,
        "seven-day hold releases suspension"
    );
    let funded = sla_events.last().ok_or("missing funded event")?;
    assert_eq!(field_str(funded, "wake")?, "Funded");
    assert_eq!(field_u64(funded, "included_used")?, 4);

    // (e) tf-rescue: flat blob hashes and BUD-07 Lightning/Cashu loopback fetches.
    let blob_output = run_ok(&strings(&[
        "rescue",
        "blob-hashes",
        &staged_dir_text,
        "--name",
        "dryrun",
    ]))?;
    let blob_json: Value = serde_json::from_str(&blob_output)?;
    assert_eq!(
        field_str(&blob_json, "schema")?,
        "treasureface.rescue.blob-hashes.v1"
    );
    assert_eq!(field_str(&blob_json, "btih")?, btih.as_str());
    assert_eq!(field_str(&blob_json, "btmh")?, btmh.as_str());
    assert_eq!(field_u64(&blob_json, "real_blob_hashes")?, 5);
    assert_eq!(field_u64(&blob_json, "parity_blob_hashes")?, 5);
    let blob_hashes = field_array(&blob_json, "blob_hashes")?;
    assert_eq!(blob_hashes.len(), 10);
    assert!(
        blob_hashes
            .iter()
            .all(|value| value.as_str().is_some_and(|text| is_lower_hex(text, 64))),
        "all blob hashes are flat lowercase SHA-256"
    );
    let restored_manifest = pack_directory(PackingProfile::CanonicalV1_1, "dryrun", &staged_dir)?;
    assert_eq!(restored_manifest.btih, btih);
    assert_eq!(restored_manifest.btmh, btmh);
    let weights_index = find_manifest_file(&restored_manifest, "weights.bin")?;
    let tokenizer_index = find_manifest_file(&restored_manifest, "tokenizer.json")?;
    let (_, lightning_expected, weights_hash) =
        read_piece_fixture(&restored_manifest, &staged_dir, weights_index)?;
    let (_, cashu_expected, tokenizer_hash) =
        read_piece_fixture(&restored_manifest, &staged_dir, tokenizer_index)?;
    let hash_texts: Vec<&str> = blob_hashes.iter().filter_map(Value::as_str).collect();
    assert!(hash_texts.contains(&weights_hash.as_str()));
    assert!(hash_texts.contains(&tokenizer_hash.as_str()));

    let preimage_hex = "ab".repeat(32);
    let lightning_server = MockBlossom::start(
        "X-Lightning",
        INVOICE.to_string(),
        preimage_hex.clone(),
        lightning_expected.clone(),
    )?;
    let lightning_loopback = lightning_server.address.to_string();
    let lightning_out = temp.path().join("rescue-lightning.bin");
    let lightning_out_text = path_text(&lightning_out)?;
    let lightning_args = fetch_args(FetchSpec {
        staged: &staged_dir_text,
        loopback: &lightning_loopback,
        proof_flag: "--lightning-preimage",
        proof_value: &preimage_hex,
        file_index: weights_index,
        piece_index: 0,
        out: &lightning_out_text,
    });
    let lightning_output = run_ok(&lightning_args)?;
    let lightning_requests = lightning_server.finish()?;
    assert_eq!(lightning_requests.len(), 2, "lightning BUD-07 retry count");
    let lightning_json: Value = serde_json::from_str(&lightning_output)?;
    assert_eq!(
        field_str(&lightning_json, "schema")?,
        "treasureface.rescue.fetch-402.v1"
    );
    assert!(
        field_bool(&lightning_json, "verified")?,
        "lightning verified"
    );
    assert_eq!(
        field_str(&lightning_json, "blob_hash")?,
        weights_hash.as_str()
    );
    assert_eq!(
        field_u64(&lightning_json, "bytes")?,
        u64::try_from(lightning_expected.len())?
    );
    assert_eq!(fs::read(&lightning_out)?, lightning_expected);
    let lightning_ref = format!("\r\nx-lightning: {preimage_hex}\r\n");
    assert!(
        lightning_requests
            .get(1)
            .is_some_and(|request| request.contains(&lightning_ref)),
        "lightning retry carried preimage proof"
    );
    assert!(
        !lightning_output.contains(&preimage_hex),
        "lightning output leaked preimage"
    );

    let cashu_server = MockBlossom::start(
        "X-Cashu",
        CASHU_REQUEST.to_string(),
        CASHU_TOKEN.to_string(),
        cashu_expected.clone(),
    )?;
    let cashu_loopback = cashu_server.address.to_string();
    let cashu_out = temp.path().join("rescue-cashu.bin");
    let cashu_out_text = path_text(&cashu_out)?;
    let cashu_args = fetch_args(FetchSpec {
        staged: &staged_dir_text,
        loopback: &cashu_loopback,
        proof_flag: "--cashu-token",
        proof_value: CASHU_TOKEN,
        file_index: tokenizer_index,
        piece_index: 0,
        out: &cashu_out_text,
    });
    let cashu_output = run_ok(&cashu_args)?;
    let cashu_requests = cashu_server.finish()?;
    assert_eq!(cashu_requests.len(), 2, "cashu BUD-07 retry count");
    let cashu_json: Value = serde_json::from_str(&cashu_output)?;
    assert!(field_bool(&cashu_json, "verified")?, "cashu verified");
    assert_eq!(
        field_str(&cashu_json, "blob_hash")?,
        tokenizer_hash.as_str()
    );
    assert_eq!(
        field_u64(&cashu_json, "bytes")?,
        u64::try_from(cashu_expected.len())?
    );
    assert_eq!(fs::read(&cashu_out)?, cashu_expected);
    let cashu_ref = format!("\r\nx-cashu: {CASHU_TOKEN}\r\n");
    assert!(
        cashu_requests
            .get(1)
            .is_some_and(|request| request.contains(&cashu_ref)),
        "cashu retry carried token proof"
    );
    assert!(
        !cashu_output.contains(CASHU_TOKEN),
        "cashu output leaked token"
    );

    // (f) tf-probe settlement + M20: dry-run RPC batching, D47 floor, custody rule.
    let claims_path = temp.path().join("claims.json");
    let facts_path = temp.path().join("facts.json");
    let policy_path = temp.path().join("policy.json");
    write_text(&claims_path, &serde_json::to_string(&claims)?)?;
    write_text(&facts_path, &build_facts(claims.len(), 10, 10).to_string())?;
    write_text(&policy_path, &build_policy(&btmh, &claims)?.to_string())?;
    let disjoint_pubkey = pubkey_hex_for(0x77)?;
    let disjoint_npub = "npub1jzvemwl5xq6tl7ca65l2c845cvayagwy7j96tpw0mcurppq0q42swqhm8w";
    let maintainers_path = temp.path().join("temp-active-MAINTAINERS.json");
    write_text(
        &maintainers_path,
        &active_maintainers(json!([maintainer_entry(&disjoint_pubkey, disjoint_npub)])).to_string(),
    )?;
    let claims_text = path_text(&claims_path)?;
    let facts_text = path_text(&facts_path)?;
    let policy_text = path_text(&policy_path)?;
    let maintainers_text = path_text(&maintainers_path)?;
    let hash_one = "11".repeat(32);
    let hash_two = "22".repeat(32);
    let mock_rpc = MockMoneroRpc::start(
        vec![hash_one.clone(), hash_two.clone()],
        vec![56_470_588, 56_470_588],
    )?;
    let pay_args = strings(&[
        "pay",
        "--claims",
        &claims_text,
        "--facts",
        &facts_text,
        "--policy",
        &policy_text,
        "--xmr-rate-usd",
        "340",
        "--rpc",
        &mock_rpc.endpoint,
        "--maintainers",
        &maintainers_text,
        "--dry-run",
    ]);
    let pay_output = run_ok(&pay_args)?;
    let captured_requests = mock_rpc.finish()?;
    let pay_json: Value = serde_json::from_str(&pay_output)?;
    assert_eq!(field_str(&pay_json, "schema")?, "treasureface.pay.v1");
    assert!(field_bool(&pay_json, "dry_run")?, "pay dry_run");
    assert_eq!(field_u64(&pay_json, "protocol_fee_bps")?, 0);
    assert_eq!(field_str(&pay_json, "network")?, "stagenet");
    assert_eq!(field_u64(&pay_json, "total_micro_usd")?, 384_000);
    assert_eq!(field_u64(&pay_json, "fee_drag_bps")?, 1_000);
    let requests = field_array(&pay_json, "requests")?;
    assert_eq!(requests.len(), 2, "two payment batches");
    let first_request = requests.first().ok_or("missing first pay request")?;
    let second_request = requests.get(1).ok_or("missing second pay request")?;
    assert_eq!(field_str(first_request, "method")?, "transfer");
    assert_eq!(field_str(second_request, "method")?, "transfer");
    let first_params = field(first_request, "params")?;
    let second_params = field(second_request, "params")?;
    assert!(
        field_bool(first_params, "do_not_relay")?,
        "first batch no relay"
    );
    assert!(
        field_bool(second_params, "do_not_relay")?,
        "second batch no relay"
    );
    assert_eq!(
        field_array(first_params, "destinations")?.len(),
        15,
        "first batch has 15 payees"
    );
    assert_eq!(
        field_array(second_params, "destinations")?.len(),
        1,
        "second batch has 1 payee"
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.get("method").and_then(Value::as_str) == Some("relay_tx")),
        "no relay_tx request"
    );
    let responses = field_array(&pay_json, "responses")?;
    assert_eq!(responses.len(), 2);
    assert_eq!(
        field_str(
            responses.first().ok_or("missing first response")?,
            "tx_hash"
        )?,
        hash_one.as_str()
    );
    assert_eq!(
        field_str(
            responses.get(1).ok_or("missing second response")?,
            "tx_hash"
        )?,
        hash_two.as_str()
    );
    assert_eq!(captured_requests.len(), 2, "mock captured two RPC calls");
    for (index, request) in captured_requests.iter().enumerate() {
        assert_eq!(field_str(request, "method")?, "transfer");
        assert_ne!(field_str(request, "method")?, "relay_tx");
        let params = field(request, "params")?;
        assert!(
            field_bool(params, "do_not_relay")?,
            "captured batch no relay"
        );
        let expected_len = if index == 0 { 15 } else { 1 };
        assert_eq!(field_array(params, "destinations")?.len(), expected_len);
    }
    let colliding_pubkey = field_str(claims.first().ok_or("missing first claim")?, "pubkey")?;
    let colliding_npub = "npub1dyc0gmwsk9kcvm2e6yz54f3jnze4wjvu6xrzaut08a2lrjhuawpqt5jdch";
    let colliding_path = temp.path().join("temp-active-MAINTAINERS-colliding.json");
    write_text(
        &colliding_path,
        &active_maintainers(json!([maintainer_entry(colliding_pubkey, colliding_npub)]))
            .to_string(),
    )?;
    let colliding_text = path_text(&colliding_path)?;
    let colliding_args = strings(&[
        "pay",
        "--claims",
        &claims_text,
        "--facts",
        &facts_text,
        "--policy",
        &policy_text,
        "--xmr-rate-usd",
        "340",
        "--rpc",
        "127.0.0.1:1",
        "--maintainers",
        &colliding_text,
        "--dry-run",
    ]);
    let (code, stdout, stderr) = run_err(&colliding_args)?;
    assert_eq!(code, Some(2), "M20 collision exit code");
    assert!(stdout.is_empty(), "M20 collision stdout: {stdout}");
    assert!(
        stderr.contains("MaintainerCustodyForbidden"),
        "M20 collision stderr: {stderr}"
    );

    let floor_claims: Vec<Value> = claims.iter().take(2).cloned().collect();
    let floor_facts = json!([
        {
            "shard_bytes": 4_000_000_000_u64,
            "passed_rounds": 9_u64,
            "total_rounds": 10_u64,
            "asn": 64_500_u32,
            "provider_id": 1
        },
        {
            "shard_bytes": 4_000_000_000_u64,
            "passed_rounds": 89_u64,
            "total_rounds": 100_u64,
            "asn": 64_501_u32,
            "provider_id": 1
        }
    ]);
    let floor_claims_path = temp.path().join("floor-claims.json");
    let floor_facts_path = temp.path().join("floor-facts.json");
    let floor_policy_path = temp.path().join("floor-policy.json");
    write_text(&floor_claims_path, &serde_json::to_string(&floor_claims)?)?;
    write_text(&floor_facts_path, &floor_facts.to_string())?;
    write_text(
        &floor_policy_path,
        &build_policy(&btmh, &floor_claims)?.to_string(),
    )?;
    let floor_claims_text = path_text(&floor_claims_path)?;
    let floor_facts_text = path_text(&floor_facts_path)?;
    let floor_policy_text = path_text(&floor_policy_path)?;
    let floor_output = run_ok(&strings(&[
        "pay",
        "--claims",
        &floor_claims_text,
        "--facts",
        &floor_facts_text,
        "--policy",
        &floor_policy_text,
        "--xmr-rate-usd",
        "340",
        "--dry-run",
    ]))?;
    let floor_json: Value = serde_json::from_str(&floor_output)?;
    assert_eq!(
        field_u64(&floor_json, "total_micro_usd")?,
        21_600,
        "9/10 paid, 89/100 forfeited"
    );
    let floor_requests = field_array(&floor_json, "requests")?;
    assert_eq!(floor_requests.len(), 1);
    let floor_params = field(
        floor_requests.first().ok_or("missing floor request")?,
        "params",
    )?;
    assert_eq!(
        field_array(floor_params, "destinations")?.len(),
        1,
        "only the 9/10 claim is payable"
    );

    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!(
        "G5 E2E DRY RUN PASS btih={btih} btmh={btmh} archive_bytes={} files={} pieces={} parity_pieces={} relay_events={} probe_challenges=40 lazarus_erased={} rescue_rails=lightning+cashu pay_batches=15+1 elapsed_ms={elapsed_ms:.3}",
        source_manifest.total_bytes,
        source_manifest.files.len(),
        fixture_piece_count,
        parity_pieces,
        fetched_events.len(),
        lazarus_erased,
    );
    Ok(())
}

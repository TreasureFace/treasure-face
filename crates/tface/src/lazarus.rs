//! `tface lazarus` — pure-`std` D44 cold-custody rehearsal commands.

use crate::{CliError, format_json, option_value, read_json_file, split_option};
use serde::{Deserialize, Serialize};
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;
use std::slice::Iter;
use std::time::Duration;
use tf_lazarus::{
    Archive, CHUNK_BYTES, ColdPiece, ColdStore, Excess, LocalStore, Placement, Posture, Replica,
    Wake, WakeSla, Window, restore,
};
use tf_manifest::{
    CauchyMatrix, FileSpan, PackedManifest, PackingProfile, StripePlan, encode_stripe,
    pack_directory, parity_piece_root, prove_file_block, read_padded_piece, tier_for_bytes,
};
use tf_scanner::{Decision, Ladder, Report, Webseed};

const STATE_SCHEMA: &str = "treasureface.lazarus.state.v1";
const SEAL_SCHEMA: &str = "treasureface.lazarus.seal.v1";
const RESTORE_SCHEMA: &str = "treasureface.lazarus.restore.v1";
const SLA_SCHEMA: &str = "treasureface.lazarus.sla.v1";
const PROFILE: &str = "canonical";
const DEFAULT_ERASE_COUNT: usize = 2;
const DAY: Duration = Duration::from_hours(24);
const PROOF_BLOCK: u64 = 0;

pub(crate) fn lazarus_command(args: &[String]) -> Result<String, CliError> {
    let Some((subcommand, rest)) = args.split_first() else {
        return Err(CliError::usage(
            "lazarus: missing subcommand (seal|restore|sla-check)",
        ));
    };
    match subcommand.as_str() {
        "seal" => seal_command(rest),
        "restore" => restore_command(rest),
        "sla-check" => sla_check_command(rest),
        other => Err(CliError::usage(format!(
            "unknown lazarus subcommand: {other}"
        ))),
    }
}

#[derive(Default)]
struct SealArgs {
    dir: Option<String>,
    name: Option<String>,
    replica_a: Option<String>,
    replica_b: Option<String>,
    key_file: Option<String>,
    state: Option<String>,
    erase_count: Option<usize>,
}

fn parse_seal_args(args: &[String]) -> Result<SealArgs, CliError> {
    let mut parsed = SealArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some((option, inline)) = split_option(arg) {
            apply_seal_option(&mut parsed, option, inline, &mut iter)?;
        } else if parsed.dir.is_some() {
            return Err(CliError::usage(format!(
                "lazarus seal: unexpected argument: {arg}"
            )));
        } else {
            parsed.dir = Some(arg.clone());
        }
    }
    Ok(parsed)
}

fn seal_slot_first<'a>(parsed: &'a mut SealArgs, option: &str) -> Option<&'a mut Option<String>> {
    match option {
        "name" => Some(&mut parsed.name),
        "replica-a" => Some(&mut parsed.replica_a),
        "replica-b" => Some(&mut parsed.replica_b),
        _ => None,
    }
}

fn seal_slot_tail<'a>(parsed: &'a mut SealArgs, option: &str) -> Option<&'a mut Option<String>> {
    match option {
        "key-file" => Some(&mut parsed.key_file),
        "state" => Some(&mut parsed.state),
        _ => None,
    }
}

fn apply_seal_option<'a>(
    parsed: &mut SealArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    let value = option_value(iter, inline, option)?;
    if option == "erase-count" {
        parsed.erase_count = Some(parse_usize(value, option)?);
        return Ok(());
    }
    if let Some(slot) = seal_slot_first(parsed, option) {
        *slot = Some(value.to_owned());
        return Ok(());
    }
    if let Some(slot) = seal_slot_tail(parsed, option) {
        *slot = Some(value.to_owned());
        return Ok(());
    }
    Err(CliError::usage(format!(
        "unknown option for lazarus seal: --{option}"
    )))
}

#[derive(Default)]
struct RestoreArgs {
    state: Option<String>,
    source_dir: Option<String>,
    replica_a: Option<String>,
    replica_b: Option<String>,
    key_file: Option<String>,
    staging_parent: Option<String>,
}

fn parse_restore_args(args: &[String]) -> Result<RestoreArgs, CliError> {
    let mut parsed = RestoreArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some((option, inline)) = split_option(arg) else {
            return Err(CliError::usage(format!(
                "lazarus restore: unexpected argument: {arg}"
            )));
        };
        apply_restore_option(&mut parsed, option, inline, &mut iter)?;
    }
    Ok(parsed)
}

fn restore_slot_first<'a>(
    parsed: &'a mut RestoreArgs,
    option: &str,
) -> Option<&'a mut Option<String>> {
    match option {
        "state" => Some(&mut parsed.state),
        "source-dir" => Some(&mut parsed.source_dir),
        "replica-a" => Some(&mut parsed.replica_a),
        _ => None,
    }
}

fn restore_slot_tail<'a>(
    parsed: &'a mut RestoreArgs,
    option: &str,
) -> Option<&'a mut Option<String>> {
    match option {
        "replica-b" => Some(&mut parsed.replica_b),
        "key-file" => Some(&mut parsed.key_file),
        "staging-parent" => Some(&mut parsed.staging_parent),
        _ => None,
    }
}

fn apply_restore_option<'a>(
    parsed: &mut RestoreArgs,
    option: &'a str,
    inline: Option<&'a str>,
    iter: &mut Iter<'a, String>,
) -> Result<(), CliError> {
    let value = option_value(iter, inline, option)?;
    if let Some(slot) = restore_slot_first(parsed, option) {
        *slot = Some(value.to_owned());
        return Ok(());
    }
    if let Some(slot) = restore_slot_tail(parsed, option) {
        *slot = Some(value.to_owned());
        return Ok(());
    }
    Err(CliError::usage(format!(
        "unknown option for lazarus restore: --{option}"
    )))
}

#[derive(Default)]
struct SlaArgs {
    events: Option<String>,
}

fn parse_sla_args(args: &[String]) -> Result<SlaArgs, CliError> {
    let mut parsed = SlaArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some((option, inline)) = split_option(arg) else {
            return Err(CliError::usage(format!(
                "lazarus sla-check: unexpected argument: {arg}"
            )));
        };
        match option {
            "events" => parsed.events = Some(option_value(&mut iter, inline, option)?.to_owned()),
            _ => {
                return Err(CliError::usage(format!(
                    "unknown option for lazarus sla-check: --{option}"
                )));
            }
        }
    }
    Ok(parsed)
}

#[derive(Debug, Serialize, Deserialize)]
struct LazarusState {
    schema: String,
    manifest: ManifestState,
    archive: ArchiveState,
    parity_roots: Vec<String>,
    slots: Vec<Option<SlotState>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestState {
    name: String,
    profile: String,
    btih: String,
    btmh: String,
    piece_length: u64,
    total_bytes: u64,
    files: Vec<FileState>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileState {
    path: String,
    length: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct ArchiveState {
    prefix: String,
    plaintext_bytes: u64,
    chunk_bytes: u64,
    addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SlotState {
    kind: String,
    offset: u64,
    replica: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    piece_index: Option<usize>,
}

#[derive(Serialize)]
struct SealOutput {
    schema: &'static str,
    name: String,
    profile: &'static str,
    btih: String,
    btmh: String,
    piece_length: u64,
    total_bytes: u64,
    files: usize,
    pieces: usize,
    parity_pieces: usize,
    erased: usize,
    archive_bytes: u64,
    state: String,
}

#[derive(Serialize)]
struct RestoreOutput {
    schema: &'static str,
    staged_dir: String,
    btih: String,
    btmh: String,
    files: usize,
    total_bytes: u64,
}

#[derive(Serialize)]
struct SlaOutcome {
    index: usize,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    wake: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    window: Option<&'static str>,
    included_used: u8,
    retainer_suspended: bool,
}

#[derive(Serialize)]
struct SlaOutput {
    schema: &'static str,
    included_used: u8,
    window: &'static str,
    retainer_suspended: bool,
    events: Vec<SlaOutcome>,
}

#[derive(Deserialize)]
struct SlaInput {
    year: u64,
    target: u64,
    events: Vec<SlaEvent>,
}

#[derive(Deserialize)]
struct SlaEvent {
    kind: String,
    #[serde(default)]
    year: Option<u64>,
    #[serde(default)]
    at_secs: Option<u64>,
    #[serde(default)]
    decision: Option<SlaDecisionInput>,
    #[serde(default)]
    excess: Option<String>,
    #[serde(default)]
    start_secs: Option<u64>,
    #[serde(default)]
    end_secs: Option<u64>,
    #[serde(default)]
    minimum: Option<u64>,
}

#[derive(Deserialize)]
struct SlaDecisionInput {
    tier: Option<String>,
    wake_allowed: bool,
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

fn u64_from(value: usize, label: &str) -> Result<u64, CliError> {
    u64::try_from(value).map_err(|error| CliError::runtime(format!("{label} exceeds u64: {error}")))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex<const N: usize>(text: &str, label: &str) -> Result<[u8; N], CliError> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return Err(CliError::runtime(format!(
            "{label} must be {} hex characters",
            N * 2
        )));
    }
    let mut out = [0_u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let [high, low] = *pair;
        let high =
            hex_nibble(high).ok_or_else(|| CliError::runtime(format!("invalid {label} hex")))?;
        let low =
            hex_nibble(low).ok_or_else(|| CliError::runtime(format!("invalid {label} hex")))?;
        *slot = (high << 4) + low;
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn load_key_file(path: &str) -> Result<[u8; 32], CliError> {
    let raw = fs::read(path)
        .map_err(|error| CliError::runtime(format!("read key file {path}: {error}")))?;
    if raw.len() == 32 {
        let mut key = [0_u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            return decode_hex::<32>(trimmed, "key file");
        }
    }
    Err(CliError::runtime(format!(
        "key file {path} must contain 32 raw bytes or 64 hex characters"
    )))
}

fn open_store(path: &str, create: bool) -> Result<LocalStore, CliError> {
    if create {
        fs::create_dir_all(path)
            .map_err(|error| CliError::runtime(format!("create replica {path}: {error}")))?;
    }
    LocalStore::new(Path::new(path))
        .map_err(|error| CliError::runtime(format!("open replica {path}: {error}")))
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

fn take_erased_slots(
    erased: &mut Vec<usize>,
    remaining: &mut usize,
    limit: usize,
    slots: &[Option<usize>],
) {
    for piece in slots.iter().take(limit).flatten().take(*remaining) {
        erased.push(*piece);
        *remaining = remaining.saturating_sub(1);
    }
}

fn select_erased_pieces(plan: &StripePlan, count: usize) -> Result<Vec<usize>, CliError> {
    let mut remaining = count;
    let mut erased = Vec::with_capacity(count);
    for stripe in 0..plan.stripe_count() {
        if remaining == 0 {
            break;
        }
        if let Some(slots) = plan.stripe_slots(stripe) {
            take_erased_slots(&mut erased, &mut remaining, plan.m(), slots);
        }
    }
    if remaining != 0 {
        return Err(CliError::runtime(format!(
            "erase-count {count} exceeds recoverable slots"
        )));
    }
    Ok(erased)
}

fn replica_name(index: usize) -> &'static str {
    if index.is_multiple_of(2) { "a" } else { "b" }
}

fn stripe_erased_count(slots: &[Option<usize>], erased: &[usize]) -> usize {
    slots
        .iter()
        .flatten()
        .filter(|piece| erased.contains(piece))
        .count()
}

struct ColdBuilder<'a> {
    manifest: &'a PackedManifest,
    plan: &'a StripePlan,
    files: &'a [Vec<u8>],
    erased: &'a [usize],
    cold: Vec<u8>,
    roots: Vec<[u8; 32]>,
    slots: Vec<Option<SlotState>>,
}

impl<'a> ColdBuilder<'a> {
    fn new(
        manifest: &'a PackedManifest,
        plan: &'a StripePlan,
        files: &'a [Vec<u8>],
        erased: &'a [usize],
    ) -> Self {
        let width = plan.k() + plan.m();
        Self {
            manifest,
            plan,
            files,
            erased,
            cold: Vec::new(),
            roots: Vec::with_capacity(plan.stripe_count() * plan.m()),
            slots: vec![None; plan.stripe_count() * width],
        }
    }

    fn place_systematic(
        &mut self,
        stripe_slots: &[Option<usize>],
        base: usize,
    ) -> Result<(), CliError> {
        for (slot, piece) in stripe_slots.iter().enumerate() {
            let Some(piece_index) = *piece else {
                continue;
            };
            if self.erased.contains(&piece_index) {
                continue;
            }
            let piece_plan = self
                .plan
                .pieces()
                .get(piece_index)
                .ok_or_else(|| CliError::runtime(format!("missing piece {piece_index}")))?;
            let file_index = file_index_for_path(self.manifest, &piece_plan.file_path)?;
            let data = self
                .files
                .get(file_index)
                .ok_or_else(|| CliError::runtime(format!("missing bytes for file {file_index}")))?;
            let start = usize_from(piece_plan.file_offset, "piece offset")?;
            let len = usize_from(piece_plan.data_len, "piece length")?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| CliError::runtime("piece slice overflow"))?;
            let bytes = data
                .get(start..end)
                .ok_or_else(|| CliError::runtime("piece outside source file"))?;
            let offset = u64_from(self.cold.len(), "cold layout length")?;
            self.cold.extend_from_slice(bytes);
            let target_index = base + slot;
            let target = self
                .slots
                .get_mut(target_index)
                .ok_or_else(|| CliError::runtime("slot index overflow"))?;
            *target = Some(SlotState {
                kind: "systematic".to_string(),
                offset,
                replica: replica_name(target_index).to_string(),
                piece_index: Some(piece_index),
            });
        }
        Ok(())
    }

    fn place_parity(
        &mut self,
        stripe_parities: &[Vec<u8>],
        erased_here: usize,
        base: usize,
    ) -> Result<(), CliError> {
        for (row, parity) in stripe_parities.iter().enumerate() {
            let root = parity_piece_root(self.plan.piece_length(), parity)
                .map_err(|error| CliError::runtime(format!("parity root: {error}")))?;
            self.roots.push(root);
            if row < erased_here {
                let offset = u64_from(self.cold.len(), "cold layout length")?;
                self.cold.extend_from_slice(parity);
                let target_index = base + self.plan.k() + row;
                let target = self
                    .slots
                    .get_mut(target_index)
                    .ok_or_else(|| CliError::runtime("slot index overflow"))?;
                *target = Some(SlotState {
                    kind: "parity".to_string(),
                    offset,
                    replica: replica_name(target_index).to_string(),
                    piece_index: None,
                });
            }
        }
        Ok(())
    }

    fn finish(self) -> (Vec<u8>, Vec<[u8; 32]>, Vec<Option<SlotState>>) {
        (self.cold, self.roots, self.slots)
    }
}

type ColdLayout = (Vec<u8>, Vec<[u8; 32]>, Vec<Option<SlotState>>);

fn build_cold_layout(
    manifest: &PackedManifest,
    plan: &StripePlan,
    files: &[Vec<u8>],
    parities: &[Vec<Vec<u8>>],
    erased: &[usize],
) -> Result<ColdLayout, CliError> {
    let width = plan.k() + plan.m();
    let mut builder = ColdBuilder::new(manifest, plan, files, erased);
    for stripe in 0..plan.stripe_count() {
        let Some(stripe_slots) = plan.stripe_slots(stripe) else {
            return Err(CliError::runtime("missing stripe slots"));
        };
        let base = stripe * width;
        let erased_here = stripe_erased_count(stripe_slots, erased);
        builder.place_systematic(stripe_slots, base)?;
        let Some(stripe_parities) = parities.get(stripe) else {
            return Err(CliError::runtime("missing encoded stripe"));
        };
        builder.place_parity(stripe_parities, erased_here, base)?;
    }
    Ok(builder.finish())
}

fn write_state_file(path: &str, state: &LazarusState) -> Result<(), CliError> {
    let mut text = format_json(state)?.into_bytes();
    text.push(b'\n');
    fs::write(path, text).map_err(|error| CliError::runtime(format!("write state {path}: {error}")))
}

fn read_state_file(path: &str) -> Result<LazarusState, CliError> {
    let value = read_json_file(path, "state")?;
    serde_json::from_value(value)
        .map_err(|error| CliError::runtime(format!("parse state {path}: {error}")))
}

fn decode_archive_state(state: &ArchiveState) -> Result<Archive, CliError> {
    let prefix = decode_hex::<16>(&state.prefix, "archive.prefix")?;
    let addresses = state
        .addresses
        .iter()
        .enumerate()
        .map(|(index, address)| decode_hex::<32>(address, &format!("archive.addresses[{index}]")))
        .collect::<Result<Vec<_>, _>>()?;
    Archive::from_parts(prefix, state.plaintext_bytes, state.chunk_bytes, addresses)
        .map_err(|error| CliError::runtime(format!("open archive: {error}")))
}

fn decode_parity_roots(values: &[String]) -> Result<Vec<[u8; 32]>, CliError> {
    values
        .iter()
        .enumerate()
        .map(|(index, root)| decode_hex::<32>(root, &format!("parity_roots[{index}]")))
        .collect()
}

fn verify_manifest_meta(
    manifest: &PackedManifest,
    expected: &ManifestState,
) -> Result<(), CliError> {
    let matches = manifest.btih == expected.btih
        && manifest.btmh == expected.btmh
        && manifest.piece_length == expected.piece_length
        && manifest.total_bytes == expected.total_bytes
        && manifest.files.len() == expected.files.len();
    if !matches {
        return Err(CliError::runtime(
            "source-dir manifest does not match state metadata",
        ));
    }
    Ok(())
}

fn verify_systematic_proof(
    cold: &ColdPiece<'_>,
    piece_index: Option<usize>,
    plan: &StripePlan,
    manifest: &PackedManifest,
    files: &[Vec<u8>],
) -> Result<(), CliError> {
    let piece_index =
        piece_index.ok_or_else(|| CliError::runtime("systematic slot missing piece_index"))?;
    let piece = plan
        .pieces()
        .get(piece_index)
        .ok_or_else(|| CliError::runtime(format!("missing piece {piece_index}")))?;
    let file_index = file_index_for_path(manifest, &piece.file_path)?;
    let data = files
        .get(file_index)
        .ok_or_else(|| CliError::runtime(format!("missing bytes for file {file_index}")))?;
    let local_piece = piece.file_offset / manifest.piece_length;
    let proof = prove_file_block(data, manifest.piece_length, local_piece, PROOF_BLOCK)
        .map_err(|error| CliError::runtime(format!("systematic proof: {error}")))?;
    let _ = cold
        .read_file_block(manifest, file_index, local_piece, PROOF_BLOCK, &proof)
        .map_err(|error| CliError::runtime(format!("ColdPiece systematic read: {error}")))?;
    Ok(())
}

fn verify_parity_proof(
    cold: &ColdPiece<'_>,
    index: usize,
    width: usize,
    plan: &StripePlan,
    parities: &[Vec<Vec<u8>>],
    roots: &[[u8; 32]],
) -> Result<(), CliError> {
    let stripe = index / width;
    let row = (index % width)
        .checked_sub(plan.k())
        .ok_or_else(|| CliError::runtime(format!("slot {index} is not a parity slot")))?;
    let parity = parities
        .get(stripe)
        .and_then(|rows| rows.get(row))
        .ok_or_else(|| CliError::runtime(format!("missing parity stripe {stripe} row {row}")))?;
    let root_index = stripe * plan.m() + row;
    let root = roots
        .get(root_index)
        .copied()
        .ok_or_else(|| CliError::runtime(format!("missing parity root {root_index}")))?;
    let proof = prove_file_block(parity, plan.piece_length(), 0, PROOF_BLOCK)
        .map_err(|error| CliError::runtime(format!("parity proof: {error}")))?;
    let _ = cold
        .read_parity_block(plan.piece_length(), root, PROOF_BLOCK, &proof)
        .map_err(|error| CliError::runtime(format!("ColdPiece parity read: {error}")))?;
    Ok(())
}

struct RestoreContext<'a> {
    state: &'a LazarusState,
    archive: &'a Archive,
    store_a: &'a LocalStore,
    store_b: &'a LocalStore,
    key: &'a [u8; 32],
    manifest: &'a PackedManifest,
    plan: &'a StripePlan,
    files: &'a [Vec<u8>],
    parities: &'a [Vec<Vec<u8>>],
    roots: &'a [[u8; 32]],
}

impl<'a> RestoreContext<'a> {
    fn verify_slot(
        &self,
        index: usize,
        slot: &SlotState,
        cold: &ColdPiece<'_>,
    ) -> Result<(), CliError> {
        match slot.kind.as_str() {
            "systematic" => verify_systematic_proof(
                cold,
                slot.piece_index,
                self.plan,
                self.manifest,
                self.files,
            ),
            "parity" => verify_parity_proof(
                cold,
                index,
                self.plan.k() + self.plan.m(),
                self.plan,
                self.parities,
                self.roots,
            ),
            other => Err(CliError::runtime(format!("unknown slot kind: {other}"))),
        }
    }

    fn build_sources(&self) -> Result<Vec<Option<ColdPiece<'a>>>, CliError> {
        let mut sources = Vec::with_capacity(self.state.slots.len());
        for (index, slot) in self.state.slots.iter().enumerate() {
            let Some(slot) = slot else {
                sources.push(None);
                continue;
            };
            let store: &'a dyn ColdStore = match slot.replica.as_str() {
                "a" => self.store_a,
                "b" => self.store_b,
                other => {
                    return Err(CliError::runtime(format!(
                        "slot {index} unknown replica: {other}"
                    )));
                }
            };
            let cold = ColdPiece::new(self.archive, store, self.key, slot.offset);
            self.verify_slot(index, slot, &cold)?;
            sources.push(Some(cold));
        }
        Ok(sources)
    }
}

fn seal_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_seal_args(args)?;
    let dir = parsed
        .dir
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus seal: missing <dir>"))?;
    let name = parsed
        .name
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus seal: missing --name"))?;
    let replica_a = parsed
        .replica_a
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus seal: missing --replica-a"))?;
    let replica_b = parsed
        .replica_b
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus seal: missing --replica-b"))?;
    let key_file = parsed
        .key_file
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus seal: missing --key-file"))?;
    let state_path = parsed
        .state
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus seal: missing --state"))?;
    let erase_count = parsed.erase_count.unwrap_or(DEFAULT_ERASE_COUNT);
    let key = load_key_file(key_file)?;
    let manifest = pack_source(name, dir)?;
    let files = load_file_bytes(dir, &manifest)?;
    let plan = plan_for(&manifest)?;
    let matrix = CauchyMatrix::new(plan.k(), plan.m())
        .map_err(|error| CliError::runtime(format!("invalid matrix: {error}")))?;
    let padded = padded_pieces(&plan, &manifest, &files)?;
    let parities = encode_stripe_parities(&plan, &matrix, &padded)?;
    let erased = select_erased_pieces(&plan, erase_count)?;
    let (cold, roots, slots) = build_cold_layout(&manifest, &plan, &files, &parities, &erased)?;
    let archive_bytes = u64_from(cold.len(), "archive length")?;
    let mut store_a = open_store(replica_a, true)?;
    let mut store_b = open_store(replica_b, true)?;
    let archive = {
        let placement = Placement::paid(vec![
            Replica::new(1, 64_501, &mut store_a),
            Replica::new(2, 64_502, &mut store_b),
        ])
        .map_err(|error| CliError::runtime(format!("paid placement: {error}")))?;
        if placement.posture() != Posture::PaidBestEffortC3 {
            return Err(CliError::runtime("unexpected placement posture"));
        }
        Archive::seal(
            placement,
            &key,
            &mut cold.as_slice(),
            archive_bytes,
            CHUNK_BYTES,
        )
        .map_err(|error| CliError::runtime(format!("seal archive: {error}")))?
    };
    let state = LazarusState {
        schema: STATE_SCHEMA.to_string(),
        manifest: ManifestState {
            name: name.to_string(),
            profile: PROFILE.to_string(),
            btih: manifest.btih.clone(),
            btmh: manifest.btmh.clone(),
            piece_length: manifest.piece_length,
            total_bytes: manifest.total_bytes,
            files: manifest
                .files
                .iter()
                .map(|file| FileState {
                    path: file.path.clone(),
                    length: file.length,
                })
                .collect(),
        },
        archive: ArchiveState {
            prefix: encode_hex(&archive.prefix()),
            plaintext_bytes: archive.plaintext_bytes(),
            chunk_bytes: archive.chunk_bytes(),
            addresses: archive
                .addresses()
                .iter()
                .map(|address| encode_hex(address))
                .collect(),
        },
        parity_roots: roots.iter().map(|root| encode_hex(root)).collect(),
        slots,
    };
    write_state_file(state_path, &state)?;
    let output = SealOutput {
        schema: SEAL_SCHEMA,
        name: name.to_string(),
        profile: PROFILE,
        btih: manifest.btih,
        btmh: manifest.btmh,
        piece_length: manifest.piece_length,
        total_bytes: manifest.total_bytes,
        files: manifest.files.len(),
        pieces: plan.piece_count(),
        parity_pieces: roots.len(),
        erased: erased.len(),
        archive_bytes,
        state: state_path.to_string(),
    };
    format_json(&output)
}

fn restore_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_restore_args(args)?;
    let state_path = parsed
        .state
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus restore: missing --state"))?;
    let source_dir = parsed
        .source_dir
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus restore: missing --source-dir"))?;
    let replica_a = parsed
        .replica_a
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus restore: missing --replica-a"))?;
    let replica_b = parsed
        .replica_b
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus restore: missing --replica-b"))?;
    let key_file = parsed
        .key_file
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus restore: missing --key-file"))?;
    let staging_parent = parsed
        .staging_parent
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus restore: missing --staging-parent"))?;
    let state = read_state_file(state_path)?;
    if state.schema != STATE_SCHEMA || state.manifest.profile != PROFILE {
        return Err(CliError::runtime(
            "unsupported lazarus state schema or profile",
        ));
    }
    let key = load_key_file(key_file)?;
    let manifest = pack_source(&state.manifest.name, source_dir)?;
    verify_manifest_meta(&manifest, &state.manifest)?;
    let files = load_file_bytes(source_dir, &manifest)?;
    let plan = plan_for(&manifest)?;
    let matrix = CauchyMatrix::new(plan.k(), plan.m())
        .map_err(|error| CliError::runtime(format!("invalid matrix: {error}")))?;
    let padded = padded_pieces(&plan, &manifest, &files)?;
    let parities = encode_stripe_parities(&plan, &matrix, &padded)?;
    let roots = decode_parity_roots(&state.parity_roots)?;
    let archive = decode_archive_state(&state.archive)?;
    let store_a = open_store(replica_a, false)?;
    let store_b = open_store(replica_b, false)?;
    let context = RestoreContext {
        state: &state,
        archive: &archive,
        store_a: &store_a,
        store_b: &store_b,
        key: &key,
        manifest: &manifest,
        plan: &plan,
        files: &files,
        parities: &parities,
        roots: &roots,
    };
    let sources = context.build_sources()?;
    fs::create_dir_all(staging_parent)
        .map_err(|error| CliError::runtime(format!("create staging parent: {error}")))?;
    let staged = restore(&manifest, &roots, &sources, Path::new(staging_parent))
        .map_err(|error| CliError::runtime(format!("restore failed: {error}")))?;
    let rebuilt = pack_directory(PackingProfile::CanonicalV1_1, &state.manifest.name, &staged)
        .map_err(|error| CliError::runtime(format!("verification pack failed: {error}")))?;
    let rebuilt_identity = (rebuilt.btih.as_str(), rebuilt.btmh.as_str());
    let expected_identity = (state.manifest.btih.as_str(), state.manifest.btmh.as_str());
    if rebuilt_identity != expected_identity {
        return Err(CliError::runtime(
            "rebuilt archive identity does not match state",
        ));
    }
    let output = RestoreOutput {
        schema: RESTORE_SCHEMA,
        staged_dir: staged.display().to_string(),
        btih: rebuilt.btih,
        btmh: rebuilt.btmh,
        files: rebuilt.files.len(),
        total_bytes: rebuilt.total_bytes,
    };
    format_json(&output)
}

fn scanner_dead_decision(allowed: bool) -> Decision {
    let mut web = Webseed::default();
    if allowed {
        web.record(DAY, 404);
        web.record(DAY * 4, 410);
    } else {
        web.record(Duration::ZERO, 401);
        web.record(DAY, 404);
        web.record(DAY * 4, 410);
    }
    let reports = [
        Report::new(1, 1, 0, &web),
        Report::new(2, 2, 0, &web),
        Report::new(3, 3, 0, &web),
    ];
    let mut ladder = Ladder::default();
    let _ = ladder.observe(9, &reports);
    ladder.observe(10, &reports)
}

fn parse_decision(input: &SlaDecisionInput) -> Result<Decision, CliError> {
    match (input.tier.as_deref(), input.wake_allowed) {
        (Some("DEAD"), allowed) => Ok(scanner_dead_decision(allowed)),
        (None, false) => Ok(Decision::default()),
        (None, true) => Err(CliError::runtime(
            "sla decision tier is required when wake_allowed is true",
        )),
        (Some(other), _) => Err(CliError::runtime(format!(
            "unsupported sla decision tier: {other}"
        ))),
    }
}

fn parse_excess(value: &str) -> Result<Excess, CliError> {
    match value {
        "pending" => Ok(Excess::Pending),
        "volunteer" => Ok(Excess::Volunteer),
        "funded" => Ok(Excess::Funded),
        "decline" => Ok(Excess::Decline),
        other => Err(CliError::runtime(format!("unknown excess choice: {other}"))),
    }
}

fn wake_label<T>(wake: &Wake<T>) -> &'static str {
    match wake {
        Wake::Blocked => "Blocked",
        Wake::Active => "Active",
        Wake::NeedsDecision => "NeedsDecision",
        Wake::Requorum => "Requorum",
        _ => wake_label_tail(wake),
    }
}

fn wake_label_tail<T>(wake: &Wake<T>) -> &'static str {
    match wake {
        Wake::Included(_) => "Included",
        Wake::Voluntary(_) => "Voluntary",
        Wake::Funded(_) => "Funded",
        _ => "Unknown",
    }
}

fn window_label(window: Window) -> &'static str {
    match window {
        Window::Idle => "Idle",
        Window::Serving => "Serving",
        Window::Requorum => "Requorum",
        _ => "Unknown",
    }
}

fn replay_sla(input: &SlaInput) -> Result<SlaOutput, CliError> {
    let target = NonZeroU64::new(input.target)
        .ok_or_else(|| CliError::runtime("sla target must be positive"))?;
    let mut sla = WakeSla::new(input.year, target);
    let mut events = Vec::with_capacity(input.events.len());
    for (index, event) in input.events.iter().enumerate() {
        let outcome = match event.kind.as_str() {
            "wake" => replay_wake(index, event, input.year, &mut sla)?,
            "observe" => replay_observe(index, event, &mut sla)?,
            other => {
                return Err(CliError::runtime(format!(
                    "unknown sla event kind at index {index}: {other}"
                )));
            }
        };
        events.push(outcome);
    }
    Ok(SlaOutput {
        schema: SLA_SCHEMA,
        included_used: sla.included_used(),
        window: window_label(sla.window()),
        retainer_suspended: sla.retainer_suspended(),
        events,
    })
}

fn replay_wake(
    index: usize,
    event: &SlaEvent,
    default_year: u64,
    sla: &mut WakeSla,
) -> Result<SlaOutcome, CliError> {
    let at = event
        .at_secs
        .ok_or_else(|| CliError::runtime(format!("wake event {index} missing at_secs")))?;
    let decision_input = event
        .decision
        .as_ref()
        .ok_or_else(|| CliError::runtime(format!("wake event {index} missing decision")))?;
    let decision = parse_decision(decision_input)?;
    let excess = parse_excess(
        event
            .excess
            .as_deref()
            .ok_or_else(|| CliError::runtime(format!("wake event {index} missing excess")))?,
    )?;
    let year = event.year.unwrap_or(default_year);
    let wake = sla
        .wake(year, Duration::from_secs(at), decision, excess, || Ok(()))
        .map_err(|error| CliError::runtime(format!("sla wake event {index}: {error}")))?;
    Ok(SlaOutcome {
        index,
        kind: "wake",
        wake: Some(wake_label(&wake)),
        window: None,
        included_used: sla.included_used(),
        retainer_suspended: sla.retainer_suspended(),
    })
}

fn replay_observe(
    index: usize,
    event: &SlaEvent,
    sla: &mut WakeSla,
) -> Result<SlaOutcome, CliError> {
    let start = event
        .start_secs
        .ok_or_else(|| CliError::runtime(format!("observe event {index} missing start_secs")))?;
    let end = event
        .end_secs
        .ok_or_else(|| CliError::runtime(format!("observe event {index} missing end_secs")))?;
    let minimum = event
        .minimum
        .ok_or_else(|| CliError::runtime(format!("observe event {index} missing minimum")))?;
    let window = sla
        .observe(
            Duration::from_secs(start)..Duration::from_secs(end),
            minimum,
        )
        .map_err(|error| CliError::runtime(format!("sla observe event {index}: {error}")))?;
    Ok(SlaOutcome {
        index,
        kind: "observe",
        wake: None,
        window: Some(window_label(window)),
        included_used: sla.included_used(),
        retainer_suspended: sla.retainer_suspended(),
    })
}

fn sla_check_command(args: &[String]) -> Result<String, CliError> {
    let parsed = parse_sla_args(args)?;
    let events_path = parsed
        .events
        .as_deref()
        .ok_or_else(|| CliError::usage("lazarus sla-check: missing --events"))?;
    let value = read_json_file(events_path, "sla events")?;
    let input: SlaInput = serde_json::from_value(value)
        .map_err(|error| CliError::runtime(format!("parse sla events {events_path}: {error}")))?;
    let output = replay_sla(&input)?;
    format_json(&output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use tf_manifest::PackedFile;
    use tf_scanner::Tier;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const L: u64 = 262_144;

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
                "tface-lazarus-{tag}-{}-{}",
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

    fn source_dir(temp: &TempDir) -> String {
        let dir = temp.path().join("source");
        fs::create_dir_all(&dir).test();
        fs::write(dir.join("a.bin"), b"alpha-piece").test();
        fs::write(dir.join("b.txt"), b"beta").test();
        fs::write(dir.join("c.txt"), b"gamma").test();
        path_text(&dir)
    }

    fn raw_key(temp: &TempDir) -> String {
        let path = temp.path().join("key.bin");
        fs::write(&path, [0x47_u8; 32]).test();
        path_text(&path)
    }

    fn hex_key(temp: &TempDir) -> String {
        let path = temp.path().join("key.hex");
        fs::write(&path, format!("{}\n", "47".repeat(32))).test();
        path_text(&path)
    }

    fn seal_args(dir: &str, name: &str, a: &str, b: &str, key: &str, state: &str) -> Vec<String> {
        strings(&[
            "seal",
            dir,
            "--name",
            name,
            "--replica-a",
            a,
            "--replica-b",
            b,
            "--key-file",
            key,
            "--state",
            state,
        ])
    }

    fn created_state(temp: &TempDir) -> (String, String, String, String, String) {
        let dir = source_dir(temp);
        let a = path_text(&temp.path().join("replica-a"));
        let b = path_text(&temp.path().join("replica-b"));
        let key = raw_key(temp);
        let state = path_text(&temp.path().join("state.json"));
        let args = seal_args(&dir, "fixture", &a, &b, &key, &state);
        let output = ok(lazarus_command(&args));
        assert!(output.contains("\"schema\": \"treasureface.lazarus.seal.v1\""));
        let parsed: serde_json::Value = serde_json::from_str(&output).test();
        assert_eq!(
            parsed.get("files").and_then(serde_json::Value::as_u64),
            Some(3)
        );
        assert_eq!(
            parsed.get("pieces").and_then(serde_json::Value::as_u64),
            Some(3)
        );
        assert_eq!(
            parsed
                .get("parity_pieces")
                .and_then(serde_json::Value::as_u64),
            Some(3)
        );
        assert_eq!(
            parsed.get("erased").and_then(serde_json::Value::as_u64),
            Some(2)
        );
        assert_eq!(
            parsed
                .get("archive_bytes")
                .and_then(serde_json::Value::as_u64),
            Some(524_293)
        );
        assert!(!output.contains(&"47".repeat(32)));
        let text = fs::read_to_string(&state).test();
        assert!(text.ends_with('\n'));
        assert!(!text.contains(&"47".repeat(32)));
        (dir, a, b, key, state)
    }

    fn restore_args(
        state: &str,
        source: &str,
        a: &str,
        b: &str,
        key: &str,
        parent: &str,
    ) -> Vec<String> {
        strings(&[
            "restore",
            "--state",
            state,
            "--source-dir",
            source,
            "--replica-a",
            a,
            "--replica-b",
            b,
            "--key-file",
            key,
            "--staging-parent",
            parent,
        ])
    }

    #[test]
    fn helpers_cover_hex_key_and_conversion_edges() -> TestResult {
        assert_eq!(decode_hex::<2>("0aFF", "test")?, [0x0a, 0xff]);
        assert!(decode_hex::<2>("0", "test").is_err());
        assert!(decode_hex::<2>("zz", "test").is_err());
        assert!(decode_hex::<2>("0z", "test").is_err());
        assert_eq!(encode_hex(&[0x00, 0xab]), "00ab");
        assert_eq!(usize_from(7, "label")?, 7);
        assert_eq!(u64_from(7, "label")?, 7);
        assert!(load_key_file("missing-key-file").is_err());
        let temp = TempDir::new("keys");
        let raw = raw_key(&temp);
        assert_eq!(load_key_file(&raw)?, [0x47; 32]);
        let hex = hex_key(&temp);
        assert_eq!(load_key_file(&hex)?, [0x47; 32]);
        let short = path_text(&temp.path().join("short"));
        fs::write(&short, b"short")?;
        assert!(load_key_file(&short).is_err());
        let bad_hex = path_text(&temp.path().join("bad-hex"));
        fs::write(&bad_hex, "zz".repeat(32))?;
        assert!(load_key_file(&bad_hex).is_err());
        let bad_shape = path_text(&temp.path().join("shape"));
        fs::write(&bad_shape, "not sixty four hex characters at all")?;
        assert!(load_key_file(&bad_shape).is_err());
        Ok(())
    }

    #[test]
    fn parser_helpers_cover_forms_and_errors() -> TestResult {
        let seal = parse_seal_args(&strings(&[
            "dir",
            "--name=fixture",
            "--replica-a",
            "a",
            "--replica-b=b",
            "--key-file",
            "k",
            "--state=s",
            "--erase-count",
            "1",
        ]))?;
        assert_eq!(seal.dir.as_deref(), Some("dir"));
        assert_eq!(seal.name.as_deref(), Some("fixture"));
        assert_eq!(seal.replica_a.as_deref(), Some("a"));
        assert_eq!(seal.replica_b.as_deref(), Some("b"));
        assert_eq!(seal.key_file.as_deref(), Some("k"));
        assert_eq!(seal.state.as_deref(), Some("s"));
        assert_eq!(seal.erase_count, Some(1));
        assert!(parse_seal_args(&strings(&["a", "b"])).is_err());
        assert!(parse_seal_args(&strings(&["a", "--bogus"])).is_err());
        assert!(parse_seal_args(&strings(&["a", "--erase-count", "x"])).is_err());
        assert!(parse_seal_args(&strings(&["a", "--name"])).is_err());

        let restore = parse_restore_args(&strings(&[
            "--state=s",
            "--source-dir",
            "d",
            "--replica-a=a",
            "--replica-b",
            "b",
            "--key-file=k",
            "--staging-parent",
            "p",
        ]))?;
        assert_eq!(restore.state.as_deref(), Some("s"));
        assert_eq!(restore.source_dir.as_deref(), Some("d"));
        assert_eq!(restore.replica_a.as_deref(), Some("a"));
        assert_eq!(restore.replica_b.as_deref(), Some("b"));
        assert_eq!(restore.key_file.as_deref(), Some("k"));
        assert_eq!(restore.staging_parent.as_deref(), Some("p"));
        assert!(parse_restore_args(&strings(&["stray"])).is_err());
        assert!(parse_restore_args(&strings(&["--state"])).is_err());
        assert!(parse_restore_args(&strings(&["--bogus", "x"])).is_err());

        let sla = parse_sla_args(&strings(&["--events=events.json"]))?;
        assert_eq!(sla.events.as_deref(), Some("events.json"));
        assert!(parse_sla_args(&strings(&["stray"])).is_err());
        assert!(parse_sla_args(&strings(&["--events"])).is_err());
        assert!(parse_sla_args(&strings(&["--bogus", "x"])).is_err());
        assert!(err(lazarus_command(&strings(&[]))).contains("missing subcommand"));
        assert!(err(lazarus_command(&strings(&["bad"]))).contains("unknown lazarus subcommand"));
        assert!(err(lazarus_command(&strings(&["seal"]))).contains("missing <dir>"));
        assert!(err(lazarus_command(&strings(&["restore"]))).contains("missing --state"));
        assert!(err(lazarus_command(&strings(&["sla-check"]))).contains("missing --events"));
        Ok(())
    }

    #[test]
    fn seal_argument_errors_fail_closed() -> TestResult {
        let temp = TempDir::new("seal-errors");
        for missing in [
            vec![
                "--replica-a",
                "a",
                "--replica-b",
                "b",
                "--key-file",
                "k",
                "--state",
                "s",
            ],
            vec![
                "--name",
                "n",
                "--replica-b",
                "b",
                "--key-file",
                "k",
                "--state",
                "s",
            ],
            vec![
                "--name",
                "n",
                "--replica-a",
                "a",
                "--key-file",
                "k",
                "--state",
                "s",
            ],
            vec![
                "--name",
                "n",
                "--replica-a",
                "a",
                "--replica-b",
                "b",
                "--state",
                "s",
            ],
            vec![
                "--name",
                "n",
                "--replica-a",
                "a",
                "--replica-b",
                "b",
                "--key-file",
                "k",
            ],
        ] {
            let mut args = vec!["seal".to_string(), "dir".to_string()];
            args.extend(missing.iter().map(|value| (*value).to_owned()));
            assert!(
                lazarus_command(&args).is_err(),
                "missing field: {missing:?}"
            );
        }
        let dir = source_dir(&temp);
        let key = raw_key(&temp);
        let state = path_text(&temp.path().join("state.json"));
        let bad_dir = path_text(&temp.path().join("missing-dir"));
        assert!(
            err(lazarus_command(&seal_args(
                &bad_dir, "fixture", "a", "b", &key, &state
            )))
            .contains("pack")
        );
        let args = strings(&[
            "seal",
            &dir,
            "--name",
            "fixture",
            "--replica-a",
            &path_text(&temp.path().join("ra")),
            "--replica-b",
            &path_text(&temp.path().join("rb")),
            "--key-file",
            &key,
            "--state",
            &state,
            "--erase-count",
            "99",
        ]);
        assert!(err(lazarus_command(&args)).contains("erase-count"));
        let blocked_replica = path_text(&temp.path().join("file-not-dir"));
        fs::write(&blocked_replica, b"x")?;
        assert!(
            lazarus_command(&seal_args(
                &dir,
                "fixture",
                &blocked_replica,
                &path_text(&temp.path().join("rb2")),
                &key,
                &state
            ))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn seal_and_restore_round_trip_and_restore_errors() -> TestResult {
        let temp = TempDir::new("roundtrip");
        let (dir, a, b, key, state) = created_state(&temp);
        let parent = path_text(&temp.path().join("staging"));
        let output = ok(lazarus_command(&restore_args(
            &state, &dir, &a, &b, &key, &parent,
        )));
        let parsed: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(
            parsed.get("schema").and_then(|v| v.as_str()),
            Some("treasureface.lazarus.restore.v1")
        );
        assert_eq!(parsed.get("files").and_then(|v| v.as_u64()), Some(3));
        let saved: serde_json::Value = serde_json::from_str(&fs::read_to_string(&state)?)?;
        assert_eq!(
            parsed.get("btih"),
            saved.get("manifest").and_then(|value| value.get("btih"))
        );
        assert_eq!(
            parsed.get("btmh"),
            saved.get("manifest").and_then(|value| value.get("btmh"))
        );
        let staged = parsed
            .get("staged_dir")
            .and_then(|v| v.as_str())
            .ok_or("staged dir")?;
        assert!(staged.starts_with(&parent));
        assert_eq!(fs::read(Path::new(staged).join("a.bin"))?, b"alpha-piece");
        assert_eq!(fs::read(Path::new(staged).join("b.txt"))?, b"beta");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(staged)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        let hex = hex_key(&temp);
        assert!(
            ok(lazarus_command(&restore_args(
                &state, &dir, &a, &b, &hex, &parent
            )))
            .contains("staged_dir")
        );
        let missing_parent = path_text(&temp.path().join("new-parent"));
        assert!(
            ok(lazarus_command(&restore_args(
                &state,
                &dir,
                &a,
                &b,
                &key,
                &missing_parent
            )))
            .contains("staged_dir")
        );

        let mut state_value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state)?)?;
        assert!(state_value.get("archive").is_some());
        set_state_path(
            &mut state_value,
            &["schema"],
            serde_json::Value::String("bad".to_string()),
        )?;
        let bad_schema_state = path_text(&temp.path().join("bad-schema.json"));
        fs::write(&bad_schema_state, state_value.to_string())?;
        assert!(
            err(lazarus_command(&restore_args(
                &bad_schema_state,
                &dir,
                &a,
                &b,
                &key,
                &parent
            )))
            .contains("unsupported")
        );
        let missing_state = path_text(&temp.path().join("nope.json"));
        assert!(
            err(lazarus_command(&restore_args(
                &missing_state,
                &dir,
                &a,
                &b,
                &key,
                &parent
            )))
            .contains("read state")
        );
        let bad_json_state = path_text(&temp.path().join("bad.json"));
        fs::write(&bad_json_state, "{")?;
        assert!(
            err(lazarus_command(&restore_args(
                &bad_json_state,
                &dir,
                &a,
                &b,
                &key,
                &parent
            )))
            .contains("parse state")
        );
        let bad_shape_state = path_text(&temp.path().join("shape.json"));
        fs::write(
            &bad_shape_state,
            r#"{"schema":"treasureface.lazarus.state.v1"}"#,
        )?;
        assert!(
            err(lazarus_command(&restore_args(
                &bad_shape_state,
                &dir,
                &a,
                &b,
                &key,
                &parent
            )))
            .contains("parse state")
        );

        let other_dir = temp.path().join("other-source");
        fs::create_dir_all(&other_dir)?;
        fs::write(other_dir.join("different.bin"), b"different")?;
        let other = path_text(&other_dir);
        assert!(
            err(lazarus_command(&restore_args(
                &state, &other, &a, &b, &key, &parent
            )))
            .contains("does not match")
        );
        let locked_parent = path_text(&temp.path().join("parent-is-file"));
        fs::write(&locked_parent, b"x")?;
        assert!(
            err(lazarus_command(&restore_args(
                &state,
                &dir,
                &a,
                &b,
                &key,
                &locked_parent
            )))
            .contains("create staging parent")
        );
        let missing_replica = path_text(&temp.path().join("missing-replica"));
        assert!(
            err(lazarus_command(&restore_args(
                &state,
                &dir,
                &missing_replica,
                &b,
                &key,
                &parent
            )))
            .contains("open replica")
        );
        Ok(())
    }

    #[test]
    fn restore_rejects_malformed_state_fields_and_tampered_cold_data() -> TestResult {
        let temp = TempDir::new("malformed");
        let (dir, a, b, key, state) = created_state(&temp);
        let original: serde_json::Value = serde_json::from_str(&fs::read_to_string(&state)?)?;
        let parent = path_text(&temp.path().join("staging"));
        let print_state = |name: &str, value: &serde_json::Value| -> TestResult<String> {
            let path = path_text(&temp.path().join(name));
            fs::write(&path, value.to_string())?;
            Ok(path)
        };
        let mut bad_prefix = original.clone();
        set_state_path(
            &mut bad_prefix,
            &["archive", "prefix"],
            serde_json::Value::String("00".to_string()),
        )?;
        let path = print_state("bad-prefix.json", &bad_prefix)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("archive.prefix")
        );
        let mut bad_address = original.clone();
        set_state_path(
            &mut bad_address,
            &["archive", "addresses"],
            serde_json::json!(["00"]),
        )?;
        let path = print_state("bad-address.json", &bad_address)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("archive.addresses[0]")
        );
        let mut bad_archive = original.clone();
        set_state_path(
            &mut bad_archive,
            &["archive", "addresses"],
            serde_json::json!([]),
        )?;
        let path = print_state("bad-archive.json", &bad_archive)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("open archive")
        );
        let mut bad_root = original.clone();
        set_state_path(&mut bad_root, &["parity_roots"], serde_json::json!(["00"]))?;
        let path = print_state("bad-root.json", &bad_root)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("parity_roots[0]")
        );
        let mut bad_replica = original.clone();
        *first_slot_mut(&mut bad_replica)? =
            serde_json::json!({"kind":"systematic","offset":0,"replica":"c"});
        let path = print_state("bad-replica.json", &bad_replica)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("unknown replica")
        );
        let mut bad_kind = original.clone();
        *first_slot_mut(&mut bad_kind)? =
            serde_json::json!({"kind":"weird","offset":0,"replica":"a"});
        let path = print_state("bad-kind.json", &bad_kind)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("unknown slot kind")
        );
        let mut missing_piece = original.clone();
        set_state_path(
            &mut missing_piece,
            &["manifest", "files"],
            serde_json::json!([]),
        )?;
        let path = print_state("missing-piece.json", &missing_piece)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("does not match")
        );
        for (field, replacement) in [
            ("btih", serde_json::json!("bad")),
            ("btmh", serde_json::json!("bad")),
            ("piece_length", serde_json::json!(1)),
            ("total_bytes", serde_json::json!(1)),
        ] {
            let mut changed = original.clone();
            set_state_path(&mut changed, &["manifest", field], replacement)?;
            let path = print_state(&format!("bad-{field}.json"), &changed)?;
            assert!(
                err(lazarus_command(&restore_args(
                    &path, &dir, &a, &b, &key, &parent
                )))
                .contains("does not match")
            );
        }
        let mut bad_profile = original.clone();
        set_state_path(
            &mut bad_profile,
            &["manifest", "profile"],
            serde_json::Value::String("other".to_string()),
        )?;
        let path = print_state("bad-profile.json", &bad_profile)?;
        assert!(
            err(lazarus_command(&restore_args(
                &path, &dir, &a, &b, &key, &parent
            )))
            .contains("unsupported")
        );

        let address = original
            .get("archive")
            .and_then(|value| value.get("addresses"))
            .and_then(|value| value.as_array())
            .and_then(|items| items.first())
            .and_then(|value| value.as_str())
            .test();
        for store in [&a, &b] {
            let object = Path::new(store).join(address);
            let mut bytes = fs::read(&object).test();
            let Some(first) = bytes.first_mut() else {
                return Err("empty cold object".into());
            };
            *first ^= 1;
            fs::write(&object, bytes)?;
        }
        let err_text = err(lazarus_command(&restore_args(
            &state,
            &dir,
            &a,
            &b,
            &key,
            &path_text(&temp.path().join("staging2")),
        )));
        assert!(err_text.contains("ColdPiece") || err_text.contains("restore"));
        Ok(())
    }

    fn set_state_path(
        root: &mut serde_json::Value,
        path: &[&str],
        value: serde_json::Value,
    ) -> TestResult {
        let Some((last, parents)) = path.split_last() else {
            return Err("empty state path".into());
        };
        let mut current = root;
        for key in parents {
            current = current.get_mut(*key).ok_or("missing state path")?;
        }
        current
            .as_object_mut()
            .ok_or("state path object")?
            .insert((*last).to_string(), value);
        Ok(())
    }

    fn first_slot_mut(root: &mut serde_json::Value) -> TestResult<&mut serde_json::Value> {
        root.get_mut("slots")
            .and_then(|value| value.as_array_mut())
            .and_then(|items| items.first_mut())
            .ok_or_else(|| "missing first slot".into())
    }

    #[test]
    fn helper_error_paths_cover_synthetic_bad_shapes() -> TestResult {
        let manifest = PackedManifest {
            info: Vec::new(),
            piece_layers: Default::default(),
            btih: "btih".to_string(),
            btmh: "btmh".to_string(),
            piece_length: 262_144,
            total_bytes: 1,
            files: vec![PackedFile {
                path: "a".to_string(),
                length: 1,
                sha256: [0; 32],
                pieces_root: None,
            }],
        };
        assert!(file_index_for_path(&manifest, "missing").is_err());
        assert!(load_file_bytes("/definitely/missing", &manifest).is_err());
        let plan = plan_for(&manifest).test();
        let no_files: Vec<Vec<u8>> = Vec::new();
        let mut builder = ColdBuilder::new(&manifest, &plan, &no_files, &[]);
        assert!(builder.place_systematic(&[Some(0)], 0).is_err());
        let empty_files = vec![Vec::new()];
        let mut builder2 = ColdBuilder::new(&manifest, &plan, &empty_files, &[]);
        assert!(builder2.place_systematic(&[Some(0)], 0).is_err());
        assert_eq!(stripe_erased_count(&[Some(0), None], &[0]), 1);
        assert_eq!(stripe_erased_count(&[Some(0), Some(1)], &[0, 1]), 2);
        assert_eq!(stripe_erased_count(&[], &[0]), 0);
        assert_eq!(replica_name(0), "a");
        assert_eq!(replica_name(1), "b");
        assert!(select_erased_pieces(&plan, 0).is_ok());
        assert!(select_erased_pieces(&plan, 1).is_ok());
        assert!(select_erased_pieces(&plan, 2).is_err());
        Ok(())
    }

    #[test]
    fn mid_tier_layout_and_proof_paths_cover_non_small_arithmetic() -> TestResult {
        let temp = TempDir::new("mid");
        let dir = temp.path().join("mid-source");
        fs::create_dir_all(&dir)?;
        for index in 0..5_u8 {
            let name = format!("f{index}.bin");
            fs::write(dir.join(name), [index + 1; 16])?;
        }
        let dir_text = path_text(&dir);
        let manifest = pack_source("mid", &dir_text)?;
        let files = load_file_bytes(&dir_text, &manifest)?;
        let spans: Vec<FileSpan<'_>> = manifest
            .files
            .iter()
            .map(|file| FileSpan {
                path: &file.path,
                length: file.length,
            })
            .collect();
        let plan = StripePlan::new(manifest.piece_length, tf_manifest::Tier::Mid, &spans)?;
        assert_eq!((plan.k(), plan.m(), plan.stripe_count()), (4, 2, 2));
        let matrix = CauchyMatrix::new(plan.k(), plan.m())?;
        let padded = padded_pieces(&plan, &manifest, &files)?;
        let parities = encode_stripe_parities(&plan, &matrix, &padded)?;
        let mut roots = Vec::new();
        for stripe in &parities {
            for parity in stripe {
                roots.push(parity_piece_root(plan.piece_length(), parity)?);
            }
        }
        let slots0 = plan.stripe_slots(0).ok_or("stripe zero slots")?;
        let parities0 = parities.first().ok_or("stripe zero parity")?;
        let erased_one = [0_usize];
        let erased_two = [0_usize, 1_usize];
        let mut builder = ColdBuilder::new(&manifest, &plan, &files, &erased_one);
        builder.place_systematic(slots0, 0)?;
        assert_eq!(builder.slots.first().map(|slot| slot.is_none()), Some(true));
        assert_eq!(builder.slots.get(1).map(|slot| slot.is_some()), Some(true));
        builder.place_parity(parities0, 1, 0)?;
        assert_eq!(builder.slots.get(4).map(|slot| slot.is_some()), Some(true));
        assert_eq!(builder.slots.get(5).map(|slot| slot.is_none()), Some(true));
        let mut builder2 = ColdBuilder::new(&manifest, &plan, &files, &erased_two);
        builder2.place_systematic(slots0, 0)?;
        builder2.place_parity(parities0, 2, 0)?;
        assert_eq!(builder2.slots.get(5).map(|slot| slot.is_some()), Some(true));

        let parity = parities
            .get(1)
            .and_then(|rows| rows.get(1))
            .ok_or("stripe one row one parity")?;
        let store_dir = temp.path().join("proof-store");
        fs::create_dir_all(&store_dir)?;
        let mut store = LocalStore::new(&store_dir)?;
        let key = [0x55_u8; 32];
        let mut source = parity.as_slice();
        let archive = Archive::seal(
            Placement::personal(&mut store),
            &key,
            &mut source,
            plan.piece_length(),
            CHUNK_BYTES,
        )?;
        let cold = ColdPiece::new(&archive, &store, &key, 0);
        verify_parity_proof(&cold, 11, 6, &plan, &parities, &roots)?;
        let short_roots = roots.get(..3).ok_or("short roots")?;
        assert!(verify_parity_proof(&cold, 11, 6, &plan, &parities, short_roots).is_err());
        Ok(())
    }

    #[test]
    fn multi_piece_systematic_proof_covers_file_piece_division() -> TestResult {
        let temp = TempDir::new("multi-piece");
        let dir = temp.path().join("large");
        fs::create_dir_all(&dir)?;
        let length = usize::try_from(L + 13)?;
        let data = (0..length)
            .map(|index| {
                let [low, ..] = (index % 251).to_le_bytes();
                low
            })
            .collect::<Vec<_>>();
        fs::write(dir.join("large.bin"), &data)?;
        let dir_text = path_text(&dir);
        let manifest = pack_source("large", &dir_text)?;
        let files = load_file_bytes(&dir_text, &manifest)?;
        let plan = plan_for(&manifest)?;
        assert_eq!(plan.piece_count(), 2);
        let tail = data
            .get(usize::try_from(L)?..)
            .ok_or("missing tail bytes")?;
        let store_dir = temp.path().join("piece-store");
        fs::create_dir_all(&store_dir)?;
        let mut store = LocalStore::new(&store_dir)?;
        let key = [0x66_u8; 32];
        let mut source = tail;
        let archive = Archive::seal(
            Placement::personal(&mut store),
            &key,
            &mut source,
            u64::try_from(tail.len())?,
            CHUNK_BYTES,
        )?;
        let cold = ColdPiece::new(&archive, &store, &key, 0);
        verify_systematic_proof(&cold, Some(1), &plan, &manifest, &files)?;
        assert!(verify_systematic_proof(&cold, Some(0), &plan, &manifest, &files).is_err());
        Ok(())
    }

    #[test]
    fn sla_helpers_cover_decisions_labels_and_errors() -> TestResult {
        let allowed = scanner_dead_decision(true);
        assert_eq!(allowed.tier(), Some(Tier::Dead));
        assert!(allowed.wake_allowed());
        let blocked = scanner_dead_decision(false);
        assert_eq!(blocked.tier(), Some(Tier::Dead));
        assert!(!blocked.wake_allowed());
        assert_eq!(
            parse_decision(&SlaDecisionInput {
                tier: Some("DEAD".to_string()),
                wake_allowed: true
            })?
            .tier(),
            Some(Tier::Dead)
        );
        assert!(
            parse_decision(&SlaDecisionInput {
                tier: None,
                wake_allowed: false
            })?
            .tier()
            .is_none()
        );
        assert!(
            parse_decision(&SlaDecisionInput {
                tier: None,
                wake_allowed: true
            })
            .is_err()
        );
        assert!(
            parse_decision(&SlaDecisionInput {
                tier: Some("OTHER".to_string()),
                wake_allowed: false
            })
            .is_err()
        );
        assert_eq!(parse_excess("pending")?, Excess::Pending);
        assert_eq!(parse_excess("volunteer")?, Excess::Volunteer);
        assert_eq!(parse_excess("funded")?, Excess::Funded);
        assert_eq!(parse_excess("decline")?, Excess::Decline);
        assert!(parse_excess("nope").is_err());
        let wakes: [Wake<()>; 7] = [
            Wake::Blocked,
            Wake::Active,
            Wake::NeedsDecision,
            Wake::Requorum,
            Wake::Included(()),
            Wake::Voluntary(()),
            Wake::Funded(()),
        ];
        let labels: Vec<&str> = wakes.iter().map(wake_label).collect();
        assert_eq!(
            labels,
            [
                "Blocked",
                "Active",
                "NeedsDecision",
                "Requorum",
                "Included",
                "Voluntary",
                "Funded"
            ]
        );
        assert_eq!(window_label(Window::Idle), "Idle");
        assert_eq!(window_label(Window::Serving), "Serving");
        assert_eq!(window_label(Window::Requorum), "Requorum");
        assert_eq!(DAY, Duration::from_hours(24));
        Ok(())
    }

    #[test]
    fn sla_check_replays_required_m12_sequence_and_errors() -> TestResult {
        let temp = TempDir::new("sla");
        let mut events = Vec::new();
        for cycle in 0..4_u64 {
            let at = 8 * 86_400 * cycle;
            events.push(serde_json::json!({
                "kind":"wake", "at_secs": at, "decision":{"tier":"DEAD","wake_allowed":true}, "excess":"pending"
            }));
            events.push(serde_json::json!({
                "kind":"observe", "start_secs": at, "end_secs": at + 7 * 86_400, "minimum": 2
            }));
        }
        let fifth = 32 * 86_400;
        events.push(serde_json::json!({
            "kind":"wake", "at_secs": fifth, "decision":{"tier":"DEAD","wake_allowed":true}, "excess":"decline"
        }));
        events.push(serde_json::json!({
            "kind":"observe", "start_secs": fifth, "end_secs": fifth + 7 * 86_400 - 1, "minimum": 2
        }));
        events.push(serde_json::json!({
            "kind":"observe", "start_secs": fifth + 7 * 86_400 - 1, "end_secs": fifth + 7 * 86_400, "minimum": 2
        }));
        events.push(serde_json::json!({
            "kind":"wake", "at_secs": fifth + 7 * 86_400 + 86_400, "decision":{"tier":"DEAD","wake_allowed":true}, "excess":"funded"
        }));
        let input = serde_json::json!({"year":2026, "target":4, "events":events});
        let path = path_text(&temp.path().join("events.json"));
        fs::write(&path, input.to_string())?;
        let output = ok(lazarus_command(&strings(&["sla-check", "--events", &path])));
        let parsed: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(
            parsed.get("included_used").and_then(|v| v.as_u64()),
            Some(4)
        );
        assert_eq!(
            parsed.get("window").and_then(|v| v.as_str()),
            Some("Serving")
        );
        assert_eq!(
            parsed.get("retainer_suspended").and_then(|v| v.as_bool()),
            Some(false)
        );
        let outcomes = parsed.get("events").and_then(|v| v.as_array()).test();
        assert_eq!(outcomes.len(), 12);
        assert_eq!(
            outcomes
                .get(8)
                .and_then(|v| v.get("wake"))
                .and_then(|v| v.as_str()),
            Some("Requorum")
        );
        assert_eq!(
            outcomes
                .get(9)
                .and_then(|v| v.get("window"))
                .and_then(|v| v.as_str()),
            Some("Requorum")
        );
        assert_eq!(
            outcomes
                .get(10)
                .and_then(|v| v.get("window"))
                .and_then(|v| v.as_str()),
            Some("Idle")
        );
        assert_eq!(
            outcomes
                .first()
                .and_then(|v| v.get("wake"))
                .and_then(|v| v.as_str()),
            Some("Included")
        );
        assert_eq!(
            outcomes
                .last()
                .and_then(|v| v.get("wake"))
                .and_then(|v| v.as_str()),
            Some("Funded")
        );

        let malformed_cases = [
            serde_json::json!({"year":2026,"target":0,"events":[]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"bad"}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"wake"}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"wake","at_secs":0,"excess":"pending"}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"wake","at_secs":0,"decision":{"tier":"DEAD","wake_allowed":true}}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"observe","start_secs":0,"end_secs":1}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"observe","start_secs":0,"minimum":2}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"observe","end_secs":1,"minimum":2}]}),
            serde_json::json!({"year":2026,"target":4,"events":[{"kind":"observe","start_secs":0,"end_secs":1,"minimum":2}]}),
        ];
        for (index, case) in malformed_cases.iter().enumerate() {
            let bad = path_text(&temp.path().join(format!("bad-{index}.json")));
            fs::write(&bad, case.to_string())?;
            assert!(lazarus_command(&strings(&["sla-check", "--events", &bad])).is_err());
        }
        assert!(lazarus_command(&strings(&["sla-check", "--events", "missing"])).is_err());
        let invalid_json = path_text(&temp.path().join("invalid.json"));
        fs::write(&invalid_json, "{")?;
        assert!(lazarus_command(&strings(&["sla-check", "--events", &invalid_json])).is_err());
        let blocked = serde_json::json!({"year":2026,"target":4,"events":[
            {"kind":"wake","at_secs":0,"decision":{"tier":"DEAD","wake_allowed":false},"excess":"pending"}
        ]});
        let blocked_path = path_text(&temp.path().join("blocked.json"));
        fs::write(&blocked_path, blocked.to_string())?;
        let blocked_out = ok(lazarus_command(&strings(&[
            "sla-check",
            "--events",
            &blocked_path,
        ])));
        assert!(blocked_out.contains("\"wake\": \"Blocked\""));
        Ok(())
    }
}

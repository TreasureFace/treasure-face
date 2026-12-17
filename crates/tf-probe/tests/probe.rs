//! End-to-end live loopback probe evidence for the W3 exit gate.
//!
//! The tests build a real fixture archive with multi-piece, single-piece,
//! short single-leaf, and `M14′` Cauchy parity data, derive the 40-challenge
//! schedule from Quicknet round 100000, and serve real blocks and BEP-52
//! proofs over a standalone loopback TCP [`ProbeServer`] with stateless RETRY
//! tokens and per-IP token buckets.

use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tf_manifest::parity::{CauchyMatrix, encode_stripe, verify_full_dispersion_geometry};
use tf_manifest::{
    LEAF_BYTES, blocks_per_piece, merkle::FileHashes, merkle::ProofTarget,
    merkle::compute_file_hashes, merkle::prove_file_block, merkle::verify_piece_layer,
    probe_round_bytes,
};
use tf_probe::{
    ATTESTATION_SCHEMA, AttestationEvent, BucketConfig, BudgetTracker, CLAIM_KIND, Challenge,
    ChallengeKind, ClaimEvent, ClaimFacts, ClientConfig, DEFAULT_PROBE_TIMEOUT, DrandBeacon,
    MAX_ARCHIVE_MONTHLY_BYTES, MIN_OUTPUT_MICROUSD, ProbeExpectation, ProbeRequest, ProbeResponder,
    ProbeResponse, ProbeServer, ProbeTask, QuorumRequirement, ResponseStatus, RetryConfig,
    RoundResult, ScheduleState, ServerConfig, SponsorPolicy, SubMinimumPolicy, TokenBucketLimiter,
    TranscriptChallenge, TranscriptContent, WIRE_VERSION, build_attestation_event,
    build_payment_batch, derive_seed, hybrid_monthly_bytes, pieces_from_files, read_probe_response,
    run_probe_round, verify_attestation_event, verify_claim, write_probe_request,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
type BlockKey = (u32, u64, u64);
type SeededBlock = (Vec<u8>, Vec<[u8; 32]>);
type ResponseTable = BTreeMap<BlockKey, SeededBlock>;

const PIECE_LENGTH: u64 = 262_144;
const PIECE_BYTES: usize = 262_144;
const ROUND: u64 = 100_000;
const CREATED_AT: u64 = 1_693_103_364;
const ARCHIVE_BTMH: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
const ARCHIVE_BYTES: [u8; 32] = [0xAB; 32];
const DRAND_SIGNATURE_HEX: &str = "b389ee950d02e062419be63c5c71aecc7b2751edb81743927488bc74738af69e84d9d13b4b87e09e39ec97ec35f98968";
const ROUND_SEED_HEX: &str = "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b";
const PAYOUT_ADDRESS: &str = "monero:8G4LiveProbePayoutAddress";
const MULTI_INDEX: u32 = 0;
const SINGLE_INDEX: u32 = 1;
const SHORT_INDEX: u32 = 2;
const PARITY_INDEX: u32 = 3;
const PAD_INDEX: u32 = 4;
const EMPTY_INDEX: u32 = 5;
const ATTESTATION_AUX: [u8; 32] = [0x22; 32];
const CLAIM_AUX: [u8; 32] = [0x44; 32];

struct ArchiveData {
    multi: Vec<u8>,
    single: Vec<u8>,
    short: Vec<u8>,
    parity: Vec<u8>,
    multi_hashes: FileHashes,
    single_hashes: FileHashes,
    short_hashes: FileHashes,
    parity_hashes: FileHashes,
}

struct ScheduledFixture {
    archive: ArchiveData,
    seed: [u8; 32],
    challenges: Vec<Challenge>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn patterned(length: usize, seed: u8) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 31 + usize::from(seed)) & 0xFF) as u8)
        .collect()
}

fn parity_shard(piece_length: usize) -> TestResult<Vec<u8>> {
    let matrix = CauchyMatrix::new(2, 1)?;
    verify_full_dispersion_geometry(u64::try_from(piece_length)?, &matrix)?;
    let shard_a = patterned(piece_length, 0x41);
    let shard_b = patterned(piece_length, 0x83);
    encode_stripe(&matrix, &[shard_a.as_slice(), shard_b.as_slice()])?
        .into_iter()
        .next()
        .ok_or_else(|| "parity shard missing".into())
}

impl ArchiveData {
    fn build() -> TestResult<Self> {
        let multi = patterned(2 * PIECE_BYTES + 1_000, 0x11);
        let single = patterned(40_000, 0x22);
        let short = patterned(5_000, 0x33);
        let parity = parity_shard(PIECE_BYTES)?;
        let multi_hashes = compute_file_hashes(&multi, PIECE_LENGTH)?;
        let single_hashes = compute_file_hashes(&single, PIECE_LENGTH)?;
        let short_hashes = compute_file_hashes(&short, PIECE_LENGTH)?;
        let parity_hashes = compute_file_hashes(&parity, PIECE_LENGTH)?;
        let multi_root = multi_hashes.pieces_root.ok_or("multi-piece root missing")?;
        verify_piece_layer(
            &multi_root,
            u64::try_from(multi.len())?,
            PIECE_LENGTH,
            &multi_hashes.piece_layer,
        )?;
        Ok(Self {
            multi,
            single,
            short,
            parity,
            multi_hashes,
            single_hashes,
            short_hashes,
            parity_hashes,
        })
    }

    fn file_entries(&self) -> TestResult<Vec<(&'static str, u64)>> {
        Ok(vec![
            ("multi-piece.bin", u64::try_from(self.multi.len())?),
            ("single-piece.bin", u64::try_from(self.single.len())?),
            ("short-single-leaf.bin", u64::try_from(self.short.len())?),
            ("parity-shard-0.bin", u64::try_from(self.parity.len())?),
            (".pad/16384", 16_384),
            ("empty.txt", 0),
        ])
    }

    fn data_for(&self, file_index: u32) -> Option<&[u8]> {
        match file_index {
            MULTI_INDEX => Some(&self.multi),
            SINGLE_INDEX => Some(&self.single),
            SHORT_INDEX => Some(&self.short),
            PARITY_INDEX => Some(&self.parity),
            _ => None,
        }
    }

    fn expectation_for(&self, challenge: &Challenge) -> TestResult<ProbeExpectation> {
        let file_len = match challenge.file_index {
            MULTI_INDEX => u64::try_from(self.multi.len())?,
            SINGLE_INDEX => u64::try_from(self.single.len())?,
            SHORT_INDEX => u64::try_from(self.short.len())?,
            PARITY_INDEX => u64::try_from(self.parity.len())?,
            other => return Err(format!("challenge for unknown file {other}").into()),
        };
        let target = match challenge.file_index {
            MULTI_INDEX => ProofTarget::PieceLayerHash(piece_hash_at(
                &self.multi_hashes.piece_layer,
                challenge.piece_index,
            )?),
            SINGLE_INDEX => ProofTarget::PiecesRoot(
                self.single_hashes
                    .pieces_root
                    .ok_or("single-piece root missing")?,
            ),
            SHORT_INDEX => ProofTarget::PiecesRoot(
                self.short_hashes
                    .pieces_root
                    .ok_or("short single-leaf root missing")?,
            ),
            PARITY_INDEX => ProofTarget::PiecesRoot(
                self.parity_hashes
                    .pieces_root
                    .ok_or("parity root missing")?,
            ),
            other => return Err(format!("unknown proof target file {other}").into()),
        };
        Ok(ProbeExpectation {
            file_len,
            piece_length: PIECE_LENGTH,
            target,
        })
    }
}

fn piece_hash_at(piece_layer: &[u8], piece_index: u64) -> TestResult<[u8; 32]> {
    let index = usize::try_from(piece_index)?;
    let start = index.checked_mul(32).ok_or("piece hash offset overflow")?;
    let end = start.checked_add(32).ok_or("piece hash end overflow")?;
    let bytes = piece_layer.get(start..end).ok_or("piece hash missing")?;
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(bytes);
    Ok(hash)
}

fn scheduled_fixture() -> TestResult<ScheduledFixture> {
    let archive = ArchiveData::build()?;
    let files = archive.file_entries()?;
    let pieces = pieces_from_files(PIECE_LENGTH, &files)?;
    assert_eq!(pieces.len(), 6);
    assert!(
        pieces
            .iter()
            .all(|piece| piece.file_index != PAD_INDEX && piece.file_index != EMPTY_INDEX)
    );
    let beacon = DrandBeacon::from_hex(ROUND, DRAND_SIGNATURE_HEX)?;
    let seed = derive_seed(&beacon.signature);
    assert_eq!(hex(&seed), ROUND_SEED_HEX);
    let mut state = ScheduleState::new(PIECE_LENGTH, pieces)?;
    let challenges = state.derive_round(&seed)?;
    assert_eq!(challenges.len(), 40);
    Ok(ScheduledFixture {
        archive,
        seed,
        challenges,
    })
}

fn build_tasks(fixture: &ScheduledFixture) -> TestResult<Vec<ProbeTask>> {
    let mut tasks = Vec::with_capacity(fixture.challenges.len());
    for challenge in &fixture.challenges {
        tasks.push(ProbeTask {
            challenge: *challenge,
            expectation: fixture.archive.expectation_for(challenge)?,
        });
    }
    Ok(tasks)
}

fn challenge_key(challenge: &Challenge) -> BlockKey {
    (
        challenge.file_index,
        challenge.piece_index,
        challenge.block_index,
    )
}

fn build_response_table(
    archive: &ArchiveData,
    challenges: &[Challenge],
) -> TestResult<ResponseTable> {
    let per_piece = blocks_per_piece(PIECE_LENGTH).ok_or("invalid piece length")?;
    let mut table = BTreeMap::new();
    for challenge in challenges {
        let key = challenge_key(challenge);
        if table.contains_key(&key) {
            continue;
        }
        let data = archive
            .data_for(challenge.file_index)
            .ok_or("challenge references excluded file")?;
        let global_block = challenge
            .piece_index
            .checked_mul(per_piece)
            .and_then(|base| base.checked_add(challenge.block_index))
            .ok_or("global block overflow")?;
        let block_start = global_block
            .checked_mul(LEAF_BYTES)
            .ok_or("block start overflow")?;
        let block_end = block_start
            .checked_add(LEAF_BYTES)
            .ok_or("block end overflow")?;
        let start = usize::try_from(block_start)?;
        let end = usize::try_from(block_end)?.min(data.len());
        let block = data.get(start..end).ok_or("block slice missing")?.to_vec();
        let proof = prove_file_block(
            data,
            PIECE_LENGTH,
            challenge.piece_index,
            challenge.block_index,
        )?;
        table.insert(key, (block, proof.branch));
    }
    Ok(table)
}

fn corrupt_unique_challenge_block(
    table: &mut ResponseTable,
    challenges: &[Challenge],
) -> TestResult<BlockKey> {
    let mut counts: BTreeMap<BlockKey, usize> = BTreeMap::new();
    for challenge in challenges {
        *counts.entry(challenge_key(challenge)).or_insert(0) += 1;
    }
    let key = counts
        .iter()
        .find_map(|(key, count)| (*count == 1).then_some(*key))
        .ok_or("no unique challenged block")?;
    let entry = table.get_mut(&key).ok_or("challenged block missing")?;
    let first = entry.0.first_mut().ok_or("empty seeded block")?;
    *first ^= 0x01;
    Ok(key)
}

fn seeder(table: Arc<ResponseTable>) -> Arc<ProbeResponder> {
    Arc::new(move |request: &ProbeRequest| {
        match table.get(&(request.file_index, request.piece_index, request.block_index)) {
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
    })
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn server_config(capacity: u64, refill_ms: u64, max_ips: usize) -> TestResult<ServerConfig> {
    Ok(ServerConfig {
        retry: RetryConfig::new([0x5A; 32], 1_000, 10_000)?,
        bucket: BucketConfig::new(capacity, refill_ms, max_ips)?,
        read_timeout: Duration::from_secs(2),
        write_timeout: Duration::from_secs(2),
    })
}

fn client_config() -> ClientConfig {
    ClientConfig {
        probe_timeout: DEFAULT_PROBE_TIMEOUT,
        archive_btmh: ARCHIVE_BYTES,
        round: ROUND,
        nonce_base: 77,
    }
}

fn transcript_content(
    challenges: &[Challenge],
    result: &RoundResult,
    seed: &[u8; 32],
    response_time_ms: u64,
) -> TestResult<TranscriptContent> {
    if challenges.len() != result.results.len() {
        return Err("challenge result length mismatch".into());
    }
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
    let passed = result.passed_count();
    Ok(TranscriptContent {
        archive_btmh: ARCHIVE_BTMH.to_string(),
        challenge_count: u64::try_from(entries.len())?,
        challenges: entries,
        drand_round: ROUND,
        operator_signature: "00".repeat(64),
        passed_challenges: u64::try_from(passed)?,
        round: ROUND,
        round_passed: result.passed(),
        schema: ATTESTATION_SCHEMA.to_string(),
        seed_sha256_hex: hex(seed),
        shard_index: 0,
    })
}

fn sign_transcript(content: &TranscriptContent) -> TestResult<AttestationEvent> {
    let key = SigningKey::from_slice(&[0x11; 32]).map_err(|_| "attestation signing key")?;
    Ok(build_attestation_event(
        &key,
        &ATTESTATION_AUX,
        CREATED_AT,
        content,
    )?)
}

fn canonical_nip01_id(
    pubkey: &str,
    created_at: u64,
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
) -> TestResult<[u8; 32]> {
    let payload = (0_u8, pubkey, created_at, kind, tags, content);
    let json = serde_json::to_string(&payload)?;
    let digest = Sha256::digest(json.as_bytes());
    let mut id = [0_u8; 32];
    id.copy_from_slice(&digest);
    Ok(id)
}

fn verified_live_claim() -> TestResult<tf_probe::VerifiedClaim> {
    let key = SigningKey::from_slice(&[0x44; 32]).map_err(|_| "claim signing key")?;
    let pubkey = hex(key.verifying_key().to_bytes().as_slice());
    let tags = vec![
        vec!["d".to_string(), format!("{ARCHIVE_BTMH}:0:0")],
        vec!["archive".to_string(), ARCHIVE_BTMH.to_string()],
        vec!["superblock".to_string(), "0".to_string()],
        vec!["shard".to_string(), "0".to_string()],
        vec!["piece_range".to_string(), "0-22".to_string()],
        vec!["commitment_root".to_string(), "a3".repeat(32)],
        vec!["payout".to_string(), PAYOUT_ADDRESS.to_string()],
        vec!["rate_accepted".to_string(), "2.625".to_string()],
        vec!["funded_through_round".to_string(), "99600".to_string()],
        vec!["t".to_string(), "claim".to_string()],
    ];
    let content = String::new();
    let id_bytes = canonical_nip01_id(&pubkey, CREATED_AT, CLAIM_KIND, &tags, &content)?;
    let signature = key
        .sign_raw(&id_bytes, &CLAIM_AUX)
        .map_err(|_| "claim sign")?;
    let event = ClaimEvent {
        id: hex(&id_bytes),
        pubkey,
        created_at: CREATED_AT,
        kind: CLAIM_KIND,
        tags,
        content,
        sig: hex(signature.to_bytes().as_slice()),
    };
    Ok(verify_claim(&event)?)
}

fn live_policy(claim: &tf_probe::VerifiedClaim, cap: u64) -> SponsorPolicy {
    let mut approved_pairings = BTreeSet::new();
    approved_pairings.insert((
        claim.archive_btmh().to_string(),
        claim.operator_pubkey().to_string(),
    ));
    let mut quorum = BTreeMap::new();
    quorum.insert(
        claim.archive_btmh().to_string(),
        QuorumRequirement {
            min_distinct_asns: 1,
            min_distinct_providers: 1,
        },
    );
    SponsorPolicy {
        monthly_spend_cap_micro_usd: cap,
        min_rate_micro_usd: 1_000_000,
        max_rate_micro_usd: 3_000_000,
        approved_pairings,
        quorum,
        sub_minimum_policy: SubMinimumPolicy::RoundUpWithinCap,
    }
}

fn exchange_wire(stream: &mut TcpStream, request: &ProbeRequest) -> TestResult<ProbeResponse> {
    write_probe_request(stream, request)?;
    stream.flush()?;
    Ok(read_probe_response(stream)?)
}

fn duration_millis_u64(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

#[test]
fn live_40_challenge_round_passes_with_real_proofs_and_settles() -> TestResult {
    let fixture = scheduled_fixture()?;
    let tasks = build_tasks(&fixture)?;
    let mut saw_multi = false;
    let mut saw_single = false;
    let mut saw_short = false;
    let mut saw_parity = false;
    for (challenge, task) in fixture.challenges.iter().zip(&tasks) {
        match challenge.file_index {
            MULTI_INDEX => {
                saw_multi = true;
                assert!(matches!(
                    task.expectation.target,
                    ProofTarget::PieceLayerHash(_)
                ));
            }
            SINGLE_INDEX => {
                saw_single = true;
                assert!(matches!(
                    task.expectation.target,
                    ProofTarget::PiecesRoot(_)
                ));
            }
            SHORT_INDEX => {
                saw_short = true;
                assert!(matches!(
                    task.expectation.target,
                    ProofTarget::PiecesRoot(_)
                ));
            }
            PARITY_INDEX => {
                saw_parity = true;
                assert!(matches!(
                    task.expectation.target,
                    ProofTarget::PiecesRoot(_)
                ));
            }
            other => return Err(format!("unexpected challenge file {other}").into()),
        }
    }
    assert!(saw_multi && saw_single && saw_short && saw_parity);

    let table = Arc::new(build_response_table(&fixture.archive, &fixture.challenges)?);
    let mut server = ProbeServer::start(
        loopback(0),
        server_config(256, 1, 64)?,
        seeder(Arc::clone(&table)),
    )?;
    let started = Instant::now();
    let result = run_probe_round(server.local_addr(), &client_config(), &tasks)?;
    let elapsed = started.elapsed();
    assert_eq!(DEFAULT_PROBE_TIMEOUT, Duration::from_secs(5));
    assert!(
        elapsed <= DEFAULT_PROBE_TIMEOUT,
        "live round exceeded 5 s deadline: {elapsed:?}"
    );
    assert!(result.passed());
    assert_eq!(result.passed_count(), 40);
    assert_eq!(result.failed_count(), 0);
    eprintln!("live 40-challenge loopback round elapsed: {elapsed:?}");
    server.shutdown();

    let response_ms = duration_millis_u64(elapsed);
    let content = transcript_content(&fixture.challenges, &result, &fixture.seed, response_ms)?;
    let event = sign_transcript(&content)?;
    let verified = verify_attestation_event(&event)?;
    assert!(verified.round_passed);
    assert_eq!(verified.passed_challenges, 40);
    assert_eq!(verified.challenges.len(), 40);
    assert_eq!(verified.archive_btmh, ARCHIVE_BTMH);
    let replayed: AttestationEvent = serde_json::from_str(&serde_json::to_string(&event)?)?;
    assert_eq!(verify_attestation_event(&replayed)?, verified);

    let claim = verified_live_claim()?;
    assert_eq!(claim.payout().as_str(), PAYOUT_ADDRESS);
    let facts = ClaimFacts {
        shard_bytes: 4_000_000_000,
        passed_rounds: 10,
        total_rounds: 10,
        asn: 64_500,
        provider_id: 1,
    };
    let batch = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts],
        &live_policy(&claim, 100_000),
    )?;
    assert_eq!(batch.total_micro_usd, 31_500);
    assert!(batch.total_micro_usd >= MIN_OUTPUT_MICROUSD);
    assert_eq!(batch.transactions.len(), 1);
    assert_eq!(batch.transactions[0].outputs.len(), 1);
    let output = &batch.transactions[0].outputs[0];
    assert!(output.amount_micro_usd >= MIN_OUTPUT_MICROUSD);
    assert_eq!(output.payout.as_str(), claim.payout().as_str());
    assert!(batch.warnings.is_empty());
    Ok(())
}

#[test]
fn deliberate_block_corruption_fails_39_of_40_and_pays_zero() -> TestResult {
    let fixture = scheduled_fixture()?;
    let tasks = build_tasks(&fixture)?;
    let mut table = build_response_table(&fixture.archive, &fixture.challenges)?;
    let corrupted_key = corrupt_unique_challenge_block(&mut table, &fixture.challenges)?;

    let mut server = ProbeServer::start(
        loopback(0),
        server_config(256, 1, 64)?,
        seeder(Arc::new(table)),
    )?;
    let started = Instant::now();
    let result = run_probe_round(server.local_addr(), &client_config(), &tasks)?;
    let elapsed = started.elapsed();
    assert!(elapsed <= DEFAULT_PROBE_TIMEOUT);
    assert!(!result.passed());
    assert_eq!(result.passed_count(), 39);
    assert_eq!(result.failed_count(), 1);
    let failed_indices: Vec<u8> = result
        .results
        .iter()
        .filter(|outcome| !outcome.passed)
        .map(|outcome| outcome.challenge_index)
        .collect();
    assert_eq!(failed_indices.len(), 1);
    let failed_challenge = fixture
        .challenges
        .iter()
        .find(|challenge| challenge.index == failed_indices[0])
        .ok_or("failed challenge missing")?;
    assert_eq!(challenge_key(failed_challenge), corrupted_key);
    server.shutdown();

    let response_ms = duration_millis_u64(elapsed);
    let content = transcript_content(&fixture.challenges, &result, &fixture.seed, response_ms)?;
    let event = sign_transcript(&content)?;
    let verified = verify_attestation_event(&event)?;
    assert_eq!(verified.passed_challenges, 39);
    assert!(!verified.round_passed);
    assert_eq!(verified.challenges.len(), 40);

    let claim = verified_live_claim()?;
    let failed_facts = ClaimFacts {
        shard_bytes: 4_000_000_000,
        passed_rounds: 0,
        total_rounds: 1,
        asn: 64_500,
        provider_id: 1,
    };
    let batch = build_payment_batch(
        std::slice::from_ref(&claim),
        &[failed_facts],
        &live_policy(&claim, 100_000),
    )?;
    assert_eq!(batch.total_micro_usd, 0);
    assert!(batch.transactions.is_empty());
    Ok(())
}

#[test]
fn m21_bandwidth_and_live_retry_rate_limit_hold() -> TestResult {
    let fixture = scheduled_fixture()?;
    let table = build_response_table(&fixture.archive, &fixture.challenges)?;
    let mut live_round_bytes = 0_u64;
    for challenge in &fixture.challenges {
        let (block, branch) = table
            .get(&challenge_key(challenge))
            .ok_or("seeded response missing")?;
        let block_bytes = u64::try_from(block.len())?;
        let branch_bytes = u64::try_from(branch.len())?
            .checked_mul(32)
            .ok_or("branch overflow")?;
        live_round_bytes = live_round_bytes
            .checked_add(block_bytes)
            .and_then(|total| total.checked_add(branch_bytes))
            .ok_or("live round bytes overflow")?;
    }
    assert!(live_round_bytes > 0);
    let round_bound = probe_round_bytes(PIECE_LENGTH).ok_or("round bytes missing")?;
    assert_eq!(round_bound, 660_480);
    assert!(live_round_bytes <= round_bound);
    assert_eq!(MAX_ARCHIVE_MONTHLY_BYTES, 200_000_000);
    let mut tracker = BudgetTracker::new();
    assert_eq!(tracker.remaining_bytes(), MAX_ARCHIVE_MONTHLY_BYTES);
    tracker.record_bytes(live_round_bytes)?;
    assert_eq!(tracker.used_bytes(), live_round_bytes);
    assert!(tracker.used_bytes() <= MAX_ARCHIVE_MONTHLY_BYTES);
    assert_eq!(
        tracker.remaining_bytes(),
        MAX_ARCHIVE_MONTHLY_BYTES - live_round_bytes
    );
    let monthly = hybrid_monthly_bytes(PIECE_LENGTH, 13, 4.3, 116.0, 2)?;
    assert!(monthly <= MAX_ARCHIVE_MONTHLY_BYTES);
    let mut monthly_tracker = BudgetTracker::new();
    monthly_tracker.record_bytes(monthly)?;
    assert!(monthly_tracker.used_bytes() <= MAX_ARCHIVE_MONTHLY_BYTES);
    assert!(monthly_tracker.remaining_bytes() > 0);

    let mut limiter = TokenBucketLimiter::new(BucketConfig::new(1, 3_600_000, 8)?)?;
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(limiter.allow(peer, 0));
    assert!(!limiter.allow(peer, 1));

    let responder: Arc<ProbeResponder> = Arc::new(|request: &ProbeRequest| ProbeResponse {
        status: ResponseStatus::Ok,
        challenge_index: request.challenge_index,
        retry_token: None,
        block: vec![0x42; 32],
        branch: Vec::new(),
    });
    let mut server = ProbeServer::start(loopback(0), server_config(2, 3_600_000, 8)?, responder)?;
    let mut stream = TcpStream::connect(server.local_addr())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let request = ProbeRequest {
        version: WIRE_VERSION,
        archive_btmh: ARCHIVE_BYTES,
        round: ROUND,
        challenge_index: 7,
        file_index: 0,
        piece_index: 0,
        block_index: 0,
        retry_token: [0; 32],
        nonce: 99,
    };
    let first = exchange_wire(&mut stream, &request)?;
    assert_eq!(first.status, ResponseStatus::Retry);
    assert_eq!(first.challenge_index, 7);
    let token = first.retry_token.ok_or("retry token missing")?;
    assert_ne!(token, [0_u8; 32]);
    let mut retried = request.clone();
    retried.retry_token = token;
    let second = exchange_wire(&mut stream, &retried)?;
    assert_eq!(second.status, ResponseStatus::Ok);
    assert_eq!(second.challenge_index, 7);
    assert_eq!(second.block, vec![0x42; 32]);
    assert!(second.branch.is_empty());
    let third = exchange_wire(&mut stream, &retried)?;
    assert_eq!(third.status, ResponseStatus::Rejected);
    assert_eq!(third.challenge_index, 7);
    assert!(third.retry_token.is_none());
    assert!(third.block.is_empty());
    drop(stream);
    server.shutdown();
    Ok(())
}

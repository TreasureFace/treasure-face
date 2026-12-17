//! Immutable `kind:2032` probe `ATTESTATION` transcripts (`D43`, `M15`).
//!
//! Events are canonical NIP-01 signed with BIP-340 Schnorr over the 32-byte
//! SHA-256 event id. Content is the `treasureface.attestation-transcript.v1`
//! JSON document containing exactly 40 challenges and binary M15 pass state.

use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Regular immutable `ATTESTATION` event kind.
pub const ATTESTATION_KIND: u32 = 2032;

/// Attestation transcript content schema id.
pub const ATTESTATION_SCHEMA: &str = "treasureface.attestation-transcript.v1";

/// Required challenge count per probe round.
pub const ATTESTATION_CHALLENGES: usize = 40;

/// A kind:2032 NIP-01 attestation event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationEvent {
    /// Canonical NIP-01 event id (lowercase hex SHA-256).
    pub id: String,
    /// Operator x-only public key (64 lowercase hex characters).
    pub pubkey: String,
    /// Event creation timestamp.
    pub created_at: u64,
    /// Event kind; must be [`ATTESTATION_KIND`].
    pub kind: u32,
    /// NIP-01 tags (`d`, `archive`, `shard`, `round`, `drand_round`, `t`).
    pub tags: Vec<Vec<String>>,
    /// JSON transcript content string.
    pub content: String,
    /// BIP-340 Schnorr signature over the 32-byte event id (128 hex characters).
    pub sig: String,
}

/// One challenge entry in an attestation transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptChallenge {
    /// Block index within the piece.
    pub block: u64,
    /// Challenge index in `0..40`.
    pub index: u8,
    /// Challenge kind (`sweep` or `spot`).
    pub kind: String,
    /// Whether the challenge passed.
    pub passed: bool,
    /// Piece index.
    pub piece: u64,
    /// Operator-reported response time in milliseconds.
    pub response_time_ms: u64,
}

/// JSON content of a `kind:2032` attestation transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptContent {
    /// Archive BEP-52 `btmh`.
    pub archive_btmh: String,
    /// Declared challenge count (must be 40).
    pub challenge_count: u64,
    /// Forty challenge results.
    pub challenges: Vec<TranscriptChallenge>,
    /// drand round number.
    pub drand_round: u64,
    /// Operator inner signature hex placeholder/value.
    pub operator_signature: String,
    /// Number of passing challenges.
    pub passed_challenges: u64,
    /// Probe round number.
    pub round: u64,
    /// Binary M15 round result (`passed_challenges == 40`).
    pub round_passed: bool,
    /// Content schema id.
    pub schema: String,
    /// Challenge seed hex.
    pub seed_sha256_hex: String,
    /// Shard index.
    pub shard_index: u64,
}

/// Verified immutable attestation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    /// Canonical event id.
    pub event_id: String,
    /// Signing operator public key hex.
    pub pubkey: String,
    /// Archive BEP-52 `btmh`.
    pub archive_btmh: String,
    /// Shard index.
    pub shard_index: u64,
    /// Probe round.
    pub round: u64,
    /// drand round.
    pub drand_round: u64,
    /// Passing challenge count.
    pub passed_challenges: u64,
    /// Binary M15 result.
    pub round_passed: bool,
    /// Parsed challenge results.
    pub challenges: Vec<TranscriptChallenge>,
}

/// Error returned by attestation parsing, signing, or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationError {
    /// Public key hex is malformed or not a valid x-only secp256k1 point.
    InvalidPubkey,
    /// Signature hex, BIP-340 encoding, or verification failed.
    InvalidSignature,
    /// Event id does not match the canonical NIP-01 event id.
    EventIdMismatch,
    /// Event kind is not [`ATTESTATION_KIND`].
    WrongKind,
    /// Required tags are missing, duplicated, unknown, or inconsistent.
    InvalidTags,
    /// Content JSON is malformed or has the wrong schema.
    InvalidContent,
    /// Challenge count is not exactly 40.
    InvalidChallengeCount,
    /// `passed_challenges` or `round_passed` violates binary M15.
    RoundPassInconsistent,
}

impl fmt::Display for AttestationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for AttestationError {}

/// Builds and BIP-340 Schnorr-signs a valid `kind:2032` attestation event.
pub fn build_attestation_event(
    signing_key: &SigningKey,
    aux_rand: &[u8; 32],
    created_at: u64,
    content: &TranscriptContent,
) -> Result<AttestationEvent, AttestationError> {
    validate_transcript_content(content)?;
    let content_json =
        serde_json::to_string(content).map_err(|_| AttestationError::InvalidContent)?;
    let pubkey = hex_encode(signing_key.verifying_key().to_bytes().as_slice());
    let tags = attestation_tags(content);
    let id_bytes =
        canonical_nip01_id_bytes(&pubkey, created_at, ATTESTATION_KIND, &tags, &content_json)
            .ok_or(AttestationError::InvalidContent)?;
    let signature = signing_key
        .sign_raw(&id_bytes, aux_rand)
        .map_err(|_| AttestationError::InvalidSignature)?;
    let sig = hex_encode(signature.to_bytes().as_slice());
    Ok(AttestationEvent {
        id: hex_encode(&id_bytes),
        pubkey,
        created_at,
        kind: ATTESTATION_KIND,
        tags,
        content: content_json,
        sig,
    })
}

/// Verifies a `kind:2032` event and returns its immutable transcript metadata.
pub fn verify_attestation_event(
    event: &AttestationEvent,
) -> Result<VerifiedAttestation, AttestationError> {
    if event.kind != ATTESTATION_KIND {
        return Err(AttestationError::WrongKind);
    }
    let tags = parse_attestation_tags(&event.tags)?;
    let content: TranscriptContent =
        serde_json::from_str(&event.content).map_err(|_| AttestationError::InvalidContent)?;
    validate_transcript_content(&content)?;
    validate_attestation_tags(&tags, &content)?;
    let id_bytes = canonical_nip01_id_bytes(
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    )
    .ok_or(AttestationError::InvalidContent)?;
    if event.id != hex_encode(&id_bytes) {
        return Err(AttestationError::EventIdMismatch);
    }
    verify_signature(&event.pubkey, &id_bytes, &event.sig)?;
    Ok(VerifiedAttestation {
        event_id: event.id.clone(),
        pubkey: event.pubkey.clone(),
        archive_btmh: content.archive_btmh,
        shard_index: content.shard_index,
        round: content.round,
        drand_round: content.drand_round,
        passed_challenges: content.passed_challenges,
        round_passed: content.round_passed,
        challenges: content.challenges,
    })
}

fn validate_transcript_content(content: &TranscriptContent) -> Result<(), AttestationError> {
    if content.schema != ATTESTATION_SCHEMA {
        return Err(AttestationError::InvalidContent);
    }
    if content.challenge_count != ATTESTATION_CHALLENGES as u64
        || content.challenges.len() != ATTESTATION_CHALLENGES
    {
        return Err(AttestationError::InvalidChallengeCount);
    }
    validate_pass_state(content)
}

fn validate_pass_state(content: &TranscriptContent) -> Result<(), AttestationError> {
    let passed = content
        .challenges
        .iter()
        .filter(|challenge| challenge.passed)
        .count() as u64;
    let expected_passed = content.passed_challenges == ATTESTATION_CHALLENGES as u64;
    if content.passed_challenges != passed || content.round_passed != expected_passed {
        return Err(AttestationError::RoundPassInconsistent);
    }
    Ok(())
}

fn attestation_tags(content: &TranscriptContent) -> Vec<Vec<String>> {
    let archive = content.archive_btmh.clone();
    let shard = content.shard_index.to_string();
    let round = content.round.to_string();
    let drand_round = content.drand_round.to_string();
    vec![
        vec!["d".to_string(), format!("{archive}:{shard}:{round}")],
        vec!["archive".to_string(), archive],
        vec!["shard".to_string(), shard],
        vec!["round".to_string(), round],
        vec!["drand_round".to_string(), drand_round],
        vec!["t".to_string(), "attestation".to_string()],
    ]
}

struct AttestationTags {
    archive_btmh: String,
    shard_index: u64,
    round: u64,
    drand_round: u64,
}

fn parse_attestation_tags(tags: &[Vec<String>]) -> Result<AttestationTags, AttestationError> {
    let map = tag_map(tags).ok_or(AttestationError::InvalidTags)?;
    if map.len() != 6 {
        return Err(AttestationError::InvalidTags);
    }
    let archive_btmh = required_tag(&map, "archive")?.to_string();
    if !tf_manifest::is_canonical_btmh(&archive_btmh) {
        return Err(AttestationError::InvalidTags);
    }
    let shard_index = parse_tag_u64(required_tag(&map, "shard")?)?;
    let round = parse_tag_u64(required_tag(&map, "round")?)?;
    let drand_round = parse_tag_u64(required_tag(&map, "drand_round")?)?;
    if required_tag(&map, "t")? != "attestation" {
        return Err(AttestationError::InvalidTags);
    }
    let d_tag = required_tag(&map, "d")?;
    let expected_d = format!("{archive_btmh}:{shard_index}:{round}");
    if d_tag != expected_d {
        return Err(AttestationError::InvalidTags);
    }
    Ok(AttestationTags {
        archive_btmh,
        shard_index,
        round,
        drand_round,
    })
}

fn validate_attestation_tags(
    tags: &AttestationTags,
    content: &TranscriptContent,
) -> Result<(), AttestationError> {
    if tags.archive_btmh != content.archive_btmh
        || tags.shard_index != content.shard_index
        || tags.round != content.round
        || tags.drand_round != content.drand_round
    {
        return Err(AttestationError::InvalidTags);
    }
    Ok(())
}

fn parse_tag_u64(text: &str) -> Result<u64, AttestationError> {
    text.parse().map_err(|_| AttestationError::InvalidTags)
}

fn required_tag<'a>(
    map: &BTreeMap<&'a str, &'a str>,
    key: &str,
) -> Result<&'a str, AttestationError> {
    map.get(key).copied().ok_or(AttestationError::InvalidTags)
}

fn verify_signature(
    pubkey_hex: &str,
    id_bytes: &[u8; 32],
    sig_hex: &str,
) -> Result<(), AttestationError> {
    let pubkey_bytes: [u8; 32] = hex_decode(pubkey_hex).ok_or(AttestationError::InvalidPubkey)?;
    let verifying_key =
        VerifyingKey::from_slice(&pubkey_bytes).map_err(|_| AttestationError::InvalidPubkey)?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex).ok_or(AttestationError::InvalidSignature)?;
    let signature = Signature::from_slice(sig_bytes.as_slice())
        .map_err(|_| AttestationError::InvalidSignature)?;
    verifying_key
        .verify_raw(id_bytes, &signature)
        .map_err(|_| AttestationError::InvalidSignature)
}

pub(crate) fn canonical_nip01_id_bytes(
    pubkey: &str,
    created_at: u64,
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
) -> Option<[u8; 32]> {
    let payload = (0_u8, pubkey, created_at, kind, tags, content);
    let json = serde_json::to_string(&payload).ok()?;
    let digest = Sha256::digest(json.as_bytes());
    let mut id = [0_u8; 32];
    id.copy_from_slice(&digest);
    Some(id)
}

pub(crate) fn tag_map(tags: &[Vec<String>]) -> Option<BTreeMap<&str, &str>> {
    let mut map = BTreeMap::new();
    for tag in tags {
        let (name, value) = match tag.as_slice() {
            [name, value] => (name.as_str(), value.as_str()),
            _ => return None,
        };
        if map.insert(name, value).is_some() {
            return None;
        }
    }
    Some(map)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(nibble_char(byte >> 4));
        out.push(nibble_char(byte & 0x0F));
    }
    out
}

fn nibble_char(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'a' + (nibble - 10)),
    }
}

pub(crate) fn hex_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[index] = (hex_nibble(pair[0])? << 4) + hex_nibble(pair[1])?;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ATTESTATION_CHALLENGES, ATTESTATION_KIND, ATTESTATION_SCHEMA, AttestationError,
        AttestationEvent, TranscriptChallenge, TranscriptContent, build_attestation_event,
        canonical_nip01_id_bytes, hex_decode, hex_encode, verify_attestation_event,
    };
    use k256::schnorr::SigningKey;
    use serde_json::Value;
    use std::error::Error;
    use std::{fs, path::Path};

    const AUX: [u8; 32] = [0x22; 32];

    fn signing_key() -> Result<SigningKey, Box<dyn Error>> {
        SigningKey::from_slice(&[0x11; 32]).map_err(|_| "test signing key".into())
    }

    fn challenge(index: usize, passed: bool) -> TranscriptChallenge {
        TranscriptChallenge {
            block: (index % 16) as u64,
            index: index as u8,
            kind: if index < 32 { "sweep" } else { "spot" }.to_string(),
            passed,
            piece: index as u64 % 23,
            response_time_ms: 150,
        }
    }

    fn content(passed_count: usize, round_passed: bool) -> TranscriptContent {
        let challenges = (0..ATTESTATION_CHALLENGES)
            .map(|index| challenge(index, index < passed_count))
            .collect();
        TranscriptContent {
            archive_btmh: "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d"
                .to_string(),
            challenge_count: 40,
            challenges,
            drand_round: 100_000,
            operator_signature: "00".repeat(64),
            passed_challenges: passed_count as u64,
            round: 100_000,
            round_passed,
            schema: ATTESTATION_SCHEMA.to_string(),
            seed_sha256_hex: "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b"
                .to_string(),
            shard_index: 0,
        }
    }

    fn sign_unchecked(
        signing_key: &SigningKey,
        created_at: u64,
        content: &TranscriptContent,
    ) -> Result<AttestationEvent, Box<dyn Error>> {
        let content_json = serde_json::to_string(content)?;
        let tags = super::attestation_tags(content);
        let pubkey = hex_encode(signing_key.verifying_key().to_bytes().as_slice());
        let id_bytes =
            canonical_nip01_id_bytes(&pubkey, created_at, ATTESTATION_KIND, &tags, &content_json)
                .ok_or("canonical id failed")?;
        let signature = signing_key
            .sign_raw(&id_bytes, &AUX)
            .map_err(|_| "sign failed")?;
        Ok(AttestationEvent {
            id: hex_encode(&id_bytes),
            pubkey,
            created_at,
            kind: ATTESTATION_KIND,
            tags,
            content: content_json,
            sig: hex_encode(signature.to_bytes().as_slice()),
        })
    }

    fn refresh_id(event: &mut AttestationEvent) -> Result<(), Box<dyn Error>> {
        let id = canonical_nip01_id_bytes(
            &event.pubkey,
            event.created_at,
            event.kind,
            &event.tags,
            &event.content,
        )
        .ok_or("id")?;
        event.id = hex_encode(&id);
        Ok(())
    }

    #[test]
    fn vector_100000_matches_content_tags_and_id_but_zero_sig_is_rejected()
    -> Result<(), Box<dyn Error>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/vectors/wire/attestation-kind-2032.json");
        let bytes = fs::read(path)?;
        let vector: Value = serde_json::from_slice(&bytes)?;
        let event_value = vector.get("event").ok_or("event")?.clone();
        let vector_event: AttestationEvent = serde_json::from_value(event_value)?;
        let vector_content: TranscriptContent = serde_json::from_str(&vector_event.content)?;
        assert_eq!(vector_event.kind, 2032);
        assert_eq!(vector_content.schema, ATTESTATION_SCHEMA);
        assert_eq!(vector_content.challenge_count, 40);
        assert_eq!(vector_content.challenges.len(), 40);
        assert_eq!(vector_content.passed_challenges, 40);
        assert!(vector_content.round_passed);
        let rebuilt = build_attestation_event(
            &signing_key()?,
            &AUX,
            vector_event.created_at,
            &vector_content,
        )?;
        assert_eq!(rebuilt.content, vector_event.content);
        assert_eq!(rebuilt.tags, vector_event.tags);
        let verified = verify_attestation_event(&rebuilt)?;
        assert!(verified.round_passed);
        assert_eq!(verified.passed_challenges, 40);
        assert_eq!(verified.challenges.len(), 40);
        assert_eq!(verified.archive_btmh, vector_content.archive_btmh);

        let vector_id = canonical_nip01_id_bytes(
            &vector_event.pubkey,
            vector_event.created_at,
            vector_event.kind,
            &vector_event.tags,
            &vector_event.content,
        )
        .ok_or("id")?;
        assert_eq!(vector_event.id, hex_encode(&vector_id));
        assert_eq!(
            verify_attestation_event(&vector_event),
            Err(AttestationError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn m15_is_binary_and_inconsistent_transcripts_fail() -> Result<(), Box<dyn Error>> {
        let key = signing_key()?;
        let full = content(40, true);
        assert!(
            verify_attestation_event(&build_attestation_event(&key, &AUX, 1, &full)?)?.round_passed
        );
        let failed = content(39, false);
        let failed_event = build_attestation_event(&key, &AUX, 2, &failed)?;
        let failed_verified = verify_attestation_event(&failed_event)?;
        assert!(!failed_verified.round_passed);
        assert_eq!(failed_verified.passed_challenges, 39);
        assert_eq!(
            build_attestation_event(&key, &AUX, 3, &content(39, true)),
            Err(AttestationError::RoundPassInconsistent)
        );
        assert_eq!(
            build_attestation_event(&key, &AUX, 4, &content(40, false)),
            Err(AttestationError::RoundPassInconsistent)
        );

        let mut bad = failed.clone();
        bad.passed_challenges = 40;
        let bad_event = sign_unchecked(&key, 5, &bad)?;
        assert_eq!(
            verify_attestation_event(&bad_event),
            Err(AttestationError::RoundPassInconsistent)
        );

        let mut short = full.clone();
        short.challenges.truncate(39);
        let short_event = sign_unchecked(&key, 6, &short)?;
        assert_eq!(
            verify_attestation_event(&short_event),
            Err(AttestationError::InvalidChallengeCount)
        );
        let mut wrong_count = full.clone();
        wrong_count.challenge_count = 39;
        let wrong_count_event = sign_unchecked(&key, 7, &wrong_count)?;
        assert_eq!(
            verify_attestation_event(&wrong_count_event),
            Err(AttestationError::InvalidChallengeCount)
        );
        let mut wrong_schema = full.clone();
        wrong_schema.schema = "other".to_string();
        assert_eq!(
            build_attestation_event(&key, &AUX, 8, &wrong_schema),
            Err(AttestationError::InvalidContent)
        );
        let malformed = AttestationEvent {
            content: "not-json".to_string(),
            ..failed_event
        };
        assert_eq!(
            verify_attestation_event(&malformed),
            Err(AttestationError::InvalidContent)
        );
        Ok(())
    }

    #[test]
    fn rejects_tampered_id_signature_kind_tags_and_keys() -> Result<(), Box<dyn Error>> {
        let key = signing_key()?;
        let event = build_attestation_event(&key, &AUX, 10, &content(40, true))?;

        let mut wrong_kind = event.clone();
        wrong_kind.kind = 2031;
        assert_eq!(
            verify_attestation_event(&wrong_kind),
            Err(AttestationError::WrongKind)
        );

        let mut wrong_id = event.clone();
        wrong_id.id = format!("0{}", &wrong_id.id[1..]);
        assert_eq!(
            verify_attestation_event(&wrong_id),
            Err(AttestationError::EventIdMismatch)
        );

        let mut wrong_sig = event.clone();
        wrong_sig.sig = format!("0{}", &wrong_sig.sig[1..]);
        assert_eq!(
            verify_attestation_event(&wrong_sig),
            Err(AttestationError::InvalidSignature)
        );

        let mut bad_pubkey = event.clone();
        bad_pubkey.pubkey = "zz".repeat(32);
        refresh_id(&mut bad_pubkey)?;
        assert_eq!(
            verify_attestation_event(&bad_pubkey),
            Err(AttestationError::InvalidPubkey)
        );
        let mut invalid_point = event.clone();
        invalid_point.pubkey = "00".repeat(32);
        refresh_id(&mut invalid_point)?;
        assert_eq!(
            verify_attestation_event(&invalid_point),
            Err(AttestationError::InvalidPubkey)
        );

        let mut bad_sig_hex = event.clone();
        bad_sig_hex.sig = "00".repeat(63);
        assert_eq!(
            verify_attestation_event(&bad_sig_hex),
            Err(AttestationError::InvalidSignature)
        );
        let mut zero_sig = event.clone();
        zero_sig.sig = "00".repeat(64);
        assert_eq!(
            verify_attestation_event(&zero_sig),
            Err(AttestationError::InvalidSignature)
        );

        let mut wrong_tag = event.clone();
        wrong_tag.tags[1][1] =
            "1220ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        assert_eq!(
            verify_attestation_event(&wrong_tag),
            Err(AttestationError::InvalidTags)
        );

        let mut missing_tag = event.clone();
        missing_tag.tags.pop();
        assert_eq!(
            verify_attestation_event(&missing_tag),
            Err(AttestationError::InvalidTags)
        );
        let mut extra_tag = event.clone();
        extra_tag
            .tags
            .push(vec!["client".to_string(), "x".to_string()]);
        assert_eq!(
            verify_attestation_event(&extra_tag),
            Err(AttestationError::InvalidTags)
        );
        let mut duplicate_tag = event.clone();
        duplicate_tag
            .tags
            .push(vec!["t".to_string(), "attestation".to_string()]);
        assert_eq!(
            verify_attestation_event(&duplicate_tag),
            Err(AttestationError::InvalidTags)
        );
        let mut bad_t = event.clone();
        bad_t.tags[5][1] = "claim".to_string();
        assert_eq!(
            verify_attestation_event(&bad_t),
            Err(AttestationError::InvalidTags)
        );
        let mut bad_d = event.clone();
        bad_d.tags[0][1] = "bad".to_string();
        assert_eq!(
            verify_attestation_event(&bad_d),
            Err(AttestationError::InvalidTags)
        );
        let mut bad_archive = event.clone();
        bad_archive.tags[1][1] = "not-a-btmh".to_string();
        assert_eq!(
            verify_attestation_event(&bad_archive),
            Err(AttestationError::InvalidTags)
        );
        let mut bad_round = event.clone();
        bad_round.tags[3][1] = "nope".to_string();
        assert_eq!(
            verify_attestation_event(&bad_round),
            Err(AttestationError::InvalidTags)
        );

        let mut invalid_archive_content = content(40, true);
        invalid_archive_content.archive_btmh = "not-a-btmh".to_string();
        let mismatch_event = sign_unchecked(&key, 11, &invalid_archive_content)?;
        assert_eq!(
            verify_attestation_event(&mismatch_event),
            Err(AttestationError::InvalidTags)
        );

        let mut mismatch_round_event = event.clone();
        let mut wrong_round_content = content(40, true);
        wrong_round_content.round = 999;
        mismatch_round_event.content = serde_json::to_string(&wrong_round_content)?;
        assert_eq!(
            verify_attestation_event(&mismatch_round_event),
            Err(AttestationError::InvalidTags)
        );

        let mut shard_mismatch_event = event.clone();
        let mut wrong_shard_content = content(40, true);
        wrong_shard_content.shard_index = 1;
        shard_mismatch_event.content = serde_json::to_string(&wrong_shard_content)?;
        assert_eq!(
            verify_attestation_event(&shard_mismatch_event),
            Err(AttestationError::InvalidTags)
        );

        let other_key = SigningKey::from_slice(&[0x33; 32]).map_err(|_| "key")?;
        let mut wrong_signer = event.clone();
        wrong_signer.pubkey = hex_encode(other_key.verifying_key().to_bytes().as_slice());
        assert_eq!(
            verify_attestation_event(&wrong_signer),
            Err(AttestationError::EventIdMismatch)
        );
        refresh_id(&mut wrong_signer)?;
        assert_eq!(
            verify_attestation_event(&wrong_signer),
            Err(AttestationError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn hex_helpers_and_error_display_cover_boundaries() -> Result<(), Box<dyn Error>> {
        let bytes = [0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(hex_encode(&bytes), "000fa5ff");
        assert_eq!(hex_decode::<4>("000fa5ff"), Some(bytes));
        assert_eq!(hex_decode::<4>("000FA5FF"), Some(bytes));
        assert_eq!(hex_decode::<4>("000fa5f"), None);
        assert_eq!(hex_decode::<4>("000fa5fg"), None);
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_decode::<0>(""), Some([]));
        assert_eq!(AttestationError::InvalidPubkey.to_string(), "InvalidPubkey");
        assert_eq!(
            AttestationError::InvalidSignature.to_string(),
            "InvalidSignature"
        );
        assert_eq!(
            AttestationError::EventIdMismatch.to_string(),
            "EventIdMismatch"
        );
        assert_eq!(AttestationError::WrongKind.to_string(), "WrongKind");
        assert_eq!(AttestationError::InvalidTags.to_string(), "InvalidTags");
        assert_eq!(
            AttestationError::InvalidContent.to_string(),
            "InvalidContent"
        );
        assert_eq!(
            AttestationError::InvalidChallengeCount.to_string(),
            "InvalidChallengeCount"
        );
        assert_eq!(
            AttestationError::RoundPassInconsistent.to_string(),
            "RoundPassInconsistent"
        );
        let _: &dyn std::error::Error = &AttestationError::WrongKind;
        Ok(())
    }
}

//! BIP-340 Schnorr-verified `kind:32031` `CLAIM` events (`D43`, `M19`).
//!
//! The payout destination is only obtainable through [`VerifiedClaim`], whose
//! inner fields and [`PayoutAddress`] inner string are private. The sole
//! constructor is [`verify_claim`], which verifies the canonical NIP-01 event
//! id and BIP-340 Schnorr signature against the event public key before
//! constructing either type.

use crate::transcript::{canonical_nip01_id_bytes, hex_decode, hex_encode, tag_map};
use k256::schnorr::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Addressable `CLAIM` event kind.
pub const CLAIM_KIND: u32 = 32031;

/// M19 `funded_through_round` bucket width in rounds.
pub const M19_BUCKET_ROUNDS: u64 = 1_000;

/// A kind:32031 NIP-01 claim event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimEvent {
    /// Canonical NIP-01 event id (lowercase hex SHA-256).
    pub id: String,
    /// Operator x-only public key (64 hex characters).
    pub pubkey: String,
    /// Event creation timestamp.
    pub created_at: u64,
    /// Event kind; must be [`CLAIM_KIND`].
    pub kind: u32,
    /// NIP-01 tags (`d`, `archive`, `superblock`, `shard`, `piece_range`,
    /// `commitment_root`, `payout`, `rate_accepted`, `funded_through_round`, `t`).
    pub tags: Vec<Vec<String>>,
    /// Claim content; must be empty.
    pub content: String,
    /// BIP-340 Schnorr signature over the 32-byte event id (128 hex characters).
    pub sig: String,
}

/// Settlement rail named by a verified payout destination (`M8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutRail {
    /// Direct Monero subaddress destination (`monero:` URI).
    Xmr,
    /// Direct Lightning BOLT12 offer destination (`lno1` or `lightning:lno1`).
    Bolt12,
}

/// Error returned when a payout destination does not name an allowed rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailError {
    /// A recognized rail prefix has no payload after it.
    EmptyPayload,
    /// The prefix is not one of the two allowed settlement rails.
    UnsupportedRail,
}

impl fmt::Display for RailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for RailError {}

/// Verified payout destination sourced exclusively from a signed `CLAIM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayoutAddress {
    inner: String,
}

impl PayoutAddress {
    /// Returns the payout address text from the verified claim.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner
    }

    /// Classifies the payout destination into an allowed settlement rail (`M8`).
    ///
    /// `monero:` selects [`PayoutRail::Xmr`] and `lno1` or `lightning:lno1`
    /// selects [`PayoutRail::Bolt12`]. The payload after the prefix must be
    /// nonempty. Empty destinations, other URI schemes, BOLT11 offers, and
    /// mint rails are rejected; validation never changes the verified text.
    pub fn rail(&self) -> Result<PayoutRail, RailError> {
        let (rail, payload) = split_rail(&self.inner).ok_or(RailError::UnsupportedRail)?;
        if payload.is_empty() {
            return Err(RailError::EmptyPayload);
        }
        Ok(rail)
    }
}

fn split_rail(value: &str) -> Option<(PayoutRail, &str)> {
    if let Some(payload) = value.strip_prefix("monero:") {
        return Some((PayoutRail::Xmr, payload));
    }
    if let Some(payload) = value.strip_prefix("lightning:lno1") {
        return Some((PayoutRail::Bolt12, payload));
    }
    value
        .strip_prefix("lno1")
        .map(|payload| (PayoutRail::Bolt12, payload))
}

impl fmt::Display for PayoutAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.inner)
    }
}

/// A claim whose canonical event id and BIP-340 Schnorr signature verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaim {
    archive_btmh: String,
    operator_pubkey: String,
    superblock_index: u64,
    shard_index: u64,
    piece_start: u64,
    piece_end: u64,
    commitment_root: [u8; 32],
    payout: PayoutAddress,
    rate_accepted_micro_usd: u64,
    funded_through_round: u64,
    funded_through_bucket: u64,
    event_id: String,
}

impl VerifiedClaim {
    /// Archive BEP-52 `btmh`.
    #[must_use]
    pub fn archive_btmh(&self) -> &str {
        &self.archive_btmh
    }

    /// Operator public key hex.
    #[must_use]
    pub fn operator_pubkey(&self) -> &str {
        &self.operator_pubkey
    }

    /// Superblock index for multi-superblock archives.
    #[must_use]
    pub fn superblock_index(&self) -> u64 {
        self.superblock_index
    }

    /// Shard index within the superblock.
    #[must_use]
    pub fn shard_index(&self) -> u64 {
        self.shard_index
    }

    /// Inclusive piece range `(start, end)`.
    #[must_use]
    pub fn piece_range(&self) -> (u64, u64) {
        (self.piece_start, self.piece_end)
    }

    /// Commitment root bytes.
    #[must_use]
    pub fn commitment_root(&self) -> [u8; 32] {
        self.commitment_root
    }

    /// Verified payout destination.
    #[must_use]
    pub fn payout(&self) -> &PayoutAddress {
        &self.payout
    }

    /// Accepted rate in integer micro-USD per TB-month.
    #[must_use]
    pub fn rate_accepted_micro_usd(&self) -> u64 {
        self.rate_accepted_micro_usd
    }

    /// Operator-asserted `funded_through_round` (`M19`, assertion not proof).
    #[must_use]
    pub fn funded_through_round(&self) -> u64 {
        self.funded_through_round
    }

    /// Coarsened M19 round bucket for `funded_through_round`.
    #[must_use]
    pub fn funded_through_bucket(&self) -> u64 {
        self.funded_through_bucket
    }

    /// Canonical event id of the verified claim.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }
}

/// Error returned by claim parsing or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    /// Public key hex is malformed or not a valid x-only secp256k1 point.
    InvalidPubkey,
    /// Signature hex, BIP-340 encoding, or verification failed.
    InvalidSignature,
    /// Event id does not match the canonical NIP-01 event id.
    EventIdMismatch,
    /// Event kind is not [`CLAIM_KIND`].
    WrongKind,
    /// Required tags are missing, duplicated, unknown, or mismatched.
    InvalidTags,
    /// Claim content must be empty.
    InvalidContent,
    /// A tag field is malformed, out of range, or empty.
    InvalidField,
    /// `rate_accepted` is not a positive finite decimal micro-USD value.
    InvalidRate,
}

impl fmt::Display for ClaimError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ClaimError {}

/// M19 coarsens `funded_through_round` into round buckets of 1,000.
#[must_use]
pub fn funded_through_bucket(funded_through_round: u64) -> u64 {
    funded_through_round / M19_BUCKET_ROUNDS
}

/// Verifies a `kind:32031` `CLAIM` event and constructs a [`VerifiedClaim`].
///
/// This is the only path that constructs a [`VerifiedClaim`] or a
/// [`PayoutAddress`]. It enforces canonical NIP-01 event id and BIP-340
/// Schnorr signature verification against `event.pubkey` before exposing any
/// payout destination.
pub fn verify_claim(event: &ClaimEvent) -> Result<VerifiedClaim, ClaimError> {
    if event.kind != CLAIM_KIND {
        return Err(ClaimError::WrongKind);
    }
    if !event.content.is_empty() {
        return Err(ClaimError::InvalidContent);
    }
    let tags = parse_claim_tags(&event.tags)?;
    let id_bytes = canonical_nip01_id_bytes(
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    )
    .ok_or(ClaimError::InvalidContent)?;
    if event.id != hex_encode(&id_bytes) {
        return Err(ClaimError::EventIdMismatch);
    }
    verify_claim_signature(&event.pubkey, &id_bytes, &event.sig)?;
    Ok(VerifiedClaim {
        archive_btmh: tags.archive_btmh,
        operator_pubkey: event.pubkey.clone(),
        superblock_index: tags.superblock_index,
        shard_index: tags.shard_index,
        piece_start: tags.piece_start,
        piece_end: tags.piece_end,
        commitment_root: tags.commitment_root,
        payout: PayoutAddress { inner: tags.payout },
        rate_accepted_micro_usd: tags.rate_accepted_micro_usd,
        funded_through_round: tags.funded_through_round,
        funded_through_bucket: funded_through_bucket(tags.funded_through_round),
        event_id: event.id.clone(),
    })
}

struct ClaimTags {
    archive_btmh: String,
    superblock_index: u64,
    shard_index: u64,
    piece_start: u64,
    piece_end: u64,
    commitment_root: [u8; 32],
    payout: String,
    rate_accepted_micro_usd: u64,
    funded_through_round: u64,
}

fn parse_claim_tags(tags: &[Vec<String>]) -> Result<ClaimTags, ClaimError> {
    let map = tag_map(tags).ok_or(ClaimError::InvalidTags)?;
    if map.len() != 10 {
        return Err(ClaimError::InvalidTags);
    }
    if required_tag(&map, "t")? != "claim" {
        return Err(ClaimError::InvalidTags);
    }
    let archive_btmh = required_tag(&map, "archive")?.to_string();
    if !tf_manifest::is_canonical_btmh(&archive_btmh) {
        return Err(ClaimError::InvalidField);
    }
    let superblock_index = parse_u64_tag(required_tag(&map, "superblock")?)?;
    let shard_index = parse_u64_tag(required_tag(&map, "shard")?)?;
    let d_tag = required_tag(&map, "d")?;
    if d_tag != format!("{archive_btmh}:{superblock_index}:{shard_index}") {
        return Err(ClaimError::InvalidTags);
    }
    let (piece_start, piece_end) = parse_piece_range(required_tag(&map, "piece_range")?)?;
    let commitment_root =
        hex_decode::<32>(required_tag(&map, "commitment_root")?).ok_or(ClaimError::InvalidField)?;
    let payout = required_tag(&map, "payout")?.to_string();
    if payout.is_empty() {
        return Err(ClaimError::InvalidField);
    }
    let rate_accepted_micro_usd = parse_rate_micro_usd(required_tag(&map, "rate_accepted")?)?;
    let funded_through_round = parse_u64_tag(required_tag(&map, "funded_through_round")?)?;
    Ok(ClaimTags {
        archive_btmh,
        superblock_index,
        shard_index,
        piece_start,
        piece_end,
        commitment_root,
        payout,
        rate_accepted_micro_usd,
        funded_through_round,
    })
}

fn required_tag<'a>(map: &BTreeMap<&'a str, &'a str>, key: &str) -> Result<&'a str, ClaimError> {
    map.get(key).copied().ok_or(ClaimError::InvalidTags)
}

fn parse_u64_tag(text: &str) -> Result<u64, ClaimError> {
    text.parse().map_err(|_| ClaimError::InvalidField)
}

fn parse_piece_range(text: &str) -> Result<(u64, u64), ClaimError> {
    let (start_text, end_text) = text.split_once('-').ok_or(ClaimError::InvalidField)?;
    let start = parse_u64_tag(start_text)?;
    let end = parse_u64_tag(end_text)?;
    if start > end {
        return Err(ClaimError::InvalidField);
    }
    Ok((start, end))
}

/// Parses a positive decimal `rate_accepted` string into integer micro-USD.
///
/// `$1.00` is `1_000_000`; up to six fractional decimal digits are accepted.
/// Zero, non-finite, signed, non-decimal, and overflowing values are rejected.
pub fn parse_rate_micro_usd(text: &str) -> Result<u64, ClaimError> {
    let (whole_text, frac_text) = split_rate_decimal(text)?;
    let whole = parse_digit_u64(whole_text)?;
    let frac = parse_fraction_micro(frac_text)?;
    let micro = whole
        .checked_mul(1_000_000)
        .and_then(|whole_micro| whole_micro.checked_add(frac))
        .ok_or(ClaimError::InvalidRate)?;
    if micro == 0 {
        return Err(ClaimError::InvalidRate);
    }
    Ok(micro)
}

fn split_rate_decimal(text: &str) -> Result<(&str, &str), ClaimError> {
    match text.split_once('.') {
        Some((whole, frac)) if !frac.is_empty() => Ok((whole, frac)),
        Some(_) => Err(ClaimError::InvalidRate),
        None => Ok((text, "")),
    }
}

fn parse_digit_u64(text: &str) -> Result<u64, ClaimError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ClaimError::InvalidRate);
    }
    text.parse().map_err(|_| ClaimError::InvalidRate)
}

fn parse_fraction_micro(text: &str) -> Result<u64, ClaimError> {
    if text.is_empty() {
        return Ok(0);
    }
    if text.len() > 6 {
        return Err(ClaimError::InvalidRate);
    }
    let mut value = parse_digit_u64(text)?;
    for _ in text.len()..6 {
        value *= 10;
    }
    Ok(value)
}

fn verify_claim_signature(
    pubkey_hex: &str,
    id_bytes: &[u8; 32],
    sig_hex: &str,
) -> Result<(), ClaimError> {
    let pubkey_bytes: [u8; 32] = hex_decode(pubkey_hex).ok_or(ClaimError::InvalidPubkey)?;
    let verifying_key =
        VerifyingKey::from_slice(&pubkey_bytes).map_err(|_| ClaimError::InvalidPubkey)?;
    let sig_bytes: [u8; 64] = hex_decode(sig_hex).ok_or(ClaimError::InvalidSignature)?;
    let signature =
        Signature::from_slice(sig_bytes.as_slice()).map_err(|_| ClaimError::InvalidSignature)?;
    verifying_key
        .verify_raw(id_bytes, &signature)
        .map_err(|_| ClaimError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::{
        CLAIM_KIND, ClaimError, ClaimEvent, M19_BUCKET_ROUNDS, PayoutAddress, VerifiedClaim,
        funded_through_bucket, parse_rate_micro_usd, verify_claim,
    };
    use crate::transcript::{canonical_nip01_id_bytes, hex_encode};
    use k256::schnorr::SigningKey;
    use serde_json::Value;
    use std::error::Error;
    use std::{fs, path::Path};

    const AUX: [u8; 32] = [0x44; 32];
    const ARCHIVE: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
    const ROOT: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";

    fn signing_key(byte: u8) -> Result<SigningKey, Box<dyn Error>> {
        SigningKey::from_slice(&[byte; 32]).map_err(|_| "test signing key".into())
    }

    struct ClaimArgs<'a> {
        created_at: u64,
        archive: &'a str,
        superblock: u64,
        shard: u64,
        piece_range: &'a str,
        root: &'a str,
        payout: &'a str,
        rate: &'a str,
        funded_through_round: u64,
    }

    fn signed_claim(
        signing_key: &SigningKey,
        args: &ClaimArgs<'_>,
    ) -> Result<ClaimEvent, Box<dyn Error>> {
        let tags = vec![
            vec![
                "d".to_string(),
                format!("{}:{}:{}", args.archive, args.superblock, args.shard),
            ],
            vec!["archive".to_string(), args.archive.to_string()],
            vec!["superblock".to_string(), args.superblock.to_string()],
            vec!["shard".to_string(), args.shard.to_string()],
            vec!["piece_range".to_string(), args.piece_range.to_string()],
            vec!["commitment_root".to_string(), args.root.to_string()],
            vec!["payout".to_string(), args.payout.to_string()],
            vec!["rate_accepted".to_string(), args.rate.to_string()],
            vec![
                "funded_through_round".to_string(),
                args.funded_through_round.to_string(),
            ],
            vec!["t".to_string(), "claim".to_string()],
        ];
        let pubkey = hex_encode(signing_key.verifying_key().to_bytes().as_slice());
        let id_bytes = canonical_nip01_id_bytes(&pubkey, args.created_at, CLAIM_KIND, &tags, "")
            .ok_or("canonical id failed")?;
        let signature = signing_key
            .sign_raw(&id_bytes, &AUX)
            .map_err(|_| "sign failed")?;
        Ok(ClaimEvent {
            id: hex_encode(&id_bytes),
            pubkey,
            created_at: args.created_at,
            kind: CLAIM_KIND,
            tags,
            content: String::new(),
            sig: hex_encode(signature.to_bytes().as_slice()),
        })
    }

    fn refresh_id(event: &mut ClaimEvent) -> Result<(), Box<dyn Error>> {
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

    fn valid_claim() -> Result<ClaimEvent, Box<dyn Error>> {
        signed_claim(
            &signing_key(0x11)?,
            &ClaimArgs {
                created_at: 1_693_103_364,
                archive: ARCHIVE,
                superblock: 3,
                shard: 4,
                piece_range: "0-22",
                root: ROOT,
                payout: "monero:8TestSubaddress0000000000000000000000000000000000000000000000000000000000",
                rate: "2.625",
                funded_through_round: 99_600,
            },
        )
    }

    #[test]
    fn signed_claim_verifies_and_exposes_only_verified_fields() -> Result<(), Box<dyn Error>> {
        let event = valid_claim()?;
        let claim: VerifiedClaim = verify_claim(&event)?;
        assert_eq!(claim.archive_btmh(), ARCHIVE);
        assert_eq!(claim.superblock_index(), 3);
        assert_eq!(claim.shard_index(), 4);
        assert_eq!(claim.piece_range(), (0, 22));
        assert_eq!(claim.commitment_root(), [0xA3; 32]);
        assert_eq!(claim.rate_accepted_micro_usd(), 2_625_000);
        assert_eq!(claim.funded_through_round(), 99_600);
        assert_eq!(claim.funded_through_bucket(), 99);
        assert_eq!(claim.event_id(), event.id);
        assert_eq!(claim.operator_pubkey(), event.pubkey);
        assert_eq!(claim.payout().as_str(), event.tags[6][1]);
        assert_eq!(claim.payout().to_string(), event.tags[6][1]);
        let payout: &PayoutAddress = claim.payout();
        let _: &str = payout.as_str();
        assert_eq!(M19_BUCKET_ROUNDS, 1_000);
        assert_eq!(funded_through_bucket(100_000), 100);
        Ok(())
    }

    #[test]
    fn vector_claim_matches_canonical_id_and_rejects_zero_sig() -> Result<(), Box<dyn Error>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/vectors/wire/claim-kind-32031.json");
        let bytes = fs::read(path)?;
        let vector: Value = serde_json::from_slice(&bytes)?;
        let event_value = vector.get("event").ok_or("event")?.clone();
        let event: ClaimEvent = serde_json::from_value(event_value)?;
        let id_bytes = canonical_nip01_id_bytes(
            &event.pubkey,
            event.created_at,
            event.kind,
            &event.tags,
            &event.content,
        )
        .ok_or("id")?;
        assert_eq!(event.id, hex_encode(&id_bytes));
        assert_eq!(verify_claim(&event), Err(ClaimError::InvalidSignature));
        let tags = super::parse_claim_tags(&event.tags)?;
        assert_eq!(tags.archive_btmh, ARCHIVE);
        assert_eq!(tags.superblock_index, 0);
        assert_eq!(tags.shard_index, 0);
        assert_eq!((tags.piece_start, tags.piece_end), (0, 22));
        assert_eq!(tags.rate_accepted_micro_usd, 2_625_000);
        assert_eq!(tags.funded_through_round, 99_600);
        Ok(())
    }

    #[test]
    fn forged_unsigned_and_tampered_payout_claims_cannot_verify() -> Result<(), Box<dyn Error>> {
        let event = valid_claim()?;
        let other = signing_key(0x22)?;

        let mut unsigned = event.clone();
        unsigned.sig = "00".repeat(64);
        assert_eq!(verify_claim(&unsigned), Err(ClaimError::InvalidSignature));

        let mut wrong_sig = event.clone();
        wrong_sig.sig = format!("0{}", &wrong_sig.sig[1..]);
        assert_eq!(verify_claim(&wrong_sig), Err(ClaimError::InvalidSignature));

        let mut wrong_signer = event.clone();
        let id_bytes = canonical_nip01_id_bytes(
            &wrong_signer.pubkey,
            wrong_signer.created_at,
            wrong_signer.kind,
            &wrong_signer.tags,
            &wrong_signer.content,
        )
        .ok_or("id")?;
        let sig = other.sign_raw(&id_bytes, &AUX).map_err(|_| "sign")?;
        wrong_signer.sig = hex_encode(sig.to_bytes().as_slice());
        assert_eq!(
            verify_claim(&wrong_signer),
            Err(ClaimError::InvalidSignature)
        );

        let mut tampered_payout = event.clone();
        tampered_payout.tags[6][1] = "monero:8AttackerAddress".to_string();
        assert_eq!(
            verify_claim(&tampered_payout),
            Err(ClaimError::EventIdMismatch)
        );

        let mut resign_payout = tampered_payout;
        let new_id = canonical_nip01_id_bytes(
            &resign_payout.pubkey,
            resign_payout.created_at,
            resign_payout.kind,
            &resign_payout.tags,
            &resign_payout.content,
        )
        .ok_or("id")?;
        resign_payout.id = hex_encode(&new_id);
        assert_eq!(
            verify_claim(&resign_payout),
            Err(ClaimError::InvalidSignature)
        );

        let mut wrong_kind = event.clone();
        wrong_kind.kind = 32030;
        assert_eq!(verify_claim(&wrong_kind), Err(ClaimError::WrongKind));

        let mut nonempty = event.clone();
        nonempty.content = "{}".to_string();
        assert_eq!(verify_claim(&nonempty), Err(ClaimError::InvalidContent));

        let mut wrong_id = event.clone();
        wrong_id.id = format!("0{}", &wrong_id.id[1..]);
        assert_eq!(verify_claim(&wrong_id), Err(ClaimError::EventIdMismatch));
        Ok(())
    }

    #[test]
    fn rejects_bad_keys_signatures_tags_and_fields() -> Result<(), Box<dyn Error>> {
        let event = valid_claim()?;
        let mut bad_pubkey = event.clone();
        bad_pubkey.pubkey = "zz".repeat(32);
        refresh_id(&mut bad_pubkey)?;
        assert_eq!(verify_claim(&bad_pubkey), Err(ClaimError::InvalidPubkey));
        let mut bad_point = event.clone();
        bad_point.pubkey = "00".repeat(32);
        refresh_id(&mut bad_point)?;
        assert_eq!(verify_claim(&bad_point), Err(ClaimError::InvalidPubkey));
        let mut bad_sig_hex = event.clone();
        bad_sig_hex.sig = "zz".repeat(64);
        assert_eq!(
            verify_claim(&bad_sig_hex),
            Err(ClaimError::InvalidSignature)
        );

        let mut wrong_t = event.clone();
        wrong_t.tags[9][1] = "attestation".to_string();
        assert_eq!(verify_claim(&wrong_t), Err(ClaimError::InvalidTags));
        let mut missing = event.clone();
        missing.tags.pop();
        assert_eq!(verify_claim(&missing), Err(ClaimError::InvalidTags));
        let mut extra = event.clone();
        extra.tags.push(vec!["x".to_string(), "y".to_string()]);
        assert_eq!(verify_claim(&extra), Err(ClaimError::InvalidTags));
        let mut duplicate = event.clone();
        duplicate
            .tags
            .push(vec!["t".to_string(), "claim".to_string()]);
        assert_eq!(verify_claim(&duplicate), Err(ClaimError::InvalidTags));
        let mut bad_d = event.clone();
        bad_d.tags[0][1] = format!("{ARCHIVE}:1:0");
        assert_eq!(verify_claim(&bad_d), Err(ClaimError::InvalidTags));

        let mut bad_archive = event.clone();
        bad_archive.tags[1][1] = "not-a-btmh".to_string();
        assert_eq!(verify_claim(&bad_archive), Err(ClaimError::InvalidField));
        let mut bad_superblock = event.clone();
        bad_superblock.tags[2][1] = "-1".to_string();
        assert_eq!(verify_claim(&bad_superblock), Err(ClaimError::InvalidField));
        let mut bad_shard = event.clone();
        bad_shard.tags[3][1] = "x".to_string();
        assert_eq!(verify_claim(&bad_shard), Err(ClaimError::InvalidField));
        let mut bad_range = event.clone();
        bad_range.tags[4][1] = "5-1".to_string();
        assert_eq!(verify_claim(&bad_range), Err(ClaimError::InvalidField));
        let mut bad_root = event.clone();
        bad_root.tags[5][1] = "zz".repeat(32);
        assert_eq!(verify_claim(&bad_root), Err(ClaimError::InvalidField));
        let mut empty_payout = event.clone();
        empty_payout.tags[6][1].clear();
        assert_eq!(verify_claim(&empty_payout), Err(ClaimError::InvalidField));
        let mut bad_rate = event.clone();
        bad_rate.tags[7][1] = "0".to_string();
        assert_eq!(verify_claim(&bad_rate), Err(ClaimError::InvalidRate));
        let mut bad_funded = event.clone();
        bad_funded.tags[8][1] = "nope".to_string();
        assert_eq!(verify_claim(&bad_funded), Err(ClaimError::InvalidField));
        let mut bad_mode = event;
        bad_mode.tags[0][1] = format!("{ARCHIVE}:0:0:0");
        assert_eq!(verify_claim(&bad_mode), Err(ClaimError::InvalidTags));
        assert_eq!(super::parse_piece_range("5-5"), Ok((5, 5)));
        assert_eq!(super::parse_piece_range("0-22"), Ok((0, 22)));
        assert_eq!(super::parse_piece_range("9"), Err(ClaimError::InvalidField));
        Ok(())
    }

    #[test]
    fn rate_parser_handles_exact_decimals_and_rejects_bad_shapes() {
        assert_eq!(parse_rate_micro_usd("2.625"), Ok(2_625_000));
        assert_eq!(parse_rate_micro_usd("2"), Ok(2_000_000));
        assert_eq!(parse_rate_micro_usd("0.000001"), Ok(1));
        assert_eq!(parse_rate_micro_usd("2.5"), Ok(2_500_000));
        assert_eq!(parse_rate_micro_usd("2.50"), Ok(2_500_000));
        assert_eq!(parse_rate_micro_usd("2.500000"), Ok(2_500_000));
        assert_eq!(parse_rate_micro_usd("0002.625"), Ok(2_625_000));
        for text in [
            "",
            "0",
            "0.0",
            "0.000000",
            "0.0000000",
            ".5",
            "2.",
            "2.1234567",
            "-1",
            "+1",
            "NaN",
            "inf",
            "1e3",
            "1.2.3",
            " 1",
            "1a",
            "18446744073709551616",
            "18446744073709.551616",
        ] {
            assert_eq!(parse_rate_micro_usd(text), Err(ClaimError::InvalidRate));
        }
    }

    #[test]
    fn error_display_and_helpers_cover_variants() {
        assert_eq!(ClaimError::InvalidPubkey.to_string(), "InvalidPubkey");
        assert_eq!(ClaimError::InvalidSignature.to_string(), "InvalidSignature");
        assert_eq!(ClaimError::EventIdMismatch.to_string(), "EventIdMismatch");
        assert_eq!(ClaimError::WrongKind.to_string(), "WrongKind");
        assert_eq!(ClaimError::InvalidTags.to_string(), "InvalidTags");
        assert_eq!(ClaimError::InvalidContent.to_string(), "InvalidContent");
        assert_eq!(ClaimError::InvalidField.to_string(), "InvalidField");
        assert_eq!(ClaimError::InvalidRate.to_string(), "InvalidRate");
        let _: &dyn std::error::Error = &ClaimError::InvalidRate;
    }
}

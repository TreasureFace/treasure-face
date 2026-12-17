//! Constrained §5.6 payment builder with `D47`, `M17`, and Issue #15 policy.
//!
//! All amounts are exact integer micro-USD (`$1.00 = 1_000_000`). Recipients
//! come only from signature-verified [`VerifiedClaim`] values; no raw payout
//! address strings enter this module. The builder enforces monthly spend caps,
//! clamped rate bands, first-pairing human approval, M13 quorum, D47 quarterly
//! pro-rata floors, M17 batch limits, and no-IOU sub-minimum output handling.

use crate::claim::{PayoutAddress, VerifiedClaim};
use crate::transcript::{hex_decode, hex_encode};
use k256::schnorr::VerifyingKey;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Micro-USD units per US dollar.
pub const MICRO_USD_PER_USD: u64 = 1_000_000;

/// `M17` minimum output value (`$0.02`) in micro-USD.
pub const MIN_OUTPUT_MICROUSD: u64 = 20_000;

/// `M17` maximum payees per transaction (16 consensus outputs including change).
pub const MAX_PAYEES_PER_TX: usize = 15;

/// Decimal TB in bytes (`M23`).
pub const BYTES_PER_DECIMAL_TB: u64 = 1_000_000_000_000;

/// Months covered by one quarterly arrears settlement.
pub const MONTHS_PER_QUARTER: u64 = 3;

/// Protocol fee in basis points; always zero (`M20`).
pub const PROTOCOL_FEE_BPS: u16 = 0;

/// Policy for earned payouts below the `$0.02` output minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SubMinimumPolicy {
    /// Default: round up to `$0.02` when within the sponsor spend cap, else skip with warning.
    #[default]
    RoundUpWithinCap,
    /// Strict-cap mode: never round up; skip with an explicit warning.
    SkipStrictCap,
}

/// M13 quorum requirement for one archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuorumRequirement {
    /// Minimum distinct ASNs among active claims.
    pub min_distinct_asns: usize,
    /// Minimum distinct providers among active claims.
    pub min_distinct_providers: usize,
}

/// Sponsor-controlled payment policy and auto-pilot constraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SponsorPolicy {
    /// Monthly spend-asset cap in micro-USD (fail-closed).
    pub monthly_spend_cap_micro_usd: u64,
    /// Published minimum accepted rate in micro-USD per TB-month.
    pub min_rate_micro_usd: u64,
    /// Published maximum accepted rate in micro-USD per TB-month.
    pub max_rate_micro_usd: u64,
    /// Human-tap-approved `(archive_btmh, operator_pubkey)` pairings.
    pub approved_pairings: BTreeSet<(String, String)>,
    /// M13 quorum floor per archive `btmh`.
    pub quorum: BTreeMap<String, QuorumRequirement>,
    /// Sub-minimum output policy (defaults to [`SubMinimumPolicy::RoundUpWithinCap`]).
    pub sub_minimum_policy: SubMinimumPolicy,
}

/// Per-claim settlement facts not present on the signed claim event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimFacts {
    /// Bytes covered by this claim (decimal TB basis uses 1e12 bytes).
    pub shard_bytes: u64,
    /// Passing rounds in the quarter.
    pub passed_rounds: u64,
    /// Total probed rounds in the quarter.
    pub total_rounds: u64,
    /// Operator ASN identifier for M13 quorum counting.
    pub asn: u32,
    /// Operator provider identifier for M13 quorum counting.
    pub provider_id: u32,
}

/// Issue #15 preflight report for a small-archive pilot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightReport {
    /// Archive size in decimal bytes.
    pub archive_bytes: u64,
    /// Rate used for the preflight in micro-USD per TB-month.
    pub rate_micro_usd_per_tb_month: u64,
    /// Lowest qualifying (90% D47 floor) quarterly payout in micro-USD.
    pub lowest_qualifying_micro_usd: u64,
    /// Shortfall below `$0.02`, or zero when the floor clears.
    pub shortfall_micro_usd: u64,
    /// True when the lowest qualifying payout clears `$0.02`.
    pub clears_floor: bool,
    /// Explicit shortfall warning when the floor does not clear.
    pub warning: Option<String>,
}

/// One verified payment output. Payout destinations originate only from verified claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentOutput {
    /// Verified payout destination.
    pub payout: PayoutAddress,
    /// Emitted output value in micro-USD (`>= 20_000`).
    pub amount_micro_usd: u64,
    /// Archive BEP-52 `btmh`.
    pub archive_btmh: String,
    /// Operator public key hex.
    pub operator_pubkey: String,
}

/// One batched transaction with at most [`MAX_PAYEES_PER_TX`] outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentTransaction {
    /// Outputs included in this transaction, in claim order.
    pub outputs: Vec<PaymentOutput>,
}

/// Result of building a constrained payment batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentBatch {
    /// Batched transactions, each with at most 15 outputs.
    pub transactions: Vec<PaymentTransaction>,
    /// Total emitted micro-USD across all transactions.
    pub total_micro_usd: u64,
    /// Explicit warnings for skipped/forfeited outputs.
    pub warnings: Vec<String>,
}

/// Immutable set of validated maintainer x-only public keys (`M20`).
///
/// Every key must be canonical lowercase 64-character hex encoding a valid
/// secp256k1 x-only public key. There is no global mutable state; callers pass
/// a registry explicitly to maintainer-aware payment checks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaintainerRegistry {
    pubkeys: BTreeSet<String>,
}

impl MaintainerRegistry {
    /// Builds a registry after validating every maintainer public key.
    ///
    /// Returns [`PaymentError::InvalidInput`] for malformed or uppercase hex,
    /// a wrong-length value, or a value that is not a valid x-only secp256k1
    /// point.
    pub fn new<I, S>(pubkeys: I) -> Result<Self, PaymentError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut keys = BTreeSet::new();
        for pubkey in pubkeys {
            let key = pubkey.as_ref();
            validate_maintainer_pubkey(key)?;
            keys.insert(key.to_string());
        }
        Ok(Self { pubkeys: keys })
    }

    /// Returns true when `pubkey` is one of the registered maintainer keys.
    #[must_use]
    pub fn contains(&self, pubkey: &str) -> bool {
        self.pubkeys.contains(pubkey)
    }

    /// Number of distinct registered maintainer keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pubkeys.len()
    }

    /// Returns true when no maintainer keys are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pubkeys.is_empty()
    }
}

fn validate_maintainer_pubkey(pubkey: &str) -> Result<(), PaymentError> {
    let bytes: [u8; 32] = hex_decode(pubkey).ok_or(PaymentError::InvalidInput)?;
    if hex_encode(&bytes) != pubkey {
        return Err(PaymentError::InvalidInput);
    }
    VerifyingKey::from_slice(&bytes).map_err(|_| PaymentError::InvalidInput)?;
    Ok(())
}

/// Error returned by preflight or payment construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentError {
    /// Rate band or quorum configuration is invalid.
    InvalidPolicy,
    /// Claims and facts slices differ in length.
    InvalidInput,
    /// Passing rounds exceed total rounds.
    InvalidRounds,
    /// First payment to an unapproved `(archive, operator)` pairing.
    HumanTapRequired,
    /// Archive lacks the configured M13 distinct-ASN/provider quorum.
    QuorumIncomplete,
    /// Total emitted outputs would exceed the sponsor monthly cap.
    SpendCapExceeded,
    /// Integer micro-USD arithmetic overflowed.
    AmountOverflow,
    /// A registered maintainer public key appears in paid CLAIMs (`M20`).
    MaintainerCustodyForbidden,
}

impl fmt::Display for PaymentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PaymentError {}

/// Computes one claim's quarterly pro-rata payout in micro-USD.
///
/// A zero-round quarter or a pass rate strictly below 90% (`passed * 10 <
/// total * 9`) forfeits to zero. Otherwise the rate is applied over three
/// months and decimal TB (`1_000_000_000_000` bytes), rounded down to whole
/// micro-USD.
pub fn quarterly_payout_micro_usd(
    rate_accepted_micro_usd: u64,
    shard_bytes: u64,
    passed_rounds: u64,
    total_rounds: u64,
) -> Result<u64, PaymentError> {
    if total_rounds == 0 {
        return Ok(0);
    }
    if passed_rounds > total_rounds {
        return Err(PaymentError::InvalidRounds);
    }
    if u128::from(passed_rounds) * 10 < u128::from(total_rounds) * 9 {
        return Ok(0);
    }
    let numerator = checked_product(&[
        rate_accepted_micro_usd,
        shard_bytes,
        MONTHS_PER_QUARTER,
        passed_rounds,
    ])?;
    let denominator = u128::from(BYTES_PER_DECIMAL_TB) * u128::from(total_rounds);
    let payout = numerator / denominator;
    u64::try_from(payout).map_err(|_| PaymentError::AmountOverflow)
}

/// Preflights a small-archive pilot against the `$0.02` output floor.
///
/// The lowest qualifying payout is the exact 90% D47-floor pro-rata payout.
pub fn preflight_pilot(
    archive_bytes: u64,
    rate_micro_usd_per_tb_month: u64,
) -> Result<PreflightReport, PaymentError> {
    let lowest = quarterly_payout_micro_usd(rate_micro_usd_per_tb_month, archive_bytes, 9, 10)?;
    let shortfall = MIN_OUTPUT_MICROUSD.saturating_sub(lowest);
    let clears_floor = shortfall == 0;
    let warning = if clears_floor {
        None
    } else {
        Some(format!(
            "preflight shortfall: lowest qualifying quarterly payout {lowest} micro-USD is {shortfall} micro-USD below the $0.02 minimum"
        ))
    };
    Ok(PreflightReport {
        archive_bytes,
        rate_micro_usd_per_tb_month,
        lowest_qualifying_micro_usd: lowest,
        shortfall_micro_usd: shortfall,
        clears_floor,
        warning,
    })
}

/// Builds a constrained, batched quarterly payment instruction.
///
/// Recipients come only from `claims`; `facts` supplies only non-address
/// settlement context aligned by index.
pub fn build_payment_batch(
    claims: &[VerifiedClaim],
    facts: &[ClaimFacts],
    policy: &SponsorPolicy,
) -> Result<PaymentBatch, PaymentError> {
    validate_policy(policy)?;
    if claims.len() != facts.len() {
        return Err(PaymentError::InvalidInput);
    }
    check_quorum(claims, facts, policy)?;
    check_pairings(claims, policy)?;
    let earnings = compute_earnings(claims, facts, policy)?;
    let regular_total = sum_regular_outputs(&earnings)?;
    if regular_total > policy.monthly_spend_cap_micro_usd {
        return Err(PaymentError::SpendCapExceeded);
    }
    let (outputs, total_micro_usd, warnings) =
        assemble_outputs(claims, &earnings, policy, regular_total)?;
    let transactions = batch_outputs(outputs);
    Ok(PaymentBatch {
        transactions,
        total_micro_usd,
        warnings,
    })
}

/// Ensures no registered maintainer key is paid by `claims` (`M20`).
///
/// The check is fail-closed and has no admin override key.
pub fn assert_m20_disjoint(
    claims: &[VerifiedClaim],
    registry: &MaintainerRegistry,
) -> Result<(), PaymentError> {
    if claims
        .iter()
        .any(|claim| registry.contains(claim.operator_pubkey()))
    {
        return Err(PaymentError::MaintainerCustodyForbidden);
    }
    Ok(())
}

/// Builds a constrained payment batch after enforcing `M20` disjointness.
///
/// Fails closed before any output is built when a maintainer public key
/// appears in a paid CLAIM.
pub fn build_payment_batch_with_maintainers(
    claims: &[VerifiedClaim],
    facts: &[ClaimFacts],
    policy: &SponsorPolicy,
    registry: &MaintainerRegistry,
) -> Result<PaymentBatch, PaymentError> {
    assert_m20_disjoint(claims, registry)?;
    build_payment_batch(claims, facts, policy)
}

/// Returns references to claims whose asserted funding is behind `current_round`.
///
/// This is a pure visibility/redirect helper (`M19`): it does not change the
/// operator assertion or the default payment batching path.
#[must_use]
pub fn filter_unfunded_claims(claims: &[VerifiedClaim], current_round: u64) -> Vec<&VerifiedClaim> {
    claims
        .iter()
        .filter(|claim| claim.funded_through_round() < current_round)
        .collect()
}

/// Selects one rate-weighted lottery winner for an archive epoch (`M18`).
///
/// This is the documented fallback-only escape hatch and is never called by
/// [`build_payment_batch`] or [`build_payment_batch_with_maintainers`]. The
/// ticket is `SHA256(drand_sig || archive_btmh || epoch_be64)[..16]` reduced
/// modulo the sum of accepted rates. Claims are walked in canonical
/// `(archive_btmh, operator_pubkey, superblock, shard)` order and the first
/// claim whose cumulative accepted-rate interval exceeds the ticket wins, so
/// each claim's selection probability is exactly `r_i / sum(r_i)`.
#[must_use]
pub fn select_lottery_winner<'a>(
    drand_sig: &[u8],
    archive_btmh: &str,
    epoch: u64,
    claims: &'a [VerifiedClaim],
) -> Option<&'a VerifiedClaim> {
    let mut ordered: Vec<&VerifiedClaim> = claims.iter().collect();
    ordered.sort_by(|left, right| lottery_order_key(left).cmp(&lottery_order_key(right)));
    let (last, rest) = ordered.split_last()?;
    let total: u128 = ordered
        .iter()
        .map(|claim| u128::from(claim.rate_accepted_micro_usd()))
        .sum();
    let mut cursor = lottery_ticket(drand_sig, archive_btmh, epoch) % total;
    for claim in rest {
        let weight = u128::from(claim.rate_accepted_micro_usd());
        if cursor < weight {
            return Some(*claim);
        }
        cursor -= weight;
    }
    Some(*last)
}

fn lottery_order_key(claim: &VerifiedClaim) -> (&str, &str, u64, u64) {
    (
        claim.archive_btmh(),
        claim.operator_pubkey(),
        claim.superblock_index(),
        claim.shard_index(),
    )
}

fn lottery_ticket(drand_sig: &[u8], archive_btmh: &str, epoch: u64) -> u128 {
    let mut hasher = Sha256::new();
    hasher.update(drand_sig);
    hasher.update(archive_btmh.as_bytes());
    hasher.update(epoch.to_be_bytes());
    let digest = hasher.finalize();
    let mut head = [0_u8; 16];
    head.copy_from_slice(&digest[..16]);
    u128::from_be_bytes(head)
}

fn validate_policy(policy: &SponsorPolicy) -> Result<(), PaymentError> {
    if policy.max_rate_micro_usd == 0 || policy.min_rate_micro_usd > policy.max_rate_micro_usd {
        return Err(PaymentError::InvalidPolicy);
    }
    for requirement in policy.quorum.values() {
        if requirement.min_distinct_asns == 0 || requirement.min_distinct_providers == 0 {
            return Err(PaymentError::InvalidPolicy);
        }
    }
    Ok(())
}

fn check_pairings(claims: &[VerifiedClaim], policy: &SponsorPolicy) -> Result<(), PaymentError> {
    for claim in claims {
        let pairing = (
            claim.archive_btmh().to_string(),
            claim.operator_pubkey().to_string(),
        );
        if !policy.approved_pairings.contains(&pairing) {
            return Err(PaymentError::HumanTapRequired);
        }
    }
    Ok(())
}

fn check_quorum(
    claims: &[VerifiedClaim],
    facts: &[ClaimFacts],
    policy: &SponsorPolicy,
) -> Result<(), PaymentError> {
    let mut per_archive: BTreeMap<&str, (BTreeSet<u32>, BTreeSet<u32>)> = BTreeMap::new();
    for (claim, fact) in claims.iter().zip(facts) {
        let entry = per_archive.entry(claim.archive_btmh()).or_default();
        entry.0.insert(fact.asn);
        entry.1.insert(fact.provider_id);
    }
    for (archive, (asns, providers)) in per_archive {
        let requirement = policy
            .quorum
            .get(archive)
            .ok_or(PaymentError::QuorumIncomplete)?;
        if asns.len() < requirement.min_distinct_asns
            || providers.len() < requirement.min_distinct_providers
        {
            return Err(PaymentError::QuorumIncomplete);
        }
    }
    Ok(())
}

fn compute_earnings(
    claims: &[VerifiedClaim],
    facts: &[ClaimFacts],
    policy: &SponsorPolicy,
) -> Result<Vec<u64>, PaymentError> {
    claims
        .iter()
        .zip(facts)
        .map(|(claim, fact)| {
            let rate = claim
                .rate_accepted_micro_usd()
                .clamp(policy.min_rate_micro_usd, policy.max_rate_micro_usd);
            quarterly_payout_micro_usd(
                rate,
                fact.shard_bytes,
                fact.passed_rounds,
                fact.total_rounds,
            )
        })
        .collect()
}

fn sum_regular_outputs(earnings: &[u64]) -> Result<u64, PaymentError> {
    let mut total = 0_u64;
    for amount in earnings
        .iter()
        .copied()
        .filter(|amount| *amount >= MIN_OUTPUT_MICROUSD)
    {
        total = total
            .checked_add(amount)
            .ok_or(PaymentError::AmountOverflow)?;
    }
    Ok(total)
}

enum SubMinimumDecision {
    Emit(u64),
    Skip(String),
}

fn assemble_outputs(
    claims: &[VerifiedClaim],
    earnings: &[u64],
    policy: &SponsorPolicy,
    regular_total: u64,
) -> Result<(Vec<PaymentOutput>, u64, Vec<String>), PaymentError> {
    let mut outputs = Vec::new();
    let mut warnings = Vec::new();
    let mut round_up_used = 0_u64;
    for (claim, earned) in claims.iter().zip(earnings.iter().copied()) {
        if earned == 0 {
            continue;
        }
        if earned >= MIN_OUTPUT_MICROUSD {
            outputs.push(output_for(claim, earned));
            continue;
        }
        match resolve_subminimum(claim, earned, policy, regular_total, round_up_used) {
            SubMinimumDecision::Emit(amount) => {
                round_up_used += MIN_OUTPUT_MICROUSD;
                outputs.push(output_for(claim, amount));
            }
            SubMinimumDecision::Skip(warning) => warnings.push(warning),
        }
    }
    let total = regular_total
        .checked_add(round_up_used)
        .ok_or(PaymentError::AmountOverflow)?;
    Ok((outputs, total, warnings))
}

fn resolve_subminimum(
    claim: &VerifiedClaim,
    earned: u64,
    policy: &SponsorPolicy,
    regular_total: u64,
    round_up_used: u64,
) -> SubMinimumDecision {
    match policy.sub_minimum_policy {
        SubMinimumPolicy::SkipStrictCap => SubMinimumDecision::Skip(format!(
            "skipped sub-minimum earned payout {earned} micro-USD for archive {}: strict-cap policy",
            claim.archive_btmh()
        )),
        SubMinimumPolicy::RoundUpWithinCap => {
            if round_up_fits(
                regular_total,
                round_up_used,
                policy.monthly_spend_cap_micro_usd,
            ) {
                SubMinimumDecision::Emit(MIN_OUTPUT_MICROUSD)
            } else {
                SubMinimumDecision::Skip(format!(
                    "skipped sub-minimum earned payout {earned} micro-USD for archive {}: rounding to $0.02 exceeds spend cap",
                    claim.archive_btmh()
                ))
            }
        }
    }
}

fn round_up_fits(regular_total: u64, round_up_used: u64, cap: u64) -> bool {
    regular_total
        .checked_add(round_up_used)
        .and_then(|total| total.checked_add(MIN_OUTPUT_MICROUSD))
        .is_some_and(|next| next <= cap)
}

fn output_for(claim: &VerifiedClaim, amount_micro_usd: u64) -> PaymentOutput {
    PaymentOutput {
        payout: claim.payout().clone(),
        amount_micro_usd,
        archive_btmh: claim.archive_btmh().to_string(),
        operator_pubkey: claim.operator_pubkey().to_string(),
    }
}

fn batch_outputs(outputs: Vec<PaymentOutput>) -> Vec<PaymentTransaction> {
    outputs
        .chunks(MAX_PAYEES_PER_TX)
        .map(|chunk| PaymentTransaction {
            outputs: chunk.to_vec(),
        })
        .collect()
}

fn checked_product(values: &[u64]) -> Result<u128, PaymentError> {
    let mut product = 1_u128;
    for value in values {
        product = product
            .checked_mul(u128::from(*value))
            .ok_or(PaymentError::AmountOverflow)?;
    }
    Ok(product)
}

#[cfg(test)]
mod tests {
    use super::{
        BYTES_PER_DECIMAL_TB, ClaimFacts, MAX_PAYEES_PER_TX, MICRO_USD_PER_USD,
        MIN_OUTPUT_MICROUSD, MONTHS_PER_QUARTER, PaymentError, QuorumRequirement, SponsorPolicy,
        SubMinimumPolicy, build_payment_batch, preflight_pilot, quarterly_payout_micro_usd,
    };
    use crate::claim::{CLAIM_KIND, ClaimEvent, VerifiedClaim, verify_claim};
    use crate::transcript::{canonical_nip01_id_bytes, hex_encode};
    use k256::schnorr::SigningKey;
    use std::collections::{BTreeMap, BTreeSet};
    use std::error::Error;

    const ARCHIVE: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
    const ROOT: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
    const AUX: [u8; 32] = [0x55; 32];

    struct ClaimSpec<'a> {
        key_byte: u8,
        archive: &'a str,
        shard: u64,
        payout: &'a str,
        rate: &'a str,
    }

    fn make_claim(spec: &ClaimSpec<'_>) -> Result<VerifiedClaim, Box<dyn Error>> {
        let key = SigningKey::from_slice(&[spec.key_byte; 32]).map_err(|_| "key")?;
        let pubkey = hex_encode(key.verifying_key().to_bytes().as_slice());
        let tags = vec![
            vec![
                "d".to_string(),
                format!("{}:0:{}", spec.archive, spec.shard),
            ],
            vec!["archive".to_string(), spec.archive.to_string()],
            vec!["superblock".to_string(), "0".to_string()],
            vec!["shard".to_string(), spec.shard.to_string()],
            vec!["piece_range".to_string(), "0-22".to_string()],
            vec!["commitment_root".to_string(), ROOT.to_string()],
            vec!["payout".to_string(), spec.payout.to_string()],
            vec!["rate_accepted".to_string(), spec.rate.to_string()],
            vec!["funded_through_round".to_string(), "99600".to_string()],
            vec!["t".to_string(), "claim".to_string()],
        ];
        let id_bytes = canonical_nip01_id_bytes(&pubkey, 1_693_103_364, CLAIM_KIND, &tags, "")
            .ok_or("canonical id")?;
        let signature = key.sign_raw(&id_bytes, &AUX).map_err(|_| "sign")?;
        let event = ClaimEvent {
            id: hex_encode(&id_bytes),
            pubkey,
            created_at: 1_693_103_364,
            kind: CLAIM_KIND,
            tags,
            content: String::new(),
            sig: hex_encode(signature.to_bytes().as_slice()),
        };
        let verified = verify_claim(&event)?;
        Ok(verified)
    }

    fn claim(
        key_byte: u8,
        shard: u64,
        payout: &str,
        rate: &str,
    ) -> Result<VerifiedClaim, Box<dyn Error>> {
        make_claim(&ClaimSpec {
            key_byte,
            archive: ARCHIVE,
            shard,
            payout,
            rate,
        })
    }

    fn facts(
        shard_bytes: u64,
        passed_rounds: u64,
        total_rounds: u64,
        asn: u32,
        provider_id: u32,
    ) -> ClaimFacts {
        ClaimFacts {
            shard_bytes,
            passed_rounds,
            total_rounds,
            asn,
            provider_id,
        }
    }

    fn base_policy(claims: &[VerifiedClaim], cap: u64) -> SponsorPolicy {
        let mut approved_pairings = BTreeSet::new();
        let mut quorum = BTreeMap::new();
        for claim in claims {
            approved_pairings.insert((
                claim.archive_btmh().to_string(),
                claim.operator_pubkey().to_string(),
            ));
            quorum.insert(
                claim.archive_btmh().to_string(),
                QuorumRequirement {
                    min_distinct_asns: 1,
                    min_distinct_providers: 1,
                },
            );
        }
        SponsorPolicy {
            monthly_spend_cap_micro_usd: cap,
            min_rate_micro_usd: 1_000_000,
            max_rate_micro_usd: 3_000_000,
            approved_pairings,
            quorum,
            sub_minimum_policy: SubMinimumPolicy::RoundUpWithinCap,
        }
    }

    #[test]
    fn constants_and_preflight_cover_issue15_pilot_floor() -> Result<(), Box<dyn Error>> {
        assert_eq!(MICRO_USD_PER_USD, 1_000_000);
        assert_eq!(MIN_OUTPUT_MICROUSD, 20_000);
        assert_eq!(MAX_PAYEES_PER_TX, 15);
        assert_eq!(BYTES_PER_DECIMAL_TB, 1_000_000_000_000);
        assert_eq!(MONTHS_PER_QUARTER, 3);
        assert_eq!(
            SubMinimumPolicy::default(),
            SubMinimumPolicy::RoundUpWithinCap
        );

        let two_gb = preflight_pilot(2_000_000_000, 2_000_000)?;
        assert_eq!(two_gb.lowest_qualifying_micro_usd, 10_800);
        assert_eq!(two_gb.shortfall_micro_usd, 9_200);
        assert!(!two_gb.clears_floor);
        assert!(
            two_gb
                .warning
                .as_deref()
                .is_some_and(|text| text.contains("shortfall"))
        );
        let four_gb = preflight_pilot(4_000_000_000, 2_000_000)?;
        assert_eq!(four_gb.lowest_qualifying_micro_usd, 21_600);
        assert_eq!(four_gb.shortfall_micro_usd, 0);
        assert!(four_gb.clears_floor);
        assert!(four_gb.warning.is_none());
        Ok(())
    }

    #[test]
    fn d47_floor_is_exact_at_ninety_percent_and_below() -> Result<(), Box<dyn Error>> {
        let rate = 2_000_000;
        let bytes = 4_000_000_000;
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 89, 100)?, 0);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 90, 100)?, 21_600);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 100, 100)?, 24_000);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 59, 66)?, 0);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 60, 66)?, 21_818);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 9, 10)?, 21_600);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 8, 10)?, 0);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 5, 0)?, 0);
        assert_eq!(quarterly_payout_micro_usd(rate, bytes, 0, 0)?, 0);
        assert_eq!(
            quarterly_payout_micro_usd(rate, bytes, 11, 10),
            Err(PaymentError::InvalidRounds)
        );
        assert_eq!(
            quarterly_payout_micro_usd(u64::MAX, u64::MAX, 10, 10),
            Err(PaymentError::AmountOverflow)
        );

        let claim = claim(0x11, 0, "monero:8A", "2")?;
        let policy = base_policy(std::slice::from_ref(&claim), 100_000);
        let below = build_payment_batch(
            std::slice::from_ref(&claim),
            &[facts(bytes, 89, 100, 1, 1)],
            &policy,
        )?;
        assert!(below.transactions.is_empty());
        assert_eq!(below.total_micro_usd, 0);
        let at = build_payment_batch(
            std::slice::from_ref(&claim),
            &[facts(bytes, 90, 100, 1, 1)],
            &policy,
        )?;
        assert_eq!(at.total_micro_usd, 21_600);
        Ok(())
    }

    #[test]
    fn single_claim_single_archive_round_up_and_strict_policy() -> Result<(), Box<dyn Error>> {
        let single = claim(0x11, 0, "monero:8Single", "2")?;
        let policy = base_policy(std::slice::from_ref(&single), 100_000);
        let two_gb = build_payment_batch(
            std::slice::from_ref(&single),
            &[facts(2_000_000_000, 10, 10, 1, 1)],
            &policy,
        )?;
        assert_eq!(two_gb.total_micro_usd, 20_000);
        assert_eq!(two_gb.transactions.len(), 1);
        assert_eq!(two_gb.transactions[0].outputs.len(), 1);
        assert_eq!(two_gb.transactions[0].outputs[0].amount_micro_usd, 20_000);
        assert!(two_gb.warnings.is_empty());

        let four_gb = build_payment_batch(
            std::slice::from_ref(&single),
            &[facts(4_000_000_000, 10, 10, 1, 1)],
            &policy,
        )?;
        assert_eq!(four_gb.total_micro_usd, 24_000);
        assert_eq!(four_gb.transactions[0].outputs[0].amount_micro_usd, 24_000);

        let mut strict = policy.clone();
        strict.sub_minimum_policy = SubMinimumPolicy::SkipStrictCap;
        let skipped = build_payment_batch(
            std::slice::from_ref(&single),
            &[facts(2_000_000_000, 10, 10, 1, 1)],
            &strict,
        )?;
        assert!(skipped.transactions.is_empty());
        assert_eq!(skipped.total_micro_usd, 0);
        assert_eq!(skipped.warnings.len(), 1);
        assert!(skipped.warnings[0].contains("skipped sub-minimum"));

        let mut tight = policy;
        tight.monthly_spend_cap_micro_usd = 15_000;
        let capped = build_payment_batch(
            std::slice::from_ref(&single),
            &[facts(2_000_000_000, 10, 10, 1, 1)],
            &tight,
        )?;
        assert!(capped.transactions.is_empty());
        assert_eq!(capped.total_micro_usd, 0);
        assert_eq!(capped.warnings.len(), 1);
        assert!(capped.warnings[0].contains("exceeds spend cap"));
        Ok(())
    }

    #[test]
    fn output_edges_below_at_above_twenty_thousand_and_separate_recipients()
    -> Result<(), Box<dyn Error>> {
        let below = claim(0x11, 0, "monero:8Below", "2")?;
        let at = claim(0x12, 1, "monero:8At", "2")?;
        let above = claim(0x13, 2, "monero:8Above", "2")?;
        let claims = vec![below, at, above];
        let facts_vec = vec![
            facts(3_333_166_667, 10, 10, 1, 1),
            facts(3_333_333_334, 10, 10, 1, 1),
            facts(3_333_500_000, 10, 10, 1, 1),
        ];
        assert_eq!(
            quarterly_payout_micro_usd(2_000_000, 3_333_166_667, 10, 10)?,
            19_999
        );
        assert_eq!(
            quarterly_payout_micro_usd(2_000_000, 3_333_333_334, 10, 10)?,
            20_000
        );
        assert_eq!(
            quarterly_payout_micro_usd(2_000_000, 3_333_500_000, 10, 10)?,
            20_001
        );
        let policy = base_policy(&claims, 100_000);
        let batch = build_payment_batch(&claims, &facts_vec, &policy)?;
        assert_eq!(batch.transactions.len(), 1);
        let outputs = &batch.transactions[0].outputs;
        assert_eq!(outputs.len(), 3);
        let amounts: Vec<u64> = outputs.iter().map(|out| out.amount_micro_usd).collect();
        assert_eq!(amounts, vec![20_000, 20_000, 20_001]);
        assert_eq!(batch.total_micro_usd, 60_001);
        let payouts: BTreeSet<&str> = outputs.iter().map(|out| out.payout.as_str()).collect();
        assert_eq!(payouts.len(), 3);
        assert!(
            outputs
                .iter()
                .all(|out| out.amount_micro_usd >= MIN_OUTPUT_MICROUSD)
        );

        let mut strict_policy = policy;
        strict_policy.sub_minimum_policy = SubMinimumPolicy::SkipStrictCap;
        let strict = build_payment_batch(&claims, &facts_vec, &strict_policy)?;
        let strict_amounts: Vec<u64> = strict.transactions[0]
            .outputs
            .iter()
            .map(|out| out.amount_micro_usd)
            .collect();
        assert_eq!(strict_amounts, vec![20_000, 20_001]);
        assert_eq!(strict.total_micro_usd, 40_001);
        assert_eq!(strict.warnings.len(), 1);
        Ok(())
    }

    #[test]
    fn m17_batches_sixteen_separate_recipients_without_merging() -> Result<(), Box<dyn Error>> {
        let mut claims = Vec::new();
        let mut facts_vec = Vec::new();
        for index in 0..16_u8 {
            let payout = format!("monero:8Recipient{index}");
            claims.push(claim(0x20 + index, u64::from(index), &payout, "2")?);
            facts_vec.push(facts(4_000_000_000, 10, 10, 1, 1));
        }
        let policy = base_policy(&claims, 1_000_000);
        let batch = build_payment_batch(&claims, &facts_vec, &policy)?;
        assert_eq!(batch.total_micro_usd, 16 * 24_000);
        assert_eq!(batch.transactions.len(), 2);
        assert_eq!(batch.transactions[0].outputs.len(), 15);
        assert_eq!(batch.transactions[1].outputs.len(), 1);
        let count: usize = batch.transactions.iter().map(|tx| tx.outputs.len()).sum();
        assert_eq!(count, 16);
        let payouts: BTreeSet<&str> = batch
            .transactions
            .iter()
            .flat_map(|tx| tx.outputs.iter())
            .map(|out| out.payout.as_str())
            .collect();
        assert_eq!(payouts.len(), 16);
        Ok(())
    }

    #[test]
    fn auto_pilot_cap_rate_clamp_human_tap_and_quorum() -> Result<(), Box<dyn Error>> {
        let cheat = claim(0x11, 0, "monero:8Cheat", "5")?;
        let low = claim(0x12, 1, "monero:8Low", "0.5")?;

        let over = build_payment_batch(
            std::slice::from_ref(&cheat),
            &[facts(4_000_000_000, 10, 10, 1, 1)],
            &base_policy(std::slice::from_ref(&cheat), 23_999),
        );
        assert_eq!(over, Err(PaymentError::SpendCapExceeded));
        let clamped_high = build_payment_batch(
            std::slice::from_ref(&cheat),
            &[facts(4_000_000_000, 10, 10, 1, 1)],
            &base_policy(std::slice::from_ref(&cheat), 36_000),
        )?;
        assert_eq!(clamped_high.total_micro_usd, 36_000);
        assert_eq!(
            clamped_high.transactions[0].outputs[0].amount_micro_usd,
            36_000
        );
        let clamped_low = build_payment_batch(
            std::slice::from_ref(&low),
            &[facts(8_000_000_000, 10, 10, 1, 1)],
            &base_policy(std::slice::from_ref(&low), 100_000),
        )?;
        assert_eq!(clamped_low.total_micro_usd, 24_000);

        let tap_claim = claim(0x13, 2, "monero:8Tap", "2")?;
        let mut no_tap = base_policy(std::slice::from_ref(&tap_claim), 100_000);
        no_tap.approved_pairings.clear();
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&tap_claim),
                &[facts(4_000_000_000, 10, 10, 1, 1)],
                &no_tap
            ),
            Err(PaymentError::HumanTapRequired)
        );
        let mut wrong_pair = base_policy(std::slice::from_ref(&tap_claim), 100_000);
        wrong_pair.approved_pairings.clear();
        wrong_pair.approved_pairings.insert((
            "1220aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            tap_claim.operator_pubkey().to_string(),
        ));
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&tap_claim),
                &[facts(4_000_000_000, 10, 10, 1, 1)],
                &wrong_pair
            ),
            Err(PaymentError::HumanTapRequired)
        );

        let first = claim(0x14, 3, "monero:8First", "2")?;
        let second = claim(0x15, 4, "monero:8Second", "2")?;
        let pair = vec![first, second];
        let mut quorum_policy = base_policy(&pair, 100_000);
        quorum_policy.quorum.insert(
            ARCHIVE.to_string(),
            QuorumRequirement {
                min_distinct_asns: 2,
                min_distinct_providers: 2,
            },
        );
        let same = vec![
            facts(4_000_000_000, 10, 10, 64500, 1),
            facts(4_000_000_000, 10, 10, 64500, 1),
        ];
        assert_eq!(
            build_payment_batch(&pair, &same, &quorum_policy),
            Err(PaymentError::QuorumIncomplete)
        );
        let same_asn = vec![
            facts(4_000_000_000, 10, 10, 64500, 1),
            facts(4_000_000_000, 10, 10, 64500, 2),
        ];
        assert_eq!(
            build_payment_batch(&pair, &same_asn, &quorum_policy),
            Err(PaymentError::QuorumIncomplete)
        );
        let same_provider = vec![
            facts(4_000_000_000, 10, 10, 64500, 1),
            facts(4_000_000_000, 10, 10, 64501, 1),
        ];
        assert_eq!(
            build_payment_batch(&pair, &same_provider, &quorum_policy),
            Err(PaymentError::QuorumIncomplete)
        );
        let diverse = vec![
            facts(4_000_000_000, 10, 10, 64500, 1),
            facts(4_000_000_000, 10, 10, 64501, 2),
        ];
        assert_eq!(
            build_payment_batch(&pair, &diverse, &quorum_policy)?.total_micro_usd,
            48_000
        );
        let mut missing_quorum = quorum_policy.clone();
        missing_quorum.quorum.clear();
        assert_eq!(
            build_payment_batch(&pair, &diverse, &missing_quorum),
            Err(PaymentError::QuorumIncomplete)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_inputs_rounding_overflow_and_errors() -> Result<(), Box<dyn Error>> {
        let base_claim = claim(0x11, 0, "monero:8Err", "2")?;
        let mut bad = base_policy(std::slice::from_ref(&base_claim), 100_000);
        bad.min_rate_micro_usd = 4_000_000;
        bad.max_rate_micro_usd = 3_000_000;
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&base_claim),
                &[facts(4_000_000_000, 10, 10, 1, 1)],
                &bad
            ),
            Err(PaymentError::InvalidPolicy)
        );
        let mut zero_max = base_policy(std::slice::from_ref(&base_claim), 100_000);
        zero_max.min_rate_micro_usd = 0;
        zero_max.max_rate_micro_usd = 0;
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&base_claim),
                &[facts(4_000_000_000, 10, 10, 1, 1)],
                &zero_max
            ),
            Err(PaymentError::InvalidPolicy)
        );
        let mut zero_quorum = base_policy(std::slice::from_ref(&base_claim), 100_000);
        zero_quorum.quorum.insert(
            ARCHIVE.to_string(),
            QuorumRequirement {
                min_distinct_asns: 0,
                min_distinct_providers: 1,
            },
        );
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&base_claim),
                &[facts(4_000_000_000, 10, 10, 1, 1)],
                &zero_quorum
            ),
            Err(PaymentError::InvalidPolicy)
        );
        let good = base_policy(std::slice::from_ref(&base_claim), 100_000);
        assert_eq!(
            build_payment_batch(std::slice::from_ref(&base_claim), &[], &good),
            Err(PaymentError::InvalidInput)
        );
        let mut equal_band = base_policy(std::slice::from_ref(&base_claim), 100_000);
        equal_band.min_rate_micro_usd = 2_000_000;
        equal_band.max_rate_micro_usd = 2_000_000;
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&base_claim),
                &[facts(4_000_000_000, 10, 10, 1, 1)],
                &equal_band
            )?
            .total_micro_usd,
            24_000
        );

        let big = claim(0x22, 9, "monero:8Big", "500000")?;
        let mut high = base_policy(std::slice::from_ref(&big), u64::MAX);
        high.min_rate_micro_usd = 1_000_000;
        high.max_rate_micro_usd = 500_000_000_000;
        let overflow = build_payment_batch(
            &[big.clone(), big],
            &[
                facts(10_000_000_000_000_000_000, 10, 10, 1, 1),
                facts(10_000_000_000_000_000_000, 10, 10, 1, 1),
            ],
            &{
                let mut policy = high;
                policy.approved_pairings.insert((
                    ARCHIVE.to_string(),
                    "5a3938bb5d9c0d35a1a7f9948ba54f5dd92d0b04b39107c2ae8d33abe7b2f503".to_string(),
                ));
                policy
            },
        );
        assert!(matches!(overflow, Err(PaymentError::AmountOverflow)));

        let single = claim(0x33, 1, "monero:8SingleCap", "2")?;
        let tp = base_policy(std::slice::from_ref(&single), 20_000);
        assert_eq!(
            build_payment_batch(
                std::slice::from_ref(&single),
                &[facts(2_000_000_000, 10, 10, 1, 1)],
                &tp
            )?
            .total_micro_usd,
            20_000
        );

        assert_eq!(PaymentError::InvalidPolicy.to_string(), "InvalidPolicy");
        assert_eq!(PaymentError::InvalidInput.to_string(), "InvalidInput");
        assert_eq!(PaymentError::InvalidRounds.to_string(), "InvalidRounds");
        assert_eq!(
            PaymentError::HumanTapRequired.to_string(),
            "HumanTapRequired"
        );
        assert_eq!(
            PaymentError::QuorumIncomplete.to_string(),
            "QuorumIncomplete"
        );
        assert_eq!(
            PaymentError::SpendCapExceeded.to_string(),
            "SpendCapExceeded"
        );
        assert_eq!(PaymentError::AmountOverflow.to_string(), "AmountOverflow");
        let _: &dyn std::error::Error = &PaymentError::AmountOverflow;
        Ok(())
    }
}

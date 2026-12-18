//! Normative settlement constitution tests (`M1`, `M2`, `M8`, `M15`, `M17`,
//! `M18`, `M19`, `M20`).
//!
//! Every paid recipient is constructed only through a signature-verified
//! `CLAIM`. The tests model the signed-input boundary rather than bypassing it.

use k256::schnorr::SigningKey;
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use tf_probe::claim::{
    CLAIM_KIND, ClaimEvent, PayoutAddress, PayoutRail, RailError, VerifiedClaim,
    funded_through_bucket, verify_claim,
};
use tf_probe::payment::{
    BYTES_PER_DECIMAL_TB, ClaimFacts, MAX_PAYEES_PER_TX, MIN_OUTPUT_MICROUSD, MONTHS_PER_QUARTER,
    MaintainerRegistry, PROTOCOL_FEE_BPS, PaymentError, QuorumRequirement, SponsorPolicy,
    SubMinimumPolicy, assert_m20_disjoint, build_payment_batch,
    build_payment_batch_with_maintainers, filter_unfunded_claims, preflight_pilot,
    quarterly_payout_micro_usd, select_lottery_winner,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const ARCHIVE: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d";
const ARCHIVE_B: &str = "12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74c";
const ROOT: &str = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
const CREATED_AT: u64 = 1_693_103_364;
const CLAIM_AUX: [u8; 32] = [0x44; 32];
const SHARD_BYTES_4GB: u64 = 4_000_000_000;

struct ClaimSpec<'a> {
    key_byte: u8,
    archive: &'a str,
    superblock: u64,
    shard: u64,
    payout: &'a str,
    rate: &'a str,
    funded: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn signed_claim(spec: &ClaimSpec<'_>) -> TestResult<VerifiedClaim> {
    let key = SigningKey::from_slice(&[spec.key_byte; 32]).map_err(|_| "claim signing key")?;
    let pubkey = hex(key.verifying_key().to_bytes().as_slice());
    let tags = vec![
        vec![
            "d".to_string(),
            format!("{}:{}:{}", spec.archive, spec.superblock, spec.shard),
        ],
        vec!["archive".to_string(), spec.archive.to_string()],
        vec!["superblock".to_string(), spec.superblock.to_string()],
        vec!["shard".to_string(), spec.shard.to_string()],
        vec!["piece_range".to_string(), "0-22".to_string()],
        vec!["commitment_root".to_string(), ROOT.to_string()],
        vec!["payout".to_string(), spec.payout.to_string()],
        vec!["rate_accepted".to_string(), spec.rate.to_string()],
        vec!["funded_through_round".to_string(), spec.funded.to_string()],
        vec!["t".to_string(), "claim".to_string()],
    ];
    let payload = (
        0_u8,
        pubkey.as_str(),
        CREATED_AT,
        CLAIM_KIND,
        tags.as_slice(),
        "",
    );
    let json = serde_json::to_string(&payload)?;
    let digest = Sha256::digest(json.as_bytes());
    let mut id = [0_u8; 32];
    id.copy_from_slice(&digest);
    let signature = key.sign_raw(&id, &CLAIM_AUX).map_err(|_| "claim sign")?;
    let event = ClaimEvent {
        id: hex(&id),
        pubkey,
        created_at: CREATED_AT,
        kind: CLAIM_KIND,
        tags,
        content: String::new(),
        sig: hex(signature.to_bytes().as_slice()),
    };
    Ok(verify_claim(&event)?)
}

fn simple_claim(
    key_byte: u8,
    shard: u64,
    payout: &str,
    rate: &str,
    funded: u64,
) -> TestResult<VerifiedClaim> {
    signed_claim(&ClaimSpec {
        key_byte,
        archive: ARCHIVE,
        superblock: 0,
        shard,
        payout,
        rate,
        funded,
    })
}

fn facts(shard_bytes: u64, passed_rounds: u64, total_rounds: u64) -> ClaimFacts {
    ClaimFacts {
        shard_bytes,
        passed_rounds,
        total_rounds,
        asn: 1,
        provider_id: 1,
    }
}

fn policy_for(claims: &[VerifiedClaim], cap: u64) -> SponsorPolicy {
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

fn reference_lottery<'a>(
    drand_sig: &[u8],
    archive_btmh: &str,
    epoch: u64,
    claims: &'a [VerifiedClaim],
) -> Option<&'a VerifiedClaim> {
    let mut ordered: Vec<&VerifiedClaim> = claims.iter().collect();
    ordered.sort_by(|left, right| {
        (
            left.archive_btmh(),
            left.operator_pubkey(),
            left.superblock_index(),
            left.shard_index(),
        )
            .cmp(&(
                right.archive_btmh(),
                right.operator_pubkey(),
                right.superblock_index(),
                right.shard_index(),
            ))
    });
    let total: u128 = ordered
        .iter()
        .map(|claim| u128::from(claim.rate_accepted_micro_usd()))
        .sum();
    if total == 0 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(drand_sig);
    hasher.update(archive_btmh.as_bytes());
    hasher.update(epoch.to_be_bytes());
    let digest = hasher.finalize();
    let mut head = [0_u8; 16];
    head.copy_from_slice(&digest[..16]);
    let mut ticket = u128::from_be_bytes(head) % total;
    for claim in ordered {
        let rate = u128::from(claim.rate_accepted_micro_usd());
        if ticket < rate {
            return Some(claim);
        }
        ticket -= rate;
    }
    None
}

fn diverse_claims() -> TestResult<Vec<VerifiedClaim>> {
    Ok(vec![
        signed_claim(&ClaimSpec {
            key_byte: 0x71,
            archive: ARCHIVE_B,
            superblock: 1,
            shard: 2,
            payout: "monero:8DiverseA",
            rate: "3",
            funded: 99_600,
        })?,
        signed_claim(&ClaimSpec {
            key_byte: 0x72,
            archive: ARCHIVE,
            superblock: 0,
            shard: 1,
            payout: "monero:8DiverseB",
            rate: "1",
            funded: 99_600,
        })?,
        signed_claim(&ClaimSpec {
            key_byte: 0x71,
            archive: ARCHIVE,
            superblock: 1,
            shard: 0,
            payout: "monero:8DiverseC",
            rate: "2",
            funded: 99_600,
        })?,
        signed_claim(&ClaimSpec {
            key_byte: 0x73,
            archive: ARCHIVE,
            superblock: 0,
            shard: 0,
            payout: "monero:8DiverseD",
            rate: "0.5",
            funded: 99_600,
        })?,
    ])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]
    #[test]
    fn m18_lottery_matches_hash_spec_for_random_entropy(
        signature in proptest::collection::vec(any::<u8>(), 0..=64),
        epoch in any::<u64>(),
    ) {
        let diverse = match diverse_claims() {
            Ok(claims) => claims,
            Err(error) => return Err(TestCaseError::fail(error.to_string())),
        };
        let actual = select_lottery_winner(&signature, ARCHIVE, epoch, &diverse);
        let expected = reference_lottery(&signature, ARCHIVE, epoch, &diverse);
        prop_assert_eq!(
            actual.map(|claim| claim.event_id()),
            expected.map(|claim| claim.event_id())
        );
    }
}

#[test]
fn m1_payment_surface_live_seed_is_zero_and_direct_settlement_is_retainer() -> TestResult {
    assert_eq!(
        quarterly_payout_micro_usd(2_000_000, SHARD_BYTES_4GB, 0, 10)?,
        0
    );
    let claim = simple_claim(0x91, 0, "monero:8Surface", "2", 99_600)?;
    let policy = policy_for(std::slice::from_ref(&claim), 100_000);
    let batch = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts(SHARD_BYTES_4GB, 10, 10)],
        &policy,
    )?;
    assert_eq!(batch.total_micro_usd, 24_000);
    assert_eq!(batch.transactions.len(), 1);
    assert_eq!(batch.transactions[0].outputs.len(), 1);
    assert_eq!(batch.transactions[0].outputs[0].amount_micro_usd, 24_000);
    let preflight = preflight_pilot(SHARD_BYTES_4GB, 2_000_000)?;
    assert!(preflight.clears_floor);
    assert_eq!(preflight.lowest_qualifying_micro_usd, 21_600);
    Ok(())
}

#[test]
fn m2_no_rescue_jackpot_exists_and_retainer_paid_regardless() -> TestResult {
    let claim = simple_claim(0x92, 0, "monero:8NoJackpot", "2", 99_600)?;
    let policy = policy_for(std::slice::from_ref(&claim), 100_000);
    let batch = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts(SHARD_BYTES_4GB, 10, 10)],
        &policy,
    )?;
    assert_eq!(batch.total_micro_usd, 24_000);
    let rail = PayoutRail::Xmr;
    let rail_name = match rail {
        PayoutRail::Xmr => "xmr",
        PayoutRail::Bolt12 => "bolt12",
    };
    assert_eq!(rail_name, "xmr");
    let errors = [
        PaymentError::InvalidPolicy,
        PaymentError::InvalidInput,
        PaymentError::InvalidRounds,
        PaymentError::HumanTapRequired,
        PaymentError::QuorumIncomplete,
        PaymentError::SpendCapExceeded,
        PaymentError::AmountOverflow,
        PaymentError::MaintainerCustodyForbidden,
    ];
    for error in errors {
        let direct = match error {
            PaymentError::InvalidPolicy
            | PaymentError::InvalidInput
            | PaymentError::InvalidRounds
            | PaymentError::HumanTapRequired
            | PaymentError::QuorumIncomplete
            | PaymentError::SpendCapExceeded
            | PaymentError::AmountOverflow
            | PaymentError::MaintainerCustodyForbidden => true,
        };
        assert!(direct);
    }
    Ok(())
}

#[test]
fn m8_rails_allow_only_monero_and_bolt12_without_mint_rails() -> TestResult {
    let cases = [
        ("monero:8RailAddress", Ok(PayoutRail::Xmr)),
        ("lno1offerpayload", Ok(PayoutRail::Bolt12)),
        ("lightning:lno1offerpayload", Ok(PayoutRail::Bolt12)),
        ("monero:", Err(RailError::EmptyPayload)),
        ("lno1", Err(RailError::EmptyPayload)),
        ("lightning:lno1", Err(RailError::EmptyPayload)),
        ("cashu:token", Err(RailError::UnsupportedRail)),
        ("mint:reserve", Err(RailError::UnsupportedRail)),
        ("lightning:lnbc1bolt11", Err(RailError::UnsupportedRail)),
        ("bitcoin:bc1qaddress", Err(RailError::UnsupportedRail)),
    ];
    for (index, (payout, expected)) in cases.iter().enumerate() {
        let key_byte = 0x20_u8
            .checked_add(u8::try_from(index)?)
            .ok_or("case key index")?;
        let claim = simple_claim(key_byte, u64::try_from(index)?, payout, "2", 99_600)?;
        let address: &PayoutAddress = claim.payout();
        assert_eq!(address.as_str(), *payout);
        assert_eq!(address.rail(), *expected);
    }
    assert_eq!(RailError::EmptyPayload.to_string(), "EmptyPayload");
    assert_eq!(RailError::UnsupportedRail.to_string(), "UnsupportedRail");
    let _: &dyn Error = &RailError::UnsupportedRail;
    Ok(())
}

#[test]
fn m15_d47_round_binary_and_quarterly_floor_are_exact() -> TestResult {
    assert_eq!(
        quarterly_payout_micro_usd(2_000_000, SHARD_BYTES_4GB, 0, 1)?,
        0
    );
    assert_eq!(
        quarterly_payout_micro_usd(2_000_000, SHARD_BYTES_4GB, 1, 1)?,
        24_000
    );
    assert_eq!(
        quarterly_payout_micro_usd(2_000_000, SHARD_BYTES_4GB, 59, 66)?,
        0
    );
    assert_eq!(
        quarterly_payout_micro_usd(2_000_000, SHARD_BYTES_4GB, 60, 66)?,
        21_818
    );
    let claim = simple_claim(0x31, 0, "monero:8M15", "2", 99_600)?;
    let policy = policy_for(std::slice::from_ref(&claim), 100_000);
    let failed_round = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts(SHARD_BYTES_4GB, 0, 1)],
        &policy,
    )?;
    assert!(failed_round.transactions.is_empty());
    assert_eq!(failed_round.total_micro_usd, 0);
    let passed_round = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts(SHARD_BYTES_4GB, 1, 1)],
        &policy,
    )?;
    assert_eq!(passed_round.total_micro_usd, 24_000);
    let below_floor = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts(SHARD_BYTES_4GB, 59, 66)],
        &policy,
    )?;
    assert_eq!(below_floor.total_micro_usd, 0);
    let at_floor = build_payment_batch(
        std::slice::from_ref(&claim),
        &[facts(SHARD_BYTES_4GB, 60, 66)],
        &policy,
    )?;
    assert_eq!(at_floor.total_micro_usd, 21_818);
    Ok(())
}

#[test]
fn m17_batches_fifteen_payees_and_asserts_floor_and_fee_drag() -> TestResult {
    assert_eq!(MAX_PAYEES_PER_TX, 15);
    assert_eq!(MIN_OUTPUT_MICROUSD, 20_000);
    assert_eq!(MONTHS_PER_QUARTER, 3);
    assert_eq!(BYTES_PER_DECIMAL_TB, 1_000_000_000_000);
    let mut claims = Vec::new();
    let mut facts_vec = Vec::new();
    for index in 0..16_u8 {
        let key_byte = 0x40_u8.checked_add(index).ok_or("batch key")?;
        let payout = format!("monero:8Recipient{index}");
        claims.push(simple_claim(
            key_byte,
            u64::from(index),
            &payout,
            "2",
            99_600,
        )?);
        facts_vec.push(facts(SHARD_BYTES_4GB, 10, 10));
    }
    let policy = policy_for(&claims, 1_000_000);
    let batch = build_payment_batch(&claims, &facts_vec, &policy)?;
    assert_eq!(batch.transactions.len(), 2);
    assert_eq!(batch.transactions[0].outputs.len(), 15);
    assert_eq!(batch.transactions[1].outputs.len(), 1);
    assert_eq!(batch.total_micro_usd, 16 * 24_000);
    for transaction in &batch.transactions {
        assert!(transaction.outputs.len() <= MAX_PAYEES_PER_TX);
        assert!(
            transaction
                .outputs
                .iter()
                .all(|output| output.amount_micro_usd >= MIN_OUTPUT_MICROUSD)
        );
    }

    let slots = 8_884_u64;
    let payees_per_tx = u64::try_from(MAX_PAYEES_PER_TX)?;
    let monthly_tx = slots.div_ceil(payees_per_tx * MONTHS_PER_QUARTER);
    assert_eq!(monthly_tx, 198);
    let per_tx_micro_usd = 19_040_u64;
    let retainer_micro_usd = 304_500_000_u64;
    let drag_micro_usd = monthly_tx
        .checked_mul(per_tx_micro_usd)
        .ok_or("fee drag overflow")?;
    let drag_hundredths_pct = drag_micro_usd
        .checked_mul(10_000)
        .and_then(|scaled| scaled.checked_add(retainer_micro_usd / 2))
        .ok_or("drag percentage overflow")?
        / retainer_micro_usd;
    assert_eq!(drag_hundredths_pct, 124);

    let floor_claim = simple_claim(0x55, 0, "monero:8Floor", "2", 99_600)?;
    let floor_policy = policy_for(std::slice::from_ref(&floor_claim), 100_000);
    let rounded = build_payment_batch(
        std::slice::from_ref(&floor_claim),
        &[facts(3_333_166_667, 10, 10)],
        &floor_policy,
    )?;
    assert_eq!(rounded.total_micro_usd, 20_000);
    assert_eq!(rounded.transactions[0].outputs[0].amount_micro_usd, 20_000);
    let mut strict = floor_policy.clone();
    strict.sub_minimum_policy = SubMinimumPolicy::SkipStrictCap;
    let skipped = build_payment_batch(
        std::slice::from_ref(&floor_claim),
        &[facts(3_333_166_667, 10, 10)],
        &strict,
    )?;
    assert!(skipped.transactions.is_empty());
    assert_eq!(skipped.warnings.len(), 1);
    let mut tight = floor_policy;
    tight.monthly_spend_cap_micro_usd = 19_999;
    let capped = build_payment_batch(
        std::slice::from_ref(&floor_claim),
        &[facts(3_333_166_667, 10, 10)],
        &tight,
    )?;
    assert!(capped.transactions.is_empty());
    assert_eq!(capped.warnings.len(), 1);
    Ok(())
}

#[test]
fn m18_lottery_is_rate_weighted_exact_canonical_and_off_by_default() -> TestResult {
    let shard0 = simple_claim(0x61, 0, "monero:8Lottery0", "0.000001", 99_600)?;
    let shard1 = simple_claim(0x61, 1, "monero:8Lottery1", "0.000002", 99_600)?;
    let shard2 = simple_claim(0x61, 2, "monero:8Lottery2", "0.000003", 99_600)?;
    let claims = vec![shard2.clone(), shard0.clone(), shard1.clone()];
    let zero_sig = [0_u8; 48];
    for (epoch, expected_shard) in [(11_u64, 0_u64), (4, 1), (0, 1), (2, 2), (1, 2), (5, 2)] {
        let winner =
            select_lottery_winner(&zero_sig, ARCHIVE, epoch, &claims).ok_or("lottery winner")?;
        assert_eq!(winner.shard_index(), expected_shard);
        assert_eq!(winner.operator_pubkey(), shard0.operator_pubkey());
    }
    assert!(select_lottery_winner(&zero_sig, ARCHIVE, 0, &[]).is_none());
    let single = select_lottery_winner(&zero_sig, ARCHIVE, 0, std::slice::from_ref(&shard0))
        .ok_or("single lottery winner")?;
    assert_eq!(single.event_id(), shard0.event_id());

    let rates = [1_u128, 2, 3];
    let total: u128 = rates.iter().sum();
    let mut cursor = 0_u128;
    for rate in rates {
        let width = cursor + rate - cursor;
        assert_eq!(width, rate);
        cursor += rate;
    }
    assert_eq!(cursor, total);
    for epoch in 0..64_u64 {
        let actual = select_lottery_winner(&zero_sig, ARCHIVE, epoch, &claims);
        let expected = reference_lottery(&zero_sig, ARCHIVE, epoch, &claims);
        assert_eq!(
            actual.map(|claim| claim.event_id()),
            expected.map(|claim| claim.event_id())
        );
    }

    let diverse = diverse_claims()?;
    for epoch in 0..64_u64 {
        let actual = select_lottery_winner(&zero_sig, ARCHIVE, epoch, &diverse);
        let expected = reference_lottery(&zero_sig, ARCHIVE, epoch, &diverse);
        assert_eq!(
            actual.map(|claim| claim.event_id()),
            expected.map(|claim| claim.event_id())
        );
    }

    let default_policy = policy_for(&claims, 1_000_000);
    let default_facts = vec![facts(SHARD_BYTES_4GB, 10, 10); claims.len()];
    let batch = build_payment_batch(&claims, &default_facts, &default_policy)?;
    assert_eq!(batch.transactions.len(), 1);
    assert_eq!(batch.transactions[0].outputs.len(), 3);
    assert_eq!(batch.total_micro_usd, 60_000);
    Ok(())
}

#[test]
fn m19_round_buckets_and_unfunded_filter_are_pure() -> TestResult {
    assert_eq!(funded_through_bucket(0), 0);
    assert_eq!(funded_through_bucket(999), 0);
    assert_eq!(funded_through_bucket(1_000), 1);
    assert_eq!(funded_through_bucket(99_600), 99);
    assert_eq!(funded_through_bucket(100_000), 100);

    let old = simple_claim(0x81, 0, "monero:8OldFunding", "2", 99_000)?;
    let equal = simple_claim(0x81, 1, "monero:8EqualFunding", "2", 100_000)?;
    let ahead = simple_claim(0x81, 2, "monero:8AheadFunding", "2", 100_001)?;
    let claims = vec![ahead, old.clone(), equal];
    let unfunded = filter_unfunded_claims(&claims, 100_000);
    assert_eq!(unfunded.len(), 1);
    let unfunded_ids: Vec<&str> = unfunded.iter().map(|claim| claim.event_id()).collect();
    assert_eq!(unfunded_ids, vec![old.event_id()]);
    assert_eq!(claims.len(), 3);
    assert!(filter_unfunded_claims(&claims, 0).is_empty());
    assert_eq!(filter_unfunded_claims(&claims, 100_002).len(), 3);
    Ok(())
}

#[test]
fn m20_rejects_maintainer_custody_and_protocol_fee() -> TestResult {
    assert_eq!(PROTOCOL_FEE_BPS, 0);
    let member = simple_claim(0x84, 0, "monero:8Maintainer", "2", 99_600)?;
    let outsider = simple_claim(0x85, 1, "monero:8Operator", "2", 99_600)?;
    let member_key = member.operator_pubkey().to_string();
    let outsider_key = outsider.operator_pubkey().to_string();
    assert_ne!(member_key, outsider_key);

    let empty = MaintainerRegistry::default();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert!(!empty.contains(&member_key));
    let registry = MaintainerRegistry::new([member_key.clone(), member_key.clone()])?;
    assert_eq!(registry.len(), 1);
    assert!(!registry.is_empty());
    assert!(registry.contains(&member_key));
    assert!(!registry.contains(&outsider_key));

    let bad_inputs = [
        ("uppercase", member_key.to_ascii_uppercase()),
        ("short", member_key[..63].to_string()),
        ("nonhex", "zz".repeat(32)),
        ("invalid point", "00".repeat(32)),
    ];
    for (label, key) in bad_inputs {
        assert_eq!(
            MaintainerRegistry::new([key]),
            Err(PaymentError::InvalidInput),
            "{label}"
        );
    }

    assert_eq!(
        assert_m20_disjoint(std::slice::from_ref(&outsider), &registry),
        Ok(())
    );
    assert_eq!(
        assert_m20_disjoint(&[outsider.clone(), member.clone()], &registry),
        Err(PaymentError::MaintainerCustodyForbidden)
    );
    let claim_slice = [outsider.clone(), member.clone()];
    let policy = policy_for(&claim_slice, 1_000_000);
    let blocked = build_payment_batch_with_maintainers(&claim_slice, &[], &policy, &registry);
    assert_eq!(blocked, Err(PaymentError::MaintainerCustodyForbidden));
    let allowed = build_payment_batch_with_maintainers(
        std::slice::from_ref(&outsider),
        &[facts(SHARD_BYTES_4GB, 10, 10)],
        &policy_for(std::slice::from_ref(&outsider), 100_000),
        &registry,
    )?;
    assert_eq!(allowed.total_micro_usd, 24_000);
    assert_eq!(
        allowed.transactions[0].outputs[0].operator_pubkey,
        outsider_key
    );

    let admin_like = simple_claim(0x86, 2, "monero:8Other", "2", 99_600)?;
    let other_registry = MaintainerRegistry::new([admin_like.operator_pubkey().to_string()])?;
    assert_eq!(
        assert_m20_disjoint(std::slice::from_ref(&outsider), &other_registry),
        Ok(())
    );
    assert_eq!(
        PaymentError::MaintainerCustodyForbidden.to_string(),
        "MaintainerCustodyForbidden"
    );
    let _: &dyn Error = &PaymentError::MaintainerCustodyForbidden;
    Ok(())
}

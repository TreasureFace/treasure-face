//! Normative assertions for SPEC v3.0.3 §10, `D46`, `D47`, and the
//! conformance fixtures under `spec/vectors/`.
//!
//! Every quantity is computed from its exact integer or tight-epsilon
//! intermediate, never from a display-rounded value.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use tf_manifest::{
    BTMH_PREFIX, BYTES_PER_DECIMAL_TB, LEAF_BYTES, MAX_PIECE_LENGTH, MIN_PIECE_LENGTH,
    NORM_PIECE_BYTES, PROBES_PER_ROUND, Tier, blocks_per_piece, decimal_tb, is_canonical_btmh,
    p_norm, parity_synth_gbps, probe_response_bytes, probe_round_bytes, tier_for_bytes,
    transposed_cell_bytes,
};

type TestResult = Result<(), Box<dyn Error>>;

fn assert_close(actual: f64, expected: f64, eps: f64) {
    assert!(
        (actual - expected).abs() <= eps,
        "actual {actual} != expected {expected} (eps {eps})"
    );
}

fn assert_rounds_to(actual: f64, expected: f64, scale: f64) {
    let rounded = (actual * scale).round() / scale;
    assert_close(rounded, expected, 0.0);
}

fn binomial(n: u64, k: u64) -> u64 {
    let k = k.min(n - k);
    (1..=k).fold(1_u64, |acc, i| acc * (n - k + i) / i)
}

fn missing(key: &str) -> Box<dyn Error> {
    format!("missing key {key}").into()
}

fn get<'a>(
    value: &'a serde_json::Value,
    key: &str,
) -> Result<&'a serde_json::Value, Box<dyn Error>> {
    value.get(key).ok_or_else(|| missing(key))
}

fn field_str<'a>(value: &'a serde_json::Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
    get(value, key)?.as_str().ok_or_else(|| missing(key))
}

fn field_u64(value: &serde_json::Value, key: &str) -> Result<u64, Box<dyn Error>> {
    get(value, key)?.as_u64().ok_or_else(|| missing(key))
}

fn field_bool(value: &serde_json::Value, key: &str) -> Result<bool, Box<dyn Error>> {
    get(value, key)?.as_bool().ok_or_else(|| missing(key))
}

fn field_array<'a>(
    value: &'a serde_json::Value,
    key: &str,
) -> Result<&'a Vec<serde_json::Value>, Box<dyn Error>> {
    get(value, key)?.as_array().ok_or_else(|| missing(key))
}

fn field_str_vec(value: &serde_json::Value, key: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let mut out = Vec::new();
    for item in field_array(value, key)? {
        let text = item.as_str().ok_or_else(|| missing(key))?;
        out.push(text.to_string());
    }
    Ok(out)
}

fn read_json(path: &Path) -> Result<serde_json::Value, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let value = serde_json::from_slice(&bytes).map_err(|err| {
        let shown = path.display();
        format!("{shown}: {err}")
    })?;
    Ok(value)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        let len = bytes.len();
        return Err(format!("odd hex length: {len}").into());
    }
    fn nibble(byte: u8) -> Result<u8, Box<dyn Error>> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(format!("invalid hex byte: {byte}").into()),
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// §10 quantities
// ---------------------------------------------------------------------------

#[test]
fn m23_storage_geometry_uses_decimal_tb() {
    assert_eq!(BYTES_PER_DECIMAL_TB, 1_000_000_000_000);
    let avg_gb_milli: u128 = 87_500; // 87.5 GB
    let rs_milli: u128 = 1_300; // 1.3 RS
    let archive_gb_milli = avg_gb_milli * rs_milli / 1_000;
    assert_eq!(archive_gb_milli, 113_750); // 113.75 GB
    // 1 milligigabyte is numerically 1 microTB under decimal units.
    let archive_tb_micro = archive_gb_milli;
    assert_eq!(archive_tb_micro, 113_750);
    let shard_tb_micro = archive_tb_micro / 13;
    assert_eq!(shard_tb_micro, 8_750); // 0.00875 TB
    assert_eq!(shard_tb_micro * 13, archive_tb_micro);
    let corpus_tb_micro = archive_tb_micro * 1_200;
    assert_eq!(corpus_tb_micro, 136_500_000); // 136.5 TB

    assert_eq!(archive_tb_micro as f64 / 1_000_000.0, 0.11375);
    assert_eq!(shard_tb_micro as f64 / 1_000_000.0, 0.00875);
    assert_eq!(corpus_tb_micro as f64 / 1_000_000.0, 136.5);
    assert_eq!(decimal_tb(113_750_000_000), 0.11375);
    assert_close(decimal_tb(136_500_000_000_000), 136.5, 1e-12);
}

#[test]
fn m16_retainer_math_uses_exact_weighted_shards() {
    // Rates are converted to cents per TB, then to millicents.
    let shard_tb_micro: u128 = 8_750;
    let rate_to_millicents = |rate_cents_per_tb: u128| -> u128 {
        shard_tb_micro * rate_cents_per_tb * 1_000 / 1_000_000
    };
    let parity_mc = rate_to_millicents(300); // $3/TB
    let systematic_mc = rate_to_millicents(200); // $2/TB
    let floor_mc = rate_to_millicents(128); // $1.28/TB
    assert_eq!(parity_mc, 2_625); // 2.625 cents
    assert_eq!(systematic_mc, 1_750); // 1.75 cents
    assert_eq!(floor_mc, 1_120); // 1.12 cents
    assert_rounds_to(parity_mc as f64 / 1_000.0, 2.63, 100.0);
    assert_rounds_to(floor_mc as f64 / 1_000.0, 1.12, 100.0);

    let weighted_mc = 3 * parity_mc + 10 * systematic_mc;
    assert_eq!(weighted_mc, 25_375); // 25.375 cents exact, not 3*2.63
    let flat_mc: u128 = 113_750 * 200 * 1_000 / 1_000_000;
    assert_eq!(flat_mc, 22_750); // 22.75 cents
    let uplift_pct = (weighted_mc as f64 - flat_mc as f64) / flat_mc as f64 * 100.0;
    assert_close(uplift_pct, 11.538_461_538_461_54, 1e-12);
    assert_rounds_to(uplift_pct, 11.5, 10.0);

    let millicents_per_usd: u128 = 100_000;
    let retainer_mc = weighted_mc * 1_200;
    assert_eq!(retainer_mc, 30_450_000);
    assert_eq!(retainer_mc as f64 / millicents_per_usd as f64, 304.5);
    let annual_mc = retainer_mc * 12;
    assert_eq!(annual_mc as f64 / millicents_per_usd as f64, 3_654.0);
    let overhead_mc: u128 = 99 * 12 * millicents_per_usd;
    let all_in_mc = annual_mc + overhead_mc;
    assert_eq!(all_in_mc as f64 / millicents_per_usd as f64, 4_842.0);
}

#[test]
fn m17_monero_fees_and_batch_drag() {
    let fee_two_output_piconero: u64 = 1_500 * 23_333;
    assert_eq!(fee_two_output_piconero, 34_999_500);
    let fee_xmr = fee_two_output_piconero as f64 / 1_000_000_000_000.0;
    assert_close(fee_xmr, 0.000_034_999_5, 1e-15);
    assert_close(fee_xmr, 0.000_035, 5e-10 + 1e-15);
    let fee_usd_340_exact = fee_xmr * 340.0;
    assert_close(fee_usd_340_exact, 0.011_9, 1e-5);
    let fee_usd_340 = fee_usd_340_exact;

    let shard_tb = 8_750.0 / 1_000_000.0;
    let shard_rates = [shard_tb * 3.0, shard_tb * 2.0, shard_tb * 1.28];
    assert_close(shard_rates[0], 0.026_25, 1e-12);
    assert_close(shard_rates[1], 0.017_5, 1e-12);
    assert_close(shard_rates[2], 0.011_2, 1e-12);
    let fee_pct_340: Vec<f64> = shard_rates
        .iter()
        .map(|rate| fee_usd_340 / rate * 100.0)
        .collect();
    let rounded_340: Vec<f64> = fee_pct_340.iter().map(|pct| pct.round()).collect();
    assert_eq!(rounded_340, vec![45.0, 68.0, 106.0]);

    let fee_usd_500 = fee_xmr * 500.0;
    assert_close(fee_usd_500, 0.017_5, 1e-5);
    let fee_pct_500: Vec<f64> = shard_rates
        .iter()
        .map(|rate| fee_usd_500 / rate * 100.0)
        .collect();
    let rounded_500: Vec<f64> = fee_pct_500.iter().map(|pct| pct.round()).collect();
    assert_eq!(rounded_500, vec![67.0, 100.0, 156.0]);

    let slots = 8_884_u64;
    let retainer_mo = 304.5;
    let monthly_drag = slots as f64 * fee_usd_340;
    assert_rounds_to(monthly_drag, 106.0, 1.0);
    let monthly_drag_pct = monthly_drag / retainer_mo * 100.0;
    assert_rounds_to(monthly_drag_pct, 35.0, 1.0);

    let consensus_outputs = 16_u64;
    let payees_per_tx = consensus_outputs - 1;
    assert_eq!(payees_per_tx, 15);
    let quarterly_tx = slots.div_ceil(payees_per_tx).div_ceil(3);
    assert_eq!(slots.div_ceil(15 * 3), 198);
    assert_eq!(quarterly_tx, 198);
    let per_tx_fee = 0.000_056 * 340.0;
    assert_close(per_tx_fee, 0.019_04, 1e-12);
    let quarterly_drag = quarterly_tx as f64 * per_tx_fee;
    assert_rounds_to(quarterly_drag, 3.77, 100.0);
    let quarterly_drag_pct = quarterly_drag / retainer_mo * 100.0;
    assert_rounds_to(quarterly_drag_pct, 1.24, 100.0);
    let per_recipient = per_tx_fee / payees_per_tx as f64;
    assert_rounds_to(per_recipient, 0.001_27, 100_000.0);
    let tx_reduction = slots as f64 / quarterly_tx as f64;
    assert_rounds_to(tx_reduction, 44.9, 10.0);
    assert_close(tx_reduction, 44.868_686_868_686_87, 1e-12);

    let min_output = 0.02_f64;
    let spend_fee = 0.012_f64;
    assert!(min_output > spend_fee);

    // Single-archive sponsor: 13 payees fit in one 15-payee batch per quarter.
    let single_tx_per_quarter = 13_u64.div_ceil(payees_per_tx);
    assert_eq!(single_tx_per_quarter, 1);
    let monthly_equiv = per_tx_fee / 3.0;
    let single_archive_month = 0.253_75;
    let sponsor_drag_pct = monthly_equiv / single_archive_month * 100.0;
    assert_close(sponsor_drag_pct, 2.501_149_425_287_356_7, 1e-12);
    assert!((sponsor_drag_pct - 2.5).abs() < 0.01);
}

#[test]
fn m18_uniform_lottery_ev_and_exposure() {
    let parity_rate = 2.625_f64;
    let systematic_rate = 1.75_f64;
    let floor_rate = 1.12_f64;
    let weighted_cents = 3.0 * parity_rate + 10.0 * systematic_rate;
    let average_cents = weighted_cents / 13.0;
    assert_close(average_cents, 1.951_923_076_923_077, 1e-12);
    let parity_error = (average_cents - parity_rate) / parity_rate * 100.0;
    let systematic_error = (average_cents - systematic_rate) / systematic_rate * 100.0;
    let floor_error = (average_cents - floor_rate) / floor_rate * 100.0;
    assert_close(parity_error, -25.641_025_641_025_64, 1e-12);
    assert_close(systematic_error, 11.538_461_538_461_57, 1e-12);
    assert_close(floor_error, 74.278_846_153_846_13, 1e-12);
    assert_eq!(parity_error.round(), -26.0);
    assert_eq!(systematic_error.round(), 12.0);
    assert_eq!(floor_error.round(), 74.0);

    let lottery_exposure_months = (13.0 - 1.0) / 2.0;
    assert_eq!(lottery_exposure_months, 6.0);
    let arrears_exposure_months = 3.0;
    assert!(lottery_exposure_months > arrears_exposure_months);
    assert_eq!(arrears_exposure_months, 3.0);
}

#[test]
fn m10_m14_geometry_and_probe_costs() -> TestResult {
    let cases = [
        (256_u64 * 1024, 16_u64, 1_024_u64, 16_512_u64),
        (1 << 20, 64, 256, 16_576),
        (16 << 20, 1_024, 16, 16_704),
        (64 << 20, 4_096, 4, 16_768),
        (256 << 20, 16_384, 1, 16_832),
    ];
    for (piece_length, blocks, cell, response) in cases {
        assert_eq!(blocks_per_piece(piece_length), Some(blocks));
        assert_eq!(transposed_cell_bytes(piece_length), Some(cell));
        assert_eq!(LEAF_BYTES, blocks * cell);
        assert_eq!(probe_response_bytes(piece_length), Some(response));
        let depth = (piece_length / 16_384).trailing_zeros() as u64;
        assert_eq!(response, 16_384 + 32 * depth);
    }

    let reference = 16_u64 << 20;
    let response = probe_response_bytes(reference).unwrap_or_default();
    assert_eq!(response, 16_704);
    let round = probe_round_bytes(reference).unwrap_or_default();
    assert_eq!(round, 668_160);
    assert_eq!(round, response * PROBES_PER_ROUND);
    let amplification = round as f64 / 200.0;
    assert_close(amplification, 3_340.8, 1e-12);
    assert_eq!(amplification.round(), 3_341.0);

    let Some(parity_gbps) = parity_synth_gbps(reference, 10) else {
        return Err("16 MiB, k=10 must be admissible".into());
    };
    assert_close(parity_gbps, 10.737_418_24, 1e-9);
    assert_rounds_to(parity_gbps, 10.74, 100.0);

    let bytes = round as f64;
    let upload_20_ms = bytes * 8.0 / 20_000_000.0 * 1_000.0;
    let upload_5_ms = bytes * 8.0 / 5_000_000.0 * 1_000.0;
    assert_close(upload_20_ms, 267.264, 1e-9);
    assert_close(upload_5_ms, 1_069.056, 1e-9);
    assert_rounds_to(upload_20_ms, 267.3, 10.0);
    assert_rounds_to(upload_5_ms, 1_069.1, 10.0);
    let cheat_mbps = bytes * 8.0 / 5_000_000.0;
    assert_close(cheat_mbps, 1.069_056, 1e-9);
    assert_rounds_to(cheat_mbps, 1.07, 100.0);
    // SPEC §10 prints the HTTP Range floor as 1.07 Mbps and the BitTorrent
    // request floor as 1.05 Mbps; both sit in the derived 1.069 Mbps band.
    assert!((cheat_mbps - 1.05).abs() < 0.025);

    let parity_gb_month = 40.0 * 10.0 * (16.0 * 1024.0 * 1024.0) / 1_000_000_000.0;
    assert_close(parity_gb_month, 6.710_886_4, 1e-12);
    let parity_cheat_cost = 120.0 * parity_gb_month * 0.09;
    assert_rounds_to(parity_cheat_cost, 72.48, 100.0);
    let parity_ratio = parity_cheat_cost / 0.026_25;
    let systematic_ratio = parity_cheat_cost / 0.017_5;
    assert_close(parity_ratio, 2_761.050_404_571_428_8, 1e-9);
    assert_close(systematic_ratio, 4_141.575_606_857_143, 1e-9);
    assert!(parity_ratio > 100.0);
    assert!(systematic_ratio > 100.0);
    assert!((parity_ratio - 2_760.0).abs() < 5.0);
    assert!((systematic_ratio - 4_140.0).abs() < 5.0);
    Ok(())
}

#[test]
fn hdd_random_read_latency_and_fake_systematic_tolerance() {
    let low_ms = 40.0 / 180.0 * 1_000.0;
    let high_ms = 40.0 / 150.0 * 1_000.0;
    assert_close(low_ms, 222.222_222_222_222_2, 1e-9);
    assert_close(high_ms, 266.666_666_666_666_7, 1e-9);
    assert_eq!(low_ms.round(), 222.0);
    assert_eq!(high_ms.round(), 267.0);

    // 10 systematic shards plus 3 real parity shards still meet the 10-shard
    // target while one systematic shard is fake, up to a 30% fake share.
    let with_real_parity = |fake_share: f64| 10.0 * (1.0 - fake_share) + 3.0;
    assert!(with_real_parity(0.0) >= 10.0);
    assert!(with_real_parity(0.30) >= 10.0);
    assert!(with_real_parity(0.31) < 10.0);
    let tolerance_with_parity = 3.0 / 10.0;
    assert_close(tolerance_with_parity, 0.30, 1e-12);

    let without_real_parity = |fake_share: f64| 10.0 * (1.0 - fake_share);
    assert!(without_real_parity(0.0) >= 10.0);
    assert!(without_real_parity(0.01) < 10.0);
    let tolerance_without_parity = 0.0;
    assert_close(tolerance_without_parity, 0.0, 1e-12);
}

#[test]
fn m21_d38_probe_budget_and_cap() {
    let round_bytes = 668_160_u64;
    let full_archive_month = 13 * round_bytes * 120;
    assert_eq!(full_archive_month, 1_042_329_600);
    let full_gb = full_archive_month as f64 / 1_000_000_000.0;
    assert_rounds_to(full_gb, 1.042, 1_000.0);
    let retainer_cents = 25.375;
    let full_cost_cents = full_gb * 9.0;
    assert_rounds_to(full_cost_cents, 9.4, 10.0);
    let full_uplift_pct = full_cost_cents / retainer_cents * 100.0;
    assert_rounds_to(full_uplift_pct, 37.0, 1.0);

    let weekly_full = 43.0 * (13 * round_bytes) as f64 / 10.0;
    let spot_2_of_13 = 116.0 * (2 * round_bytes) as f64;
    let hybrid_archive_month = weekly_full + spot_2_of_13;
    assert_eq!(weekly_full, 37_350_144.0);
    assert_eq!(spot_2_of_13, 155_013_120.0);
    assert_eq!(hybrid_archive_month, 192_363_264.0);
    let hybrid_gb = hybrid_archive_month / 1_000_000_000.0;
    assert_close(hybrid_gb, 0.192_363_264, 1e-12);
    assert_rounds_to(hybrid_gb, 0.19, 100.0);
    assert!(hybrid_gb <= 0.2);
    let hybrid_uplift_pct = hybrid_gb * 9.0 / retainer_cents * 100.0;
    assert_rounds_to(hybrid_uplift_pct, 7.0, 1.0);

    let full_56 = full_gb * 56.0;
    let hybrid_56 = hybrid_gb * 56.0;
    assert_close(full_56, 58.370_457_6, 1e-9);
    assert_close(hybrid_56, 10.772_342_784, 1e-9);
    assert!((full_56 - 58.3).abs() < 0.1);
    assert!(full_56 >= 58.3);
    assert_eq!(hybrid_56.round(), 11.0);

    let cap_gb = 0.2;
    let gb_per_dollar = 0.8;
    assert_eq!(cap_gb / gb_per_dollar, 0.25);
}

#[test]
fn parchment_probabilities_stripe_loss_and_detection() {
    let detection_40 = 1.0 - 0.9_f64.powi(40);
    assert_close(detection_40, 0.985_219_117_058_565_4, 1e-12);
    assert_rounds_to(detection_40 * 100.0, 98.5, 10.0);

    let spot_lower_bound = 1.0 - 0.9_f64.powf(18.5);
    assert_close(spot_lower_bound, 0.857_607_726_366_753_8, 1e-12);
    assert_eq!((spot_lower_bound * 100.0).round(), 86.0);

    // Actual monthly spot rounds per shard: 116 spot rounds * 2-of-13 shards.
    let spot_rounds_per_shard = 116.0 * 2.0 / 13.0;
    assert_close(spot_rounds_per_shard, 17.846_153_846_153_847, 1e-12);
    let spot_challenges = spot_rounds_per_shard * PROBES_PER_ROUND as f64;
    assert_close(spot_challenges, 713.846_153_846_153_8, 1e-9);
    assert!(1.0 - 0.9_f64.powf(spot_challenges) > 0.999_999);

    assert_eq!(binomial(13, 4), 715);
    let loss_m3_exact4 = binomial(13, 4) as f64 * 0.05_f64.powi(4) * 0.95_f64.powi(9);
    assert_close(loss_m3_exact4, 0.002_816_427_049_706_847, 1e-12);
    let loss_m3_tail: f64 = (4..=13)
        .map(|k| {
            binomial(13, k) as f64 * 0.05_f64.powi(k as i32) * 0.95_f64.powi((13_u64 - k) as i32)
        })
        .sum();
    assert_close(loss_m3_tail, 0.003_102_996_168_099_12, 1e-12);
    let survival_m3 = 1.0 - loss_m3_tail;
    assert_close(survival_m3, 0.996_897_003_831_900_8, 1e-12);
    assert_rounds_to(loss_m3_exact4 * 100.0, 0.28, 100.0);
    assert_rounds_to(loss_m3_tail * 100.0, 0.31, 100.0);

    let loss_m0 = 1.0 - 0.95_f64.powi(10);
    assert_close(loss_m0, 0.401_263_060_761_621_3, 1e-12);
    assert_rounds_to(loss_m0 * 100.0, 40.13, 100.0);
    assert_close(1.0 - loss_m0, 0.598_736_939_238_378_7, 1e-12);
}

#[test]
fn d46_tiering_and_slot_counts() {
    assert_eq!(NORM_PIECE_BYTES, 16 * 1024 * 1024);
    assert_eq!(p_norm(0), 0);
    assert_eq!(p_norm(NORM_PIECE_BYTES), 1);
    assert_eq!(p_norm(NORM_PIECE_BYTES + 1), 2);
    assert_eq!(tier_for_bytes(1023 * NORM_PIECE_BYTES), Tier::Small);
    assert_eq!(tier_for_bytes(1024 * NORM_PIECE_BYTES), Tier::Mid);
    assert_eq!(tier_for_bytes(4095 * NORM_PIECE_BYTES), Tier::Mid);
    assert_eq!(tier_for_bytes(4096 * NORM_PIECE_BYTES), Tier::Large);
    assert_eq!(tier_for_bytes(u64::MAX), Tier::Large);
    assert_eq!(tier_for_bytes(0), Tier::Small);

    let tiered_slots = 356 * 2 + 400 * 6 + 444 * 13;
    assert_eq!(tiered_slots, 8_884);
    let flat_slots = 1_200 * 13;
    assert_eq!(flat_slots, 15_600);
    assert_eq!(flat_slots - tiered_slots, 6_716);
    assert_eq!(356 + 400 + 444, 1_200);

    let r2b2_breakeven = (15.0 - 6.0) / 10.0;
    assert_close(r2b2_breakeven, 0.9, 1e-12);
    let r2b2_crossover = r2b2_breakeven + 3.0;
    assert_close(r2b2_crossover, 3.9, 1e-12);
}

#[test]
fn d47_quarterly_prorata_and_floor() {
    let quarter_rounds = 66_u64;
    let min_passing = ((0.90 * quarter_rounds as f64).ceil()) as u64;
    assert_eq!(min_passing, 60);
    assert!(59 * 100 < quarter_rounds * 90);
    assert!(60 * 100 >= quarter_rounds * 90);

    let payout_fraction = |passed: u64| -> f64 {
        if passed * 100 < quarter_rounds * 90 {
            0.0
        } else {
            passed as f64 / quarter_rounds as f64
        }
    };
    assert_eq!(payout_fraction(59), 0.0);
    assert_close(payout_fraction(60), 60.0 / 66.0, 1e-12);
    let quarterly_retainer = 304.50 * 3.0;
    assert_close(quarterly_retainer, 913.50, 1e-12);
    assert_eq!(quarterly_retainer * payout_fraction(59), 0.0);
    assert_close(
        quarterly_retainer * payout_fraction(60),
        830.454_545_454_545_5,
        1e-9,
    );
    // Exactly 90% is eligible for pro-rata; one round below forfeits.
    let exact_rounds = 60_u64;
    let exact_payout = |passed: u64| -> f64 {
        if passed * 100 < exact_rounds * 90 {
            0.0
        } else {
            passed as f64 / exact_rounds as f64
        }
    };
    assert_close(exact_payout(54), 0.9, 1e-12);
    assert_eq!(exact_payout(53), 0.0);
}

// ---------------------------------------------------------------------------
// spec/vectors sanity and manifest cross-checks
// ---------------------------------------------------------------------------

fn vectors_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn collect_files(dir: &Path, extension: &str, out: &mut Vec<PathBuf>) -> TestResult {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files(&path, extension, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some(extension) {
            out.push(path);
        }
    }
    Ok(())
}

fn canonical_info_keys(value: &serde_json::Value) -> Result<Vec<String>, Box<dyn Error>> {
    field_str_vec(value, "info_keys")
}

fn assert_canonical_info_keys(value: &serde_json::Value) -> TestResult {
    assert_eq!(
        canonical_info_keys(value)?,
        vec![
            "file tree".to_string(),
            "files".to_string(),
            "meta version".to_string(),
            "name".to_string(),
            "piece length".to_string(),
            "pieces".to_string(),
        ]
    );
    Ok(())
}

#[test]
fn every_vector_json_parses_and_declares_a_known_schema() -> TestResult {
    let root = vectors_root();
    let mut files = Vec::new();
    collect_files(&root, "json", &mut files)?;
    files.sort();
    assert_eq!(files.len(), 14);

    let expected_schemas: BTreeSet<String> = [
        "treasureface.gguf-m11.manifest.v1",
        "treasureface.openface.torrent-vector.v1",
        "treasureface.parity.m14-golden.v1",
        "treasureface.pirateface.golden-vector.v1",
        "treasureface.pirateface.torrent-vector.v1",
        "treasureface.wire.attestation.v1",
        "treasureface.wire.claim.v1",
        "treasureface.wire.drand-seed-input.v1",
        "treasureface.wire.ladder-transitions.v1",
        "treasureface.wire.parity-sidecar.v1",
        "treasureface.wire.probe-schedule.v1",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    let mut found = BTreeSet::new();
    for path in files {
        let value = read_json(&path)?;
        let schema = field_str(&value, "schema")?.to_string();
        assert!(
            schema.starts_with("treasureface."),
            "{} has unexpected schema {schema}",
            path.display()
        );
        found.insert(schema);
    }
    assert_eq!(found, expected_schemas);
    Ok(())
}

#[test]
fn openface_vectors_match_live_torrent_declarations() -> TestResult {
    let dir = vectors_root().join("openface");
    for name in [
        "gsm8k.json",
        "mmlu-pro.json",
        "qwen-fixed-chat-templates.json",
    ] {
        let value = read_json(&dir.join(name))?;
        assert_eq!(
            field_str(&value, "schema")?,
            "treasureface.openface.torrent-vector.v1"
        );
        let btmh = field_str(&value, "btmh")?;
        let v2 = field_str(&value, "infohash_v2")?;
        assert!(is_canonical_btmh(btmh));
        assert_eq!(format!("{BTMH_PREFIX}{v2}"), btmh);
        assert!(field_u64(&value, "torrent_bytes")? > 0);
        assert!(field_u64(&value, "info_bencode_bytes")? > 0);
        assert_eq!(field_str(&value, "torrent_sha256")?.len(), 64);
        assert_eq!(field_u64(&value, "meta_version")?, 2);
        assert_canonical_info_keys(&value)?;
        let piece_length = field_u64(&value, "piece_length")?;
        assert!(piece_length.is_power_of_two());
        assert!((MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(&piece_length));

        let files = field_array(&value, "files")?;
        let pads = field_array(&value, "pad_entries")?;
        assert_eq!(files.len() as u64, field_u64(&value, "real_file_count")?);
        assert_eq!(pads.len() as u64, field_u64(&value, "pad_entry_count")?);
        let mut total = 0_u64;
        for file in files {
            total += field_u64(file, "length")?;
        }
        assert_eq!(total, field_u64(&value, "total_size_bytes")?);
        let mut v1_total = total;
        for pad in pads {
            assert_eq!(field_str(pad, "attr")?, "p");
            let path = field_str_vec(pad, "path")?;
            assert_eq!(path.len(), 2);
            assert_eq!(path[0], ".pad");
            let pad_len = field_u64(pad, "length")?;
            assert_eq!(path[1].parse::<u64>()?, pad_len);
            v1_total += pad_len;
        }
        assert_eq!(v1_total, field_u64(&value, "v1_stream_bytes")?);
        assert_eq!(
            field_u64(&value, "piece_count_v1_stream")?,
            v1_total.div_ceil(piece_length)
        );
    }
    Ok(())
}

#[test]
fn pirateface_vectors_cover_both_pad_conventions_and_v1_1_golden() -> TestResult {
    let dir = vectors_root().join("pirateface");
    for (name, indexed) in [("paham.json", false), ("qwen4-35b-a3b-gguf.json", true)] {
        let value = read_json(&dir.join(name))?;
        assert_eq!(
            field_str(&value, "schema")?,
            "treasureface.pirateface.torrent-vector.v1"
        );
        let btmh = field_str(&value, "btmh")?;
        assert!(is_canonical_btmh(btmh));
        assert_eq!(
            format!("{BTMH_PREFIX}{}", field_str(&value, "infohash_v2")?),
            btmh
        );
        assert_eq!(field_u64(&value, "meta_version")?, 2);
        assert_canonical_info_keys(&value)?;
        let piece_length = field_u64(&value, "piece_length")?;
        assert!(piece_length.is_power_of_two());
        assert!((MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(&piece_length));
        let v1_total = field_u64(&value, "v1_stream_bytes")?;
        assert_eq!(
            field_u64(&value, "piece_count_v1_stream")?,
            v1_total.div_ceil(piece_length)
        );
        assert!(v1_total >= field_u64(&value, "total_size_bytes")?);
        for key in ["pad_entries_sample_first", "pad_entries_sample_last"] {
            for pad in field_array(&value, key)? {
                assert_eq!(field_str(pad, "attr")?, "p");
                let path = field_str_vec(pad, "path")?;
                assert_eq!(path.len(), 2);
                assert_eq!(path[0], ".pad");
                let length = field_u64(pad, "length")?;
                if indexed {
                    let (index, pad_len) = path[1]
                        .split_once('-')
                        .ok_or("indexed pad missing index-len separator")?;
                    assert!(index.parse::<u64>()? >= 1);
                    assert_eq!(pad_len.parse::<u64>()?, length);
                } else {
                    assert_eq!(path[1].parse::<u64>()?, length);
                }
            }
        }
    }

    let golden = read_json(&dir.join("v1.1-golden.json"))?;
    assert_eq!(
        field_str(&golden, "schema")?,
        "treasureface.pirateface.golden-vector.v1"
    );
    assert_canonical_info_keys(&golden)?;
    let openface_golden = get(&golden, "openface_v1_1_golden")?;
    assert_eq!(field_u64(openface_golden, "info_bencode_bytes")?, 477);
    let btmh = field_str(openface_golden, "btmh")?;
    assert!(is_canonical_btmh(btmh));
    assert_eq!(
        format!(
            "{BTMH_PREFIX}{}",
            field_str(openface_golden, "infohash_v2")?
        ),
        btmh
    );
    let single = get(&golden, "single_file_golden")?;
    assert!(is_canonical_btmh(field_str(single, "btmh")?));
    let schedule = get(&golden, "piece_length_schedule")?;
    assert!(field_bool(schedule, "same_curve_as_openface_v1_1")?);
    Ok(())
}

#[test]
fn wire_vectors_encode_drand_events_and_ladder_transitions() -> TestResult {
    let dir = vectors_root().join("wire");

    let drand = read_json(&dir.join("drand-quicknet-round-100000.json"))?;
    let beacon = get(&drand, "beacon")?;
    assert_eq!(field_str(beacon, "beacon_id")?, "quicknet");
    assert_eq!(field_u64(beacon, "period_seconds")?, 3);
    let round = field_u64(beacon, "round")?;
    let genesis = field_u64(beacon, "genesis_time")?;
    let round_time = field_u64(beacon, "round_time")?;
    assert_eq!(round_time, genesis + (round - 1) * 3);
    let signature = hex_decode(field_str(beacon, "signature_hex")?)?;
    assert_eq!(signature.len(), 48);
    let seed = sha256_hex(&signature);
    assert_eq!(field_str(&drand, "seed_sha256_hex")?, seed);
    assert_eq!(field_str(beacon, "randomness_hex")?, seed);

    let claim = read_json(&dir.join("claim-kind-32031.json"))?;
    let claim_event = get(&claim, "event")?;
    assert_eq!(field_u64(claim_event, "kind")?, 32031);
    assert_eq!(field_u64(get(&claim, "address")?, "kind")?, 32031);
    let claim_d = field_str(get(&claim, "address")?, "d_tag")?;
    let parts: Vec<&str> = claim_d.split(':').collect();
    assert_eq!(parts.len(), 3);
    assert!(is_canonical_btmh(parts[0]));
    assert_eq!(parts[1].parse::<u64>()?, 0);
    assert_eq!(parts[2].parse::<u64>()?, 0);
    let claim_tags = field_array(claim_event, "tags")?;
    assert!(claim_tags.iter().any(|tag| {
        tag.as_array().is_some_and(|parts| {
            parts.len() == 2 && parts[0].as_str() == Some("d") && parts[1].as_str() == Some(claim_d)
        })
    }));

    let sidecar = read_json(&dir.join("parity-sidecar-kind-32030.json"))?;
    let sidecar_event = get(&sidecar, "event")?;
    assert_eq!(field_u64(sidecar_event, "kind")?, 32030);
    let sidecar_d = field_str(get(&sidecar, "address")?, "d_tag")?;
    let sidecar_parts: Vec<&str> = sidecar_d.split(':').collect();
    assert_eq!(sidecar_parts.len(), 2);
    assert!(is_canonical_btmh(sidecar_parts[0]));
    assert_eq!(sidecar_parts[1].len(), 64);
    let sidecar_content: serde_json::Value =
        serde_json::from_str(field_str(sidecar_event, "content")?)?;
    assert_eq!(
        field_str(&sidecar_content, "schema")?,
        "treasureface.parity-sidecar.v1"
    );
    assert_eq!(field_u64(get(&sidecar_content, "parity_matrix")?, "k")?, 10);
    assert_eq!(field_u64(get(&sidecar_content, "parity_matrix")?, "m")?, 3);

    let attestation = read_json(&dir.join("attestation-kind-2032.json"))?;
    let attestation_event = get(&attestation, "event")?;
    let kind = field_u64(attestation_event, "kind")?;
    assert_eq!(kind, 2032);
    assert!((1_000..10_000).contains(&kind));
    let attestation_content: serde_json::Value =
        serde_json::from_str(field_str(attestation_event, "content")?)?;
    assert_eq!(field_u64(&attestation_content, "round")?, round);
    assert_eq!(field_str(&attestation_content, "seed_sha256_hex")?, seed);
    let challenges = field_array(&attestation_content, "challenges")?;
    assert_eq!(challenges.len(), 40);
    assert_eq!(field_u64(&attestation_content, "challenge_count")?, 40);
    let mut passed = 0_u64;
    for (index, challenge) in challenges.iter().enumerate() {
        assert_eq!(field_u64(challenge, "index")?, index as u64);
        let elapsed = field_u64(challenge, "response_time_ms")?;
        assert!(elapsed > 0 && elapsed <= 5_000);
        if field_bool(challenge, "passed")? {
            passed += 1;
        }
    }
    assert_eq!(passed, 40);
    assert_eq!(field_u64(&attestation_content, "passed_challenges")?, 40);
    assert!(field_bool(&attestation_content, "round_passed")?);

    let ladder = read_json(&dir.join("ladder-transitions.json"))?;
    let thresholds = get(&ladder, "thresholds")?;
    assert_eq!(field_u64(thresholds, "R_star")?, 3);
    assert_eq!(field_u64(thresholds, "immortal_margin")?, 3);
    assert_eq!(field_u64(thresholds, "immortal_threshold_seeders")?, 6);
    let mut tiers = BTreeSet::new();
    for state in field_array(&ladder, "states")? {
        tiers.insert(field_str(state, "tier")?.to_string());
    }
    assert_eq!(
        tiers,
        ["DEAD", "ENDANGERED", "IMMORTAL", "VULNERABLE"]
            .into_iter()
            .map(str::to_string)
            .collect()
    );
    let transitions = field_array(&ladder, "transitions")?;
    assert_eq!(transitions.len(), 4);
    let mut targets = BTreeSet::new();
    for transition in transitions {
        let from = field_str(transition, "from")?;
        let to = field_str(transition, "to")?;
        assert_ne!(from, to);
        targets.insert(to.to_string());
        for round_row in field_array(transition, "rounds")? {
            let vantages = field_array(round_row, "vantages")?;
            assert!(vantages.len() >= 3);
            let mut asns = BTreeSet::new();
            for vantage in vantages {
                let asn_text = field_str(vantage, "asn")?;
                let digits = asn_text.strip_prefix("AS").unwrap_or(asn_text);
                asns.insert(digits.parse::<u64>()?);
            }
            assert!(asns.len() >= 2);
        }
        let agreement = get(transition, "agreement")?;
        assert!(field_bool(agreement, "accepted")?);
        assert!(field_u64(agreement, "vantages")? >= 3);
        assert!(field_u64(agreement, "distinct_asns")? >= 2);
        let final_state = get(transition, "final_state")?;
        match to {
            "DEAD" => {
                assert_eq!(field_u64(final_state, "reachable_seeders")?, 0);
                assert!(!field_bool(final_state, "webseed_alive")?);
                assert!(!field_bool(transition, "retainer_eligible")?);
            }
            "VULNERABLE" => {
                assert_eq!(field_u64(final_state, "reachable_seeders")?, 0);
                assert!(field_bool(final_state, "webseed_alive")?);
                assert!(field_bool(transition, "retainer_eligible")?);
            }
            "ENDANGERED" => {
                assert!(field_u64(final_state, "reachable_seeders")? < 3);
                assert!(field_bool(transition, "retainer_eligible")?);
            }
            "IMMORTAL" => {
                assert!(field_u64(final_state, "reachable_seeders")? >= 6);
                assert!(!field_bool(transition, "retainer_eligible")?);
            }
            other => return Err(format!("unknown ladder tier {other}").into()),
        }
    }
    assert_eq!(
        targets,
        ["DEAD", "ENDANGERED", "IMMORTAL", "VULNERABLE"]
            .into_iter()
            .map(str::to_string)
            .collect()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// GGUF M11 fixtures
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum GgufValue {
    U32(u32),
    Str(String),
}

#[derive(Debug)]
struct TensorInfo {
    name: String,
    dims: Vec<u64>,
    ggml_type: u32,
    offset: u64,
}

#[derive(Debug)]
struct ParsedGguf {
    version: u32,
    tensor_count: u64,
    metadata_kv_count: u64,
    metadata: BTreeMap<String, GgufValue>,
    tensors: Vec<TensorInfo>,
    info_end: usize,
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, Box<dyn Error>> {
    let end = pos.checked_add(4).ok_or("u32 position overflow")?;
    let slice = data.get(*pos..end).ok_or("truncated u32")?;
    let mut raw = [0_u8; 4];
    raw.copy_from_slice(slice);
    *pos = end;
    Ok(u32::from_le_bytes(raw))
}

fn read_u64(data: &[u8], pos: &mut usize) -> Result<u64, Box<dyn Error>> {
    let end = pos.checked_add(8).ok_or("u64 position overflow")?;
    let slice = data.get(*pos..end).ok_or("truncated u64")?;
    let mut raw = [0_u8; 8];
    raw.copy_from_slice(slice);
    *pos = end;
    Ok(u64::from_le_bytes(raw))
}

fn read_gguf_string(data: &[u8], pos: &mut usize) -> Result<String, Box<dyn Error>> {
    let len = read_u64(data, pos)?;
    let len = usize::try_from(len).map_err(|_| "string length does not fit usize")?;
    let end = pos.checked_add(len).ok_or("string position overflow")?;
    let slice = data.get(*pos..end).ok_or("truncated string")?;
    *pos = end;
    String::from_utf8(slice.to_vec()).map_err(|err| format!("invalid UTF-8: {err}").into())
}

fn parse_gguf(data: &[u8]) -> Result<ParsedGguf, Box<dyn Error>> {
    if data.get(0..4) != Some(b"GGUF") {
        return Err("bad GGUF magic".into());
    }
    let mut pos = 4_usize;
    let version = read_u32(data, &mut pos)?;
    let tensor_count = read_u64(data, &mut pos)?;
    let metadata_kv_count = read_u64(data, &mut pos)?;
    let mut metadata = BTreeMap::new();
    for _ in 0..metadata_kv_count {
        let key = read_gguf_string(data, &mut pos)?;
        let kind = read_u32(data, &mut pos)?;
        let value = match kind {
            4 => GgufValue::U32(read_u32(data, &mut pos)?),
            8 => GgufValue::Str(read_gguf_string(data, &mut pos)?),
            other => return Err(format!("unsupported metadata type {other}").into()),
        };
        metadata.insert(key, value);
    }
    let mut tensors = Vec::new();
    for _ in 0..tensor_count {
        let name = read_gguf_string(data, &mut pos)?;
        let n_dims = read_u32(data, &mut pos)?;
        let mut dims = Vec::new();
        for _ in 0..n_dims {
            dims.push(read_u64(data, &mut pos)?);
        }
        let ggml_type = read_u32(data, &mut pos)?;
        let offset = read_u64(data, &mut pos)?;
        tensors.push(TensorInfo {
            name,
            dims,
            ggml_type,
            offset,
        });
    }
    Ok(ParsedGguf {
        version,
        tensor_count,
        metadata_kv_count,
        metadata,
        tensors,
        info_end: pos,
    })
}

fn tensor_bytes(tensor: &TensorInfo) -> Result<u64, Box<dyn Error>> {
    let elem_bytes = match tensor.ggml_type {
        0 => 4_u64, // F32
        1 => 2_u64, // F16
        other => return Err(format!("unsupported ggml type {other}").into()),
    };
    let elements = tensor
        .dims
        .iter()
        .try_fold(1_u64, |acc, dim| acc.checked_mul(*dim))
        .ok_or("tensor dimension overflow")?;
    elements
        .checked_mul(elem_bytes)
        .ok_or_else(|| "tensor byte length overflow".into())
}

fn align_up(value: usize, alignment: usize) -> usize {
    value.div_ceil(alignment) * alignment
}

#[test]
fn gguf_m11_manifest_fixtures_match_bytes_and_expected_rules() -> TestResult {
    let dir = vectors_root().join("gguf");
    let manifest = read_json(&dir.join("manifest.json"))?;
    assert_eq!(
        field_str(&manifest, "schema")?,
        "treasureface.gguf-m11.manifest.v1"
    );
    let rules = get(&manifest, "rules")?;
    for rule_id in [
        "M11.1", "M11.2", "M11.3", "M11.4", "M11.5", "M11.6", "M11.7",
    ] {
        assert!(rules.get(rule_id).and_then(|v| v.as_str()).is_some());
    }
    let fixtures = field_array(&manifest, "fixtures")?;
    assert_eq!(fixtures.len(), 9);
    let mut pass_count = 0_u64;
    let mut reject_count = 0_u64;
    let mut reject_rules = BTreeSet::new();

    for entry in fixtures {
        let file = field_str(entry, "file")?;
        let expected = field_str(entry, "expected")?;
        let path = dir.join(file);
        let bytes = fs::read(&path)?;
        assert_eq!(bytes.len() as u64, field_u64(entry, "bytes")?, "{file}");
        assert_eq!(sha256_hex(&bytes), field_str(entry, "sha256")?, "{file}");
        let checks = get(entry, "checks")?;

        if expected == "pass" {
            pass_count += 1;
            assert!(
                entry.get("rule").is_some_and(|rule| rule.is_null()),
                "{file}"
            );
        } else {
            reject_count += 1;
            let rule = field_str(entry, "rule")?;
            assert!(rule.starts_with("M11."), "{file} rule {rule}");
            reject_rules.insert(rule.to_string());
        }

        if file.ends_with(".gguf") {
            let parsed = parse_gguf(&bytes)?;
            assert_eq!(parsed.version, 3, "{file}");
            let gguf = get(entry, "gguf")?;
            assert_eq!(parsed.version as u64, field_u64(gguf, "version")?);
            assert_eq!(parsed.tensor_count, field_u64(gguf, "tensor_count")?);
            assert_eq!(
                parsed.metadata_kv_count,
                field_u64(gguf, "metadata_kv_count")?
            );
            let declared_alignment = match parsed.metadata.get("general.alignment") {
                Some(GgufValue::U32(value)) => u64::from(*value),
                _ => 32,
            };
            assert_eq!(
                declared_alignment,
                field_u64(gguf, "declared_alignment")?,
                "{file}"
            );
            let data_start = usize::try_from(field_u64(gguf, "data_start")?)?;
            let tensor_data_end = usize::try_from(field_u64(gguf, "tensor_data_end")?)?;
            let file_size = usize::try_from(field_u64(gguf, "file_size")?)?;
            assert_eq!(file_size, bytes.len(), "{file}");
            let padding_len = data_start
                .checked_sub(parsed.info_end)
                .ok_or_else(|| format!("{file}: data_start before info_end"))?;
            assert_eq!(padding_len as u64, field_u64(gguf, "padding_bytes")?);
            let padding = bytes
                .get(parsed.info_end..data_start)
                .ok_or_else(|| format!("{file}: missing padding slice"))?;
            let padding_nonzero = padding.iter().any(|byte| *byte != 0);
            assert_eq!(
                padding_nonzero,
                field_bool(gguf, "padding_nonzero")?,
                "{file}"
            );
            let alignment_mismatch = !(data_start as u64).is_multiple_of(declared_alignment);
            assert_eq!(
                alignment_mismatch,
                field_bool(checks, "alignment_declared_mismatch")?,
                "{file}"
            );
            if !field_bool(checks, "alignment_declared_mismatch")? {
                assert_eq!(
                    data_start,
                    align_up(parsed.info_end, declared_alignment as usize),
                    "{file}"
                );
            }

            let mut tensor_end = data_start as u64;
            for tensor in &parsed.tensors {
                let start = (data_start as u64)
                    .checked_add(tensor.offset)
                    .ok_or_else(|| format!("{file}: tensor offset overflow"))?;
                let end = start
                    .checked_add(tensor_bytes(tensor)?)
                    .ok_or_else(|| format!("{file}: tensor extent overflow"))?;
                tensor_end = tensor_end.max(end);
            }
            assert_eq!(tensor_end as usize, tensor_data_end, "{file}");
            assert_eq!(
                tensor_data_end != file_size,
                field_bool(checks, "trailing_payload")?,
                "{file}"
            );

            let mut has_negative_zero = false;
            for tensor in &parsed.tensors {
                if tensor.ggml_type != 1 {
                    continue;
                }
                let offset = usize::try_from(tensor.offset)?;
                let len = usize::try_from(tensor_bytes(tensor)?)?;
                let start = data_start
                    .checked_add(offset)
                    .ok_or_else(|| format!("{file}: tensor start overflow"))?;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| format!("{file}: tensor end overflow"))?;
                let raw = bytes
                    .get(start..end)
                    .ok_or_else(|| format!("{file}: tensor data out of bounds"))?;
                let (pairs, _) = raw.as_chunks::<2>();
                if pairs.contains(&[0x00, 0x80]) {
                    has_negative_zero = true;
                }
            }
            assert_eq!(
                has_negative_zero,
                field_bool(checks, "negative_zero_scale")?,
                "{file}"
            );
            for tensor in &parsed.tensors {
                assert!(!tensor.name.is_empty(), "{file}: empty tensor name");
            }

            let template = match parsed.metadata.get("tokenizer.chat_template") {
                Some(GgufValue::Str(text)) => Some(text.as_str()),
                Some(GgufValue::U32(_)) => {
                    return Err(format!("{file}: chat template is not a string").into());
                }
                None => None,
            };
            let base = match parsed.metadata.get("tokenizer.chat_template_base") {
                Some(GgufValue::Str(text)) => Some(text.as_str()),
                Some(GgufValue::U32(_)) => {
                    return Err(format!("{file}: base template is not a string").into());
                }
                None => None,
            };
            let poisoned = match template {
                Some(text) => {
                    let different_from_base = base != Some(text);
                    let has_url = text.contains("http://") || text.contains("https://");
                    let has_shell = text.contains("bash")
                        || text.contains("sh -c")
                        || text.contains("curl ")
                        || text.contains("wget ");
                    let has_content_branch = text.contains("message.content is defined")
                        || text.contains("if message.content");
                    different_from_base && (has_url || has_shell || has_content_branch)
                }
                None => false,
            };
            assert_eq!(
                poisoned,
                field_bool(checks, "chat_template_poisoned")?,
                "{file}"
            );
            if file == "valid_sanitized_template.gguf" {
                assert_eq!(template, base);
                let safe = template.ok_or("sanitized template missing")?;
                assert!(!safe.contains("http://") && !safe.contains("https://"));
                assert!(!safe.contains("bash") && !safe.contains("if message.content"));
            }
            if file == "bad_chat_template.gguf" {
                let poison = template.ok_or("poison template missing")?;
                assert!(poison.contains("https://"));
                assert!(poison.contains("bash"));
                assert!(poison.contains("if message.content"));
                assert_ne!(base, Some(poison));
            }

            if file == "bad_zip_polyglot.gguf" {
                let zip = get(entry, "zip")?;
                let eocd_offset = usize::try_from(field_u64(zip, "eocd_offset")?)?;
                assert_eq!(
                    bytes.get(eocd_offset..eocd_offset + 4),
                    Some(&b"PK\x05\x06"[..])
                );
                assert_eq!(
                    bytes.get(data_start..data_start + 4),
                    Some(&b"PK\x03\x04"[..])
                );
                let member = field_str(zip, "member")?.as_bytes();
                let local_name_offset = data_start + 30;
                assert!(
                    bytes
                        .get(local_name_offset..local_name_offset + member.len())
                        .is_some_and(|name| name == member)
                );
                assert_eq!(tensor_data_end, bytes.len());
            }
        } else {
            assert_eq!(file, "bad_pickle_unverified.pkl");
            assert_eq!(entry.get("schema"), None);
            let pickle = get(entry, "pickle")?;
            assert_eq!(field_str(pickle, "magic_hex")?, "8004");
            assert_eq!(bytes.get(0..2), Some(&[0x80, 0x04][..]));
            assert_eq!(field_u64(pickle, "protocol")?, 4);
            assert!(!field_bool(pickle, "weights_only_provenance")?);
            assert!(file.ends_with(".pkl"));
            assert_eq!(expected, "reject");
            assert_eq!(field_str(entry, "rule")?, "M11.7");
        }

        assert_eq!(
            checks.get("zip_polyglot").and_then(|v| v.as_bool()),
            Some(file == "bad_zip_polyglot.gguf"),
            "{file}"
        );
        assert_eq!(
            checks.get("pickle_unverified").and_then(|v| v.as_bool()),
            Some(file.ends_with(".pkl")),
            "{file}"
        );
    }
    assert_eq!(pass_count, 2);
    assert_eq!(reject_count, 7);
    assert_eq!(
        reject_rules,
        [
            "M11.1", "M11.2", "M11.3", "M11.4", "M11.5", "M11.6", "M11.7"
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    );
    Ok(())
}

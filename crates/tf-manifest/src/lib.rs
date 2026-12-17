//! `tf-manifest` — canonical bencode, hybrid BEP-52 manifests, `M14′` Cauchy
//! parity, `D45` stripe layout, `M11` GGUF gate, and strict path sanitization.
//!
//! W2 exposes the complete standalone library surface used by `tface`:
//! - [`bencode`]: strict canonical BEP-3/BEP-52 bencode codec.
//! - [`merkle`]: BEP-52 16 KiB SHA-256 Merkle trees, piece layers, proofs.
//! - [`packer`]: standalone OpenFace v1.0/v1.1 hybrid v1+v2 torrent packer.
//! - [`parity`]: `M14′` block-transposed Cauchy parity and `D45` layout.
//! - [`gguf_gate`]: `M11` seven-rule structural GGUF v3 gate.
//! - [`path_sanitize`]: strict reject-only relative path validation.
//!
//! The crate root also preserves W0/W2 arithmetic helpers (`D46`, `M23`,
//! `M10′`, `M14′` geometry costs) and re-exports the core API types and
//! functions for convenience.

pub mod bencode;
pub mod gguf_gate;
pub mod merkle;
pub mod packer;
pub mod parity;
pub mod path_sanitize;

pub use bencode::{Error as BencodeError, Value as BencodeValue, decode, encode};
pub use gguf_gate::{
    GateOptions, GateRejection, GgufSummary, Provenance, verify_artifact, verify_gguf_bytes,
};
pub use merkle::{
    BlockProof, Error as MerkleError, FileBlockProof, FileHashes, ProofTarget, compute_file_hashes,
    prove_block, prove_file_block, verify_block_proof, verify_file_block_proof, verify_piece_layer,
};
pub use packer::{
    Entry, Error as PackerError, PackedFile, PackedManifest, PackingProfile, pack_directory,
    pack_entries,
};
pub use parity::{
    CauchyMatrix, FileSpan, ParityError, PiecePlan, StripePlan, cell_offset, encode_cell,
    encode_stripe, parity_piece_root, read_padded_piece, reconstruct_cell, reconstruct_stripe,
    tier_shards, verify_full_dispersion_geometry,
};
pub use path_sanitize::{PathError, sanitize_relative_path, validate_path_set};

/// Crate version compiled from the workspace manifest.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// BEP-52 v2 multihash prefix for SHA-256 (`0x12` code, `0x20` length).
pub const BTMH_PREFIX: &str = "1220";

/// Bytes in one decimal terabyte (`M23`: 1000 GB = 10^12 bytes).
pub const BYTES_PER_DECIMAL_TB: u64 = 1_000_000_000_000;

/// BEP-52 leaf block size in bytes (16 KiB).
pub const LEAF_BYTES: u64 = 16_384;

/// `D46` normalized tiering grain: 16 MiB.
pub const NORM_PIECE_BYTES: u64 = 16 * 1024 * 1024;

/// Minimum admissible piece length `L` (256 KiB).
pub const MIN_PIECE_LENGTH: u64 = 256 * 1024;

/// Maximum admissible piece length `L` (256 MiB, v1.1 ceiling).
pub const MAX_PIECE_LENGTH: u64 = 256 * 1024 * 1024;

/// Probes per round (`M5`, §5.1).
pub const PROBES_PER_ROUND: u64 = 40;

/// Probe deadline in seconds (`D23`).
pub const PROBE_DEADLINE_SECONDS: u64 = 5;

/// Converts a byte count to decimal TB (`M23`: 1000 GB, never 1024 GiB).
#[must_use]
pub fn decimal_tb(bytes: u64) -> f64 {
    bytes as f64 / BYTES_PER_DECIMAL_TB as f64
}

/// Returns the `D46` normalized piece count `P_norm = ceil(total_bytes / 16 MiB)`.
#[must_use]
pub fn p_norm(total_bytes: u64) -> u64 {
    total_bytes.div_ceil(NORM_PIECE_BYTES)
}

/// `D46` normalized placement tier selected from `P_norm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// `<16 GiB` (`P_norm < 1024`): `k=1`, whole archive, 2 slots.
    Small,
    /// `16–64 GiB` (`1024 <= P_norm < 4096`): 4-of-6 systematic, 6 slots.
    Mid,
    /// `>=64 GiB` (`P_norm >= 4096`): 10-of-13 per super-block, 13 slots.
    Large,
}

/// Returns the `D46` tier for a total byte size.
#[must_use]
pub fn tier_for_bytes(total_bytes: u64) -> Tier {
    match p_norm(total_bytes) {
        0..=1023 => Tier::Small,
        1024..=4095 => Tier::Mid,
        _ => Tier::Large,
    }
}

/// Returns the number of 16 KiB blocks per piece `B = L / 16_384`, or `None`
/// when `L` is outside `[256 KiB, 256 MiB]` or not a power of two.
#[must_use]
pub fn blocks_per_piece(piece_length: u64) -> Option<u64> {
    if !(MIN_PIECE_LENGTH..=MAX_PIECE_LENGTH).contains(&piece_length)
        || !piece_length.is_power_of_two()
    {
        return None;
    }
    Some(piece_length / LEAF_BYTES)
}

/// Returns the `M14′` transposed cell size `cell_bytes = 16_384 / B` for an
/// admissible piece length `L`, or `None` when `L` is inadmissible.
#[must_use]
pub fn transposed_cell_bytes(piece_length: u64) -> Option<u64> {
    blocks_per_piece(piece_length).map(|blocks| LEAF_BYTES / blocks)
}

/// Returns the `M10′` probe response size in bytes:
/// `16_384 + 32 * log2(L / 16_384)`, or `None` for an inadmissible `L`.
#[must_use]
pub fn probe_response_bytes(piece_length: u64) -> Option<u64> {
    blocks_per_piece(piece_length)
        .map(|blocks| LEAF_BYTES + 32 * u64::from(blocks.trailing_zeros()))
}

/// Returns the 40-probe round response size in bytes for an admissible `L`.
#[must_use]
pub fn probe_round_bytes(piece_length: u64) -> Option<u64> {
    probe_response_bytes(piece_length).map(|bytes| bytes * PROBES_PER_ROUND)
}

/// Returns the `M14′` parity synthesis cheat floor in Gbps for an admissible
/// `L` and `k`: `40 * k * L * 8 / (5 * 10^9)`.
#[must_use]
pub fn parity_synth_gbps(piece_length: u64, k: u64) -> Option<f64> {
    blocks_per_piece(piece_length)?;
    let total_bits = u128::from(PROBES_PER_ROUND) * u128::from(k) * u128::from(piece_length) * 8;
    Some(total_bits as f64 / (PROBE_DEADLINE_SECONDS as f64 * 1_000_000_000.0))
}

/// Returns the crate version string.
#[must_use]
pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

/// Returns true when `value` is a canonical BEP-52 `btmh`: the `1220` prefix
/// followed by 64 lowercase hexadecimal characters.
#[must_use]
pub fn is_canonical_btmh(value: &str) -> bool {
    value.len() == BTMH_PREFIX.len() + 64
        && value.starts_with(BTMH_PREFIX)
        && value[BTMH_PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{
        BTMH_PREFIX, BYTES_PER_DECIMAL_TB, LEAF_BYTES, MAX_PIECE_LENGTH, MIN_PIECE_LENGTH,
        NORM_PIECE_BYTES, PROBE_DEADLINE_SECONDS, PROBES_PER_ROUND, Tier, blocks_per_piece,
        crate_version, decimal_tb, is_canonical_btmh, p_norm, parity_synth_gbps,
        probe_response_bytes, probe_round_bytes, tier_for_bytes, transposed_cell_bytes,
    };
    use proptest::prelude::*;

    fn assert_close(actual: f64, expected: f64, eps: f64) {
        assert!(
            (actual - expected).abs() <= eps,
            "actual {actual} != expected {expected}"
        );
    }

    #[test]
    fn crate_version_matches_manifest() {
        assert_eq!(crate_version(), "0.0.1");
    }

    #[test]
    fn bep52_v2_prefix_is_sha256_multihash() {
        assert_eq!(BTMH_PREFIX, "1220");
        assert_eq!(BTMH_PREFIX.len(), 4);
    }

    #[test]
    fn canonical_btmh_accepts_exact_lowercase_form() {
        let valid = format!("1220{}", "ab".repeat(32));
        assert!(is_canonical_btmh(&valid));
    }

    #[test]
    fn canonical_btmh_rejects_bad_shape() {
        let valid = format!("1220{}", "ab".repeat(32));
        assert!(!is_canonical_btmh(""));
        assert!(!is_canonical_btmh("1220"));
        assert!(!is_canonical_btmh(&valid[..valid.len() - 1]));
        assert!(!is_canonical_btmh(&format!("{valid}0")));
        assert!(!is_canonical_btmh(&format!("0000{}", "ab".repeat(32))));
        assert!(!is_canonical_btmh(&format!("1220{}", "AB".repeat(32))));
        assert!(!is_canonical_btmh(&format!("1220{}", "g0".repeat(32))));
    }

    #[test]
    fn m23_units_and_decimal_tb() {
        assert_eq!(BYTES_PER_DECIMAL_TB, 1_000_000_000_000);
        assert_eq!(LEAF_BYTES, 16_384);
        assert_eq!(NORM_PIECE_BYTES, 16_777_216);
        assert_eq!(MIN_PIECE_LENGTH, 262_144);
        assert_eq!(MAX_PIECE_LENGTH, 268_435_456);
        assert_eq!(PROBES_PER_ROUND, 40);
        assert_eq!(PROBE_DEADLINE_SECONDS, 5);
        assert_eq!(decimal_tb(0), 0.0);
        assert_eq!(decimal_tb(1_000_000_000_000), 1.0);
        assert_close(decimal_tb(113_750_000_000), 0.11375, 1e-15);
        assert_close(decimal_tb(136_500_000_000_000), 136.5, 1e-12);
    }

    #[test]
    fn d46_p_norm_and_tier_boundaries() {
        assert_eq!(p_norm(0), 0);
        assert_eq!(p_norm(1), 1);
        assert_eq!(p_norm(NORM_PIECE_BYTES), 1);
        assert_eq!(p_norm(NORM_PIECE_BYTES + 1), 2);
        assert_eq!(p_norm(2 * NORM_PIECE_BYTES), 2);
        assert_eq!(tier_for_bytes(0), Tier::Small);
        assert_eq!(tier_for_bytes(1023 * NORM_PIECE_BYTES), Tier::Small);
        assert_eq!(tier_for_bytes(1024 * NORM_PIECE_BYTES), Tier::Mid);
        assert_eq!(tier_for_bytes(4095 * NORM_PIECE_BYTES), Tier::Mid);
        assert_eq!(tier_for_bytes(4096 * NORM_PIECE_BYTES), Tier::Large);
        assert_eq!(tier_for_bytes(u64::MAX), Tier::Large);
    }

    #[test]
    fn m14_piece_geometry_accepts_only_admissible_lengths() {
        assert_eq!(blocks_per_piece(MIN_PIECE_LENGTH), Some(16));
        assert_eq!(blocks_per_piece(1 << 20), Some(64));
        assert_eq!(blocks_per_piece(16 << 20), Some(1024));
        assert_eq!(blocks_per_piece(64 << 20), Some(4096));
        assert_eq!(blocks_per_piece(MAX_PIECE_LENGTH), Some(16_384));
        assert_eq!(blocks_per_piece(512 * 1024), Some(32));
        assert_eq!(blocks_per_piece(0), None);
        assert_eq!(blocks_per_piece(MIN_PIECE_LENGTH - 1), None);
        assert_eq!(blocks_per_piece(MAX_PIECE_LENGTH * 2), None);
        assert_eq!(blocks_per_piece(384 * 1024), None);
        assert_eq!(transposed_cell_bytes(MIN_PIECE_LENGTH), Some(1024));
        assert_eq!(transposed_cell_bytes(1 << 20), Some(256));
        assert_eq!(transposed_cell_bytes(16 << 20), Some(16));
        assert_eq!(transposed_cell_bytes(64 << 20), Some(4));
        assert_eq!(transposed_cell_bytes(MAX_PIECE_LENGTH), Some(1));
        assert_eq!(transposed_cell_bytes(384 * 1024), None);
    }

    #[test]
    fn m10_probe_response_and_synthesis_costs() {
        assert_eq!(probe_response_bytes(MIN_PIECE_LENGTH), Some(16_512));
        assert_eq!(probe_response_bytes(1 << 20), Some(16_576));
        assert_eq!(probe_response_bytes(16 << 20), Some(16_704));
        assert_eq!(probe_response_bytes(64 << 20), Some(16_768));
        assert_eq!(probe_response_bytes(MAX_PIECE_LENGTH), Some(16_832));
        assert_eq!(probe_response_bytes(384 * 1024), None);
        assert_eq!(probe_round_bytes(16 << 20), Some(668_160));
        assert_eq!(probe_round_bytes(384 * 1024), None);
        let Some(gbps) = parity_synth_gbps(16 << 20, 10) else {
            panic!("16 MiB, k=10 is admissible");
        };
        assert_close(gbps, 10.737_418_24, 1e-9);
        assert_eq!(parity_synth_gbps(384 * 1024, 10), None);
        let Some(zero) = parity_synth_gbps(16 << 20, 0) else {
            panic!("16 MiB, k=0 is admissible");
        };
        assert_eq!(zero, 0.0);
    }

    proptest! {
        #[test]
        fn canonical_btmh_never_panics_on_arbitrary_text(text in any::<String>()) {
            let _ = is_canonical_btmh(&text);
        }

        #[test]
        fn canonical_btmh_accepts_every_hex_tail(tail in "[0-9a-f]{64}") {
            let candidate = format!("1220{}", tail);
            prop_assert!(is_canonical_btmh(&candidate));
        }

        #[test]
        fn p_norm_covers_every_positive_byte_count(chunk in 1u64..=64, rem in 0u64..16_777_216) {
            let bytes = chunk.saturating_mul(NORM_PIECE_BYTES).saturating_add(rem);
            let expected = bytes / NORM_PIECE_BYTES + u64::from(rem != 0);
            prop_assert_eq!(p_norm(bytes), expected);
        }
    }
}

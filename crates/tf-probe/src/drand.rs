//! drand quicknet round parsing and challenge seed derivation (`D18`, `M5`).
//!
//! Quicknet is the unchained 3-second BLS beacon. The challenge seed for round
//! `r` is `SHA-256(signature_r)` over the raw 48-byte signature, with round
//! time `genesis + (r - 1) * period`.

use sha2::{Digest, Sha256};
use std::fmt;

/// Quicknet chain hash (hex, lowercase).
pub const QUICKNET_CHAIN_HASH: &str =
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971";

/// Quicknet genesis time in Unix seconds.
pub const QUICKNET_GENESIS_TIME: u64 = 1_692_803_367;

/// Quicknet round period in seconds.
pub const QUICKNET_PERIOD_SECONDS: u64 = 3;

/// Raw BLS signature length in bytes.
pub const QUICKNET_SIG_LEN: usize = 48;

/// Parsed drand quicknet beacon round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrandBeacon {
    /// Round number.
    pub round: u64,
    /// Raw 48-byte BLS signature for this round.
    pub signature: [u8; QUICKNET_SIG_LEN],
}

/// Error returned by drand parsing, round-time, or seed operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrandError {
    /// The signature hex does not encode exactly 48 bytes.
    InvalidSignatureLength,
    /// The signature hex contains a non-hex ASCII byte.
    InvalidSignatureHex,
    /// Round zero does not have a Quicknet round time.
    RoundZero,
    /// The round-time calculation overflowed `u64`.
    RoundTimeOverflow,
}

impl fmt::Display for DrandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for DrandError {}

impl DrandBeacon {
    /// Parses a beacon round from a 96-character hex signature.
    ///
    /// Hex digits may be lowercase or uppercase. Round validation happens in
    /// [`round_time`].
    pub fn from_hex(round: u64, sig_hex: &str) -> Result<Self, DrandError> {
        let bytes = sig_hex.as_bytes();
        if bytes.len() != QUICKNET_SIG_LEN * 2 {
            return Err(DrandError::InvalidSignatureLength);
        }
        let mut signature = [0_u8; QUICKNET_SIG_LEN];
        for (output, pair) in signature.iter_mut().zip(bytes.as_chunks::<2>().0) {
            let high = nibble(pair[0]).ok_or(DrandError::InvalidSignatureHex)?;
            let low = nibble(pair[1]).ok_or(DrandError::InvalidSignatureHex)?;
            *output = (high << 4) + low;
        }
        Ok(Self { round, signature })
    }
}

/// Computes the Unix timestamp for a non-zero Quicknet round.
pub fn round_time(round: u64) -> Result<u64, DrandError> {
    let offset = round.checked_sub(1).ok_or(DrandError::RoundZero)?;
    let seconds = offset
        .checked_mul(QUICKNET_PERIOD_SECONDS)
        .ok_or(DrandError::RoundTimeOverflow)?;
    QUICKNET_GENESIS_TIME
        .checked_add(seconds)
        .ok_or(DrandError::RoundTimeOverflow)
}

/// Derives the challenge seed `SHA-256(signature)` from a raw 48-byte signature.
#[must_use]
pub fn derive_seed(signature: &[u8; QUICKNET_SIG_LEN]) -> [u8; 32] {
    let digest = Sha256::digest(signature);
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&digest);
    seed
}

fn nibble(byte: u8) -> Option<u8> {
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
        DrandBeacon, DrandError, QUICKNET_CHAIN_HASH, QUICKNET_GENESIS_TIME,
        QUICKNET_PERIOD_SECONDS, QUICKNET_SIG_LEN, derive_seed, round_time,
    };
    use serde_json::Value;
    use std::{error::Error, fs, path::Path};

    const SIGNATURE_HEX: &str = "b389ee950d02e062419be63c5c71aecc7b2751edb81743927488bc74738af69e84d9d13b4b87e09e39ec97ec35f98968";
    const SEED_HEX: &str = "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, Box<dyn Error>> {
        value
            .get(key)
            .ok_or_else(|| format!("missing {key}").into())
    }

    fn field_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
        field(value, key)?
            .as_str()
            .ok_or_else(|| format!("non-string {key}").into())
    }

    fn field_u64(value: &Value, key: &str) -> Result<u64, Box<dyn Error>> {
        field(value, key)?
            .as_u64()
            .ok_or_else(|| format!("non-u64 {key}").into())
    }

    #[test]
    fn round_100000_matches_vector_bytes_and_constants() -> Result<(), Box<dyn Error>> {
        let beacon = DrandBeacon::from_hex(100_000, SIGNATURE_HEX)?;
        assert_eq!(beacon.round, 100_000);
        assert_eq!(beacon.signature.len(), QUICKNET_SIG_LEN);
        assert_eq!(QUICKNET_GENESIS_TIME, 1_692_803_367);
        assert_eq!(QUICKNET_PERIOD_SECONDS, 3);
        assert_eq!(round_time(1)?, QUICKNET_GENESIS_TIME);
        assert_eq!(round_time(2)?, QUICKNET_GENESIS_TIME + 3);
        assert_eq!(round_time(100_000)?, 1_693_103_364);
        let seed = derive_seed(&beacon.signature);
        assert_eq!(hex(&seed), SEED_HEX);

        let uppercase = DrandBeacon::from_hex(100_000, &SIGNATURE_HEX.to_uppercase())?;
        assert_eq!(uppercase, beacon);

        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/vectors/wire/drand-quicknet-round-100000.json");
        if let Ok(bytes) = fs::read(path) {
            let vector: Value = serde_json::from_slice(&bytes)?;
            let vector_beacon = field(&vector, "beacon")?;
            assert_eq!(field_str(vector_beacon, "chain_hash")?, QUICKNET_CHAIN_HASH);
            assert_eq!(field_str(vector_beacon, "beacon_id")?, "quicknet");
            assert_eq!(field_u64(vector_beacon, "period_seconds")?, 3);
            assert_eq!(
                field_u64(vector_beacon, "genesis_time")?,
                QUICKNET_GENESIS_TIME
            );
            assert_eq!(field_u64(vector_beacon, "round")?, 100_000);
            assert_eq!(
                field_u64(vector_beacon, "round_time")?,
                round_time(100_000)?
            );
            let signature_hex = field_str(vector_beacon, "signature_hex")?;
            let parsed = DrandBeacon::from_hex(100_000, signature_hex)?;
            assert_eq!(parsed.signature, beacon.signature);
            let vector_seed = field_str(&vector, "seed_sha256_hex")?;
            assert_eq!(vector_seed, SEED_HEX);
            assert_eq!(field_str(vector_beacon, "randomness_hex")?, vector_seed);
            assert_eq!(hex(&derive_seed(&parsed.signature)), vector_seed);
        }
        Ok(())
    }

    #[test]
    fn from_hex_rejects_bad_lengths_and_non_hex_digits() {
        assert_eq!(
            DrandBeacon::from_hex(1, ""),
            Err(DrandError::InvalidSignatureLength)
        );
        assert_eq!(
            DrandBeacon::from_hex(1, &"0".repeat(95)),
            Err(DrandError::InvalidSignatureLength)
        );
        assert_eq!(
            DrandBeacon::from_hex(1, &"0".repeat(97)),
            Err(DrandError::InvalidSignatureLength)
        );
        assert_eq!(
            DrandBeacon::from_hex(1, &format!("g{}", "0".repeat(95))),
            Err(DrandError::InvalidSignatureHex)
        );
        assert_eq!(
            DrandBeacon::from_hex(1, &format!("0g{}", "0".repeat(94))),
            Err(DrandError::InvalidSignatureHex)
        );
        let digits = format!(
            "{}{}{}{}",
            "0".repeat(24),
            "9".repeat(24),
            "aF".repeat(12),
            "f".repeat(24)
        );
        let parsed = DrandBeacon::from_hex(7, &digits);
        assert!(parsed.is_ok());
        if let Ok(beacon) = parsed {
            assert_eq!(beacon.signature[0], 0x00);
            assert_eq!(beacon.signature[11], 0x00);
            assert_eq!(beacon.signature[12], 0x99);
            assert_eq!(beacon.signature[23], 0x99);
            assert_eq!(beacon.signature[24], 0xAF);
            assert_eq!(beacon.signature[35], 0xAF);
            assert_eq!(beacon.signature[36], 0xFF);
            assert_eq!(beacon.signature[47], 0xFF);
        }
    }

    #[test]
    fn round_time_rejects_zero_and_overflow() {
        assert_eq!(round_time(0), Err(DrandError::RoundZero));
        assert_eq!(round_time(u64::MAX), Err(DrandError::RoundTimeOverflow));
        assert_eq!(DrandError::RoundZero.to_string(), "RoundZero");
        let _: &dyn std::error::Error = &DrandError::RoundTimeOverflow;
        assert_eq!(
            DrandError::InvalidSignatureLength.to_string(),
            "InvalidSignatureLength"
        );
        assert_eq!(
            DrandError::InvalidSignatureHex.to_string(),
            "InvalidSignatureHex"
        );
    }

    #[test]
    fn derive_seed_changes_when_signature_changes() {
        let mut signature = [0_u8; QUICKNET_SIG_LEN];
        let empty = derive_seed(&signature);
        signature[47] = 1;
        assert_ne!(derive_seed(&signature), empty);
        let beacon = DrandBeacon::from_hex(0, &"0".repeat(96));
        assert!(beacon.is_ok());
    }
}

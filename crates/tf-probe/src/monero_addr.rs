//! Pure-std Monero subaddress decoding and validation (`M8`).
//!
//! The module implements the CryptoNote block-Base58 codec and Keccak-256
//! without external crates or unsafe code. Subaddress payloads are 69 bytes
//! (`network || spend_pubkey || view_pubkey || checksum`) encoded as eight
//! 8-byte/11-character blocks plus one 5-byte/7-character tail (95 chars).

use std::fmt;

/// Decoded Monero address length in bytes (1 network + 64 keys + 4 checksum).
pub const ADDRESS_BYTES_LEN: usize = 69;

/// Encoded Monero address length in base58 characters.
pub const ADDRESS_ENCODED_LEN: usize = 95;

const CHECKSUM_BYTES: usize = 4;
const PAYLOAD_BYTES: usize = 65;
const BASE58_BLOCK_CHARS: usize = 11;
const BASE58_FULL_BYTES: usize = 8;
const BASE58_TAIL_BYTES: usize = 5;
const KECCAK_RATE_BYTES: usize = 136;
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

/// Monero network selected for address validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneroNetwork {
    /// Mainnet subaddress prefix byte `42`.
    Mainnet,
    /// Stagenet subaddress prefix byte `36`.
    Stagenet,
    /// Testnet subaddress prefix byte `63`.
    Testnet,
}

impl MoneroNetwork {
    /// Returns the exact CryptoNote subaddress network prefix byte.
    #[must_use]
    pub const fn subaddress_prefix(self) -> u8 {
        match self {
            Self::Mainnet => 42,
            Self::Stagenet => 36,
            Self::Testnet => 63,
        }
    }
}

/// Error returned by Monero base58 decoding, Keccak checksum, or network checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneroAddressError {
    /// The address or payload is empty.
    Empty,
    /// The address is not exactly 95 base58 characters.
    InvalidLength,
    /// A character is outside the CryptoNote base58 alphabet.
    InvalidBase58,
    /// A base58 block overflows its fixed 8-byte or 5-byte field.
    Base58Overflow,
    /// The Keccak-256 checksum does not match the payload.
    InvalidChecksum,
    /// The network byte is not the requested network's subaddress prefix.
    WrongNetwork,
}

impl fmt::Display for MoneroAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for MoneroAddressError {}

/// Computes Keccak-256 (padding byte `0x01`, not SHA3-256's `0x06`).
#[must_use]
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0_u64; 25];
    let (blocks, remaining) = data.as_chunks::<KECCAK_RATE_BYTES>();
    for block in blocks {
        xor_rate(&mut state, block);
        keccak_f1600(&mut state);
    }
    let mut final_block = [0_u8; KECCAK_RATE_BYTES];
    final_block[..remaining.len()].copy_from_slice(remaining);
    final_block[remaining.len()] = 0x01;
    final_block[KECCAK_RATE_BYTES - 1] |= 0x80;
    xor_rate(&mut state, &final_block);
    keccak_f1600(&mut state);
    state_to_digest(&state)
}

fn xor_rate(state: &mut [u64; 25], block: &[u8]) {
    for (index, &byte) in block.iter().enumerate() {
        state[index / 8] ^= u64::from(byte) << ((index % 8) * 8);
    }
}

fn state_to_digest(state: &[u64; 25]) -> [u8; 32] {
    let mut digest = [0_u8; 32];
    for (lane_index, lane) in state.iter().take(4).enumerate() {
        digest[lane_index * 8..(lane_index + 1) * 8].copy_from_slice(&lane.to_le_bytes());
    }
    digest
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for &constant in &ROUND_CONSTANTS {
        keccak_theta(state);
        keccak_rho_pi(state);
        keccak_chi(state);
        state[0] ^= constant;
    }
}

fn keccak_theta(state: &mut [u64; 25]) {
    let mut columns = [0_u64; 5];
    for x in 0..5 {
        columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    let mut delta = [0_u64; 5];
    for x in 0..5 {
        delta[x] = columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
    }
    for y in 0..5 {
        for x in 0..5 {
            state[x + 5 * y] ^= delta[x];
        }
    }
}

fn keccak_rho_pi(state: &mut [u64; 25]) {
    let mut permuted = [0_u64; 25];
    for y in 0..5 {
        for x in 0..5 {
            let source = x + 5 * y;
            let target = y + 5 * ((2 * x + 3 * y) % 5);
            permuted[target] = state[source].rotate_left(ROTATION[source]);
        }
    }
    *state = permuted;
}

fn keccak_chi(state: &mut [u64; 25]) {
    for y in 0..5 {
        let base = 5 * y;
        let row = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
            state[base + 4],
        ];
        for x in 0..5 {
            state[base + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
        }
    }
}

fn base58_digit(byte: u8) -> Option<u128> {
    BASE58_ALPHABET
        .iter()
        .position(|&item| item == byte)
        .map(|index| index as u128)
}

fn decode_base58_block(block: &[u8], width: usize) -> Result<u64, MoneroAddressError> {
    let mut value = 0_u128;
    for &byte in block {
        let digit = base58_digit(byte).ok_or(MoneroAddressError::InvalidBase58)?;
        value = value * 58 + digit;
    }
    let max = (1_u128 << (width * 8)) - 1;
    if value > max {
        return Err(MoneroAddressError::Base58Overflow);
    }
    Ok(value as u64)
}

/// Decodes a 95-character CryptoNote block-Base58 Monero address.
///
/// Eight 11-character blocks decode to eight big-endian 8-byte chunks and the
/// final 7-character block decodes to a big-endian 5-byte tail.
pub fn decode_base58_address(encoded: &str) -> Result<[u8; ADDRESS_BYTES_LEN], MoneroAddressError> {
    let bytes = encoded.as_bytes();
    if bytes.len() != ADDRESS_ENCODED_LEN {
        return Err(MoneroAddressError::InvalidLength);
    }
    let full_len = 8 * BASE58_BLOCK_CHARS;
    let (full, tail) = bytes.split_at(full_len);
    let mut decoded = [0_u8; ADDRESS_BYTES_LEN];
    for (block_index, block) in full.as_chunks::<BASE58_BLOCK_CHARS>().0.iter().enumerate() {
        let block_bytes = decode_base58_block(block, BASE58_FULL_BYTES)?.to_be_bytes();
        decoded[block_index * BASE58_FULL_BYTES..(block_index + 1) * BASE58_FULL_BYTES]
            .copy_from_slice(&block_bytes);
    }
    let tail_bytes = decode_base58_block(tail, BASE58_TAIL_BYTES)?.to_be_bytes();
    decoded[64..ADDRESS_BYTES_LEN].copy_from_slice(&tail_bytes[3..]);
    Ok(decoded)
}

/// Validates a Monero subaddress for the requested network.
///
/// The input may carry an exact lowercase `monero:` URI prefix. Standard and
/// integrated address prefixes, wrong networks, malformed base58, overflow,
/// whitespace, case-folded variants, and bad checksums are rejected.
pub fn validate_subaddress(
    address: &str,
    network: MoneroNetwork,
) -> Result<(), MoneroAddressError> {
    let payload = match address.strip_prefix("monero:") {
        Some(rest) => rest,
        None => address,
    };
    if payload.is_empty() {
        return Err(MoneroAddressError::Empty);
    }
    let decoded = decode_base58_address(payload)?;
    verify_address_checksum(&decoded)?;
    if decoded[0] != network.subaddress_prefix() {
        return Err(MoneroAddressError::WrongNetwork);
    }
    Ok(())
}

fn verify_address_checksum(decoded: &[u8; ADDRESS_BYTES_LEN]) -> Result<(), MoneroAddressError> {
    let digest = keccak256(&decoded[..PAYLOAD_BYTES]);
    if digest[..CHECKSUM_BYTES] != decoded[PAYLOAD_BYTES..ADDRESS_BYTES_LEN] {
        return Err(MoneroAddressError::InvalidChecksum);
    }
    Ok(())
}

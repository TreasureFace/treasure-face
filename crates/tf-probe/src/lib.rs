//! `tf-probe` — drand Quicknet challenge derivation, deterministic probe
//! scheduling, bounded TCP probing, and verified payout settlement.
//!
//! The crate implements the W3 probe pipeline end to end:
//! - [`drand`] parses Quicknet beacons and derives `SHA-256(signature)` seeds.
//! - [`schedule`] expands archive files into real pieces, derives deterministic
//!   40-challenge sweep/spot rounds, and enforces M21/D38 monthly byte budgets.
//! - [`wire`] encodes bounded length-prefixed probe request and response frames.
//! - [`ratelimit`] provides stateless RETRY source validation and per-IP token
//!   buckets.
//! - [`transport`] runs the standalone loopback/TCP probe server and parallel
//!   40-challenge client with a strict 5 second deadline.
//! - [`transcript`] signs and verifies immutable `kind:2032` attestations.
//! - [`claim`] verifies BIP-340 Schnorr `kind:32031` claims without any
//!   unverified payout-address construction path.
//! - [`payment`] builds constrained integer micro-USD quarterly payments.
//! - [`monero_addr`] validates CryptoNote base58 Monero subaddresses.
//! - [`monero`] converts and builds fail-closed 15-payee wallet-RPC transfers.
//!
//! Core types and entry points are re-exported at the crate root for downstream
//! callers; module paths remain available for full access to constants and
//! lower-level helpers.

pub mod claim;
pub mod drand;
pub mod monero;
pub mod monero_addr;
pub mod payment;
pub mod ratelimit;
pub mod schedule;
pub mod transcript;
pub mod transport;
pub mod wire;

pub use claim::{
    CLAIM_KIND, ClaimError, ClaimEvent, M19_BUCKET_ROUNDS, PayoutAddress, PayoutRail, RailError,
    VerifiedClaim, funded_through_bucket, parse_rate_micro_usd, verify_claim,
};
pub use drand::{
    DrandBeacon, DrandError, QUICKNET_CHAIN_HASH, QUICKNET_GENESIS_TIME, QUICKNET_PERIOD_SECONDS,
    QUICKNET_SIG_LEN, derive_seed, round_time,
};
pub use monero::{
    DEFAULT_RPC_TIMEOUT, MAX_RPC_RESPONSE_BYTES, MoneroError, PICONERO_PER_XMR, TransferConfig,
    TransferResponse, build_transfer_requests, execute_transfer_requests, fee_drag_bps,
    micro_usd_to_piconero, parse_http_response, parse_rpc_transfer_result, parse_transfer_response,
    send_transfer_request,
};
pub use monero_addr::{
    ADDRESS_BYTES_LEN, ADDRESS_ENCODED_LEN, MoneroAddressError, MoneroNetwork,
    decode_base58_address, keccak256, validate_subaddress,
};
pub use payment::{
    BYTES_PER_DECIMAL_TB, ClaimFacts, MAX_PAYEES_PER_TX, MICRO_USD_PER_USD, MIN_OUTPUT_MICROUSD,
    MONTHS_PER_QUARTER, MaintainerRegistry, PROTOCOL_FEE_BPS, PaymentBatch, PaymentError,
    PaymentOutput, PaymentTransaction, PreflightReport, QuorumRequirement, SponsorPolicy,
    SubMinimumPolicy, assert_m20_disjoint, build_payment_batch,
    build_payment_batch_with_maintainers, filter_unfunded_claims, preflight_pilot,
    quarterly_payout_micro_usd, select_lottery_winner,
};
pub use ratelimit::{
    BucketConfig, DEFAULT_BUCKET_CAPACITY, DEFAULT_MAX_TRACKED_IPS, DEFAULT_REFILL_INTERVAL_MS,
    DEFAULT_RETRY_BUCKET_MS, DEFAULT_RETRY_VALIDITY_MS, MAX_RETRY_WINDOW_BUCKETS,
    RETRY_TOKEN_BYTES, RateLimitError, RetryConfig, TokenBucketLimiter,
};
pub use schedule::{
    BudgetTracker, Challenge, ChallengeKind, MAX_ARCHIVE_MONTHLY_BYTES, PieceSpec, ScheduleError,
    ScheduleState, hybrid_monthly_bytes, pieces_from_files,
};
pub use transcript::{
    ATTESTATION_CHALLENGES, ATTESTATION_KIND, ATTESTATION_SCHEMA, AttestationError,
    AttestationEvent, TranscriptChallenge, TranscriptContent, VerifiedAttestation,
    build_attestation_event, verify_attestation_event,
};
pub use transport::{
    ClientConfig, DEFAULT_PROBE_TIMEOUT, DEFAULT_SERVER_READ_TIMEOUT, DEFAULT_SERVER_WRITE_TIMEOUT,
    ProbeExpectation, ProbeResponder, ProbeResult, ProbeServer, ProbeTask, RoundResult,
    ServerConfig, TransportError, run_probe_round,
};
pub use wire::{
    MAX_BLOCK_BYTES, MAX_BRANCH_HASHES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, ProbeRequest,
    ProbeResponse, ResponseStatus, WIRE_VERSION, WireError, decode_probe_request,
    decode_probe_response, encode_probe_request, encode_probe_response, read_probe_request,
    read_probe_response, write_probe_request, write_probe_response,
};

/// Crate version compiled from the workspace manifest.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the crate version string.
#[must_use]
pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::crate_version;

    #[test]
    fn crate_version_matches_manifest() {
        assert_eq!(crate_version(), "0.0.1");
    }
}

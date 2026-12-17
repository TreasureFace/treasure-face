//! Stateless RETRY source-validation tokens and bounded per-IP token buckets.
//!
//! Retry tokens are full SHA-256 keyed digests binding the secret key, peer
//! IP address, time bucket, and request nonce. Validation checks candidate
//! buckets within a configurable validity window using constant-time digest
//! comparison and keeps no state. Per-IP token buckets are held in a bounded
//! `BTreeMap` keyed by `IpAddr`; new addresses are rejected when the table is
//! full so spoofed source addresses cannot grow memory without bound.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

/// Retry token digest length in bytes.
pub const RETRY_TOKEN_BYTES: usize = 32;

/// Default RETRY token time-bucket width in milliseconds.
pub const DEFAULT_RETRY_BUCKET_MS: u64 = 1_000;

/// Default RETRY token validity window in milliseconds.
pub const DEFAULT_RETRY_VALIDITY_MS: u64 = 10_000;

/// Maximum RETRY validity window in buckets, bounding verification work.
pub const MAX_RETRY_WINDOW_BUCKETS: u64 = 1_024;

/// Default per-IP bucket capacity.
pub const DEFAULT_BUCKET_CAPACITY: u64 = 256;

/// Default per-IP refill interval in milliseconds.
pub const DEFAULT_REFILL_INTERVAL_MS: u64 = 1;

/// Default maximum tracked IP addresses per limiter.
pub const DEFAULT_MAX_TRACKED_IPS: usize = 4_096;

/// Error returned by rate-limit configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitError {
    /// A duration, capacity, or table bound is zero or otherwise invalid.
    InvalidConfig,
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for RateLimitError {}

/// Stateless RETRY source-validation token configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryConfig {
    key: [u8; 32],
    bucket_ms: u64,
    validity_ms: u64,
}

impl RetryConfig {
    /// Creates a validated retry-token configuration.
    ///
    /// `bucket_ms` must be positive and `validity_ms` must be at least one
    /// bucket wide.
    pub fn new(key: [u8; 32], bucket_ms: u64, validity_ms: u64) -> Result<Self, RateLimitError> {
        let max_validity = bucket_ms.saturating_mul(MAX_RETRY_WINDOW_BUCKETS);
        if bucket_ms == 0 || validity_ms < bucket_ms || validity_ms > max_validity {
            return Err(RateLimitError::InvalidConfig);
        }
        Ok(Self {
            key,
            bucket_ms,
            validity_ms,
        })
    }

    /// Creates a configuration with default bucket and validity durations.
    #[must_use]
    pub fn with_defaults(key: [u8; 32]) -> Self {
        Self {
            key,
            bucket_ms: DEFAULT_RETRY_BUCKET_MS,
            validity_ms: DEFAULT_RETRY_VALIDITY_MS,
        }
    }

    /// Returns the configured time-bucket width in milliseconds.
    #[must_use]
    pub fn bucket_ms(&self) -> u64 {
        self.bucket_ms
    }

    /// Returns the configured validity window in milliseconds.
    #[must_use]
    pub fn validity_ms(&self) -> u64 {
        self.validity_ms
    }

    /// Issues a stateless 32-byte token bound to peer, time bucket, and nonce.
    #[must_use]
    pub fn issue(&self, peer: IpAddr, now_ms: u64, nonce: u64) -> [u8; RETRY_TOKEN_BYTES] {
        retry_digest(&self.key, peer, now_ms / self.bucket_ms, nonce)
    }

    /// Verifies a token for `peer`, `now_ms`, and `nonce` in constant time.
    ///
    /// The token is accepted when its bucket is within the configured validity
    /// window (including the current bucket) and the MAC matches exactly.
    #[must_use]
    pub fn verify(
        &self,
        peer: IpAddr,
        now_ms: u64,
        nonce: u64,
        token: &[u8; RETRY_TOKEN_BYTES],
    ) -> bool {
        let current_bucket = now_ms / self.bucket_ms;
        let lower_ms = now_ms.saturating_sub(self.validity_ms);
        let oldest_bucket = lower_ms.div_ceil(self.bucket_ms);
        let span = current_bucket
            .saturating_sub(oldest_bucket)
            .min(MAX_RETRY_WINDOW_BUCKETS);
        let start = current_bucket.saturating_sub(span);
        let mut matched = 0_u8;
        for offset in 0..=span {
            let bucket = start.saturating_add(offset);
            let expected = retry_digest(&self.key, peer, bucket, nonce);
            matched |= u8::from(constant_time_eq(token, &expected));
        }
        matched != 0
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self::with_defaults([0; 32])
    }
}

/// Per-IP token-bucket configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketConfig {
    /// Maximum tokens held by one IP bucket.
    pub capacity: u64,
    /// Milliseconds needed to refill one token.
    pub refill_interval_ms: u64,
    /// Maximum number of IP entries tracked simultaneously.
    pub max_ips: usize,
}

impl BucketConfig {
    /// Creates a validated token-bucket configuration.
    pub fn new(
        capacity: u64,
        refill_interval_ms: u64,
        max_ips: usize,
    ) -> Result<Self, RateLimitError> {
        let config = Self {
            capacity,
            refill_interval_ms,
            max_ips,
        };
        validate_bucket_config(&config)?;
        Ok(config)
    }
}

impl Default for BucketConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_BUCKET_CAPACITY,
            refill_interval_ms: DEFAULT_REFILL_INTERVAL_MS,
            max_ips: DEFAULT_MAX_TRACKED_IPS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BucketState {
    tokens: u64,
    last_refill_ms: u64,
}

/// Bounded per-IP token bucket with deterministic clock input.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenBucketLimiter {
    config: BucketConfig,
    buckets: BTreeMap<IpAddr, BucketState>,
}

impl TokenBucketLimiter {
    /// Creates a bounded limiter from validated configuration.
    pub fn new(config: BucketConfig) -> Result<Self, RateLimitError> {
        validate_bucket_config(&config)?;
        Ok(Self {
            config,
            buckets: BTreeMap::new(),
        })
    }

    /// Returns the number of tracked IP addresses.
    #[must_use]
    pub fn tracked_ips(&self) -> usize {
        self.buckets.len()
    }

    /// Consumes one token for `peer` at `now_ms`, or returns `false`.
    ///
    /// A new address is rejected without insertion once `max_ips` is full.
    pub fn allow(&mut self, peer: IpAddr, now_ms: u64) -> bool {
        let config = self.config;
        if let Some(bucket) = self.buckets.get_mut(&peer) {
            refill_bucket(bucket, &config, now_ms);
            if bucket.tokens == 0 {
                return false;
            }
            bucket.tokens -= 1;
            return true;
        }
        if self.buckets.len() >= config.max_ips {
            return false;
        }
        self.buckets.insert(
            peer,
            BucketState {
                tokens: config.capacity - 1,
                last_refill_ms: now_ms,
            },
        );
        true
    }
}

fn validate_bucket_config(config: &BucketConfig) -> Result<(), RateLimitError> {
    if config.capacity == 0 || config.refill_interval_ms == 0 || config.max_ips == 0 {
        Err(RateLimitError::InvalidConfig)
    } else {
        Ok(())
    }
}

fn refill_bucket(bucket: &mut BucketState, config: &BucketConfig, now_ms: u64) {
    let elapsed = now_ms.saturating_sub(bucket.last_refill_ms);
    let intervals = elapsed / config.refill_interval_ms;
    if intervals == 0 {
        return;
    }
    bucket.tokens = bucket.tokens.saturating_add(intervals).min(config.capacity);
    bucket.last_refill_ms = bucket
        .last_refill_ms
        .saturating_add(intervals.saturating_mul(config.refill_interval_ms));
}

fn retry_digest(key: &[u8; 32], peer: IpAddr, bucket: u64, nonce: u64) -> [u8; RETRY_TOKEN_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    match peer {
        IpAddr::V4(address) => {
            hasher.update([4_u8]);
            hasher.update(address.octets());
        }
        IpAddr::V6(address) => {
            hasher.update([6_u8]);
            hasher.update(address.octets());
        }
    }
    hasher.update(bucket.to_be_bytes());
    hasher.update(nonce.to_be_bytes());
    let digest = hasher.finalize();
    let mut token = [0_u8; RETRY_TOKEN_BYTES];
    token.copy_from_slice(&digest);
    token
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left_byte, right_byte) in left.iter().zip(right) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::{
        BucketConfig, DEFAULT_BUCKET_CAPACITY, DEFAULT_MAX_TRACKED_IPS, DEFAULT_REFILL_INTERVAL_MS,
        DEFAULT_RETRY_BUCKET_MS, DEFAULT_RETRY_VALIDITY_MS, MAX_RETRY_WINDOW_BUCKETS,
        RETRY_TOKEN_BYTES, RateLimitError, RetryConfig, TokenBucketLimiter, constant_time_eq,
    };
    use proptest::prelude::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn peer_v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn peer_v6() -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
    }

    #[test]
    fn retry_tokens_bind_key_peer_bucket_and_nonce() -> Result<(), RateLimitError> {
        let key = [0x42; 32];
        let config = RetryConfig::new(key, 1_000, 3_000)?;
        assert_eq!(config.bucket_ms(), 1_000);
        assert_eq!(config.validity_ms(), 3_000);
        assert_eq!(RetryConfig::default().bucket_ms(), DEFAULT_RETRY_BUCKET_MS);
        assert_eq!(
            RetryConfig::default().validity_ms(),
            DEFAULT_RETRY_VALIDITY_MS
        );
        assert_eq!(
            RetryConfig::with_defaults(key).bucket_ms(),
            DEFAULT_RETRY_BUCKET_MS
        );
        let peer = peer_v4(7);
        let token = config.issue(peer, 500, 99);
        assert_eq!(token.len(), RETRY_TOKEN_BYTES);
        assert_eq!(config.issue(peer, 999, 99), token);
        assert_ne!(config.issue(peer, 1_000, 99), token);
        assert_ne!(config.issue(peer, 500, 100), token);
        assert_ne!(config.issue(peer_v4(8), 500, 99), token);
        assert_ne!(config.issue(peer_v6(), 500, 99), token);
        let other_key = RetryConfig::new([0x43; 32], 1_000, 3_000)?;
        assert_ne!(other_key.issue(peer, 500, 99), token);

        assert!(config.verify(peer, 500, 99, &token));
        assert!(config.verify(peer, 3_000, 99, &token));
        assert!(!config.verify(peer, 3_001, 99, &token));
        assert!(!config.verify(peer, 500, 100, &token));
        assert!(!config.verify(peer_v4(8), 500, 99, &token));
        assert!(!config.verify(peer_v6(), 500, 99, &token));
        assert!(!other_key.verify(peer, 500, 99, &token));
        let future = config.issue(peer, 5_000, 99);
        assert!(!config.verify(peer, 500, 99, &future));

        let late_issued = config.issue(peer, 1_500, 7);
        assert!(config.verify(peer, 4_000, 7, &late_issued));
        assert!(!config.verify(peer, 4_001, 7, &late_issued));
        let late_issued_later = config.issue(peer, 4_000, 7);
        assert!(config.verify(peer, 4_000, 7, &late_issued_later));
        Ok(())
    }

    #[test]
    fn retry_token_verification_rejects_tampering_and_handles_extremes()
    -> Result<(), RateLimitError> {
        let config = RetryConfig::new([0x11; 32], 1_000, 3_000)?;
        let peer = peer_v4(1);
        let token = config.issue(peer, 10_000, 5);
        for index in [0_usize, 15, 31] {
            let mut tampered = token;
            tampered[index] ^= 0x01;
            assert!(!config.verify(peer, 10_000, 5, &tampered));
        }
        let max_config = RetryConfig::new([0; 32], 1, 1)?;
        let max_token = max_config.issue(peer, u64::MAX, u64::MAX);
        assert!(max_config.verify(peer, u64::MAX, u64::MAX, &max_token));
        assert!(!max_config.verify(peer, 0, u64::MAX, &max_token));
        assert!(config.issue(peer_v6(), u64::MAX, u64::MAX).len() == 32);
        assert_eq!(
            RetryConfig::new([0; 32], 0, 0),
            Err(RateLimitError::InvalidConfig)
        );
        assert_eq!(
            RetryConfig::new([0; 32], 2_000, 1_999),
            Err(RateLimitError::InvalidConfig)
        );
        assert!(RetryConfig::new([0; 32], 1, MAX_RETRY_WINDOW_BUCKETS).is_ok());
        assert_eq!(
            RetryConfig::new([0; 32], 1, MAX_RETRY_WINDOW_BUCKETS + 1),
            Err(RateLimitError::InvalidConfig)
        );
        Ok(())
    }

    #[test]
    fn constant_time_eq_checks_length_and_every_byte() {
        let left = [0xAA; 32];
        let mut right = left;
        assert!(constant_time_eq(&left, &right));
        assert!(!constant_time_eq(&left, &right[..31]));
        for index in 0..32 {
            right = left;
            right[index] ^= 0x80;
            assert!(!constant_time_eq(&left, &right));
        }
    }

    #[test]
    fn bucket_limiter_enforces_capacity_refill_and_table_bounds() -> Result<(), RateLimitError> {
        let config = BucketConfig::new(2, 100, 2)?;
        assert_eq!(config.capacity, 2);
        assert_eq!(config.refill_interval_ms, 100);
        assert_eq!(config.max_ips, 2);
        assert_eq!(BucketConfig::default().capacity, DEFAULT_BUCKET_CAPACITY);
        assert_eq!(
            BucketConfig::default().refill_interval_ms,
            DEFAULT_REFILL_INTERVAL_MS
        );
        assert_eq!(BucketConfig::default().max_ips, DEFAULT_MAX_TRACKED_IPS);
        assert_eq!(
            BucketConfig::new(0, 100, 1),
            Err(RateLimitError::InvalidConfig)
        );
        assert_eq!(
            BucketConfig::new(1, 0, 1),
            Err(RateLimitError::InvalidConfig)
        );
        assert_eq!(
            BucketConfig::new(1, 100, 0),
            Err(RateLimitError::InvalidConfig)
        );
        let invalid = BucketConfig {
            capacity: 0,
            refill_interval_ms: 100,
            max_ips: 1,
        };
        assert_eq!(
            TokenBucketLimiter::new(invalid),
            Err(RateLimitError::InvalidConfig)
        );

        let mut limiter = TokenBucketLimiter::new(config)?;
        let first = peer_v4(1);
        let second = peer_v4(2);
        let third = peer_v4(3);
        assert_eq!(limiter.tracked_ips(), 0);
        assert!(limiter.allow(first, 0));
        assert!(limiter.allow(first, 0));
        assert!(!limiter.allow(first, 0));
        assert!(!limiter.allow(first, 99));
        assert!(limiter.allow(first, 100));
        assert!(!limiter.allow(first, 100));
        assert!(limiter.allow(first, 200));
        assert!(!limiter.allow(first, 250));
        assert!(limiter.allow(first, 300));
        assert!(limiter.allow(first, 900));
        assert!(limiter.allow(first, 900));
        assert!(!limiter.allow(first, 900));
        assert!(limiter.allow(first, 1_000));

        assert!(limiter.allow(second, 0));
        assert_eq!(limiter.tracked_ips(), 2);
        assert!(!limiter.allow(third, 0));
        assert_eq!(limiter.tracked_ips(), 2);
        assert!(limiter.allow(second, 0));
        assert!(!limiter.allow(third, 1_000));

        let mut capped = TokenBucketLimiter::new(BucketConfig::new(2, 100, 4)?)?;
        let p = peer_v4(9);
        assert!(capped.allow(p, 0));
        assert!(capped.allow(p, 0));
        assert!(capped.allow(p, 1_000));
        assert!(capped.allow(p, 1_000));
        assert!(!capped.allow(p, 1_000));
        assert!(!capped.allow(p, 1_050));
        assert!(capped.allow(p, 1_100));
        assert!(!capped.allow(p, 900));
        assert!(capped.allow(p, 1_200));

        let mut fresh = TokenBucketLimiter::default();
        assert_eq!(fresh.tracked_ips(), 0);
        assert!(fresh.allow(peer_v6(), 0));
        assert_eq!(fresh.tracked_ips(), 1);
        let mut from_mut = TokenBucketLimiter::new(BucketConfig {
            capacity: 1,
            refill_interval_ms: 1_000,
            max_ips: 1,
        })?;
        assert!(from_mut.allow(first, 0));
        assert!(!from_mut.allow(first, 999));
        assert!(from_mut.allow(first, 1_000));
        assert_eq!(RateLimitError::InvalidConfig.to_string(), "InvalidConfig");
        let _: &dyn std::error::Error = &RateLimitError::InvalidConfig;
        Ok(())
    }

    proptest! {
        #[test]
        fn arbitrary_retry_inputs_never_panic(
            key in any::<[u8; 32]>(),
            bucket_ms in 1_u64..10_000,
            validity_ms in 1_u64..100_000,
            now_ms in any::<u64>(),
            nonce in any::<u64>(),
            token in any::<[u8; 32]>(),
            ip_last in any::<u8>(),
        ) {
            let max_validity = bucket_ms.saturating_mul(MAX_RETRY_WINDOW_BUCKETS);
            let validity = validity_ms.clamp(bucket_ms, max_validity);
            let config = match RetryConfig::new(key, bucket_ms, validity) {
                Ok(config) => config,
                Err(error) => panic!("valid retry config rejected: {error}"),
            };
            let peer = peer_v4(ip_last);
            let issued = config.issue(peer, now_ms, nonce);
            prop_assert_eq!(issued.len(), RETRY_TOKEN_BYTES);
            prop_assert!(config.verify(peer, now_ms, nonce, &issued));
            let _ = config.verify(peer, now_ms, nonce, &token);
            let _ = config.verify(peer_v6(), now_ms, nonce, &token);
        }

        #[test]
        fn arbitrary_bucket_calls_never_panic(
            capacity in 1_u64..64,
            interval in 1_u64..1_000,
            max_ips in 1_usize..8,
            now_ms in any::<u64>(),
            last in any::<u8>(),
        ) {
            let config = match BucketConfig::new(capacity, interval, max_ips) {
                Ok(config) => config,
                Err(error) => panic!("valid bucket config rejected: {error}"),
            };
            let mut limiter = match TokenBucketLimiter::new(config) {
                Ok(limiter) => limiter,
                Err(error) => panic!("valid bucket limiter rejected: {error}"),
            };
            let _ = limiter.allow(peer_v4(last), now_ms);
            prop_assert!(limiter.tracked_ips() <= max_ips);
        }
    }
}

//! `tf-probe` — drand quicknet challenge derivation, probe scheduling, and
//! edge prober.
//!
//! W3 covers drand quicknet seed derivation, deterministic 40-challenge
//! scheduling (`M5`, `M21`), bounded TCP transport (`D3`), immutable `kind:2032`
//! attestations, signed `kind:32031` claims, and the constrained §5.6 payment
//! builder (`D47`, `M17`).

pub mod claim;
pub mod drand;
pub mod payment;
pub mod ratelimit;
pub mod schedule;
pub mod transcript;
pub mod transport;
pub mod wire;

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

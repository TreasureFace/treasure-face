//! `tf-probe` — drand quicknet challenge derivation, probe scheduling, and
//! edge prober.
//!
//! W3 starts with the drand quicknet seed derivation and deterministic
//! 40-challenge schedule (`M5`, `M21`); transport (`D3`), transcript signing,
//! and the constrained payment builder land in later W3 steps.

pub mod drand;
pub mod ratelimit;
pub mod schedule;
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

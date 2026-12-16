//! `tf-probe` — drand quicknet challenge derivation and edge prober.
//!
//! W0 ships only the crate identity. The 40-challenge round, standalone
//! TCP/QUIC transport (`D3`), transcript signing, and constrained payment
//! builder land in W3 (SPEC v3.0.3 §5).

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

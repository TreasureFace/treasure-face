//! `tf-scanner` — zero-copy local indexer and Extinction Detector ladder.
//!
//! W0 ships only the crate identity. The inode-keyed indexer, `redb` cache,
//! and four-tier ladder land in W4 (SPEC v3.0.3 §2.7, §4).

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
        assert_eq!(crate_version(), "0.1.0");
    }
}

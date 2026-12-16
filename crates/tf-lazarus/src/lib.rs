//! `tf-lazarus` — cold-storage custody proofs, reconstruction, and re-quorum.
//!
//! W0 ships only the crate identity. The pluggable cold-storage drivers
//! (`local`, S3-compatible, `rclone crypt` per `D44`) and the `DEAD` restore
//! path land in W5 (SPEC v3.0.3 §3.7, §4).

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

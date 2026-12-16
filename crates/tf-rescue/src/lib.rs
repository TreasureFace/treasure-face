//! `tf-rescue` — thin stub for the deferred pull-bounty and restoration swap.
//!
//! Per `D48`, the `M6` atomic swap is deferred to Phase 2 / v3.1. v3.0 ships
//! `tf-lazarus` SLA restoration and keeps this crate as a thin stub until G5
//! is live (SPEC v3.0.3 §9.1 `M6`, §9.2 `D48`).

/// Crate version compiled from the workspace manifest.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Notes that the atomic swap path is intentionally absent in v3.0 (`D48`).
pub const SWAP_PATH_DEFERRED_TO: &str = "v3.1";

/// Returns the crate version string.
#[must_use]
pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::{SWAP_PATH_DEFERRED_TO, crate_version};

    #[test]
    fn crate_version_matches_manifest() {
        assert_eq!(crate_version(), "0.1.0");
    }

    #[test]
    fn swap_path_is_deferred_per_d48() {
        assert_eq!(SWAP_PATH_DEFERRED_TO, "v3.1");
    }
}

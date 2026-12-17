//! Local content discovery and evidence-based archive classification.
//! The four tiers describe current observations and confer no guarantee.
//!
//! Use one [`Ladder`] per archive, a [`Webseed`] per archive and station,
//! and one [`Telemetry`] across archives. Callers supply already validated observations. No network
//! request, restoration or payment is initiated by this library.

mod error;
mod index;
mod ladder;
mod paths;
mod telemetry;
mod verify;
mod webseed;

pub use index::{Index, Matches};
pub use ladder::{Decision, Ladder, Report, Tier};
pub use telemetry::Telemetry;
pub use webseed::{Status, Webseed};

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

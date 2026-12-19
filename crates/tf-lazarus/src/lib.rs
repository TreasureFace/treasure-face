//! D44 cold custody for local staging and proofs (SPEC §3.7).
//!
//! Use [`Placement::personal`] for zero-retainer insurance or [`Placement::paid`]
//! for best-effort replicas on distinct providers and ASNs. Keep the trusted
//! [`Archive`] index and a dedicated random 32-byte key outside the stores.
//! The key, provider attestations and index persistence belong to the operator.
//! The drivers handle ciphertext only. There is no live swarm serving path.
//! [`Archive::restore_replica`] reads a whole replica. [`restore`] reconstructs
//! coded stripes against witnessed parity roots. Both check staged files against
//! an authenticated manifest. [`ColdPiece`] verifies a requested block using a
//! precomputed branch. For automatic restoration, pass the staging operation
//! to [`WakeSla::wake`] with the current scanner decision for that archive.
//! Manual staging remains independent of the paid SLA.
//!
//! This is a private vault layout, independent of torrent and sidecar identities.
mod archive;
mod chunk;
mod local;
mod memory;
mod piece;
mod placement;
mod restore;
mod sla;
mod store;
mod stripe;

pub use archive::{Archive, CHUNK_BYTES};
pub use chunk::Chunk;
pub use local::LocalStore;
pub use memory::{Backend, MemoryStore};
pub use piece::ColdPiece;
pub use placement::{Placement, Posture, Replica};
pub use restore::restore;
pub use sla::{Excess, Wake, WakeSla, Window};
pub use store::{ColdStore, RANGE_BYTES};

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

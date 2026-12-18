//! Blossom BUD-01 piece addresses and BUD-07 downloads for the witnessed `kind:32030` sidecar (D50).
//!
//! Keep `blob_hashes` outside torrent `info`. Use [`file_pieces`] in manifest
//! order and [`Piece::parity`] in parity-root order. Each [`Piece::blob_hash`]
//! checks the source bytes before issuing an address. On retrieval, pass the
//! original sidecar address and the complete response body to [`Piece::verify`].
//!
//! Callers authenticate the manifest and witnessed sidecar. This library
//! delegates HTTP transport and wallet approval to the caller of [`download::fetch`].

mod blob;
mod cashu;
pub mod download;
mod error;
mod lightning;
mod piece;

pub use blob::BlobHash;
pub use error::BlobError;
pub use piece::{Piece, file_pieces};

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

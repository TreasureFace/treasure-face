//! Flat SHA-256 addresses for BUD-01.
use sha2::{Digest, Sha256, digest::Output};
use std::fmt;

/// One raw payload digest from the sidecar's `blob_hashes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobHash([u8; 32]);

impl From<[u8; 32]> for BlobHash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", Output::<Sha256>::from(self.0))
    }
}

impl BlobHash {
    pub(crate) fn digest(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Returns the 32 bytes stored alongside the corresponding commitment.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the root-relative BUD-01 GET path, including the leading slash.
    #[must_use]
    pub fn request_path(&self) -> String {
        format!("/{self}")
    }
}

//! Failures while binding or checking a Blossom piece.
use crate::BlobHash;
use std::fmt;
use tf_manifest::MerkleError;

/// Invalid metadata, payload size or content commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobError {
    /// No real file at the requested manifest index.
    FileIndex(usize),
    /// A BEP-47 alignment entry has no Blossom payload.
    Padding(usize),
    /// Only empty files must omit their root.
    FileRoot(usize),
    /// The named file lacks its required piece layer.
    MissingLayer(usize),
    /// Invalid piece geometry or unauthenticated layer.
    Merkle(MerkleError),
    /// The response size differs from the exact file slice or parity size.
    Length {
        /// Committed payload size in bytes.
        expected: u64,
        /// Received payload size in bytes.
        actual: u64,
    },
    /// Bytes do not match the committed BEP-52 or parity root.
    RootMismatch,
    /// The flat digest differs from the requested Blossom address.
    AddressMismatch(BlobHash),
}

impl fmt::Display for BlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressMismatch(hash) => {
                write!(f, "Blossom digest mismatch for {}", hash.request_path())
            }
            _ => write!(f, "Blossom piece rejected ({self:?})"),
        }
    }
}

impl std::error::Error for BlobError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Merkle(cause) => Some(cause),
            _ => None,
        }
    }
}

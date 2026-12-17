//! Bind the payload size and Merkle commitment before requesting a blob.
use crate::{BlobError, BlobHash};
use sha2::{Digest, Sha256};
use tf_manifest::{
    MerkleError, PackedFile, PackedManifest, blocks_per_piece, compute_file_hashes,
    merkle::{HASH_BYTES, piece_layer_hash},
    parity::is_bep47_pad_path,
    verify_piece_layer,
};

type Root = [u8; HASH_BYTES];

/// A file slice or transposed parity piece with its independently committed root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    length: u64,
    piece_length: u64,
    root: Root,
    layered: bool,
}

/// Checks the selected file's entire piece layer once, then yields its pieces in order.
/// Empty files contribute no blobs. Use the real file index in [`PackedManifest::files`].
///
/// # Errors
/// Rejects missing files, alignment pads, invalid geometry and inconsistent commitments.
pub fn file_pieces(
    manifest: &PackedManifest,
    index: usize,
) -> Result<impl ExactSizeIterator<Item = Piece> + '_, BlobError> {
    let file = manifest
        .files
        .get(index)
        .ok_or(BlobError::FileIndex(index))?;
    if is_bep47_pad_path(&file.path) {
        return Err(BlobError::Padding(index));
    }
    let piece_length = manifest.piece_length;
    validate_length(piece_length)?;
    let roots = file_roots(manifest, file, index)?;
    Ok(roots.iter().enumerate().map(move |(i, &root)| Piece {
        length: (file.length - i as u64 * piece_length).min(piece_length),
        piece_length,
        root,
        layered: roots.len() > 1,
    }))
}

fn validate_length(length: u64) -> Result<(), BlobError> {
    blocks_per_piece(length).ok_or(BlobError::Merkle(MerkleError::InvalidPieceLength))?;
    Ok(())
}

fn file_roots<'a>(
    manifest: &'a PackedManifest,
    file: &'a PackedFile,
    index: usize,
) -> Result<&'a [Root], BlobError> {
    match (file.length, &file.pieces_root) {
        (0, None) => Ok(&[]),
        (0, Some(_)) | (_, None) => Err(BlobError::FileRoot(index)),
        (len, Some(root)) if len <= manifest.piece_length => Ok(std::slice::from_ref(root)),
        (len, Some(root)) => {
            let layer = manifest
                .piece_layers
                .get(root)
                .ok_or(BlobError::MissingLayer(index))?;
            verify_piece_layer(root, len, manifest.piece_length, layer)
                .map_err(BlobError::Merkle)?;
            Ok(layer.as_chunks::<HASH_BYTES>().0)
        }
    }
}

impl Piece {
    /// Binds a full M14′ parity payload to its witnessed parity root in stored order.
    ///
    /// # Errors
    /// Rejects lengths outside the manifest geometry.
    pub fn parity(piece_length: u64, root: [u8; 32]) -> Result<Self, BlobError> {
        validate_length(piece_length)?;
        Ok(Self {
            length: piece_length,
            piece_length,
            root,
            layered: false,
        })
    }

    /// Exact response size in bytes, excluding all alignment and coding padding.
    #[must_use]
    pub fn length(self) -> u64 {
        self.length
    }

    /// Computes the flat sidecar address of a payload after checking its commitment.
    ///
    /// # Errors
    /// Rejects truncated, extended, or incorrectly committed bytes.
    pub fn blob_hash(self, bytes: &[u8]) -> Result<BlobHash, BlobError> {
        let actual = bytes.len() as u64;
        if actual != self.length {
            return Err(BlobError::Length {
                expected: self.length,
                actual,
            });
        }
        let root = if self.layered {
            piece_layer_hash(bytes, self.piece_length).map_err(BlobError::Merkle)?
        } else {
            compute_file_hashes(bytes, self.piece_length)
                .map_err(BlobError::Merkle)?
                .pieces_root
                .ok_or(BlobError::RootMismatch)?
        };
        if root != self.root {
            return Err(BlobError::RootMismatch);
        }
        Ok(BlobHash::from(<[u8; 32]>::from(Sha256::digest(bytes))))
    }

    /// Checks a complete GET body against both the requested hash and the manifest.
    ///
    /// # Errors
    /// Rejects wrong lengths, failed Merkle checks and flat digest mismatches.
    pub fn verify(self, requested: BlobHash, bytes: &[u8]) -> Result<(), BlobError> {
        if self.blob_hash(bytes)? != requested {
            return Err(BlobError::AddressMismatch(requested));
        }
        Ok(())
    }
}

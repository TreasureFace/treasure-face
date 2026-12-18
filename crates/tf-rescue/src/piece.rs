//! Bind the payload size and Merkle commitment before requesting a blob.
use crate::{BlobError, BlobHash};
use tf_manifest::{
    MerkleError, PackedFile, PackedManifest, ProofTarget, blocks_per_piece, compute_file_hashes,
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
    target: ProofTarget,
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
        target: if roots.len() > 1 {
            ProofTarget::PieceLayerHash(root)
        } else {
            ProofTarget::PiecesRoot(root)
        },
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
            target: ProofTarget::PiecesRoot(root),
        })
    }

    /// Exact response size in bytes, excluding all alignment and coding padding.
    #[must_use]
    pub fn length(self) -> u64 {
        self.length
    }

    /// Returns the validated tree commitment for a cold block proof.
    #[must_use]
    pub fn proof_target(self) -> ProofTarget {
        self.target
    }

    /// Checks an exact file slice or full parity payload against its commitment.
    /// Use [`Self::verify`] for Blossom responses, which also require an address.
    ///
    /// # Errors
    /// Rejects an incorrect length or a mismatched Merkle commitment.
    pub fn verify_content(self, bytes: &[u8]) -> Result<(), BlobError> {
        self.check_length(bytes)?;
        self.check_root(bytes)
    }

    /// Computes the flat sidecar address of a payload after checking its commitment.
    ///
    /// # Errors
    /// Rejects truncated, extended, or incorrectly committed bytes.
    pub fn blob_hash(self, bytes: &[u8]) -> Result<BlobHash, BlobError> {
        self.verify_content(bytes)?;
        Ok(BlobHash::digest(bytes))
    }

    /// Checks a complete GET body against both the requested hash and the manifest.
    ///
    /// # Errors
    /// Rejects wrong lengths, flat digest mismatches and failed Merkle checks.
    pub fn verify(self, requested: BlobHash, bytes: &[u8]) -> Result<(), BlobError> {
        self.check_length(bytes)?;
        if BlobHash::digest(bytes) != requested {
            return Err(BlobError::AddressMismatch(requested));
        }
        self.check_root(bytes)
    }

    fn check_length(self, bytes: &[u8]) -> Result<(), BlobError> {
        let actual = bytes.len() as u64;
        if actual != self.length {
            return Err(BlobError::Length {
                expected: self.length,
                actual,
            });
        }
        Ok(())
    }

    fn check_root(self, bytes: &[u8]) -> Result<(), BlobError> {
        let matches = match self.target {
            ProofTarget::PieceLayerHash(expected) => {
                piece_layer_hash(bytes, self.piece_length).map_err(BlobError::Merkle)? == expected
            }
            ProofTarget::PiecesRoot(expected) => {
                compute_file_hashes(bytes, self.piece_length)
                    .map_err(BlobError::Merkle)?
                    .pieces_root
                    == Some(expected)
            }
        };
        if !matches {
            return Err(BlobError::RootMismatch);
        }
        Ok(())
    }
}

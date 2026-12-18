//! Authenticated subranges of an encrypted archive.
use crate::{Archive, ColdStore, store::failure};
use std::fmt;
use std::io::{self, ErrorKind};
use tf_manifest::{FileBlockProof, LEAF_BYTES, PackedManifest, verify_file_block_proof};
use tf_rescue::{Piece, file_pieces};

/// A piece starting at a plaintext byte offset in an operator-held archive.
/// Different slots may share an archive or use independent stores and keys.
#[derive(Clone, Copy)]
pub struct ColdPiece<'a> {
    archive: &'a Archive,
    store: &'a dyn ColdStore,
    key: &'a [u8; 32],
    offset: u64,
}

impl fmt::Debug for ColdPiece<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColdPiece")
            .field("offset", &self.offset)
            .finish_non_exhaustive()
    }
}

impl<'a> ColdPiece<'a> {
    /// Locates the first byte of a real file piece or a full stored parity piece.
    #[must_use]
    pub fn new(
        archive: &'a Archive,
        store: &'a dyn ColdStore,
        key: &'a [u8; 32],
        offset: u64,
    ) -> Self {
        Self {
            archive,
            store,
            key,
            offset,
        }
    }

    fn read(&self, relative: u64, len: usize) -> io::Result<Vec<u8>> {
        let offset = self.offset.checked_add(relative).ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                format!("piece offset overflow at {relative}"),
            )
        })?;
        self.archive.read_range(self.store, self.key, offset, len)
    }

    pub(crate) fn load(&self, len: usize) -> io::Result<Vec<u8>> {
        self.archive
            .read_span(self.store, self.key, self.offset, len)
    }

    /// Reads one requested 16 KiB leaf (or the exact short tail) and checks a
    /// supplied branch against the authenticated manifest. Indices are the
    /// caller's challenge, independent of the untrusted proof.
    ///
    /// # Errors
    /// Rejects invalid indices, layers, proof shapes, lengths or roots.
    /// Propagates range and authentication failures from the cold store.
    pub fn read_file_block(
        &self,
        manifest: &PackedManifest,
        file: usize,
        piece: u64,
        block: u64,
        proof: &FileBlockProof,
    ) -> io::Result<Vec<u8>> {
        let index = usize::try_from(piece).map_err(io::Error::other)?;
        let expected = file_pieces(manifest, file)
            .map_err(|err| failure(ErrorKind::InvalidData, format!("file {file}"), err))?
            .nth(index)
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("missing file {file} piece {piece}"),
                )
            })?;
        let entry = manifest
            .files
            .get(file)
            .ok_or_else(|| io::Error::other(format!("missing file {file}")))?;
        self.check_leaf(
            expected,
            entry.length,
            manifest.piece_length,
            (piece, block),
            proof,
        )
    }

    /// Checks a stored M14′ block against its witnessed per-piece root. The
    /// parity piece is a full, standalone tree with local piece index zero.
    ///
    /// # Errors
    /// Rejects invalid geometry, indices, branches, authentication or roots.
    /// Propagates storage failures.
    pub fn read_parity_block(
        &self,
        length: u64,
        root: [u8; 32],
        block: u64,
        proof: &FileBlockProof,
    ) -> io::Result<Vec<u8>> {
        let expected = Piece::parity(length, root).map_err(io::Error::other)?;
        self.check_leaf(expected, length, length, (0, block), proof)
    }

    fn check_leaf(
        &self,
        expected: Piece,
        file_len: u64,
        length: u64,
        (piece, block): (u64, u64),
        proof: &FileBlockProof,
    ) -> io::Result<Vec<u8>> {
        let start = block
            .checked_mul(LEAF_BYTES)
            .filter(|&p| p < expected.length())
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid block {block} of piece {piece}"),
                )
            })?;
        let size = LEAF_BYTES.min(expected.length() - start);
        let data = self.read(start, usize::try_from(size).map_err(io::Error::other)?)?;
        verify_file_block_proof(
            &expected.proof_target(),
            file_len,
            length,
            &data,
            proof,
            piece,
            block,
        )
        .map_err(|err| {
            failure(
                ErrorKind::InvalidData,
                format!("piece {piece} block {block}"),
                err,
            )
        })?;
        Ok(data)
    }
}

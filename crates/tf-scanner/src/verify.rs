//! Verify without copying model files or buffering the full archive.
use std::io::{self, Read};
use tf_manifest::MIN_PIECE_LENGTH;
use tf_manifest::merkle::{self, compute_file_hashes, verify_piece_layer};

/// BEP-52 file roots do not depend on the intermediate layer selected.
/// Keep the final partial piece together with its predecessor so the
/// manifest library applies BEP-52's missing-leaf hashes at the right depth.
pub(crate) fn matches(mut file: impl Read, len: u64, expected: &[u8; 32]) -> io::Result<bool> {
    const L: u64 = MIN_PIECE_LENGTH;
    let mut left = len;
    let mut layer = Vec::new();
    let mut buf = Vec::new();
    while left > 2 * L {
        buf.resize(usize::try_from(L).map_err(io::Error::other)?, 0);
        file.read_exact(&mut buf)?;
        let hashes = compute_file_hashes(&buf, L).map_err(io::Error::other)?;
        layer.extend(hashes.pieces_root.into_iter().flatten());
        left -= L;
    }
    buf.resize(usize::try_from(left).map_err(io::Error::other)?, 0);
    file.read_exact(&mut buf)?;
    let tail = compute_file_hashes(&buf, L).map_err(io::Error::other)?;
    if layer.is_empty() {
        return Ok(tail.pieces_root.as_ref() == Some(expected));
    }
    layer.extend(tail.piece_layer);
    validate_layer(expected, len, &layer)
}

fn validate_layer(expected: &[u8; 32], len: u64, layer: &[u8]) -> io::Result<bool> {
    match verify_piece_layer(expected, len, MIN_PIECE_LENGTH, layer) {
        Ok(()) => Ok(true),
        Err(merkle::Error::PieceLayerMismatch) => Ok(false),
        Err(error) => Err(io::Error::other(error)),
    }
}

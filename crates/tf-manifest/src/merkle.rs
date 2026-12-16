//! BEP-52 16 KiB SHA-256 Merkle trees, piece layers, and block proofs.
//!
//! The tree follows BEP-52 and the OpenFace canonical packing reference:
//! leaf hashes are `SHA-256` of each 16 KiB file block (the final block may be
//! shorter), the leaf layer is padded to a power of two with [`ZERO_HASH`],
//! and internal nodes hash `left || right`. For files larger than the piece
//! length, the tree layer whose hashes each cover a whole piece is emitted as
//! the concatenated `piece_layer` bytes keyed by `pieces root` in the torrent's
//! top-level `piece layers` dictionary. A block inclusion proof terminates at
//! the validated piece-layer hash with depth `log2(piece_length / 16 KiB)`.

use crate::{LEAF_BYTES, blocks_per_piece};
use sha2::{Digest, Sha256};
use std::fmt;

/// Size of a SHA-256 hash or Merkle root in bytes.
pub const HASH_BYTES: usize = 32;

/// BEP-52 zero hash used to pad missing leaves to a power of two.
pub const ZERO_HASH: [u8; HASH_BYTES] = [0; HASH_BYTES];

const LEAF: usize = LEAF_BYTES as usize;

/// `pieces root` and `piece layers` value for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashes {
    /// File Merkle root; `None` for an empty file (which omits `pieces root`).
    pub pieces_root: Option<[u8; HASH_BYTES]>,
    /// Concatenated 32-byte piece hashes for files larger than `piece_length`;
    /// empty for an empty file or a file fitting in one piece.
    pub piece_layer: Vec<u8>,
}

/// Inclusion proof for one 16 KiB block within a piece layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockProof {
    /// Piece index within the file's piece layer.
    pub piece_index: u64,
    /// Block index within the piece, in `0..L/16 KiB`.
    pub block_index: u64,
    /// Sibling hashes from the leaf level up to the piece-layer hash.
    pub branch: Vec<[u8; HASH_BYTES]>,
}

/// Error returned by Merkle, piece-layer, or proof operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The piece length is outside the admissible BEP-52 range or not a power of two.
    InvalidPieceLength,
    /// The file has no piece layer (empty or not larger than one piece).
    NoPieceLayer,
    /// The piece layer length does not match the file's piece count.
    InvalidPieceLayerLength,
    /// The piece layer folds to a different root than `pieces_root`.
    PieceLayerMismatch,
    /// The requested or supplied piece index is outside the file.
    PieceOutOfRange,
    /// The requested or supplied block index is outside the piece.
    BlockOutOfRange,
    /// The proof branch length does not equal `log2(piece_length / 16 KiB)`.
    InvalidProofDepth,
    /// The block supplied for a proof is empty.
    EmptyBlock,
    /// The block supplied for a proof exceeds 16 KiB.
    BlockTooLarge,
    /// The block and proof branch do not reach the validated piece-layer hash.
    ProofMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// Computes a file's BEP-52 `pieces root` and `piece layers` value.
///
/// Empty files return `pieces_root: None` and an empty layer. A non-empty file
/// with `data.len() <= piece_length` returns its root over the power-of-two
/// padded leaf tree and an empty layer. Larger files return one hash per piece
/// in `piece_layer` (the final partial piece padded with [`ZERO_HASH`]) and the
/// root folded from those piece hashes, padding missing pieces with the
/// zero-subtree hash for one piece.
pub fn compute_file_hashes(data: &[u8], piece_length: u64) -> Result<FileHashes, Error> {
    let blocks_per_piece =
        blocks_per_piece(piece_length).ok_or(Error::InvalidPieceLength)? as usize;
    if data.is_empty() {
        return Ok(FileHashes {
            pieces_root: None,
            piece_layer: Vec::new(),
        });
    }
    let total_blocks = data.len().div_ceil(LEAF);
    if data.len() as u64 <= piece_length {
        let leaf_count = total_blocks.next_power_of_two();
        let mut leaves = collect_leaves(data, 0, leaf_count, total_blocks);
        let root = fold_leaves(&mut leaves);
        return Ok(FileHashes {
            pieces_root: Some(root),
            piece_layer: Vec::new(),
        });
    }
    let piece_count = total_blocks.div_ceil(blocks_per_piece);
    let mut piece_hashes = Vec::with_capacity(piece_count);
    let mut piece_layer = Vec::with_capacity(piece_count * HASH_BYTES);
    for piece_index in 0..piece_count {
        let first_block = piece_index * blocks_per_piece;
        let mut leaves = collect_leaves(data, first_block, blocks_per_piece, total_blocks);
        let piece_hash = fold_leaves(&mut leaves);
        piece_hashes.push(piece_hash);
        piece_layer.extend_from_slice(&piece_hash);
    }
    let mut top = piece_hashes;
    let target = top.len().next_power_of_two();
    let pad = zero_subtree_root(blocks_per_piece);
    top.resize(target, pad);
    let root = fold_leaves(&mut top);
    Ok(FileHashes {
        pieces_root: Some(root),
        piece_layer,
    })
}

/// Verifies that `piece_layer` folds to `pieces_root` for a multi-piece file.
///
/// Returns [`Error::NoPieceLayer`] for files that fit in one piece (or are
/// empty), since BEP-52 only publishes piece layers for files larger than the
/// piece length. The layer must contain exactly `ceil(file_len / piece_length)`
/// hashes; missing power-of-two padding pieces use the zero-subtree hash for
/// one piece.
pub fn verify_piece_layer(
    pieces_root: &[u8; HASH_BYTES],
    file_len: u64,
    piece_length: u64,
    piece_layer: &[u8],
) -> Result<(), Error> {
    let blocks_per_piece =
        blocks_per_piece(piece_length).ok_or(Error::InvalidPieceLength)? as usize;
    if file_len <= piece_length {
        return Err(Error::NoPieceLayer);
    }
    let piece_count = file_len.div_ceil(piece_length);
    let expected_len = piece_count * HASH_BYTES as u64;
    if piece_layer.len() as u64 != expected_len {
        return Err(Error::InvalidPieceLayerLength);
    }
    let (hashes, _) = piece_layer.as_chunks::<HASH_BYTES>();
    let mut layer = hashes.to_vec();
    let target = layer.len().next_power_of_two();
    let pad = zero_subtree_root(blocks_per_piece);
    layer.resize(target, pad);
    let computed = fold_leaves(&mut layer);
    if computed == *pieces_root {
        Ok(())
    } else {
        Err(Error::PieceLayerMismatch)
    }
}

/// Generates a block inclusion proof terminating at the piece-layer hash.
///
/// Requires a file larger than `piece_length` with a published piece layer.
/// `piece_index` selects the piece and `block_index` selects the 16 KiB block
/// within that piece. The branch has depth `log2(piece_length / 16 KiB)`.
pub fn prove_block(
    data: &[u8],
    piece_length: u64,
    piece_index: u64,
    block_index: u64,
) -> Result<BlockProof, Error> {
    let blocks_per_piece =
        blocks_per_piece(piece_length).ok_or(Error::InvalidPieceLength)? as usize;
    if data.len() as u64 <= piece_length {
        return Err(Error::NoPieceLayer);
    }
    let total_blocks = data.len().div_ceil(LEAF);
    let piece_count = total_blocks.div_ceil(blocks_per_piece) as u64;
    if piece_index >= piece_count {
        return Err(Error::PieceOutOfRange);
    }
    if block_index >= blocks_per_piece as u64 {
        return Err(Error::BlockOutOfRange);
    }
    let first_block = (piece_index as usize) * blocks_per_piece;
    let mut layer = collect_leaves(data, first_block, blocks_per_piece, total_blocks);
    let mut index = block_index as usize;
    let depth = blocks_per_piece.trailing_zeros() as usize;
    let mut branch = Vec::with_capacity(depth);
    for _ in 0..depth {
        branch.push(layer[index ^ 1]);
        fold_one_level(&mut layer);
        index >>= 1;
    }
    Ok(BlockProof {
        piece_index,
        block_index,
        branch,
    })
}

/// Verifies a 16 KiB block against an already-validated piece-layer hash.
pub fn verify_block_proof(
    piece_layer_hash: &[u8; HASH_BYTES],
    block: &[u8],
    proof: &BlockProof,
    piece_length: u64,
) -> Result<(), Error> {
    validate_proof_shape(block, proof, piece_length)?;
    let mut current = leaf_hash(block);
    let mut index = proof.block_index;
    for sibling in &proof.branch {
        current = combine_hash(index, &current, sibling);
        index >>= 1;
    }
    if current == *piece_layer_hash {
        Ok(())
    } else {
        Err(Error::ProofMismatch)
    }
}

fn validate_proof_shape(block: &[u8], proof: &BlockProof, piece_length: u64) -> Result<(), Error> {
    let blocks_per_piece = blocks_per_piece(piece_length).ok_or(Error::InvalidPieceLength)?;
    if proof.block_index >= blocks_per_piece {
        return Err(Error::BlockOutOfRange);
    }
    if proof.branch.len() != blocks_per_piece.trailing_zeros() as usize {
        return Err(Error::InvalidProofDepth);
    }
    validate_block(block)
}

fn validate_block(block: &[u8]) -> Result<(), Error> {
    if block.is_empty() {
        return Err(Error::EmptyBlock);
    }
    if block.len() > LEAF {
        return Err(Error::BlockTooLarge);
    }
    Ok(())
}

fn combine_hash(
    index: u64,
    current: &[u8; HASH_BYTES],
    sibling: &[u8; HASH_BYTES],
) -> [u8; HASH_BYTES] {
    if index & 1 == 0 {
        hash_pair(current, sibling)
    } else {
        hash_pair(sibling, current)
    }
}

fn leaf_hash(block: &[u8]) -> [u8; HASH_BYTES] {
    let digest = Sha256::digest(block);
    let mut hash = [0_u8; HASH_BYTES];
    hash.copy_from_slice(&digest);
    hash
}

fn hash_pair(left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> [u8; HASH_BYTES] {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let digest = hasher.finalize();
    let mut hash = [0_u8; HASH_BYTES];
    hash.copy_from_slice(&digest);
    hash
}

fn collect_leaves(
    data: &[u8],
    first_block: usize,
    leaf_count: usize,
    total_blocks: usize,
) -> Vec<[u8; HASH_BYTES]> {
    let mut leaves = Vec::with_capacity(leaf_count);
    for offset in 0..leaf_count {
        let block_index = first_block + offset;
        if block_index < total_blocks {
            let start = block_index * LEAF;
            let end = (start + LEAF).min(data.len());
            leaves.push(leaf_hash(&data[start..end]));
        } else {
            leaves.push(ZERO_HASH);
        }
    }
    leaves
}

fn fold_one_level(layer: &mut Vec<[u8; HASH_BYTES]>) {
    let half = layer.len() / 2;
    for position in 0..half {
        let left = layer[2 * position];
        let right = layer[2 * position + 1];
        layer[position] = hash_pair(&left, &right);
    }
    layer.truncate(half);
}

fn fold_leaves(layer: &mut Vec<[u8; HASH_BYTES]>) -> [u8; HASH_BYTES] {
    for _ in 0..layer.len().ilog2() {
        fold_one_level(layer);
    }
    layer[0]
}

fn zero_subtree_root(blocks_per_piece: usize) -> [u8; HASH_BYTES] {
    let mut hash = ZERO_HASH;
    let mut remaining = blocks_per_piece;
    while remaining > 1 {
        hash = hash_pair(&hash, &hash);
        remaining >>= 1;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::{
        BlockProof, Error, HASH_BYTES, ZERO_HASH, compute_file_hashes, prove_block,
        verify_block_proof, verify_piece_layer,
    };

    fn pattern(length: usize, seed: u8) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 31 + seed as usize) & 0xFF) as u8)
            .collect()
    }

    fn varied(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 31 + 7 + (index >> 12)) & 0xFF) as u8)
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn unwrap_hashes(result: Result<super::FileHashes, Error>) -> super::FileHashes {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected file hashes: {error:?}"),
        }
    }

    fn unwrap_root(file: &super::FileHashes) -> [u8; HASH_BYTES] {
        match file.pieces_root {
            Some(root) => root,
            None => panic!("expected non-empty root"),
        }
    }

    fn unwrap_proof(result: Result<BlockProof, Error>) -> BlockProof {
        match result {
            Ok(value) => value,
            Err(error) => panic!("expected block proof: {error:?}"),
        }
    }

    #[test]
    fn empty_and_small_files_match_reference_roots() {
        assert_eq!(
            unwrap_hashes(compute_file_hashes(b"", 262_144)),
            super::FileHashes {
                pieces_root: None,
                piece_layer: Vec::new()
            }
        );
        let hello = unwrap_hashes(compute_file_hashes(b"hello", 262_144));
        assert_eq!(
            hex(&unwrap_root(&hello)),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert!(hello.piece_layer.is_empty());

        let x16385 = unwrap_hashes(compute_file_hashes(&vec![b'x'; 16_385], 262_144));
        assert_eq!(
            hex(&unwrap_root(&x16385)),
            "5d7e3b4a9671335a93efe56675ef83c9c3ff053ee0bf575edda7b7af8f7d39b1"
        );
        assert!(x16385.piece_layer.is_empty());

        let three_blocks = unwrap_hashes(compute_file_hashes(&pattern(40_000, 1), 262_144));
        assert_eq!(
            hex(&unwrap_root(&three_blocks)),
            "5ae3d9a20936da152549d823f6442590eba640725b2c3986060a80f56ae10e1a"
        );
        assert!(three_blocks.piece_layer.is_empty());

        let exact = unwrap_hashes(compute_file_hashes(&pattern(262_144, 2), 262_144));
        assert_eq!(
            hex(&unwrap_root(&exact)),
            "600e0855d2aeb0ed0f78ec905155329ca38b727799beefaa7a30db1198e12373"
        );
        assert!(exact.piece_layer.is_empty());
    }

    #[test]
    fn multi_piece_file_matches_reference_root_and_piece_layer() {
        let data = pattern(600_000, 7);
        let hashes = unwrap_hashes(compute_file_hashes(&data, 262_144));
        let root = unwrap_root(&hashes);
        assert_eq!(
            hex(&root),
            "0655717f1e8523c40412e51419e15a48450c170e7bc8fae64a3353594f344573"
        );
        assert_eq!(hashes.piece_layer.len(), 96);
        let (pieces, _) = hashes.piece_layer.as_chunks::<HASH_BYTES>();
        assert_eq!(
            hex(&pieces[0]),
            "03a318cd09a7e08d7a8ee5f2329e1319e91fedf973e6099bf3a10ad31bd0fe27"
        );
        assert_eq!(
            hex(&pieces[1]),
            "03a318cd09a7e08d7a8ee5f2329e1319e91fedf973e6099bf3a10ad31bd0fe27"
        );
        assert_eq!(
            hex(&pieces[2]),
            "cc73fc263bb3ed348f67c1b5c01f6a037a620f33e67349dfc40291e8e1e7bf14"
        );
        assert_eq!(
            verify_piece_layer(&root, 600_000, 262_144, &hashes.piece_layer),
            Ok(())
        );
    }

    #[test]
    fn two_piece_file_and_varied_piece_length_are_consistent() {
        let data = varied(400_000);
        let hashes = unwrap_hashes(compute_file_hashes(&data, 262_144));
        let root = unwrap_root(&hashes);
        assert_eq!(hashes.piece_layer.len(), 64);
        assert_eq!(
            verify_piece_layer(&root, 400_000, 262_144, &hashes.piece_layer),
            Ok(())
        );

        let big = pattern(1_200_000, 3);
        let big_hashes = unwrap_hashes(compute_file_hashes(&big, 1_048_576));
        let big_root = unwrap_root(&big_hashes);
        assert_eq!(
            hex(&big_root),
            "c0b87a6b874b6f77e9df089d39f6881c83e126c99bbdf35f842be66945d9276c"
        );
        assert_eq!(big_hashes.piece_layer.len(), 64);
        let (pieces, _) = big_hashes.piece_layer.as_chunks::<HASH_BYTES>();
        assert_eq!(
            hex(&pieces[0]),
            "6280ee75b2aed15d5866071bffe3720febb45d3738135c196ef0eb36ff7e6c3e"
        );
        assert_eq!(
            hex(&pieces[1]),
            "b92c17e7461f35177caec54c1ca49564a7a1d4300552183bbe40c8bde82fd554"
        );
        assert_eq!(
            verify_piece_layer(&big_root, 1_200_000, 1_048_576, &big_hashes.piece_layer),
            Ok(())
        );
    }

    #[test]
    fn rejects_invalid_piece_lengths() {
        for length in [0_u64, 16_384, 262_143, 384 * 1024, 536_870_912] {
            assert_eq!(
                compute_file_hashes(b"x", length),
                Err(Error::InvalidPieceLength)
            );
            assert!(matches!(
                verify_piece_layer(&ZERO_HASH, 1_000_000, length, b""),
                Err(Error::InvalidPieceLength)
            ));
            assert!(matches!(
                prove_block(b"x", length, 0, 0),
                Err(Error::InvalidPieceLength)
            ));
            assert!(matches!(
                verify_block_proof(
                    &ZERO_HASH,
                    b"x",
                    &BlockProof {
                        piece_index: 0,
                        block_index: 0,
                        branch: Vec::new()
                    },
                    length
                ),
                Err(Error::InvalidPieceLength)
            ));
        }
    }

    #[test]
    fn verify_piece_layer_rejects_bad_shapes_and_roots() {
        let data = varied(400_000);
        let hashes = unwrap_hashes(compute_file_hashes(&data, 262_144));
        let root = unwrap_root(&hashes);
        assert_eq!(
            verify_piece_layer(&root, 262_144, 262_144, &[]),
            Err(Error::NoPieceLayer)
        );
        assert_eq!(
            verify_piece_layer(&root, 0, 262_144, &[]),
            Err(Error::NoPieceLayer)
        );
        assert_eq!(
            verify_piece_layer(&root, 400_000, 262_144, &hashes.piece_layer[..63]),
            Err(Error::InvalidPieceLayerLength)
        );
        let mut extra = hashes.piece_layer.clone();
        extra.push(0);
        assert_eq!(
            verify_piece_layer(&root, 400_000, 262_144, &extra),
            Err(Error::InvalidPieceLayerLength)
        );
        let mut wrong_root = root;
        wrong_root[0] ^= 0x01;
        assert_eq!(
            verify_piece_layer(&wrong_root, 400_000, 262_144, &hashes.piece_layer),
            Err(Error::PieceLayerMismatch)
        );
        let mut wrong_layer = hashes.piece_layer.clone();
        wrong_layer[0] ^= 0x01;
        assert_eq!(
            verify_piece_layer(&root, 400_000, 262_144, &wrong_layer),
            Err(Error::PieceLayerMismatch)
        );
    }

    #[test]
    fn block_proof_roundtrips_for_first_middle_and_last_blocks() {
        let data = varied(400_000);
        let hashes = unwrap_hashes(compute_file_hashes(&data, 262_144));
        let (pieces, _) = hashes.piece_layer.as_chunks::<HASH_BYTES>();
        for (piece_index, block_index) in [(0_u64, 0_u64), (0, 5), (0, 15), (1, 0), (1, 8)] {
            let proof = unwrap_proof(prove_block(&data, 262_144, piece_index, block_index));
            assert_eq!(proof.piece_index, piece_index);
            assert_eq!(proof.block_index, block_index);
            assert_eq!(proof.branch.len(), 4);
            let start = (piece_index as usize * 16 + block_index as usize) * 16_384;
            let end = (start + 16_384).min(data.len());
            let block = &data[start..end];
            assert_eq!(
                verify_block_proof(&pieces[piece_index as usize], block, &proof, 262_144),
                Ok(())
            );
            let mut tampered_block = block.to_vec();
            tampered_block[0] ^= 0x01;
            assert_eq!(
                verify_block_proof(
                    &pieces[piece_index as usize],
                    &tampered_block,
                    &proof,
                    262_144
                ),
                Err(Error::ProofMismatch)
            );
            let mut tampered_proof = proof.clone();
            tampered_proof.branch[0][0] ^= 0x01;
            assert_eq!(
                verify_block_proof(
                    &pieces[piece_index as usize],
                    block,
                    &tampered_proof,
                    262_144
                ),
                Err(Error::ProofMismatch)
            );
        }
    }

    #[test]
    fn block_proof_matches_reference_branches() {
        let data = pattern(600_000, 7);
        let hashes = unwrap_hashes(compute_file_hashes(&data, 262_144));
        let (pieces, _) = hashes.piece_layer.as_chunks::<HASH_BYTES>();
        let proof = unwrap_proof(prove_block(&data, 262_144, 0, 0));
        let expected = [
            "9038ac64e659335ccbfdd3f684f35a26a2c9e580d9af6b4807af3adbe2c257e3",
            "3af60846f7bed5094281f20aa849201fe84c83bd5b7487038c1585d195d57f44",
            "9be2b0cc98f73ee71bdb4dc268f7c6ea1a1e7c85c547cced6bc1a5752ce9fd8c",
            "168789a179aaa04e1af63509bd9230a12854fb22ed07a87996c63e1379ccb9d9",
        ];
        assert_eq!(proof.branch.len(), expected.len());
        for (actual, expected_hex) in proof.branch.iter().zip(expected) {
            assert_eq!(hex(actual), expected_hex);
        }
        assert_eq!(
            verify_block_proof(&pieces[0], &data[..16_384], &proof, 262_144),
            Ok(())
        );
    }

    #[test]
    fn block_proof_handles_larger_piece_length_depth() {
        let data = pattern(1_200_000, 3);
        let hashes = unwrap_hashes(compute_file_hashes(&data, 1_048_576));
        let (pieces, _) = hashes.piece_layer.as_chunks::<HASH_BYTES>();
        let proof = unwrap_proof(prove_block(&data, 1_048_576, 0, 63));
        assert_eq!(proof.branch.len(), 6);
        let start = 63 * 16_384;
        assert_eq!(
            verify_block_proof(&pieces[0], &data[start..start + 16_384], &proof, 1_048_576),
            Ok(())
        );
    }

    #[test]
    fn block_proof_rejects_invalid_inputs_and_proof_shapes() {
        let small = pattern(100, 1);
        assert_eq!(prove_block(&small, 262_144, 0, 0), Err(Error::NoPieceLayer));
        let data = varied(400_000);
        assert_eq!(
            prove_block(&data, 262_144, 2, 0),
            Err(Error::PieceOutOfRange)
        );
        assert_eq!(
            prove_block(&data, 262_144, 0, 16),
            Err(Error::BlockOutOfRange)
        );
        let hashes = unwrap_hashes(compute_file_hashes(&data, 262_144));
        let (pieces, _) = hashes.piece_layer.as_chunks::<HASH_BYTES>();
        let good = unwrap_proof(prove_block(&data, 262_144, 0, 0));
        let block = &data[..16_384];

        let mut out_of_range = good.clone();
        out_of_range.block_index = 16;
        assert_eq!(
            verify_block_proof(&pieces[0], block, &out_of_range, 262_144),
            Err(Error::BlockOutOfRange)
        );
        let mut short_branch = good.clone();
        short_branch.branch.pop();
        assert_eq!(
            verify_block_proof(&pieces[0], block, &short_branch, 262_144),
            Err(Error::InvalidProofDepth)
        );
        let mut long_branch = good.clone();
        long_branch.branch.push(ZERO_HASH);
        assert_eq!(
            verify_block_proof(&pieces[0], block, &long_branch, 262_144),
            Err(Error::InvalidProofDepth)
        );
        assert_eq!(
            verify_block_proof(&pieces[0], b"", &good, 262_144),
            Err(Error::EmptyBlock)
        );
        let oversized = vec![0_u8; 16_385];
        assert_eq!(
            verify_block_proof(&pieces[0], &oversized, &good, 262_144),
            Err(Error::BlockTooLarge)
        );
        let mut wrong_piece_hash = pieces[0];
        wrong_piece_hash[0] ^= 1;
        assert_eq!(
            verify_block_proof(&wrong_piece_hash, block, &good, 262_144),
            Err(Error::ProofMismatch)
        );
    }

    #[test]
    fn errors_display_and_implement_std_error() {
        let error = Error::ProofMismatch;
        assert_eq!(error.to_string(), "ProofMismatch");
        let _: &dyn std::error::Error = &error;
    }
}

//! Offline D50 round trips against the hybrid packer and real M14′ encoder.
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tf_manifest::{
    CauchyMatrix, Entry, LEAF_BYTES, MIN_PIECE_LENGTH, MerkleError, PackedManifest, PackingProfile,
    encode_stripe, pack_entries, parity_piece_root, reconstruct_stripe,
};
use tf_rescue::{BlobError, BlobHash, Piece, file_pieces};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const L: usize = 256 * 1024;

fn pack(data: &[u8]) -> Result<PackedManifest, tf_manifest::PackerError> {
    pack_entries(
        PackingProfile::CanonicalV1_1,
        "fixture",
        &[Entry { path: "a", data }],
    )
}

fn address(data: &[u8]) -> BlobHash {
    BlobHash::from(<[u8; 32]>::from(Sha256::digest(data)))
}

#[test]
fn sidecar_round_trip_preserves_hybrid_identity() -> TestResult {
    let tail = [19; 123];
    let mut multi = vec![41; L];
    multi.extend_from_slice(&tail);
    let full = vec![53; L];
    let entries = [
        Entry {
            path: "c",
            data: &full,
        },
        Entry {
            path: "a",
            data: &multi,
        },
        Entry {
            path: "b",
            data: &tail,
        },
        Entry {
            path: "d",
            data: &[],
        },
    ];
    let original = pack_entries(PackingProfile::CanonicalV1_1, "example", &entries)?;
    let identity = (&original.info, &original.btih, &original.btmh);
    let parity = encode_stripe(
        &CauchyMatrix::new(2, 1)?,
        &[multi.get(..L).ok_or("first piece")?, &full],
    )?;
    let parity_bytes = parity.first().ok_or("parity")?.as_slice();
    let parity_root = parity_piece_root(MIN_PIECE_LENGTH, parity_bytes)?;
    let mut server = BTreeMap::new();
    let mut blob_hashes = Vec::new();
    for (file, data) in [multi.as_slice(), &tail, &full, &[]]
        .into_iter()
        .enumerate()
    {
        let pieces = file_pieces(&original, file)?;
        assert_eq!(pieces.len(), data.chunks(L).len());
        for (piece, raw) in pieces.zip(data.chunks(L)) {
            let hash = piece.blob_hash(raw)?;
            assert_eq!(hash, address(raw));
            assert_eq!(piece.length(), raw.len() as u64);
            server.insert(hash.request_path(), raw);
            blob_hashes.push(hash);
        }
    }
    assert_eq!(blob_hashes.len(), 4);
    assert_eq!(blob_hashes.get(1), blob_hashes.get(2)); // same raw bytes, different tree depths
    let parity_hash = Piece::parity(MIN_PIECE_LENGTH, parity_root)?.blob_hash(parity_bytes)?;
    assert_eq!(parity_hash, address(parity_bytes));
    assert_ne!(parity_hash.as_bytes(), &parity_root);
    server.insert(parity_hash.request_path(), parity_bytes);
    // A separate reader sees only the original manifest, sidecar and GET bodies.
    let reader = pack_entries(PackingProfile::CanonicalV1_1, "example", &entries)?;
    let mut sidecar = blob_hashes.into_iter();
    for index in 0..reader.files.len() {
        for piece in file_pieces(&reader, index)? {
            let hash = sidecar.next().ok_or("missing sidecar address")?;
            piece.verify(
                hash,
                server
                    .get(&hash.request_path())
                    .ok_or("missing file blob")?,
            )?;
        }
    }
    assert_eq!(sidecar.next(), None);
    Piece::parity(reader.piece_length, parity_root)?.verify(
        parity_hash,
        server
            .get(&parity_hash.request_path())
            .ok_or("missing parity blob")?,
    )?;
    assert_eq!(identity, (&reader.info, &reader.btih, &reader.btmh));
    Ok(())
}

#[test]
fn exact_slices_and_independent_commitments() -> TestResult {
    let data = vec![7; 2 * L + 1];
    let manifest = pack(&data)?;
    let mut pieces = file_pieces(&manifest, 0)?;
    let first = pieces.next().ok_or("first")?;
    let tail = pieces.last().ok_or("last")?;
    let good = address(&[7]);
    assert_eq!(tail.verify(good, &[7]), Ok(()));
    assert_eq!(
        tail.verify(address(&[8]), &[7]),
        Err(BlobError::AddressMismatch(address(&[8])))
    );
    assert_eq!(
        tail.verify(address(&[8]), &[8]),
        Err(BlobError::RootMismatch)
    );
    assert_eq!(
        tail.verify(good, &[8]),
        Err(BlobError::AddressMismatch(good))
    );
    assert_eq!(tail.blob_hash(&[8]), Err(BlobError::RootMismatch));
    assert_eq!(
        tail.blob_hash(&[7, 0]),
        Err(BlobError::Length {
            expected: 1,
            actual: 2
        })
    );
    assert_eq!(
        first.verify(address(&[7]), &[7]),
        Err(BlobError::Length {
            expected: L as u64,
            actual: 1
        })
    );
    let mut padded = vec![7];
    padded.resize(L, 0);
    for body in [&[][..], &[7, 0], &padded] {
        assert_eq!(
            tail.verify(address(body), body),
            Err(BlobError::Length {
                expected: 1,
                actual: body.len() as u64
            })
        );
    }
    let root = parity_piece_root(MIN_PIECE_LENGTH, &padded)?;
    let parity = Piece::parity(MIN_PIECE_LENGTH, root)?;
    let parity_good = parity.blob_hash(&padded)?;
    assert_eq!(
        parity.blob_hash(&[7]),
        Err(BlobError::Length {
            expected: L as u64,
            actual: 1
        })
    );
    assert_eq!(
        parity.verify(good, &[7]),
        Err(BlobError::Length {
            expected: L as u64,
            actual: 1
        })
    );
    assert_eq!(
        parity.verify(good, &padded),
        Err(BlobError::AddressMismatch(good))
    );
    let other = data.get(..L).ok_or("first piece")?;
    assert_eq!(
        parity.verify(parity_good, other),
        Err(BlobError::AddressMismatch(parity_good))
    );
    assert_eq!(
        parity.verify(address(other), other),
        Err(BlobError::RootMismatch)
    );
    Ok(())
}

#[test]
fn reject_invalid_piece_metadata_before_fetch() -> TestResult {
    let mut manifest = pack(&vec![9; L + 1])?;
    assert_eq!(
        file_pieces(&manifest, usize::MAX).err(),
        Some(BlobError::FileIndex(usize::MAX))
    );
    let root = manifest
        .files
        .first()
        .ok_or("file")?
        .pieces_root
        .ok_or("root")?;
    let layer = manifest
        .piece_layers
        .remove(&root)
        .ok_or("missing piece layer")?;
    assert_eq!(
        file_pieces(&manifest, 0).err(),
        Some(BlobError::MissingLayer(0))
    );
    for (mutated, error) in [
        (vec![0; layer.len()], MerkleError::PieceLayerMismatch),
        (
            layer.get(1..).ok_or("layer")?.to_vec(),
            MerkleError::InvalidPieceLayerLength,
        ),
    ] {
        manifest.piece_layers.insert(root, mutated);
        assert_eq!(
            file_pieces(&manifest, 0).err(),
            Some(BlobError::Merkle(error))
        );
    }
    manifest.files.first_mut().ok_or("file")?.pieces_root = None;
    assert_eq!(
        file_pieces(&manifest, 0).err(),
        Some(BlobError::FileRoot(0))
    );
    let file = manifest.files.first_mut().ok_or("file")?;
    file.length = 0;
    file.pieces_root = Some(root);
    assert_eq!(
        file_pieces(&manifest, 0).err(),
        Some(BlobError::FileRoot(0))
    );
    manifest.files.first_mut().ok_or("file")?.path = ".pad/1-33".into();
    assert_eq!(file_pieces(&manifest, 0).err(), Some(BlobError::Padding(0)));
    for length in [0, MIN_PIECE_LENGTH - 1, MIN_PIECE_LENGTH + 1, u64::MAX] {
        let mut single = pack(b"abc")?;
        single.piece_length = length;
        assert_eq!(
            file_pieces(&single, 0).err(),
            Some(BlobError::Merkle(MerkleError::InvalidPieceLength))
        );
        assert_eq!(
            Piece::parity(length, root),
            Err(BlobError::Merkle(MerkleError::InvalidPieceLength))
        );
    }
    Ok(())
}

#[test]
fn one_leaf_can_share_the_same_digest() -> TestResult {
    let file = pack(b"abc")?;
    let piece = file_pieces(&file, 0)?.next().ok_or("single piece")?;
    let hash = piece.blob_hash(b"abc")?;
    assert_eq!(
        hash.request_path(),
        "/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        Some(*hash.as_bytes()),
        file.files.first().ok_or("file")?.pieces_root
    );
    assert_eq!(
        piece.verify(hash, b"abd"),
        Err(BlobError::AddressMismatch(hash))
    );
    assert_eq!(
        piece.verify(address(b"abd"), b"abd"),
        Err(BlobError::RootMismatch)
    );
    Ok(())
}

#[test]
fn different_tree_widths_and_exact_multiples() -> TestResult {
    for size in [
        1,
        usize::try_from(LEAF_BYTES)?,
        usize::try_from(LEAF_BYTES)? + 1,
        L / 2,
        L / 2 + 1,
        L - 1,
        L,
    ] {
        let bytes = vec![12; L + size];
        let tail = bytes.get(L..).ok_or("tail")?;
        for data in [tail, &bytes] {
            let manifest = pack(data)?;
            let piece = file_pieces(&manifest, 0)?.last().ok_or("missing piece")?;
            assert_eq!(piece.length(), size as u64);
            piece.verify(address(tail), tail)?;
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]
    #[test]
    fn changing_the_blob_and_its_address_cannot_change_the_manifest(
        size in 1..=L, byte in any::<u8>(), offset in any::<usize>(), bit in 0..8,
    ) {
        let data = vec![byte; L + size];
        let manifest = pack(&data)?;
        let piece = file_pieces(&manifest, 0)?.last().ok_or_else(|| TestCaseError::fail("missing piece"))?;
        let original = data.get(L..).ok_or_else(|| TestCaseError::fail("missing tail"))?;
        let mut tail = original.to_vec();
        let hash = address(&tail);
        prop_assert_eq!(piece.blob_hash(&tail)?, hash);
        prop_assert_eq!(piece.verify(hash, &tail), Ok(()));
        *tail.get_mut(offset % size).ok_or_else(|| TestCaseError::fail("empty tail"))? ^= 1_u8 << bit;
        prop_assert_eq!(piece.verify(hash, &tail), Err(BlobError::AddressMismatch(hash)));
        prop_assert_eq!(piece.verify(address(&tail), &tail), Err(BlobError::RootMismatch));
        let wrong = address(&tail);
        prop_assert_eq!(piece.verify(wrong, original), Err(BlobError::AddressMismatch(wrong)));
    }
}

#[test]
fn blob_hash_formats_leading_zeros_and_orders_canonically() {
    let zero = BlobHash::from([0; 32]);
    let one = BlobHash::from({
        let mut bytes = [0; 32];
        if let Some(last) = bytes.last_mut() {
            *last = 1;
        }
        bytes
    });
    assert_eq!(zero.to_string(), "00".repeat(32));
    assert_eq!(zero.request_path(), format!("/{}", "00".repeat(32)));
    assert!(zero < one);
}

#[test]
fn parity_reconstructs_unpadded_short_tail_and_preserves_commitments() -> TestResult {
    let mut file = vec![33; 2 * L];
    file.extend_from_slice(&[99; 37]);
    let manifest = pack(&file)?;
    let pieces: Vec<Piece> = file_pieces(&manifest, 0)?.collect();
    assert_eq!(pieces.len(), 3);
    let (head, rest) = file.split_at(L);
    let (mid, tail) = rest.split_at(L);
    let mut padded_tail = tail.to_vec();
    padded_tail.resize(L, 0);
    let matrix = CauchyMatrix::new(3, 1)?;
    let parity = encode_stripe(&matrix, &[head, mid, &padded_tail])?;
    let parity_bytes = parity.first().ok_or("parity")?.as_slice();
    let parity_root = parity_piece_root(MIN_PIECE_LENGTH, parity_bytes)?;
    let parity_piece = Piece::parity(MIN_PIECE_LENGTH, parity_root)?;
    let tail_piece = *pieces.get(2).ok_or("tail piece")?;
    let tail_hash = tail_piece.blob_hash(tail)?;
    let parity_hash = parity_piece.blob_hash(parity_bytes)?;
    parity_piece.verify(parity_hash, parity_bytes)?;
    let mut shards = vec![
        head.to_vec(),
        mid.to_vec(),
        Vec::new(),
        parity_bytes.to_vec(),
    ];
    reconstruct_stripe(&matrix, &mut shards, &[true, true, false, true])?;
    let recovered = shards.get(2).ok_or("recovered shard")?;
    let unpadded = recovered
        .get(..usize::try_from(tail_piece.length())?)
        .ok_or("unpadded slice")?;
    tail_piece.verify(tail_hash, unpadded)?;
    assert_eq!(unpadded, tail);
    assert_eq!(
        tail_piece.verify(address(recovered), recovered),
        Err(BlobError::Length {
            expected: 37,
            actual: L as u64
        })
    );
    Ok(())
}

#[test]
fn layer_errors_preserve_the_underlying_cause() {
    use std::error::Error;
    let err = BlobError::Merkle(MerkleError::PieceLayerMismatch);
    assert!(err.to_string().contains("PieceLayerMismatch"));
    assert_eq!(
        err.source().map(ToString::to_string).as_deref(),
        Some("PieceLayerMismatch")
    );
    let requested = address(b"abc");
    let mismatch = BlobError::AddressMismatch(requested);
    assert!(mismatch.to_string().contains(&requested.request_path()));
    assert!(mismatch.source().is_none());
}

#[test]
fn issue_13_reference_piece() -> TestResult {
    let data = vec![0; 16 * 1024 * 1024];
    let root = parity_piece_root(data.len() as u64, &data)?;
    assert_eq!(
        format!("{:x}", sha2::digest::Output::<Sha256>::from(root)),
        "c8d2a90e63fef3657908231f1006c64a5c2af966460d3e7af193f3369c442c77"
    );
    let piece = Piece::parity(data.len() as u64, root)?;
    assert_eq!(
        piece.blob_hash(&data)?.request_path(),
        "/080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e"
    );
    assert_eq!(
        piece.verify(BlobHash::from(root), &data),
        Err(BlobError::AddressMismatch(BlobHash::from(root)))
    );
    Ok(())
}

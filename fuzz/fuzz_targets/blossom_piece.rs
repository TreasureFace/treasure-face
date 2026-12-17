#![no_main]

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use tf_manifest::{Entry, MIN_PIECE_LENGTH, PackingProfile, pack_entries, parity_piece_root};
use tf_rescue::{BlobError, BlobHash, Piece, file_pieces};

fn flat_hash(bytes: &[u8]) -> BlobHash {
    BlobHash::from(<[u8; 32]>::from(Sha256::digest(bytes)))
}

fuzz_target!(|input: &[u8]| {
    let Some((&mode, rest)) = input.split_first() else {
        return;
    };
    let Some((&split_seed, bytes)) = rest.split_first() else {
        return;
    };
    // Retain exact-length substitutions at every size alongside arbitrary splits.
    let split = if mode & 8 != 0 {
        bytes.len() / 2
    } else {
        usize::from(split_seed)
            .checked_mul(bytes.len())
            .map_or(0, |scaled| scaled / 255)
    };
    let (payload, response) = bytes.split_at(split);
    if payload.is_empty() || payload.len() > MIN_PIECE_LENGTH as usize {
        return;
    }
    let parity_buf;
    let parity_resp;
    let (piece, expected_payload, actual_response): (Piece, &[u8], &[u8]) = if mode & 2 != 0 {
        let mut buf = vec![0; MIN_PIECE_LENGTH as usize];
        if let Some(prefix) = buf.get_mut(..payload.len()) {
            prefix.copy_from_slice(payload);
        }
        parity_buf = buf;
        let Ok(root) = parity_piece_root(MIN_PIECE_LENGTH, &parity_buf) else {
            panic!("parity root failed for {} bytes", parity_buf.len());
        };
        let Ok(piece) = Piece::parity(MIN_PIECE_LENGTH, root) else {
            panic!("parity piece rejected for {} bytes", parity_buf.len());
        };
        let resp = if mode & 4 != 0 && response.len() <= MIN_PIECE_LENGTH as usize {
            let mut rbuf = vec![0; MIN_PIECE_LENGTH as usize];
            if let Some(prefix) = rbuf.get_mut(..response.len()) {
                prefix.copy_from_slice(response);
            }
            parity_resp = rbuf;
            parity_resp.as_slice()
        } else {
            response
        };
        (piece, parity_buf.as_slice(), resp)
    } else {
        // Exercise the same bytes as a standalone file or the tail of a larger file.
        let mut file = vec![0; (mode as usize & 1) * MIN_PIECE_LENGTH as usize];
        file.extend_from_slice(payload);
        let entry = Entry {
            path: "blob",
            data: &file,
        };
        let Ok(manifest) = pack_entries(PackingProfile::CanonicalV1_1, "fixture", &[entry]) else {
            panic!("packing failed for {} bytes", file.len());
        };
        let Ok(pieces) = file_pieces(&manifest, 0) else {
            panic!("valid manifest rejected for {} bytes", file.len());
        };
        let Some(piece) = pieces.last() else {
            panic!("no piece for {} bytes", file.len());
        };
        (piece, payload, response)
    };
    let Ok(hash) = piece.blob_hash(expected_payload) else {
        panic!("source rejected for {} bytes", expected_payload.len());
    };
    let expected_honest = if actual_response.len() != expected_payload.len() {
        Err(BlobError::Length {
            expected: expected_payload.len() as u64,
            actual: actual_response.len() as u64,
        })
    } else if actual_response != expected_payload {
        Err(BlobError::AddressMismatch(hash))
    } else {
        Ok(())
    };
    assert_eq!(piece.verify(hash, actual_response), expected_honest);
    let response_hash = flat_hash(actual_response);
    let expected_attacker = if actual_response.len() != expected_payload.len() {
        Err(BlobError::Length {
            expected: expected_payload.len() as u64,
            actual: actual_response.len() as u64,
        })
    } else if actual_response != expected_payload {
        Err(BlobError::RootMismatch)
    } else {
        Ok(())
    };
    assert_eq!(
        piece.verify(response_hash, actual_response),
        expected_attacker
    );
});

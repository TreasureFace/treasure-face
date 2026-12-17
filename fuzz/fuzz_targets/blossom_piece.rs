#![no_main]

use libfuzzer_sys::fuzz_target;
use tf_manifest::{Entry, MIN_PIECE_LENGTH, PackingProfile, pack_entries};
use tf_rescue::file_pieces;

fuzz_target!(|input: &[u8]| {
    let Some((&mode, bytes)) = input.split_first() else {
        return;
    };
    let (payload, response) = bytes.split_at(bytes.len() / 2);
    if payload.is_empty() || payload.len() > MIN_PIECE_LENGTH as usize {
        return;
    }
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
    let Ok(hash) = piece.blob_hash(payload) else {
        panic!("source rejected for {} bytes", file.len());
    };
    assert_eq!(piece.verify(hash, response).is_ok(), payload == response);
});

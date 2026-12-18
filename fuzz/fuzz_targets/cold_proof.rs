#![no_main]
//! An untrusted branch cannot change a fixed request for a short final leaf.
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use tf_lazarus::{Archive, Backend, ColdPiece, MemoryStore, Placement};
use tf_manifest::{
    Entry, FileBlockProof, PackedManifest, PackingProfile, pack_entries, prove_file_block,
};

const KEY: [u8; 32] = [1; 32];
const TAIL: &[u8] = b"last piece";

struct Fixture {
    index: Archive,
    store: MemoryStore,
    manifest: PackedManifest,
    proof: FileBlockProof,
}

fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let mut body = vec![2; 262144];
    body.extend_from_slice(TAIL);
    let manifest = pack_entries(
        PackingProfile::CanonicalV1_1,
        "offline",
        &[Entry {
            path: "payload",
            data: &body,
        }],
    )?;
    let proof = prove_file_block(&body, manifest.piece_length, 1, 0)?;
    let mut store = MemoryStore::new(Backend::Blossom, 256);
    let index = Archive::seal(
        Placement::personal(&mut store),
        &KEY,
        &mut &TAIL[..],
        TAIL.len() as u64,
        65536,
    )?;
    Ok(Fixture {
        index,
        store,
        manifest,
        proof,
    })
}

fuzz_target!(|data: &[u8]| {
    let [piece, block, depth, raw @ ..] = data else {
        return;
    };
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    let f = FIXTURE.get_or_init(|| match fixture() {
        Ok(value) => value,
        Err(err) => panic!("fixture setup failed with {err}"),
    });
    let mut candidate = f.proof.clone();
    candidate.piece_index ^= u64::from(*piece);
    candidate.block_index = u64::from(*block);
    if *depth != 0 {
        candidate.branch.resize(usize::from(*depth % 17), [0; 32]);
    }
    for (byte, mask) in candidate.branch.iter_mut().flatten().zip(raw) {
        *byte ^= mask;
    }
    let source = ColdPiece::new(&f.index, &f.store, &KEY, 0);
    let result = source.read_file_block(&f.manifest, 0, 1, 0, &candidate);
    if candidate == f.proof {
        assert_eq!(
            result.as_deref().ok(),
            Some(TAIL),
            "valid proof for (1,0) rejected"
        );
    } else {
        assert!(
            result.is_err(),
            "accepted changed proof for (1,0) with {candidate:?}"
        );
    }
});

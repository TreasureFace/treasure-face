//! Cold possession checks consume precomputed branches and fetch only the target.
use proptest::prelude::*;
use std::{cell::RefCell, io};
use tf_lazarus::{Archive, Backend, Chunk, ColdPiece, ColdStore, MemoryStore, Placement};
use tf_manifest::{
    Entry, FileBlockProof, PackingProfile, pack_entries, parity_piece_root, prove_file_block,
};

const KEY: [u8; 32] = [13; 32];
const L: u64 = 262144;
type Test = Result<(), Box<dyn std::error::Error>>;

struct Trace {
    store: MemoryStore,
    reads: RefCell<Vec<(u64, usize)>>,
}

impl ColdStore for Trace {
    fn put(&mut self, chunk: &mut Chunk) -> io::Result<()> {
        self.store.put(chunk)
    }
    fn read_range(&self, k: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.reads.borrow_mut().push((offset, out.len()));
        self.store.read_range(k, offset, out)
    }
}

fn save(mut bytes: &[u8]) -> io::Result<(Archive, Trace)> {
    let mut driver = Trace {
        store: MemoryStore::new(Backend::S3, 1 << 20),
        reads: RefCell::default(),
    };
    let len = bytes.len() as u64;
    let index = Archive::seal(
        Placement::personal(&mut driver),
        &KEY,
        &mut bytes,
        len,
        524288,
    )?;
    Ok((index, driver))
}

#[test]
fn only_requested_frames_are_read_and_the_challenge_is_independent() -> Test {
    let data: Vec<u8> = (0..=250).cycle().take(262144 + 37).collect();
    let mut m = pack_entries(
        PackingProfile::CanonicalV1_1,
        "dead",
        &[Entry {
            path: "weights",
            data: &data,
        }],
    )?;
    let (index, driver) = save(&data)?;
    let head = ColdPiece::new(&index, &driver, &KEY, 0);
    assert_eq!(format!("{head:?}"), "ColdPiece { offset: 0, .. }");
    let proof = prove_file_block(&data, L, 0, 3)?;
    assert_eq!(
        head.read_file_block(&m, 0, 0, 3, &proof)?,
        data.get(49152..65536).ok_or("block")?
    );
    assert_eq!(driver.reads.take(), [(0, 65536), (65536, 65536)]);
    let tail = ColdPiece::new(&index, &driver, &KEY, L);
    let last = prove_file_block(&data, L, 1, 0)?;
    assert_eq!(
        tail.read_file_block(&m, 0, 1, 0, &last)?,
        data.get(262144..).ok_or("tail")?
    );
    assert_eq!(driver.reads.take(), [(262144, 117)]);
    for (file, piece, block) in [
        (0, 0, 0),
        (0, 1, 1),
        (0, 1, u64::MAX),
        (0, 2, 0),
        (1, 1, 0),
        (0, u64::MAX, 0),
    ] {
        assert!(
            tail.read_file_block(&m, file, piece, block, &last).is_err(),
            "{file}:{piece}:{block}"
        );
    }
    let mut wrong = proof.clone();
    wrong.block_index = 0;
    assert!(head.read_file_block(&m, 0, 0, 3, &wrong).is_err());
    wrong = proof.clone();
    wrong.piece_index = 1;
    assert!(head.read_file_block(&m, 0, 0, 3, &wrong).is_err());
    assert!(
        ColdPiece::new(&index, &driver, &KEY, u64::MAX)
            .read_file_block(&m, 0, 0, 3, &proof)
            .is_err()
    );
    m.piece_layers.clear();
    let message = head
        .read_file_block(&m, 0, 0, 3, &proof)
        .err()
        .ok_or("missing layer")?
        .to_string();
    assert!(
        message.contains("file 0") && !message.contains("Blossom"),
        "{message}"
    );
    Ok(())
}

#[test]
fn parity_proofs_use_the_witnessed_root_in_stored_order() -> Test {
    let src: Vec<u8> = (0..=252).cycle().take(262144).collect();
    let root = parity_piece_root(L, &src)?;
    let proof = prove_file_block(&src, L, 0, 15)?;
    let (a, d) = save(&src)?;
    let p = ColdPiece::new(&a, &d, &KEY, 0);
    assert_eq!(
        p.read_parity_block(L, root, 15, &proof)?,
        src.get(245760..).ok_or("last")?
    );
    assert!(p.read_parity_block(L, [0; 32], 15, &proof).is_err());
    assert!(p.read_parity_block(L, root, 14, &proof).is_err());
    assert!(p.read_parity_block(0, root, 15, &proof).is_err());
    assert_eq!(
        p.read_parity_block(L, root, 16, &proof)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

#[test]
fn frame_swap_inside_one_chunk_fails_including_a_split_leaf() -> Test {
    let mut store = MemoryStore::new(Backend::Blossom, 131072);
    let input = vec![1; 131040];
    let index = Archive::seal(
        Placement::personal(&mut store),
        &KEY,
        &mut input.as_slice(),
        131040,
        131072,
    )?;
    struct Swap(MemoryStore);
    impl ColdStore for Swap {
        fn put(&mut self, _: &mut Chunk) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn read_range(&self, key: &[u8; 32], offset: u64, out: &mut [u8]) -> io::Result<()> {
            self.0.read_range(key, offset ^ 65536, out)
        }
    }
    let swapped = Swap(store);
    for start in [0, 49152, 81920] {
        assert_eq!(
            index.read_range(&swapped.0, &KEY, start, 16384)?,
            vec![1; 16384]
        );
        assert_eq!(
            index
                .read_range(&swapped, &KEY, start, 16384)
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData),
            "{start}"
        );
    }
    Ok(())
}

proptest! {
    #[test]
    fn single_piece_cannot_substitute_a_branch_or_extra_bytes(data in prop::collection::vec(any::<u8>(),1..512), extra in any::<u8>()) {
        let m=pack_entries(PackingProfile::OpenFaceV1_0,"test",&[Entry{path:"one",data:&data}])?;
        let (archive,store)=save(&data)?;
        let p=ColdPiece::new(&archive,&store,&KEY,0);
        let valid=prove_file_block(&data,L,0,0)?;
        prop_assert_eq!(p.read_file_block(&m,0,0,0,&valid)?,data);
        let wrong=FileBlockProof{piece_index:0,block_index:0,branch:vec![[extra;32]]};
        prop_assert!(p.read_file_block(&m,0,0,0,&wrong).is_err());
    }
}

#[test]
fn short_last_block_at_nonzero_offset_does_not_consume_the_next_file() -> Test {
    let mut data = vec![6; 16384];
    data.extend_from_slice(b"tail");
    let proof = prove_file_block(&data, L, 0, 1)?;
    let m = pack_entries(
        PackingProfile::CanonicalV1_1,
        "two",
        &[
            Entry {
                path: "a",
                data: &data,
            },
            Entry {
                path: "b",
                data: b"next",
            },
        ],
    )?;
    data.extend_from_slice(b"next");
    let (archive, driver) = save(&data)?;
    let piece = ColdPiece::new(&archive, &driver, &KEY, 0);
    assert_eq!(piece.read_file_block(&m, 0, 0, 1, &proof)?, b"tail");
    Ok(())
}

#[test]
fn one_piece_restoration_reads_each_encrypted_frame_once() -> Test {
    let bytes = vec![73; 262_144];
    let m = pack_entries(
        PackingProfile::CanonicalV1_1,
        "cold",
        &[Entry {
            path: "model",
            data: &bytes,
        }],
    )?;
    let (a, driver) = save(&bytes)?;
    let dir = tempfile::tempdir()?;
    let out = a.restore_replica(&m, &driver, &KEY, dir.path())?;
    assert_eq!(std::fs::read(out.join("model"))?, bytes);
    assert_eq!(
        driver.reads.take(),
        [
            (0, 65536),
            (65536, 65536),
            (131072, 65536),
            (196608, 65536),
            (262144, 80)
        ]
    );
    Ok(())
}

//! W5 offline D45 + M14′ acceptance. Source bytes never enter the restore call.
use proptest::prelude::*;
use std::{fs, io, time::Duration};
use tf_lazarus::{Archive, Backend, ColdPiece, MemoryStore, Placement, restore};
use tf_manifest::{
    CauchyMatrix, Entry, PackedManifest, PackingProfile, encode_stripe, pack_entries,
    parity_piece_root,
};
use tf_scanner::{Ladder, Report, Tier, Webseed};

type Test = Result<(), Box<dyn std::error::Error>>;
const L: usize = 262_144;
const KEY: [u8; 32] = [8; 32];

fn archive(store: &mut MemoryStore, mut input: &[u8]) -> io::Result<Archive> {
    let len = input.len() as u64;
    Archive::seal(Placement::personal(store), &KEY, &mut input, len, 131072)
}

fn packed(data: &[u8]) -> Result<PackedManifest, tf_manifest::PackerError> {
    pack_entries(
        PackingProfile::CanonicalV1_1,
        "fixture",
        &[
            Entry {
                path: "model/weights",
                data,
            },
            Entry {
                path: "empty",
                data: b"",
            },
            Entry {
                path: "readme",
                data: b"abc",
            },
        ],
    )
}

// Small tier has a systematic and a transposed parity piece per stripe.
fn parity(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut padded = bytes.to_vec();
    padded.resize(L, 0);
    Ok(encode_stripe(&CauchyMatrix::new(1, 1)?, &[&padded])?
        .pop()
        .ok_or("no parity")?)
}

#[test]
fn dead_fixture_recovers_missing_data_and_preserves_hybrid_identity() -> Test {
    let mut web = Webseed::default();
    web.record(Duration::ZERO, 404);
    web.record(Duration::from_hours(72), 410);
    let reports = [1, 2, 3].map(|id| Report::new(id.into(), id, 0, &web));
    let mut ladder = Ladder::default();
    let _ = ladder.observe(1, &reports);
    assert_eq!(ladder.observe(2, &reports).tier(), Some(Tier::Dead));

    let data: Vec<u8> = (0..=250).cycle().take(L + 37).collect();
    let manifest = packed(&data)?;
    let (head, tail) = data.split_at(L);
    let codes = [parity(head)?, parity(tail)?, parity(b"abc")?];
    let roots = codes
        .iter()
        .map(|p| parity_piece_root(L as u64, p))
        .collect::<Result<Vec<_>, _>>()?;
    // Store only parity for both lost weights pieces and real data for readme.
    let [a, b, _] = codes;
    let cold = [b"prefix".as_slice(), &a, &b, b"abc"].concat();
    let mut store = MemoryStore::new(Backend::S3, 3 * L);
    let index = archive(&mut store, &cold)?;
    let piece = |pos| Some(ColdPiece::new(&index, &store, &KEY, pos));
    let sources = [
        None,
        piece(6),
        None,
        piece(6 + L as u64),
        piece(6 + 2 * L as u64),
        None,
    ];
    let parent = tempfile::tempdir()?;
    fs::write(parent.path().join("empty"), b"existing")?;
    let dir = restore(&manifest, &roots, &sources, parent.path())?;
    assert_eq!(dir.parent(), Some(parent.path()));
    assert_eq!(fs::read(dir.join("model/weights"))?, data);
    assert_eq!(fs::read(dir.join("readme"))?, b"abc");
    assert!(fs::read(dir.join("empty"))?.is_empty());
    assert_eq!(fs::read(parent.path().join("empty"))?, b"existing");
    assert!(!dir.join(".pad").exists());
    let repacked = tf_manifest::pack_directory(PackingProfile::CanonicalV1_1, "fixture", &dir)?;
    assert_eq!(repacked, manifest);
    Ok(())
}

#[test]
fn invalid_inputs_cannot_publish_a_partial_tree() -> Test {
    let mut store = MemoryStore::new(Backend::RcloneCrypt, 4 * L);
    let mut manifest = packed(b"one")?;
    let index = archive(&mut store, b"oneabc")?;
    let start = Some(ColdPiece::new(&index, &store, &KEY, 0));
    let last = Some(ColdPiece::new(&index, &store, &KEY, 3));
    let sources = [start, None, last, None];
    let first = parity_piece_root(L as u64, &parity(b"one")?)?;
    let second = parity_piece_root(L as u64, &parity(b"abc")?)?;
    let roots = [first, second];
    let dir = tempfile::tempdir()?;
    let reject = |m: &PackedManifest, r: &[[u8; 32]], s: &[Option<ColdPiece<'_>>]| -> Test {
        assert!(
            restore(m, r, s, dir.path()).is_err(),
            "accepted invalid fixture with {} roots and {} slots",
            r.len(),
            s.len()
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    };
    reject(&manifest, &[first], &sources)?;
    reject(&manifest, &[first, second, first], &sources)?;
    reject(&manifest, &roots, &[start, None])?;
    reject(&manifest, &roots, &[start, None, last, None, None])?;
    reject(&manifest, &roots, &[start, None, None, None])?;
    reject(&manifest, &[first, [0; 32]], &sources)?;
    reject(&manifest, &roots, &[last, None, start, None])?;
    reject(
        &manifest,
        &roots,
        &[
            start,
            None,
            Some(ColdPiece::new(&index, &store, &[0; 32], 3)),
            None,
        ],
    )?;
    let wrong = parity(b"bad")?;
    let wrong_root = parity_piece_root(L as u64, &wrong)?;
    let mut bad_store = MemoryStore::new(Backend::Blossom, 4 * L);
    let wrong_index = archive(&mut bad_store, &wrong)?;
    let bad = Some(ColdPiece::new(&wrong_index, &bad_store, &KEY, 0));
    reject(&manifest, &roots, &[None, bad, last, None])?;
    // Even an internally consistent parity commitment cannot replace the file root.
    reject(&manifest, &[wrong_root, second], &[None, bad, last, None])?;
    let padded = parity(b"one\x01")?;
    let padded_root = parity_piece_root(L as u64, &padded)?;
    let padded_index = archive(&mut bad_store, &padded)?;
    let noncanonical = Some(ColdPiece::new(&padded_index, &bad_store, &KEY, 0));
    reject(
        &manifest,
        &[padded_root, second],
        &[None, noncanonical, last, None],
    )?;
    manifest.files.last_mut().ok_or("readme")?.pieces_root = Some([1; 32]);
    let e = restore(&manifest, &roots, &sources, dir.path())
        .err()
        .ok_or("unverified file")?;
    assert!(e.to_string().contains("readme"), "{e}");
    assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}

#[test]
fn malformed_layouts_fail_before_reading_cold_data() -> Test {
    let parent = tempfile::tempdir()?;
    let data = vec![3; L + 5];
    let mut manifest = packed(&data)?;
    manifest.piece_layers.clear();
    assert!(restore(&manifest, &[[0; 32]; 3], &[None; 6], parent.path()).is_err());
    let mut empty = pack_entries(
        PackingProfile::CanonicalV1_1,
        "fixture",
        &[Entry {
            path: "empty",
            data: b"",
        }],
    )?;
    for path in ["../escape", "/absolute", ".pad/1", "a//b", "a\\b"] {
        empty.files.first_mut().ok_or("file")?.path = path.into();
        assert!(restore(&empty, &[], &[], parent.path()).is_err(), "{path}");
    }
    empty.files.first_mut().ok_or("file")?.path = "valid".into();
    let file = empty.files.first().ok_or("file")?.clone();
    empty.files.push(file);
    assert!(restore(&empty, &[], &[], parent.path()).is_err());
    empty.files.last_mut().ok_or("file")?.path = "valid/nested".into();
    let err = restore(&empty, &[], &[], parent.path())
        .err()
        .ok_or("path conflict")?;
    assert!(err.to_string().contains("valid/nested"), "{err}");
    empty.files.pop();
    empty.total_bytes = 1;
    assert!(restore(&empty, &[], &[], parent.path()).is_err());
    empty.total_bytes = 0;
    let output = restore(&empty, &[], &[], parent.path())?;
    assert_eq!(fs::read(output.join("valid"))?, b"");
    Ok(())
}

proptest! {
    #[test]
    fn untrusted_paths_stay_below_the_staging_parent(component in "[a-z]{1,20}") {
        let dir=tempfile::tempdir()?;
        let mut manifest=pack_entries(PackingProfile::CanonicalV1_1,"fixture",&[Entry{path:"ok",data:b""}])?;
        manifest.files.first_mut().ok_or_else(||io::Error::other("no file"))?.path=format!("../{component}");
        prop_assert!(restore(&manifest,&[],&[],dir.path()).is_err());
        prop_assert_eq!(fs::read_dir(dir.path())?.count(),0);
    }
}

#[test]
fn surplus_parity_must_match_the_data_and_its_own_root() -> Test {
    let data = vec![27; 65_537];
    let m = pack_entries(
        PackingProfile::CanonicalV1_1,
        "fixture",
        &[Entry {
            path: "file",
            data: &data,
        }],
    )?;
    let mut mem = MemoryStore::new(Backend::S3, 4 * L);
    let valid = parity(&data)?;
    let broken = parity(b"other")?;
    let root = parity_piece_root(L as u64, &valid)?;
    let other = parity_piece_root(L as u64, &broken)?;
    let a = archive(&mut mem, &data)?;
    let b = archive(&mut mem, &valid)?;
    let c = archive(&mut mem, &broken)?;
    let input = Some(ColdPiece::new(&a, &mem, &KEY, 0));
    let same = Some(ColdPiece::new(&b, &mem, &KEY, 0));
    let wrong = Some(ColdPiece::new(&c, &mem, &KEY, 0));
    let tmp = tempfile::tempdir()?;
    assert!(restore(&m, &[root], &[input, wrong], tmp.path()).is_err());
    assert!(restore(&m, &[other], &[input, wrong], tmp.path()).is_err());
    assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
    let out = restore(&m, &[root], &[input, same], tmp.path())?;
    assert_eq!(fs::read(out.join("file"))?, data);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(out)?.permissions().mode() & 0o077, 0);
    }
    Ok(())
}

#[test]
fn whole_replica_checks_archive_extent_and_every_file() -> Test {
    let mut store = MemoryStore::new(Backend::RcloneCrypt, 4 * L);
    let mut raw = vec![7; L + 37];
    let manifest = packed(&raw)?;
    let parent = tempfile::tempdir()?;
    let short = archive(&mut store, &raw)?;
    raw.extend_from_slice(b"abc");
    let exact = archive(&mut store, &raw)?;
    raw.push(0);
    let long = archive(&mut store, &raw)?;
    for input in [short, long] {
        assert!(
            input
                .restore_replica(&manifest, &store, &KEY, parent.path())
                .is_err()
        );
    }
    let wrong = packed(&vec![6; L + 37])?;
    assert!(
        exact
            .restore_replica(&wrong, &store, &KEY, parent.path())
            .is_err()
    );
    assert_eq!(fs::read_dir(parent.path())?.count(), 0);
    let path = exact.restore_replica(&manifest, &store, &KEY, parent.path())?;
    assert_eq!(
        tf_manifest::pack_directory(PackingProfile::CanonicalV1_1, "fixture", &path)?,
        manifest
    );
    Ok(())
}

proptest! {
    #[test]
    fn personal_recovery_requires_the_committed_content(data in prop::collection::vec(any::<u8>(),1..96), byte in any::<usize>()) {
        let m=pack_entries(PackingProfile::OpenFaceV1_0,"personal",&[Entry{path:"weights",data:&data}])?;
        let mut store=MemoryStore::new(Backend::RcloneCrypt,512);
        let good=archive(&mut store,&data)?;
        let mut changed=data.clone();
        *changed.get_mut(byte % data.len()).ok_or_else(||io::Error::other("missing byte"))? ^= 1;
        let bad=archive(&mut store,&changed)?;
        let parent=tempfile::tempdir()?;
        prop_assert!(bad.restore_replica(&m,&store,&KEY,parent.path()).is_err());
        prop_assert_eq!(fs::read_dir(parent.path())?.count(),0);
        let out=good.restore_replica(&m,&store,&KEY,parent.path())?;
        prop_assert_eq!(fs::read(out.join("weights"))?,data);
    }
}
